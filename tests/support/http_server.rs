//! 可复用的测试 HTTP mock 服务器（审查 §6-I3）。
//!
//! 等价于 GNU wget testenv/server.py 的设施：此前每场景各写一次性
//! TcpListener（每处 30-60 行重复、行为各异）——P0（spider HEAD）与
//! H1（阻塞 probe）这类"真实 socket 行为"缺陷正是漏网在场景自造
//! 服务器的行为偏差上（如 spider 测试服务器对 HEAD 回 body，掩盖了
//! 客户端从 HEAD 响应读 body 的问题）。
//!
//! 本框架提供：路由表（path → status/headers/body）、RFC 9110 HEAD
//! 语义（HEAD 响应不携带 body）、连接模式（close / keep-open 保持
//! 打开）、请求记录（method/path/Range 断言）与截断变体
//! （BodyTruncated 测试）。
//!
//! 用法：每个测试文件经 `#[path = "support/http_server.rs"] mod
//! http_server;` 引入。
//!
//! 框架 API 面大于单场景所需（recorded 请求断言 / not_found 路由
//! 等），整文件 allow(dead_code)。

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 手写标准 base64（mock 服务器独立于外部依赖）。
fn base64_encode_local(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// 连接模式：响应后的连接处置。
#[derive(Clone)]
pub enum ConnectionMode {
    /// 响应后关闭（EOF 定界；默认）。
    Close,
    /// 响应后保持打开一段时间且不发数据——正是触发"客户端在
    /// CL 定界读满后阻塞等待"的服务器形态（审查 §4.2-H1 回归）。
    KeepOpen(Duration),
}

/// 路由：一个 path 的响应定义。
pub struct Route {
    pub path: String,
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    /// 截断：只发前 N 字节即断开（模拟传输中途截断，BodyTruncated）。
    pub truncate_at: Option<usize>,
    /// 响应前的延迟（并发/线程池测试用）。
    pub delay: Option<Duration>,
    pub connection: ConnectionMode,
    /// Location 头（302 重定向路由，审查 5-2：兼容性测试本地化）。
    pub location: Option<String>,
    /// Basic 认证要求（user, password）——不匹配/缺失回 401 +
    /// WWW-Authenticate（审查 5-2：认证失败语义的兼容性测试）。
    pub require_basic: Option<(String, String)>,
}

impl Route {
    pub fn ok(path: &str, content_type: &str, body: &[u8]) -> Route {
        Route {
            path: path.to_string(),
            status: 200,
            content_type: content_type.to_string(),
            body: body.to_vec(),
            truncate_at: None,
            delay: None,
            connection: ConnectionMode::Close,
            location: None,
            require_basic: None,
        }
    }

    /// Basic 认证路由（审查 5-2）：凭据正确 → 200；否则 401 +
    /// WWW-Authenticate（GNU wget 收到 401 后重发 Basic）。
    pub fn basic_auth(path: &str, user: &str, password: &str, body: &[u8]) -> Route {
        Route {
            path: path.to_string(),
            status: 200,
            content_type: "application/json".to_string(),
            body: body.to_vec(),
            truncate_at: None,
            delay: None,
            connection: ConnectionMode::Close,
            location: None,
            require_basic: Some((user.to_string(), password.to_string())),
        }
    }

    /// 审查 5-2：302 重定向路由（Location → target）。
    pub fn redirect(path: &str, target: &str) -> Route {
        Route {
            path: path.to_string(),
            status: 302,
            content_type: "text/plain".to_string(),
            body: b"redirecting".to_vec(),
            truncate_at: None,
            delay: None,
            connection: ConnectionMode::Close,
            location: Some(target.to_string()),
            require_basic: None,
        }
    }

    pub fn not_found(path: &str) -> Route {
        Route {
            path: path.to_string(),
            status: 404,
            content_type: "text/plain".to_string(),
            body: b"not found".to_vec(),
            truncate_at: None,
            delay: None,
            connection: ConnectionMode::Close,
            location: None,
            require_basic: None,
        }
    }
}

/// 被记录的请求（method/path/Range 断言用）。
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub range: Option<String>,
}

/// Mock HTTP 服务器句柄。
pub struct MockServer {
    pub port: u16,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockServer {
    /// 启动服务器，按路由表响应；`max_requests` 个请求后自动退出
    /// （0 = 由 server 线程持有至测试结束）。
    pub fn start(routes: Vec<Route>, max_requests: usize) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let routes: HashMap<String, Route> =
            routes.into_iter().map(|r| (r.path.clone(), r)).collect();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let requests_for_thread = requests.clone();

        std::thread::Builder::new()
            .name("mock-http-server".into())
            .spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(60);
                let mut served = 0usize;
                while (max_requests == 0 || served < max_requests)
                    && Instant::now() < deadline
                {
                    let (mut stream, _) = match listener.accept() {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf);
                    let req_text = String::from_utf8_lossy(&buf);
                    let mut lines = req_text.split("\r\n");
                    let request_line = lines.next().unwrap_or("");
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    let range = lines
                        .find_map(|l| {
                            if l.len() > 6 && l[..6].eq_ignore_ascii_case("Range:") {
                                Some(l[6..].trim().to_string())
                            } else {
                                None
                            }
                        });

                    requests_for_thread.lock().unwrap_or_else(|e| e.into_inner()).push(RecordedRequest {
                        method: method.clone(),
                        path: path.clone(),
                        range: range.clone(),
                    });

                    let route = routes.get(&path);
                    let (status, content_type, body, truncate, delay, connection, location, require_basic) = match route {
                        Some(r) => (
                            r.status,
                            r.content_type.clone(),
                            r.body.clone(),
                            r.truncate_at,
                            r.delay,
                            r.connection.clone(),
                            r.location.clone(),
                            r.require_basic.clone(),
                        ),
                        None => (404, "text/plain".to_string(), b"not found".to_vec(), None, None, ConnectionMode::Close, None, None),
                    };
                    // Basic 认证检查（审查 5-2）：凭据不匹配 → 401 +
                    // WWW-Authenticate（wget 重发凭据；错误密码 → 401
                    // 循环至 --tries 耗尽）。
                    let (status, body) = match require_basic {
                        Some((user, password)) => {
                            let expected = format!(
                                "Basic {}",
                                base64_encode_local(format!("{}:{}", user, password).as_bytes())
                            );
                            let ok = req_text.contains(&format!("Authorization: {}", expected));
                            if ok {
                                (status, body)
                            } else {
                                (401, b"401 Unauthorized".to_vec())
                            }
                        }
                        None => (status, body),
                    };
                    if let Some(d) = delay {
                        std::thread::sleep(d);
                    }

                    // RFC 9110 §9.3.2：HEAD 响应不携带 body。
                    let is_head = method.eq_ignore_ascii_case("HEAD");
                    let send_len = truncate.unwrap_or(body.len()).min(body.len());
                    let reason = if status == 200 { "OK" } else if status == 401 { "Unauthorized" } else if status == 404 { "Not Found" } else { "Status" };
                    let location_hdr = location
                        .map(|l| format!("Location: {}\r\n", l))
                        .unwrap_or_default();
                    let www_auth_hdr = if status == 401 {
                        "WWW-Authenticate: Basic realm=\"mock\"\r\n"
                    } else {
                        ""
                    };
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}Connection: close\r\n\r\n",
                        status, reason, content_type, body.len(), location_hdr, www_auth_hdr
                    );
                    let _ = stream.write_all(head.as_bytes());
                    if !is_head && send_len > 0 {
                        let _ = stream.write_all(&body[..send_len]);
                    }
                    let _ = stream.flush();

                    match connection {
                        ConnectionMode::Close => {
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                        }
                        ConnectionMode::KeepOpen(d) => {
                            // 保持打开且不发数据。
                            std::thread::sleep(d);
                        }
                    }
                    served += 1;
                }
            })
            .expect("spawn mock server");

        MockServer { port, requests }
    }

    /// 完整 URL。
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    /// 已记录的请求快照。
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
