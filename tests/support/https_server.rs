//! In-process rustls HTTP mock server（审查 5-1：真实 HTTPS 握手测试）。
//!
//! 此前默认 `cargo test` 不执行任何 rustls 握手/证书校验路径——TLS
//! 代码是全库安全核心却只能手工验证；compatibility_tests/https.rs
//! 依赖真网且全部 #[ignore]。本 fixture 与 https_handshake_check.rs
//! 打通默认跑的 HTTPS 测试：
//! - 证书校验成功（自签名 CA + --ca-certificate）；
//! - 无 CA → fail-closed（不静默回退公共根）；
//! - --no-check-certificate → 跳过校验。
//!
//! 证书复用 ftps_e2e_server 的自签名对（SAN: DNS localhost + IP
//! 127.0.0.1），经 `#[path]` 引入一次。

#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use rustls::ServerConnection;

#[path = "../integration_tests/support/ftps_e2e_server.rs"]
mod ftps_tls;

/// CA 证书 PEM（信任锚，写入临时文件供 --ca-certificate 使用）。
pub fn ca_cert_pem() -> &'static str {
    ftps_tls::CA_CERT_PEM
}

/// 启动 HTTPS 服务器：按路由表响应（path → status/body）。
/// `max_requests` 个请求后自动退出（0 = 由 server 线程持有至测试结束）。
pub struct HttpsMockServer {
    pub port: u16,
}

impl HttpsMockServer {
    pub fn start(routes: Vec<(&'static str, u16, &'static [u8])>, max_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let routes: std::collections::HashMap<String, (u16, &'static [u8])> = routes
            .into_iter()
            .map(|(p, s, b)| (p.to_string(), (s, b)))
            .collect();

        std::thread::Builder::new()
            .name("mock-https-server".into())
            .spawn(move || {
                let cfg = ftps_tls::server_tls_config();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                let mut served = 0usize;
                while (max_requests == 0 || served < max_requests)
                    && std::time::Instant::now() < deadline
                {
                    let (mut stream, _) = match listener.accept() {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let mut conn = match ftps_tls::tls_accept(&mut stream, cfg.clone()) {
                        Ok(c) => c,
                        Err(_) => continue, // 握手失败（如客户端拒绝）→ 断开
                    };
                    // 读请求（HTTP/1.1 头）——轮询到明文到达（客户端在
                    // 握手完成后发送；reader() 无明文时 WouldBlock，需
                    // write_tls/read_tls 推进）。
                    let req = loop {
                        let mut buf = vec![0u8; 8192];
                        match conn.reader().read(&mut buf) {
                            Ok(0) => break String::new(),
                            Ok(n) => {
                                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                                if text.contains("\r\n\r\n") || text.contains("\n\n") {
                                    break text;
                                }
                            }
                            Err(_) => {
                                if conn.wants_write() {
                                    let _ = conn.write_tls(&mut stream);
                                }
                                if conn.read_tls(&mut stream).unwrap_or(0) == 0 {
                                    break String::new();
                                }
                                let _ = conn.process_new_packets();
                            }
                        }
                    };
                    let path = req
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();

                    let (status, body) = match routes.get(&path) {
                        Some((s, b)) => (*s, *b),
                        None => (404, b"not found" as &[u8]),
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        status,
                        reason,
                        body.len()
                    );
                    let _ = conn.writer().write_all(head.as_bytes());
                    let _ = conn.writer().write_all(body);
                    let _ = conn.writer().flush();
                    // 发完即关（close_notify），客户端 EOF 定界。
                    let _ = conn.send_close_notify();
                    let _ = conn.write_tls(&mut stream);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    served += 1;
                }
            })
            .expect("spawn mock https server");

        HttpsMockServer { port }
    }

    /// 完整 URL（127.0.0.1——证书 SAN 覆盖）。
    pub fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{}", self.port, path)
    }
}

/// 把 CA 证书写入临时文件（--ca-certificate 路径），返回路径。
pub fn write_ca_cert(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "utwget-https-ca-{}-{}.pem",
        std::process::id(),
        tag
    ));
    std::fs::write(&path, ca_cert_pem()).expect("write ca cert");
    path
}
