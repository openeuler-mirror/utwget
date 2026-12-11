//! 审查 §4.6-M14 补完回归：spider 的 broken-link 统计真实生效，且
//! `RecursiveExitStatus::Error` 不再被吞——SpiderResult 携带退出状态，
//! 无人值守脚本可据此感知失败。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ut_core::Config;

/// 顺序 HTTP 服务器：/page 链接 /good 与 /bad；/bad 返回 404。
fn serve(total: usize, counter: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut served = 0usize;
        while served < total && std::time::Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let req = String::from_utf8_lossy(&buf);
            let path = req.split(' ').nth(1).unwrap_or("/");
            let is_head = req.to_ascii_uppercase().starts_with("HEAD");
            let (code, body): (&str, &[u8]) = match path {
                "/page" => (
                    "200",
                    b"<html><a href=\"/good\">g</a><a href=\"/bad\">b</a></html>",
                ),
                "/good" => ("200", b"<html>ok</html>"),
                _ => ("404", b"not found"),
            };
            let head = format!(
                "HTTP/1.1 {} OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                if code == "404" { "404" } else { "200" },
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            // RFC 9110 §9.3.2：HEAD 响应不携带 body——此前测试服务器对
            // HEAD 也回 body，掩盖了 spider 从 HEAD 响应读 body 的 P0。
            if !is_head {
                let _ = stream.write_all(body);
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
            counter.fetch_add(1, Ordering::SeqCst);
            served += 1;
        }
    });
    port
}

#[test]
fn spider_reports_broken_links_and_error_exit_status() {
    let counter = Arc::new(AtomicUsize::new(0));
    let port = serve(3, counter.clone());

    let config = Config {
        recursive: ut_core::config::RecursiveConfig {
            enabled: true,
            spider: true,
            max_level: Some(1),
            ..Default::default()
        },
        tries: 1,
        quiet: true,
        ..Default::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut spider = ut_retriever::Spider::new(Arc::new(config), progress);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let url = format!("http://127.0.0.1:{}/page", port);
        let _ = tx.send(spider.spider(&url));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(25))
        .expect("spider must terminate");

    let result = result.expect("spider ok");
    assert!(
        !result.broken_links.is_empty(),
        "/bad (404) must be reported as broken; got {:?}",
        result
    );
    assert!(
        matches!(result.exit_status, ut_retriever::RecursiveExitStatus::Error),
        "Error status must propagate (was previously swallowed), got {:?}",
        result.exit_status
    );
}
