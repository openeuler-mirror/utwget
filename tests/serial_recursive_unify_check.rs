//! 审查 §3.2 完全合一回归：串行 `retrieve_tree` 与并行路径共用同一个
//! worker 循环（`run_worker_loop`）。本测试验证统一后的串行内联路径
//! 仍完整跟随链接下载子资源（A → B → C），且退出码语义正确。
//!
//! 若合一引入回归（如种子 URL 丢失、Condvar 等待死锁、robots 深度
//! 豁免破坏），此测试将以超时或缺文件失败。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ut_core::Config;

/// 多请求顺序 HTTP 服务器：对每个连接按请求路径返回预置响应，
/// 服务满 `total` 个请求后退出。
fn multi_serve(total: usize, counter: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut served = 0usize;
        while served < total && std::time::Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => continue,
            };
            eprintln!("SRV accepted");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let req = String::from_utf8_lossy(&buf);
            let path = req.split(' ').nth(1).unwrap_or("/");
            let (ct, body): (&str, &[u8]) = match path {
                "/index" => (
                    "text/html",
                    b"<html><a href=\"/b\">b</a><a href=\"/c\">c</a></html>",
                ),
                "/b" => ("text/html", b"<html>b</html>"),
                "/c" => ("text/html", b"<html>c</html>"),
                _ => ("text/plain", b"x"),
            };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ct, body.len());
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
            counter.fetch_add(1, Ordering::SeqCst);
            eprintln!("SRV served {} ({})", path, served + 1);
            served += 1;
        }
    });
    port
}

#[test]
fn serial_recursive_follows_links_via_unified_worker_loop() {
    const EXPECT: usize = 4; // index + robots.txt + b + c
    let counter = Arc::new(AtomicUsize::new(0));
    let port = multi_serve(EXPECT, counter.clone());

    let tmp_out = std::env::temp_dir().join(format!("utwget-serial-unify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_out);
    let config = Config {
        recursive: ut_core::config::RecursiveConfig {
            enabled: true,
            max_level: Some(1),
            ..Default::default()
        },
        quiet: true,
        dir_prefix: Some(tmp_out.clone()),
        ..Default::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = ut_retriever::RecursiveRetriever::new(Arc::new(config), progress);

    // 看门狗：合一若引入死锁（Condvar/active_count），join 超时失败。
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let url = format!("http://127.0.0.1:{}/index", port);
        let _ = tx.send(retriever.retrieve_tree(&url));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("retrieve_tree must terminate");

    assert_eq!(
        counter.load(Ordering::SeqCst),
        EXPECT,
        "serial recursion must follow all links via the unified worker loop"
    );
    assert!(
        matches!(result, Ok(ut_retriever::RecursiveExitStatus::Success)),
        "expected Success, got {:?}",
        result
    );
    let _ = std::fs::remove_dir_all(&tmp_out);
}
