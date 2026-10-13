//! 审查 §4.3-M1 回归：无 -c 时重试从上次收到的字节继续。
//!
//! GNU wget http.c:4395-4408：重试（count>1）且未开 -c 时从上次
//! 收到的字节继续（restval = hstat.len）——此前每次重试从头截断
//! 重下，弱网 + --tries=20 传输量可达 20×。本测试：第一次传输
//! 发一半即断（BodyTruncated → 可重试），第二次请求必须带 Range
//! 续传余下部分，最终文件为完整内容。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ut_core::Config;
use ut_retriever::Retriever;

const FULL: &[u8] = b"0123456789ABCDEFGHIJ";

/// 有状态服务器：第 1 次请求发半截 body 后断开；第 2 次请求（带
/// Range）返回 206 + 余下部分。
fn serve_resume(on_request: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let req = String::from_utf8_lossy(&buf);
            let n = on_request.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // 第一次：发一半（10 字节）后立即断开。
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    FULL.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&FULL[..10]);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            } else {
                // 第二次：必须带 Range 续传（bytes=10-）。
                let has_range = req.to_ascii_lowercase().contains("range:");
                let _ = stream.write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Range: bytes 10-19/20\r\n\r\n",
                );
                if has_range {
                    let _ = stream.write_all(&FULL[10..]);
                }
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
                break;
            }
        }
    });
    port
}

#[test]
fn retry_without_continue_resumes_from_received_bytes() {
    let counter = Arc::new(AtomicUsize::new(0));
    let port = serve_resume(counter.clone());

    // 无 -c（continue_download=false）：重试必须从已接收字节续传。
    let config = Config {
        tries: 2,
        quiet: true,
        ..Default::default()
    };
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    let dir = std::env::temp_dir().join(format!("utwget_m1_retry_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let saved = std::env::set_current_dir(&dir);

    let outcome = retriever
        .retrieve_with_retry(&format!("http://127.0.0.1:{}/file", port))
        .expect("retry with resume must succeed");

    match &outcome {
        ut_retriever::RetrieveOutcome::Success(r) => {
            // 续传尝试只接收余下 10 字节（首发已落盘 10 字节）。
            assert_eq!(
                r.bytes_read, 10,
                "second attempt fetches only the remainder"
            );
        }
        other => panic!("expected success, got {:?}", other),
    }
    // 两次请求（首发 + 续传），且第二次带了 Range。
    assert_eq!(counter.load(Ordering::SeqCst), 2);

    let content = std::fs::read("file").expect("file written");
    assert_eq!(content, FULL, "assembled file must be the full body");

    let _ = saved;
    let _ = std::fs::remove_dir_all(&dir);
}
