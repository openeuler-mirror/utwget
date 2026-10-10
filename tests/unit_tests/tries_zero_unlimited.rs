//! 回归：--tries=0 必须表示无限重试（wget 语义），而不是零次尝试。
//!
//! 审查 P0-5：retry_loop 用 `for attempt in 0..max_tries`，tries=0 时
//! 0..0 一次都不下载，立即报 "unknown error"。本测试让本地服务器
//! 在第一次尝试即返回 200：tries=0 时应成功下载（至少发生一次
//! 尝试）；旧代码零次尝试、必然失败。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ut_core::Config;
use ut_retriever::Retriever;

/// One-shot HTTP server: answers the first request with `response`,
/// records the connection count, closes.
fn one_shot_http_server(response: &'static [u8], counter: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if std::time::Instant::now() > deadline {
                return;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    counter.fetch_add(1, Ordering::SeqCst);
                    listener.set_nonblocking(false).ok();
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(response);
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    return;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    port
}

#[test]
fn tries_zero_performs_at_least_one_attempt() {
    let counter = Arc::new(AtomicUsize::new(0));
    let body: &'static [u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
    let port = one_shot_http_server(body, counter.clone());

    let tmp_out =
        std::env::temp_dir().join(format!("utwget-test-tries-zero-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_out);
    let config = Config {
        // help text: "0 for unlimited" (wget semantics)
        tries: 0,
        quiet: true,
        dir_prefix: Some(tmp_out.clone()),
        ..Default::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);
    let url = format!("http://127.0.0.1:{}/tries-zero", port);

    let result = retriever.retrieve_with_retry(&url);

    assert!(
        result.is_ok(),
        "tries=0 must still attempt the download; got {:?} with {} connection(s)",
        result.err(),
        counter.load(Ordering::SeqCst)
    );
    assert!(counter.load(Ordering::SeqCst) >= 1);

    let _ = std::fs::remove_dir_all(&tmp_out);
}
