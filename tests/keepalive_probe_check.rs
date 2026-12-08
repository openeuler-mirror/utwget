//! 审查 §4.2-H1 回归：CL 读满后的超发探测必须非阻塞。
//!
//! 此前"非阻塞多读一字节"实际是阻塞 read（落在 SO_RCVTIMEO 的
//! socket 上）——keep-alive 服务器发完恰好 Content-Length 字节后
//! 不再发送，每次下载尾部挂起至 read-timeout 才返回。本测试用
//! 真实 TCP 服务器（发完 CL 字节后保持连接打开、不发数据）验证
//! 下载在远小于 read-timeout 的时间内完成。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Instant;

use ut_core::Config;
use ut_retriever::Retriever;

/// keep-alive 服务器：对 /file 返回 200 + Content-Length body，
/// 发完后保持连接打开（不 close、不发数据）——正是触发旧阻塞
/// probe 的服务器形态。
fn serve_keepalive() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        while Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => continue,
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = b"hello keep-alive";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
                // 保持连接打开（keep-alive）：不 shutdown、不发数据。
                std::thread::sleep(std::time::Duration::from_secs(25));
            });
        }
    });
    port
}

#[test]
fn keepalive_content_length_download_completes_without_hanging() {
    let port = serve_keepalive();

    let config = Config {
        read_timeout: Some(std::time::Duration::from_secs(8)),
        tries: 1,
        quiet: true,
        ..Default::default()
    };
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    let dir = std::env::temp_dir().join(format!("utwget_h1_probe_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let saved = std::env::set_current_dir(&dir);

    let start = Instant::now();
    let outcome = retriever
        .retrieve_with_retry(&format!("http://127.0.0.1:{}/file", port))
        .expect("download must succeed");
    let elapsed = start.elapsed();

    // 旧实现阻塞至 read-timeout（8s）；修复后应远小于该值。
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "keep-alive CL download must not hang until read-timeout, took {:?}",
        elapsed
    );
    match outcome {
        ut_retriever::RetrieveOutcome::Success(r) => {
            assert_eq!(r.bytes_read, 16);
        }
        other => panic!("expected success, got {:?}", other),
    }

    let _ = saved;
    let _ = std::fs::remove_dir_all(&dir);
}
