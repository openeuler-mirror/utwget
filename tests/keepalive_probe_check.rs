//! 审查 §4.2-H1 回归：CL 读满后的超发探测必须非阻塞。
//!
//! 此前"非阻塞多读一字节"实际是阻塞 read（落在 SO_RCVTIMEO 的
//! socket 上）——keep-alive 服务器发完恰好 Content-Length 字节后
//! 不再发送，每次下载尾部挂起至 read-timeout 才返回。本测试用
//! 真实 TCP 服务器（发完 CL 字节后保持连接打开、不发数据）验证
//! 下载在远小于 read-timeout 的时间内完成。

use std::sync::Arc;
use std::time::Instant;

use ut_core::Config;
use ut_retriever::Retriever;

#[path = "support/http_server.rs"]
mod http_server;

use http_server::{ConnectionMode, Route};

#[test]
fn keepalive_content_length_download_completes_without_hanging() {
    let server = http_server::MockServer::start(
        vec![Route {
            connection: ConnectionMode::KeepOpen(std::time::Duration::from_secs(25)),
            ..Route::ok("/file", "text/plain", b"hello keep-alive")
        }],
        1,
    );
    let port = server.port;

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
