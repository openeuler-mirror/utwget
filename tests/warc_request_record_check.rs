//! 审查（功能完整性）回归：WARC Request 记录必须写入。
//!
//! write_request（WarcWriter）此前从未在生产路径调用——只有
//! Response 记录，Request 记录是死代码。本测试用本地一次性 HTTP
//! 服务器驱动真实 Retriever，断言 WARC 文件同时包含
//! request 与 response 记录，且 request 载荷为 HTTP/1.1 请求行。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ut_core::Config;
use ut_retriever::Retriever;

fn one_shot_http_server(counter: Arc<AtomicUsize>) -> u16 {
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
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
                    );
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
fn warc_contains_request_record() {
    let counter = Arc::new(AtomicUsize::new(0));
    let port = one_shot_http_server(counter.clone());

    let out_dir = std::env::temp_dir().join(format!("utwget-warc-request-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&out_dir).unwrap();
    let warc_path = out_dir.join("test.warc");

    let config = Config {
        tries: 1,
        quiet: true,
        dir_prefix: Some(out_dir.clone()),
        warc: ut_core::config::WarcConfig {
            enabled: true,
            filename: Some(warc_path.display().to_string()),
            compression: false, // 明文 WARC 便于直接检索
            ..Default::default()
        },
        timeout: Some(Duration::from_secs(10)),
        read_timeout: Some(Duration::from_secs(10)),
        ..Config::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);
    let url = format!("http://127.0.0.1:{}/req", port);
    let result = retriever.retrieve_with_retry(&url);
    assert!(result.is_ok(), "download must succeed: {:?}", result.err());

    let warc_bytes = std::fs::read(&warc_path).expect("WARC file must exist");
    let warc_text = String::from_utf8_lossy(&warc_bytes);
    assert!(
        warc_text.contains("WARC-Type: request"),
        "request record missing"
    );
    assert!(
        warc_text.contains("WARC-Type: response"),
        "response record missing"
    );
    // 请求载荷以 HTTP/1.1 请求行开始（write_request 重建）
    assert!(
        warc_text.contains(&format!("GET http://127.0.0.1:{port}/req HTTP/1.1")),
        "request payload must carry the HTTP/1.1 request line"
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}

// ============================================================================
// --warc-keep-log 必须归档实际日志（审查功能6）
// ============================================================================

#[test]
fn warc_keep_log_archives_actual_log() {
    use std::process::Command;
    let out_dir = std::env::temp_dir().join(format!("utwget-warc-keeplog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&out_dir).unwrap();
    let warc_path = out_dir.join("keep.warc");

    let out = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_utwget")))
        .args([
            "--tries=1",
            "--timeout=2",
            &format!("--warc-file={}", warc_path.display()),
            "--warc-keep-log",
            "http://127.0.0.1:1/keeplog",
        ])
        .output()
        .expect("failed to run utwget");
    let _ = out;

    let warc_bytes = std::fs::read(&warc_path).expect("WARC file must exist");
    let warc_text = String::from_utf8_lossy(&warc_bytes);
    assert!(
        warc_text.contains("metadata://gnu.org/software/wget/warc/wget.log"),
        "actual log record (wget.log) missing from WARC"
    );
    assert!(
        warc_text.contains("INFO"),
        "captured log must contain INFO-level diagnostics"
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}
