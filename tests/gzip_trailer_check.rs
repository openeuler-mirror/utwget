//! 审查 §4.2-H2 回归：gzip 流式解压的 CRC/ISIZE 终态校验必须生效。
//!
//! 无 compression feature 时 GzDecoder 路径不存在（GNU 对齐的默认
//! 行为：不解压）——整文件按 feature 门控。
#![cfg(feature = "compression")]

//!
//! 此前只调 writer.flush()、从不调 finish()——flate2 GzDecoder 的
//! 尾部校验只在 finish 时发生，截断/损坏的 gzip 正文静默落盘被当
//! 成功下载。本测试发送截断的 gzip 响应（无 CRC/ISIZE 尾部），
//! 下载必须报错而非"成功"。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use ut_core::Config;
use ut_retriever::Retriever;

fn serve_truncated_gzip(body: Vec<u8>) -> u16 {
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
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    port
}

#[test]
fn truncated_gzip_body_fails_instead_of_silent_success() {
    // 完整 gzip("hello...") 截去尾部 8 字节（CRC32 + ISIZE）。
    let full = {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"hello truncated gzip world")
            .expect("compress");
        enc.finish().expect("finish")
    };
    assert!(full.len() > 8);
    let truncated = full[..full.len() - 8].to_vec();

    let port = serve_truncated_gzip(truncated);

    // 默认 compression=none（GNU 对齐：不广告 gzip、不解压）——
    // 必须显式开 --compression 才走 GzDecoder 解压路径。
    let config = Config {
        read_timeout: Some(std::time::Duration::from_secs(8)),
        tries: 1,
        quiet: true,
        compression: ut_core::types::CompressionMode::Gzip,
        ..Default::default()
    };
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    let dir = std::env::temp_dir().join(format!("utwget_h2_gzip_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let saved = std::env::set_current_dir(&dir);

    let result = retriever.retrieve_with_retry(&format!("http://127.0.0.1:{}/file", port));

    // 截断 gzip 必须报错（此前静默成功）。
    assert!(
        result.is_err(),
        "truncated gzip body must fail trailer validation, got {:?}",
        result
    );

    let _ = saved;
    let _ = std::fs::remove_dir_all(&dir);
}
