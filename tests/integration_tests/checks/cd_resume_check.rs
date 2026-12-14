//! 审查 P0-3 回归：--content-disposition × -c 处理顺序。
//!
//! 此前 CD 改名发生在 resume 位置计算（按 URL 派生旧路径的文件大小）
//! 之后——Range 头按旧偏移发出，落盘却是 CD 新文件，按旧偏移 append
//! 会损坏新文件内容（或按错误偏移 append）。修复后：CD 改名后按新
//! 路径重算续传位置；已发出的旧 Range 与重算偏移失配 → RangeMismatch
//! 退出且本地文件不动；链级输出路径同步为新文件（GNU hstat.local_file
//! 跨重试循环复用，http.c:4383-4400 restval 按最终文件计算）。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use ut_core::Config;
use ut_retriever::Retriever;

const FULL: &[u8] = b"0123456789ABCDEF"; // 16 字节完整内容

/// 服务器：对带 Range 的请求回 206（Content-Range: bytes FROM-15/16 +
/// 余下 body），Content-Disposition 固定指向 CD 文件名。
/// `ignore_range`：恒回 200 全量（模拟忽略 Range 的服务器）。
fn serve_partial(on_request: Arc<std::sync::atomic::AtomicUsize>, ignore_range: bool) -> u16 {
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
            let _ = on_request.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let has_range = !ignore_range && req.to_ascii_lowercase().contains("range:");
            let head = if has_range {
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nContent-Range: bytes 10-{}/{}\r\nConnection: close\r\nContent-Disposition: attachment; filename=\"cd-renamed.bin\"\r\n\r\n",
                    FULL.len() - 10,
                    FULL.len() - 1,
                    FULL.len()
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nContent-Disposition: attachment; filename=\"cd-renamed.bin\"\r\n\r\n",
                    FULL.len()
                )
            };
            let _ = stream.write_all(head.as_bytes());
            if has_range {
                let _ = stream.write_all(&FULL[10..]);
            } else {
                let _ = stream.write_all(FULL);
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
            break;
        }
    });
    port
}

fn cd_config(dir: &std::path::Path) -> Arc<Config> {
    Arc::new(Config {
        continue_download: true,
        content_disposition: true,
        quiet: true,
        dir_prefix: Some(dir.to_path_buf()),
        ..Default::default()
    })
}

fn prepare(dir: &std::path::Path, name: &str, content: &[u8]) {
    std::fs::create_dir_all(dir).expect("tmpdir");
    std::fs::write(dir.join(name), content).expect("precreate");
}

fn retriever(config: Arc<Config>) -> Retriever {
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    Retriever::new(config, progress)
}

/// CD 改名后新文件尺寸与已发出的旧 Range 偏移失配 → RangeMismatch，
/// CD 文件内容原封不动（此前按旧偏移 append 到 CD 文件——损坏）。
#[test]
fn cd_rename_mismatched_resume_bails_out_without_clobber() {
    let dir = std::env::temp_dir().join(format!("utwget_p0_3_mismatch_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let _url_file = dir.join("file.bin");
    let cd_file = dir.join("cd-renamed.bin");
    // URL 派生文件 10 字节 → -c 续传 Range: bytes=10-。
    prepare(&dir, "file.bin", &FULL[..10]);
    // CD 新文件已有 6 字节（≠ 已发出的 Range 偏移 10）。
    prepare(&dir, "cd-renamed.bin", &FULL[..6]);

    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = serve_partial(counter.clone(), false);
    let mut retriever = retriever(cd_config(&dir));

    let result = retriever.retrieve_with_retry(&format!("http://127.0.0.1:{}/file.bin", port));
    match &result {
        Err(ut_retriever::RetrieveError::Response(ut_core::WgetError::RangeMismatch)) => {}
        other => panic!("expected RangeMismatch, got {:?}", other),
    }
    // CD 文件不动：绝不按旧偏移 append。
    assert_eq!(
        std::fs::read(&cd_file).expect("cd file"),
        &FULL[..6],
        "CD-named file must stay untouched on Range mismatch"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// CD 改名后新文件尺寸恰好等于已发出的 Range 偏移 → 续传 append，
/// 最终文件为完整内容（对齐 GNU restval 按最终文件计算）。
#[test]
fn cd_rename_coherent_resume_appends() {
    let dir = std::env::temp_dir().join(format!("utwget_p0_3_coherent_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let cd_file = dir.join("cd-renamed.bin");
    // URL 派生文件 10 字节 → Range: bytes=10-；CD 文件同为 10 字节。
    prepare(&dir, "file.bin", &FULL[..10]);
    prepare(&dir, "cd-renamed.bin", &FULL[..10]);

    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = serve_partial(counter.clone(), false);
    let mut retriever = retriever(cd_config(&dir));

    retriever
        .retrieve_with_retry(&format!("http://127.0.0.1:{}/file.bin", port))
        .expect("coherent resume must succeed");
    assert_eq!(
        std::fs::read(&cd_file).expect("cd file"),
        FULL,
        "coherent resume must append the remainder to the CD-named file"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 服务器忽略 Range 回 200 + CD 改名 → 按新文件重算：CD 文件已比
/// 远端大时判定已完整、不写不删（此前按旧偏移 0 重启把 CD 文件
/// 整个替换——数据丢失）。
#[test]
fn cd_rename_full_response_keeps_larger_local_file() {
    let dir = std::env::temp_dir().join(format!("utwget_p0_3_full_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let cd_file = dir.join("cd-renamed.bin");
    // URL 派生文件 10 字节 → Range: bytes=10-（将被服务器忽略）。
    prepare(&dir, "file.bin", &FULL[..10]);
    // CD 新文件 16 字节（比远端大）。
    prepare(&dir, "cd-renamed.bin", FULL);

    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = serve_partial(counter.clone(), true);
    let mut retriever = retriever(cd_config(&dir));

    retriever
        .retrieve_with_retry(&format!("http://127.0.0.1:{}/file.bin", port))
        .expect("full response with complete local file must succeed");
    assert_eq!(
        std::fs::read(&cd_file).expect("cd file"),
        FULL,
        "CD-named file must not be clobbered when it already covers the range"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
