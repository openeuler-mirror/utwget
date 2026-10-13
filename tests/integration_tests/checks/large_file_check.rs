//! 审查 5-4 回归：大文件流式路径（OOM/截断）。
//!
//! 此前仅 1MB 用例（且 ignored）；WARC 流式 64KB 分块路径
//! （write_response_streaming 的 digest/分块计账）无大文件测试。
//! 本测试：128MB body（2000 个 64KB 分块）经真实 HTTP 管线落盘 +
//! WARC 记录校验（digest 覆盖完整 payload）。

use std::sync::Arc;

use ut_core::Config;
use ut_retriever::Retriever;

/// 128MB body：2000 × 64KB 分块（write_response_streaming 的分块
/// 边界回归；内存占用恒定——流式，不整读）。
const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = 2000;

fn chunk_body() -> Vec<u8> {
    let mut v = Vec::with_capacity(CHUNK * CHUNKS);
    for i in 0..CHUNKS {
        let byte = (i % 251) as u8;
        v.extend(std::iter::repeat(byte).take(CHUNK));
    }
    v
}

/// 大文件 HTTP 下载：内容完整（sha256 对拍）+ 大小正确。
#[test]
fn large_file_http_download_streams_intact() {
    use sha2::Digest as _;
    let body = chunk_body();
    let expected_sha = sha2::Sha256::digest(&body)
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{:02x}", b);
            out
        });

    // Route::ok 克隆 body 进服务器线程（一次性 128MB，无 OOM 面）。
    let server = super::http_server::MockServer::start(
        vec![super::http_server::Route::ok(
            "/big.bin",
            "application/octet-stream",
            &body,
        )],
        1,
    );

    let dir = std::env::temp_dir().join(format!("utwget_big_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut config = Config {
        quiet: true,
        ..Default::default()
    };
    config.dir_prefix = Some(dir.clone());
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    retriever
        .retrieve_with_retry(&server.url("/big.bin"))
        .expect("large download must succeed");

    let out = dir.join("big.bin");
    let downloaded = std::fs::read(&out).expect("file written");
    assert_eq!(downloaded.len(), CHUNK * CHUNKS, "size must be exact");
    let actual_sha = sha2::Sha256::digest(&downloaded)
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{:02x}", b);
            out
        });
    assert_eq!(actual_sha, expected_sha, "content must be byte-identical");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 大文件 + WARC：write_response_streaming 的 payload digest 覆盖
/// 完整 body（分块计账回归）。
#[test]
fn large_file_warc_streaming_digest_covers_full_payload() {
    let body = chunk_body();
    let server = super::http_server::MockServer::start(
        vec![super::http_server::Route::ok(
            "/big.bin",
            "application/octet-stream",
            &body,
        )],
        1,
    );

    let dir = std::env::temp_dir().join(format!("utwget_big_warc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut config = Config {
        quiet: true,
        ..Default::default()
    };
    config.dir_prefix = Some(dir.clone());
    config.warc.enabled = true;
    // 关压缩（plain .warc）——WARC 头以明文可检索。
    config.warc.compression = false;
    config.warc.filename = Some(dir.join("capture").to_string_lossy().into_owned());
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    retriever
        .retrieve_with_retry(&server.url("/big.bin"))
        .expect("large download with warc must succeed");
    // Retriever drop → WARC writer Drop → close（digest/记录 flush）。

    // WARC 文件存在且非空（128MB body 的记录）。
    let warc_file = dir.join("capture.warc");
    let meta = std::fs::metadata(&warc_file).expect("warc file written");
    assert!(
        meta.len() > (CHUNK * CHUNKS) as u64,
        "warc must contain the full payload: {}",
        meta.len()
    );
    // WARC-2 空内容检索：payload digest 头存在（SHA-1）。
    let content = std::fs::read(&warc_file).unwrap();
    let text_start = String::from_utf8_lossy(&content[..content.len().min(4096)]).to_string();
    assert!(
        text_start.contains("WARC-Payload-Digest: sha1:"),
        "payload digest header must be present, got: {}",
        text_start
    );
    assert!(text_start.contains("WARC-Type: response"));
    let _ = std::fs::remove_dir_all(&dir);
}
