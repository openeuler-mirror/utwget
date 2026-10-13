//! 审查 5-1 回归：真实 HTTPS 握手与证书校验路径（默认跑，不依赖真网）。
//!
//! 此前默认 `cargo test` 不执行任何 rustls 握手/证书校验路径——TLS
//! 代码是全库安全核心却只能手工验证。本测试用进程内 rustls 服务器
//! （tests/support/https_server.rs，自签名 CA + SAN 127.0.0.1）覆盖
//! 三条路径：CA 命中成功、无 CA fail-closed、--no-check-certificate。

use std::sync::Arc;

use ut_core::types::CheckCertMode;
use ut_core::Config;
use ut_retriever::Retriever;

fn retriever_with_ca(ca: Option<std::path::PathBuf>) -> Retriever {
    #[allow(clippy::field_reassign_with_default)]
    let mut config = Config::default();
    config.tls.check_certificate = CheckCertMode::On;
    config.tls.ca_cert = ca;
    // 输出目录隔离：不污染 CWD（此前 hello.txt 落进仓库根）。
    config.dir_prefix =
        Some(std::env::temp_dir().join(format!("utwget_https_dl_{}", std::process::id())));
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    Retriever::new(Arc::new(config), progress)
}

/// 证书校验成功：--ca-certificate 指向自签名 CA（SAN 覆盖 127.0.0.1）
/// → 握手 + 下载成功。
#[test]
fn https_handshake_with_trusted_ca_succeeds() {
    let ca = super::https_server::write_ca_cert("trusted");
    let server = super::https_server::HttpsMockServer::start(
        vec![("/hello.txt", 200, b"hello over tls" as &[u8])],
        1,
    );

    let mut retriever = retriever_with_ca(Some(ca));
    let dir = std::env::temp_dir().join(format!("utwget_https_ok_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    retriever
        .retrieve_with_retry(&server.url("/hello.txt"))
        .expect("handshake with trusted CA must succeed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// fail-closed：无 CA（信任库为空/不含自签名根）→ 校验失败报错，
/// 不静默回退公共根。
#[test]
fn https_handshake_without_ca_fails_closed() {
    let server = super::https_server::HttpsMockServer::start(
        vec![("/hello.txt", 200, b"hello over tls" as &[u8])],
        1,
    );

    let mut retriever = retriever_with_ca(None);
    let dir = std::env::temp_dir().join(format!("utwget_https_fail_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let result = retriever.retrieve_with_retry(&server.url("/hello.txt"));
    assert!(
        result.is_err(),
        "untrusted cert must fail closed, got {:?}",
        result.map(|_| ())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// --no-check-certificate：跳过校验（唯一关闭路径）→ 下载成功。
#[test]
fn https_handshake_no_check_certificate_succeeds() {
    let server = super::https_server::HttpsMockServer::start(
        vec![("/hello.txt", 200, b"hello over tls" as &[u8])],
        1,
    );

    // struct-update 初始化（field_reassign_with_default）。
    let mut config = Config {
        quiet: true,
        ..Default::default()
    };
    config.tls.check_certificate = CheckCertMode::Off;
    config.dir_prefix =
        Some(std::env::temp_dir().join(format!("utwget_https_dl_{}", std::process::id())));
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);

    let dir = std::env::temp_dir().join(format!("utwget_https_skip_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    retriever
        .retrieve_with_retry(&server.url("/hello.txt"))
        .expect("--no-check-certificate must skip verification");
    let _ = std::fs::remove_dir_all(&dir);
}
