//! 基础下载端到端测试（审查 5-5：名实相符——此前本目录的
//! basic_download.rs 是 1450 行 URL/CLI 解析断言单测堆（已迁移至
//! unit_tests/core_semantics.rs），recursive.rs 全是 UrlQueue 单测
//! （已迁移至 unit_tests/recursive_queue.rs）；本文件用 MockServer
//! 驱动**真实** Retriever 管线的端到端场景）。

use std::sync::Arc;

use ut_core::Config;
use ut_retriever::{RecursiveExitStatus, RecursiveRetriever, Retriever};

fn retriever(dir: &std::path::Path) -> Retriever {
    let mut config = Config {
        quiet: true,
        ..Default::default()
    };
    config.dir_prefix = Some(dir.to_path_buf());
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    Retriever::new(Arc::new(config), progress)
}

/// 端到端：单 URL 下载（真实 socket → 响应解析 → 落盘）。
#[test]
fn e2e_basic_download() {
    let server = super::http_server::MockServer::start(
        vec![super::http_server::Route::ok(
            "/page.html",
            "text/html",
            b"<html>ok</html>",
        )],
        1,
    );
    let dir = std::env::temp_dir().join(format!("utwget_e2e_basic_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut retriever = retriever(&dir);
    retriever
        .retrieve_with_retry(&server.url("/page.html"))
        .expect("e2e download must succeed");
    let out = dir.join("page.html");
    assert_eq!(std::fs::read(&out).unwrap(), b"<html>ok</html>");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 端到端：递归树下载（HTML 链接提取 → 子资源入队 → 逐个下载）。
#[test]
fn e2e_recursive_tree_download() {
    let server = super::http_server::MockServer::start(
        vec![
            super::http_server::Route::ok(
                "/index.html",
                "text/html",
                br#"<html><body><a href="/style.css">css</a><a href="/app.js">js</a></body></html>"#,
            ),
            super::http_server::Route::ok("/style.css", "text/css", b"body { color: red; }"),
            super::http_server::Route::ok("/app.js", "application/javascript", b"console.log(1);"),
        ],
        0,
    );
    let dir = std::env::temp_dir().join(format!("utwget_e2e_rec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut config = Config {
        quiet: true,
        ..Default::default()
    };
    config.dir_prefix = Some(dir.clone());
    config.recursive.enabled = true;
    config.recursive.max_level = Some(1);
    config.convert_links = false;

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut recursive = RecursiveRetriever::new(Arc::new(config), progress);
    let status = recursive
        .retrieve_tree(&server.url("/index.html"))
        .expect("recursive tree must run");
    assert_eq!(status, RecursiveExitStatus::Success);

    // 子资源全部落盘（链接提取 → 入队 → 下载）——递归模式建 host
    // 目录结构（dir/127.0.0.1:PORT/）。
    let host_dir = dir.join(format!("127.0.0.1:{}", server.port));
    assert_eq!(
        std::fs::read(host_dir.join("style.css")).unwrap(),
        b"body { color: red; }"
    );
    assert_eq!(
        std::fs::read(host_dir.join("app.js")).unwrap(),
        b"console.log(1);"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
