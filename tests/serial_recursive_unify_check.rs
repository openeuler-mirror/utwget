//! 审查 §3.2 完全合一回归：串行 `retrieve_tree` 与并行路径共用同一个
//! worker 循环（`run_worker_loop`）。本测试验证统一后的串行内联路径
//! 仍完整跟随链接下载子资源（A → B → C），且退出码语义正确。
//!
//! 若合一引入回归（如种子 URL 丢失、Condvar 等待死锁、robots 深度
//! 豁免破坏），此测试将以超时或缺文件失败。

use std::sync::Arc;

use ut_core::Config;

#[path = "support/http_server.rs"]
mod http_server;

use http_server::Route;

#[test]
fn serial_recursive_follows_links_via_unified_worker_loop() {
    const EXPECT: usize = 4; // index + robots.txt + b + c
    let server = http_server::MockServer::start(
        vec![
            Route::ok(
                "/index",
                "text/html",
                b"<html><a href=\"/b\">b</a><a href=\"/c\">c</a></html>",
            ),
            Route::ok("/b", "text/html", b"<html>b</html>"),
            Route::ok("/c", "text/html", b"<html>c</html>"),
        ],
        EXPECT,
    );
    let port = server.port;

    let tmp_out = std::env::temp_dir().join(format!("utwget-serial-unify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_out);
    let config = Config {
        recursive: ut_core::config::RecursiveConfig {
            enabled: true,
            max_level: Some(1),
            ..Default::default()
        },
        quiet: true,
        dir_prefix: Some(tmp_out.clone()),
        ..Default::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = ut_retriever::RecursiveRetriever::new(Arc::new(config), progress);

    // 看门狗：合一若引入死锁（Condvar/active_count），join 超时失败。
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let url = format!("http://127.0.0.1:{}/index", port);
        let _ = tx.send(retriever.retrieve_tree(&url));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("retrieve_tree must terminate");

    assert_eq!(
        server.recorded().len(),
        EXPECT,
        "serial recursion must follow all links via the unified worker loop"
    );
    assert!(
        matches!(result, Ok(ut_retriever::RecursiveExitStatus::Success)),
        "expected Success, got {:?}",
        result
    );
    let _ = std::fs::remove_dir_all(&tmp_out);
}
