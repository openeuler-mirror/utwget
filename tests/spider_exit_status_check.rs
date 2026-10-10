//! 审查 §4.6-M14 补完回归：spider 的 broken-link 统计真实生效，且
//! `RecursiveExitStatus::Error` 不再被吞——SpiderResult 携带退出状态，
//! 无人值守脚本可据此感知失败。

use std::sync::Arc;

use ut_core::Config;

#[path = "support/http_server.rs"]
mod http_server;

use http_server::Route;

#[test]
fn spider_reports_broken_links_and_error_exit_status() {
    let server = http_server::MockServer::start(
        vec![
            Route::ok(
                "/page",
                "text/html",
                b"<html><a href=\"/good\">g</a><a href=\"/bad\">b</a></html>",
            ),
            Route::ok("/good", "text/html", b"<html>ok</html>"),
            Route::not_found("/bad"),
        ],
        3,
    );
    let port = server.port;

    let config = Config {
        recursive: ut_core::config::RecursiveConfig {
            enabled: true,
            spider: true,
            max_level: Some(1),
            ..Default::default()
        },
        tries: 1,
        quiet: true,
        ..Default::default()
    };

    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut spider = ut_retriever::Spider::new(Arc::new(config), progress);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let url = format!("http://127.0.0.1:{}/page", port);
        let _ = tx.send(spider.spider(&url));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(25))
        .expect("spider must terminate");

    let result = result.expect("spider ok");
    assert!(
        !result.broken_links.is_empty(),
        "/bad (404) must be reported as broken; got {:?}",
        result
    );
    assert!(
        matches!(result.exit_status, ut_retriever::RecursiveExitStatus::Error),
        "Error status must propagate (was previously swallowed), got {:?}",
        result.exit_status
    );
}
