//! 审查高危#7 回归：-F/--force-html 从命令行 HTML 文件提取的 URL 必须
//! 作为独立元素进入下载列表。
//!
//! 旧实现 `all_urls[idx] = replacements.join("\n")` 把全部提取 URL 拼成
//! 单个含换行的 String 元素，后续单发/并发/metalink 路径均按单 URL 处理，
//! ParsedUrl::parse 必然拒绝 → -F 文件里的所有 URL 逐条失败（exit 1）。
//! 修复后 splice 展开为独立元素，URL 应全部下载成功。

use ut_core::Config;
use utwget_cli::app::App;
use utwget_cli::exit_status::ExitStatus;

#[path = "support/http_server.rs"]
mod http_server;

use http_server::Route;

#[test]
fn force_html_expands_extracted_urls_as_separate_elements() {
    const URLS: usize = 2;
    let server = http_server::MockServer::start(
        vec![
            Route::ok("/a", "text/plain", b"ok"),
            Route::ok("/b", "text/plain", b"ok"),
        ],
        URLS,
    );
    let port = server.port;

    // 命令行 HTML 输入文件：包含两个绝对 URL 链接。
    let html_path = std::env::temp_dir().join(format!("utwget-f-{}.html", std::process::id()));
    std::fs::write(
        &html_path,
        format!(
            "<html><body>\
             <a href=\"http://127.0.0.1:{}/a\">a</a>\
             <a href=\"http://127.0.0.1:{}/b\">b</a>\
             </body></html>",
            port, port
        ),
    )
    .expect("write html input file");

    let tmp_out =
        std::env::temp_dir().join(format!("utwget-test-force-html-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_out);
    let config = Config {
        force_html: true,
        quiet: true,
        dir_prefix: Some(tmp_out.clone()),
        ..Default::default()
    };

    let mut app = App::new(config).expect("App::new");
    let result = app.run(&[html_path.to_string_lossy().to_string()]);

    let _ = std::fs::remove_file(&html_path);
    let _ = std::fs::remove_dir_all(&tmp_out);

    assert_eq!(
        server.recorded().len(),
        URLS,
        "both extracted URLs must be downloaded as separate elements"
    );
    assert!(
        matches!(result, Ok(ExitStatus::Success)),
        "run must succeed, got {:?}",
        result
    );
}
