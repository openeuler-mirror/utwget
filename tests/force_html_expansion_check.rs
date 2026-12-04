//! 审查高危#7 回归：-F/--force-html 从命令行 HTML 文件提取的 URL 必须
//! 作为独立元素进入下载列表。
//!
//! 旧实现 `all_urls[idx] = replacements.join("\n")` 把全部提取 URL 拼成
//! 单个含换行的 String 元素，后续单发/并发/metalink 路径均按单 URL 处理，
//! ParsedUrl::parse 必然拒绝 → -F 文件里的所有 URL 逐条失败（exit 1）。
//! 修复后 splice 展开为独立元素，URL 应全部下载成功。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ut_core::Config;
use utwget_cli::app::App;
use utwget_cli::exit_status::ExitStatus;

fn one_shot_server(total: usize, counter: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut served = 0usize;
        while served < total && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
                    );
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    counter.fetch_add(1, Ordering::SeqCst);
                    served += 1;
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
    });
    port
}

#[test]
fn force_html_expands_extracted_urls_as_separate_elements() {
    const URLS: usize = 2;
    let counter = Arc::new(AtomicUsize::new(0));
    let port = one_shot_server(URLS, counter.clone());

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
        counter.load(Ordering::SeqCst),
        URLS,
        "both extracted URLs must be downloaded as separate elements"
    );
    assert!(
        matches!(result, Ok(ExitStatus::Success)),
        "run must succeed, got {:?}",
        result
    );
}
