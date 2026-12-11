//! 审查 P0-7 回归：-j 并发模式的线程数必须有上界。
//!
//! 旧实现为每个 URL spawn 一个 OS 线程、信号量在线程内部才获取——
//! 信号量只限制"并发工作"而不限制"线程数量"，N 个 URL 的输入文件
//! 会创建 N 个线程（各 ~2MB 栈预留）。重构为固定 worker 池后：
//! 线程数 ≤ min(并发数, URL 数) + 少量常量。
//!
//! 测试方式：进程内构造 App（-j 2，20 个 URL），单线程延迟服务器
//! 拉长运行窗口，期间采样 /proc/self/task 线程数。旧实现峰值 ≥ 20
//! 个 dl-* 线程；worker 池峰值 ≈ 主线程 + 2 worker + 服务器线程。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ut_core::Config;
use utwget_cli::app::App;

/// 单线程延迟 HTTP 服务器：逐个接受连接、读请求、延迟后回 200，
/// 计数达到 `total` 后退出（listener 随之释放）。
fn delayed_http_server(total: usize, counter: Arc<AtomicUsize>, delay: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut served = 0usize;
        while served < total && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    std::thread::sleep(delay);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
                    );
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    counter.fetch_add(1, Ordering::SeqCst);
                    served += 1;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    port
}

fn sample_thread_count() -> usize {
    // Linux：/proc/self/task 的子目录数 = 线程数
    std::fs::read_dir("/proc/self/task")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

#[test]
fn concurrent_mode_thread_count_is_bounded() {
    const URLS: usize = 20;
    const CONCURRENCY: usize = 2;

    let counter = Arc::new(AtomicUsize::new(0));
    let port = delayed_http_server(URLS, counter.clone(), Duration::from_millis(100));

    // 采样线程：每 10ms 记录峰值线程数
    let peak = Arc::new(AtomicUsize::new(0));
    let peak2 = peak.clone();
    let sampler_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = sampler_stop.clone();
    let sampler = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            let n = sample_thread_count();
            peak2.fetch_max(n, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let tmp_out = std::env::temp_dir().join(format!(
        "utwget-test-concurrent-bound-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_out);
    let config = Config {
        concurrent_downloads: CONCURRENCY,
        quiet: true,
        dir_prefix: Some(tmp_out.clone()),
        ..Default::default()
    };

    let urls: Vec<String> = (0..URLS)
        .map(|i| format!("http://127.0.0.1:{}/f{}.bin", port, i))
        .collect();
    let mut app = App::new(config).expect("App::new");
    let result = app.run(&urls);

    sampler_stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();

    assert!(
        matches!(result, Ok(utwget_cli::exit_status::ExitStatus::Success)),
        "all downloads must succeed, got {:?}",
        result
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        URLS,
        "all URLs must be downloaded"
    );

    let peak_threads = peak.load(Ordering::SeqCst);
    assert!(
        peak_threads < URLS,
        "thread count must be bounded by the worker pool (≤ concurrency + overhead), \
         but peaked at {} threads for {} URLs — per-URL threads are back",
        peak_threads,
        URLS
    );

    let _ = std::fs::remove_dir_all(&tmp_out);
}
