use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ut_core::error::WgetError;
use ut_core::url::ParsedUrl;
use ut_retriever::{RecursiveRetriever, RetrieveOutcome, Retriever};

#[cfg(feature = "metalink")]
use ut_metalink::{MetalinkDownloader, MetalinkParser};

pub use crate::exit_status::ExitStatus;

// 审查 §3.3：配置映射拆分至 config_mapping.rs，链接改写拆分至子模块
// app/link_convert.rs；此处 re-export 保持既有调用方（entry.rs / 测试）
// 的 `crate::app::…` 路径稳定。
pub use crate::config_mapping::{
    apply_args, apply_execute_commands, build_config, sanity_checks, validate_regex_type,
};
pub use crate::value_parsers::parse_progress_style as parse_progress_style_full;

mod link_convert;

// The main application harness that orchestrates the download process.
///
/// `App` ties together a retriever, the user configuration, and performance
/// bookkeeping. It supports single-shot download, recursive crawling, and
/// Metalink-based download (when the `metalink` feature is enabled).
pub struct App {
    /// The fully-resolved configuration, shared across the retriever and sub-components.
    config: Arc<ut_core::Config>,
    /// The core download engine.
    retriever: Retriever,
    /// Timestamp captured at construction time, used for the final summary.
    start_time: Instant,
    /// Total number of URLs that were attempted (parsed and sent to the retriever).
    urls_attempted: u32,
    /// Total number of URLs that completed downloading successfully.
    urls_downloaded: u32,
    /// 架构 #7：递归路径的下载统计（Retriever 实例独立，需单独汇总）。
    recursive_bytes: u64,
    recursive_files: u64,
    /// Tracks the worst (highest numeric) exit status across all URLs.
    worst_status: ExitStatus,
}

impl App {
    /// Constructs a new `App` from the given configuration.
    ///
    /// This initializes the progress display (bar, dot, or silent depending on
    /// the config and whether stdout is a terminal) and creates the underlying
    /// `Retriever`.
    ///
    /// # Arguments
    /// * `config` — The user-provided configuration.
    ///
    /// # Returns
    /// A configured `App` instance, or a `WgetError` if construction fails.
    pub fn new(config: ut_core::Config) -> Result<Self, WgetError> {
        // --crl-file and --pinnedpubkey are now implemented (CRL loading +
        // public-key pinning via SHA-256 hash verification).
        // See net/src/tls/rustls_impl.rs for implementation details.

        let config = Arc::new(config);

        // The bar renders to stderr (bar.rs eprint!) — probe stderr, not
        // stdout, so `utwget file | cat` with a TTY stderr still shows the
        // animated bar; probing stdout suppressed it wrongly (审查架构9,
        // matches GNU wget progress.c).
        let is_interactive = io::stderr().is_terminal();
        // 架构 #2：-nv（verbose==0）不显示进度条（wget -nv 仅一行结果）。
        // 审查 §5.4-中1：--show-progress 在 quiet 模式也显示进度条
        // （GNU main.c:1633-1646 明确支持 -q --show-progress）——此前
        // quiet 分支硬编码 Silent，show_progress 根本到不了 bar。
        let progress = if ((!config.quiet && config.verbose != 0) || config.progress.show_progress)
            && !config.recursive.spider
        {
            let style = config.progress.style;
            let force_noscroll = !is_interactive;
            ut_progress::create_progress_display_with_bps(style, force_noscroll, config.report_bps)
        } else {
            ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true)
        };

        let retriever = Retriever::new(config.clone(), progress);

        Ok(App {
            config,
            retriever,
            start_time: Instant::now(),
            urls_attempted: 0,
            urls_downloaded: 0,
            recursive_bytes: 0,
            recursive_files: 0,
            worst_status: ExitStatus::Success,
        })
    }

    /// Runs the main download loop for the provided URLs.
    ///
    /// The method performs the following steps:
    /// 1. If `--force-html` was given, reads local HTML files to extract URLs.
    /// 2. If an `--input-file` was specified, reads URLs from that file (one per
    ///    line, skipping comments starting with `#`).
    /// 3. Delegates to Metalink mode, recursive mode, or the simple single-shot
    ///    loop depending on configuration.
    /// 4. Prints a final summary and returns the appropriate `ExitStatus`.
    ///
    /// # Arguments
    /// * `urls` — The slice of URL strings directly provided by the user.
    ///
    /// # Returns
    /// * `Ok(ExitStatus::Success)` — all URLs succeeded.
    /// * `Ok(ExitStatus::Error)` — some URLs failed.
    pub fn run(&mut self, urls: &[String]) -> Result<ExitStatus, WgetError> {
        let mut all_urls: Vec<String> = urls.to_vec();

        if self.config.force_html {
            // SIGHUP/SIGUSR1 → reopen the `-o` log file (logrotate support).
            // (Was mis-indented INSIDE the expansion loop — a bad-merge
            // artifact; the flag poll belongs at block level.)
            crate::entry::reopen_log_on_sighup();
            let mut force_html_urls = Vec::new();
            for url in &all_urls {
                if !url.contains("://") {
                    let path = PathBuf::from(url.as_str());
                    if path.is_file() {
                        match self.read_html_file_urls(&path) {
                            Ok(file_urls) => force_html_urls.push((url.clone(), file_urls)),
                            Err(_) => {
                                return Err(WgetError::ProtocolIo(format!(
                                    "failed to read HTML input file: {}",
                                    url
                                )))
                            }
                        }
                    }
                }
            }
            for (original, replacements) in force_html_urls {
                let idx = all_urls.iter().position(|u| u == &original);
                if let Some(idx) = idx {
                    // Review bug#7: splice the extracted URLs into the list
                    // as SEPARATE elements. The previous
                    // `all_urls[idx] = replacements.join("\n")` collapsed
                    // them into one "\n"-joined String that every consumer
                    // (single-shot, concurrent, metalink) treated as a
                    // single URL — ParsedUrl::parse rejected it and ALL
                    // URLs from the -F file failed.
                    let _ = all_urls.splice(idx..idx + 1, replacements);
                }
            }
        }

        if let Some(ref input_file) = self.config.input_filename {
            match fs::File::open(input_file) {
                Ok(file) => {
                    if self.config.force_html {
                        // -i -F: the whole input file is ONE HTML document;
                        // expand it to the URLs it references (GNU wget
                        // retr.c). Treating it line-by-line pushed raw
                        // HTML into the URL list (report 9.1-1).
                        let file_urls = self.read_html_file_urls(input_file.as_path())?;
                        all_urls.extend(file_urls);
                    } else {
                        let reader = BufReader::new(file);
                        for line in reader.lines() {
                            match line {
                                Ok(line) => {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() && !trimmed.starts_with('#') {
                                        all_urls.push(trimmed.to_string());
                                    }
                                }
                                Err(e) => {
                                    return Err(WgetError::ProtocolIo(format!(
                                        "error reading input file: {}",
                                        e
                                    )))
                                }
                            }
                        }
                    }
                }
                Err(_) => return Err(WgetError::FileNotFound(input_file.clone())),
            }
        }

        // --input-metalink processes a local metalink file without any URL
        // (GNU wget main.c: no URL check when input_metalink is set).
        let input_metalink_active =
            self.config.metalink.enabled && self.config.metalink.input_file.is_some();

        if all_urls.is_empty() && !input_metalink_active {
            return Err(WgetError::Other("no URLs specified".to_string()));
        }

        // 审查 P1-2.1/2.2：检索间全局节流器（--wait/--random-wait）。
        // 2.1：CLI 串行多 URL 循环此前完全没有 --wait——GNU 的
        // sleep_between_retrievals（retr.c:1333-1375）作用于每次检索
        // 之间（首次检索免睡），与递归无关。2.2：所有路径共享同一
        // 实例——并行 worker 聚合请求率 = 1/wait（此前 per-worker
        // sleep 是 N/wait）；GNU 的 first_retrieval 是进程级静态标志，
        // per-path 重建会让每个路径的首个检索都免睡。
        let throttle = std::sync::Arc::new(ut_retriever::RetrievalThrottle::new(
            self.config.wait,
            self.config.random_wait,
        ));

        // Check for Metalink mode
        #[cfg(feature = "metalink")]
        {
            if self.config.metalink.enabled {
                return self.run_metalink(&all_urls);
            }
        }

        // Check if recursive mode is enabled
        // GNU wget enters retrieve_tree when either -r or -p is set
        // (main.c:2147). With -p alone, recursive stays false but
        // page_requisites triggers the tree path.
        if self.config.recursive.enabled || self.config.page_requisites {
            // -j N in recursive mode: use parallel recursive download
            if self.config.concurrent_downloads > 1 {
                return self.run_recursive_parallel(
                    &all_urls,
                    self.config.concurrent_downloads,
                    throttle,
                );
            }
            return self.run_recursive(&all_urls, throttle);
        }

        // Use concurrent downloads if concurrency > 1
        if self.config.concurrent_downloads > 1 {
            return self.run_concurrent(&all_urls, self.config.concurrent_downloads, throttle);
        }

        for url_str in &all_urls {
            // Check for SIGINT/SIGTERM before starting each URL
            if crate::signal::should_stop() {
                if self.config.verbose >= 1 {
                    eprintln!("{}", crate::i18n::translate("utwget.signal_interrupted"));
                }
                break;
            }

            let expanded = self.expand_url(url_str);
            let url_str = expanded.as_str();

            let parsed = match ParsedUrl::parse(url_str) {
                Ok(p) => p,
                Err(e) => {
                    self.urls_attempted += 1;
                    // URL parse failures should produce exit code 1 (Error),
                    // not be silently swallowed as exit 0.
                    self.worst_status = ExitStatus::aggregate(self.worst_status, ExitStatus::Error);
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!("utwget: {}", e);
                    }
                    continue;
                }
            };

            self.urls_attempted += 1;

            // Clear redirect GET-method set before each independent download
            // so a URL downgraded in a previous download doesn't bleed into
            // an unrelated download that targets the same URL.
            self.retriever.clear_redirect_state();

            // New independent download → the redirect chain counter must
            // start fresh (wget retr.c:888 zeroes redirection_count per
            // top-level retrieve_url). Previously the counter persisted
            // across downloads here, so after enough redirecting downloads
            // every later download failed with a spurious
            // "too many redirects" on its first hop (P1-12). Redirect
            // FOLLOW-UPS below still use retrieve_with_retry, which
            // preserves the chain counter.
            // 审查 P1-2.1：检索前等待到下一节拍（GNU
            // sleep_between_retrievals 语义，首次检索免睡；重定向
            // follow-up 是 gethttp 内部跳转，不重复节流）。
            throttle.acquire();
            let result = self
                .retriever
                .retrieve_new_chain_with_retry(&parsed.display_with_credentials());

            match result {
                Ok(RetrieveOutcome::Success(_body_result)) => {
                    self.urls_downloaded += 1;
                    // 架构 #13：进度条 finish 已输出"已保存"行——这里
                    // 的"已保存到"是重复输出，删除（wget 只打印一次）。
                }
                Ok(RetrieveOutcome::NotModified) => {
                    if self.config.verbose >= 1 {
                        eprintln!("{}", crate::i18n::translate("utwget.status_not_modified"));
                    }
                }
                Ok(RetrieveOutcome::Redirected(new_url)) => {
                    if self.config.verbose >= 1 {
                        eprintln!(
                            "{}",
                            crate::i18n::translate_with_args(
                                "utwget.status_redirected_to",
                                &[("url", new_url.clone())]
                            )
                        );
                    }
                    let mut redirect_url = new_url;
                    // The first redirect already occurred in the initial request,
                    // so start counting from 1.
                    let mut redirect_count = 1u32;
                    let max_redirects = self.config.max_redirect;
                    loop {
                        // GNU wget (retr.c:1061): ++count > max_redirect.
                        // With max=0: count(1) > 0 → true → stop.
                        // With max=1: count(1) > 1 → false → follow, then count(2) > 1 → stop.
                        if redirect_count > max_redirects {
                            if self.config.verbose >= 1 {
                                eprintln!(
                                    "{}",
                                    crate::i18n::translate("utwget.error_too_many_redirects")
                                );
                            }
                            self.worst_status =
                                ExitStatus::aggregate(self.worst_status, ExitStatus::ServerError);
                            break;
                        }
                        redirect_count += 1;
                        let redirect_parsed = match ParsedUrl::parse(&redirect_url) {
                            Ok(p) => p,
                            Err(e) => {
                                if self.config.verbose >= 1 || self.config.debug {
                                    eprintln!("utwget: redirect parse error: {}", e);
                                }
                                self.worst_status = ExitStatus::ProtocolError;
                                break;
                            }
                        };
                        match self
                            .retriever
                            .retrieve_with_retry(&redirect_parsed.display_with_credentials())
                        {
                            Ok(RetrieveOutcome::Success(body_result)) => {
                                self.urls_downloaded += 1;
                                if let Some(ref file) = body_result.local_file {
                                    if self.config.verbose >= 1 {
                                        eprintln!(
                                            "{}",
                                            crate::i18n::translate_with_args(
                                                "utwget.status_saved_to",
                                                &[("path", file.display().to_string())]
                                            )
                                        );
                                    }
                                }
                                break;
                            }
                            Ok(RetrieveOutcome::NotModified) => {
                                if self.config.verbose >= 1 {
                                    eprintln!(
                                        "{}",
                                        crate::i18n::translate("utwget.status_not_modified")
                                    );
                                }
                                break;
                            }
                            Ok(RetrieveOutcome::Redirected(next_url)) => {
                                if self.config.verbose >= 1 {
                                    eprintln!(
                                        "{}",
                                        crate::i18n::translate_with_args(
                                            "utwget.status_redirected_to",
                                            &[("url", next_url.clone())]
                                        )
                                    );
                                }
                                redirect_url = next_url;
                            }
                            Ok(RetrieveOutcome::SpiderOnly) => {
                                break;
                            }
                            Err(e) => {
                                let wg_err: WgetError = e.into();
                                let status = ExitStatus::from_error(&wg_err);
                                self.worst_status =
                                    ExitStatus::aggregate(self.worst_status, status);
                                if self.config.verbose >= 1 || self.config.debug {
                                    eprintln!(
                                        "{}",
                                        crate::i18n::translate_with_args(
                                            "utwget.error_downloading",
                                            &[("url", redirect_url), ("error", wg_err.to_string()),]
                                        )
                                    );
                                }
                                break;
                            }
                        }
                    }
                }
                Ok(RetrieveOutcome::SpiderOnly) => {
                    // Spider mode, no download
                }
                Err(e) => {
                    let wg_err: WgetError = e.into();
                    let status = ExitStatus::from_error(&wg_err);
                    self.worst_status = ExitStatus::aggregate(self.worst_status, status);
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!(
                            "{}",
                            crate::i18n::translate_with_args(
                                "utwget.error_downloading",
                                &[("url", url_str.to_string()), ("error", wg_err.to_string()),]
                            )
                        );
                    }
                }
            }
        }

        self.print_summary();

        if self.urls_attempted == 0 {
            Ok(ExitStatus::Error)
        } else if self.worst_status > ExitStatus::Success {
            Ok(self.worst_status)
        } else {
            Ok(ExitStatus::Success)
        }
    }

    /// Run concurrent downloads on plain OS threads.
    ///
    /// Downloads multiple URLs in parallel, bounded by a counting semaphore
    /// (`concurrency` permits). Each worker runs the fully synchronous
    /// `Retriever` on its own thread and shares one TLS connection pool, so
    /// keep-alive connections are reused across downloads.
    ///
    /// Concurrency model (arch 6.4): this is the same std::thread model the
    /// parallel recursive path uses. The previous implementation built a
    /// fresh multi-thread tokio runtime per call just to run
    /// `spawn_blocking` — runtime spin-up/teardown per `-j` invocation
    /// wrapping what is pure blocking I/O anyway. With this change the
    /// process has exactly TWO concurrency domains: plain worker threads
    /// (this path + recursive) and the single shared H2 runtime.
    ///
    /// # Arguments
    ///
    /// * `urls` - The slice of URL strings to download concurrently.
    /// * `concurrency` - Maximum number of concurrent downloads.
    ///
    /// # Returns
    ///
    /// * `ExitStatus::Success` if all downloads succeeded.
    /// * `ExitStatus::Error` if any download failed.
    fn run_concurrent(
        &mut self,
        urls: &[String],
        concurrency: usize,
        throttle: std::sync::Arc<ut_retriever::RetrievalThrottle>,
    ) -> Result<ExitStatus, WgetError> {
        use ut_retriever::RetrieveOutcome;

        if urls.is_empty() {
            return Ok(ExitStatus::Error);
        }

        let urls = urls.to_vec();
        let config = self.config.clone();
        let worst_status = Arc::new(AtomicU8::new(ExitStatus::Success as u8));
        let urls_downloaded = Arc::new(AtomicU32::new(0));
        let urls_attempted = Arc::new(AtomicU32::new(0));

        // Shared connection pool: all workers reuse keep-alive connections
        // (was: one pool per AsyncRetriever, same as before, but now no
        // runtime teardown per invocation).
        let pool = ut_retriever::TlsConnectionPool::new(concurrency.max(2));

        // Worker pool: spawn exactly min(concurrency, urls.len()) worker
        // threads that pull URLs from a shared queue. The previous design
        // spawned one thread per URL and acquired a semaphore inside the
        // thread — the semaphore bounded *work*, not *threads*, so an input
        // file with 100k URLs created 100k OS threads (~2 MB stack
        // reservation each) even though only N ran concurrently. The pool
        // bounds threads to the requested concurrency (review P0-7).
        let urls_len = urls.len();
        let queue: Arc<std::sync::Mutex<std::collections::VecDeque<String>>> =
            Arc::new(std::sync::Mutex::new(urls.into_iter().collect()));

        // Review bug#4: snapshot the App retriever's session state (cookie
        // jar / netrc / HSTS) so every worker ADOPTS the same instances.
        // Previously each worker — worse, each URL — built a fresh
        // Retriever that reloaded its own session from disk: cookies
        // received while downloading one URL were invisible to the next,
        // breaking login-state crawls, and worker cookies were never saved
        // (only the App retriever's save_state ran at exit). The App
        // retriever shares the same Arcs, so its save_state at exit now
        // persists every worker's session updates.
        let session_ctx = self.retriever.session_context();

        let worker_count = concurrency.max(1).min(urls_len);
        let mut handles = Vec::new();
        for worker_id in 0..worker_count {
            let config = config.clone();
            let pool = pool.clone();
            let worst_status = worst_status.clone();
            let urls_downloaded = urls_downloaded.clone();
            let urls_attempted = urls_attempted.clone();
            let queue = queue.clone();
            let session_ctx = session_ctx.clone();
            // 审查 P1-2.2：所有 worker 共享同一节流器——聚合请求率
            // = 1/wait（此前并发循环完全没有 --wait，P1-2.1）。
            let throttle = throttle.clone();

            let handle = std::thread::Builder::new()
                .name(format!("dl-worker-{}", worker_id))
                .spawn(move || {
                    // One Retriever per WORKER, reused across its URLs
                    // (review bug#4) — mirrors the serial path, which
                    // already reuses a single retriever for the whole loop.
                    // 审查 §4.9-L3：并发 worker 的进度样式此前由隐藏
                    // 环境变量 UTWGET_CONCURRENT_SILENT 控制（暗门）——
                    // 语义改为：非交互终端强制 Silent（管道/重定向输出
                    // 动画条无意义且污染日志），交互终端 Verbose。
                    // env 暗门保留但标记 deprecated。
                    // 审查 §5.4-中2：并发 worker 尊重用户 --progress
                    // 样式（此前无视配置强制 Silent/Verbose，与单发路径
                    // 行为不一致）；非交互终端仍强制 Silent（管道输出
                    // 动画无意义）。
                    let style = if std::env::var("UTWGET_CONCURRENT_SILENT").is_ok()
                        || !io::stderr().is_terminal()
                    {
                        ut_core::ProgressStyle::Silent
                    } else {
                        config.progress.style
                    };
                    let progress = ut_progress::create_progress_display(style, true);
                    let mut retriever =
                        ut_retriever::Retriever::with_connection_pool(config, progress, pool);
                    retriever.adopt_session_context(session_ctx);

                    loop {
                        // SIGHUP/SIGUSR1 → reopen the `-o` log file.
                        crate::entry::reopen_log_on_sighup();
                        // 审查 §4.9-M1：SIGINT/SIGTERM 优雅停机此前只覆盖
                        // 单发循环——并发 worker 收到 Ctrl-C 后继续跑完
                        // 整个队列。每次取 URL 前检查停机标志。
                        if crate::signal::should_stop() {
                            break;
                        }
                        // Pull the next URL; the lock is never held during the
                        // download itself, so a panicking worker cannot poison
                        // the queue for its peers.
                        let url = {
                            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                            q.pop_front()
                        };
                        let url = match url {
                            Some(u) => u,
                            None => break,
                        };
                        urls_attempted.fetch_add(1, Ordering::Relaxed);

                        // Chain-start entry: resets per-URL chain state
                        // (chain_redirect_count etc.) between URLs.
                        // 审查 P1-2.2：检索前等待到下一节拍（共享节流器，
                        // 首次检索免睡）。
                        throttle.acquire();
                        let result = retriever.retrieve_new_chain_with_retry(&url);

                        match result {
                            Ok(RetrieveOutcome::Success(_)) | Ok(_) => {
                                urls_downloaded.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                let wg_err: WgetError = e.into();
                                let status = ExitStatus::from_error(&wg_err);
                                let status_u8 = status as u8;
                                loop {
                                    let current = worst_status.load(Ordering::Relaxed);
                                    // GNU wget aggregation (exits.c:74-84):
                                    // first non-zero wins, lower non-zero
                                    // replaces higher.
                                    let should_update =
                                        status_u8 != 0 && (current == 0 || status_u8 < current);
                                    if !should_update {
                                        break;
                                    }
                                    match worst_status.compare_exchange_weak(
                                        current,
                                        status_u8,
                                        Ordering::Relaxed,
                                        Ordering::Relaxed,
                                    ) {
                                        Ok(_) => break,
                                        Err(_) => continue,
                                    }
                                }
                            }
                        }
                    }
                });
            match handle {
                Ok(h) => handles.push(h),
                Err(e) => {
                    return Err(WgetError::TaskJoin(format!(
                        "failed to spawn download thread: {}",
                        e
                    )))
                }
            }
        }

        for handle in handles {
            if handle.join().is_err() {
                // Worker panicked — count as a network failure, mirroring
                // what the tokio path did for JoinError.
                let status_u8 = ExitStatus::NetworkFail as u8;
                loop {
                    let current = worst_status.load(Ordering::Relaxed);
                    let should_update = status_u8 != 0 && (current == 0 || status_u8 < current);
                    if !should_update {
                        break;
                    }
                    match worst_status.compare_exchange_weak(
                        current,
                        status_u8,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(_) => continue,
                    }
                }
            }
        }

        self.urls_attempted = urls_attempted.load(Ordering::Relaxed);
        self.urls_downloaded = urls_downloaded.load(Ordering::Relaxed);
        self.worst_status = ExitStatus::from_u8(worst_status.load(Ordering::Relaxed));

        self.print_summary();

        if self.urls_attempted == 0 {
            Ok(ExitStatus::Error)
        } else if self.worst_status > ExitStatus::Success {
            Ok(self.worst_status)
        } else {
            Ok(ExitStatus::Success)
        }
    }

    /// Run in recursive mode.
    ///
    /// Creates a `RecursiveRetriever` and crawls each start URL, downloading
    /// linked pages up to the configured recursion depth. After crawling
    /// completes, performs link conversion if `--convert-links` was requested.
    ///
    /// # Arguments
    /// * `urls` — The slice of starting-point URL strings.
    ///
    /// # Returns
    /// * `ExitStatus::Success` if all start URLs completed without error.
    /// * `ExitStatus::Error` if any start URL or its subtree failed.
    fn run_recursive(
        &mut self,
        urls: &[String],
        throttle: std::sync::Arc<ut_retriever::RetrievalThrottle>,
    ) -> Result<ExitStatus, WgetError> {
        // Create a new progress display for recursive retriever
        // The bar renders to stderr (bar.rs eprint!) — probe stderr, not
        // stdout, so `utwget file | cat` with a TTY stderr still shows the
        // animated bar; probing stdout suppressed it wrongly (审查架构9,
        // matches GNU wget progress.c).
        let is_interactive = io::stderr().is_terminal();
        let progress = if !self.config.quiet {
            let style = self.config.progress.style;
            let force_noscroll = !is_interactive;
            ut_progress::create_progress_display_with_bps(
                style,
                force_noscroll,
                self.config.report_bps,
            )
        } else {
            ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true)
        };

        let mut recursive_retriever = RecursiveRetriever::new(self.config.clone(), progress);
        // 审查 P1-2.2：进程级共享节流器注入（与 CLI 串行路径同实例）。
        recursive_retriever.set_throttle(throttle);

        let mut overall_status = ExitStatus::Success;

        for start_url in urls {
            // 审查 §4.9-M1：递归路径同样响应 SIGINT/SIGTERM——每个起始
            // URL 之间检查停机标志。
            if crate::signal::should_stop() {
                if self.config.verbose >= 1 {
                    eprintln!("{}", crate::i18n::translate("utwget.signal_interrupted"));
                }
                break;
            }
            let parsed = match ParsedUrl::parse(start_url) {
                Ok(p) => p,
                Err(e) => {
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!("utwget: {}", e);
                    }
                    continue;
                }
            };

            if self.config.verbose >= 1 {
                eprintln!(
                    "{}",
                    crate::i18n::translate_with_args(
                        "utwget.starting_recursive",
                        &[("url", parsed.display())]
                    )
                );
            }

            match recursive_retriever.retrieve_tree(&parsed.display_with_credentials()) {
                Ok(ut_retriever::RecursiveExitStatus::Success) => {
                    if self.config.verbose >= 1 {
                        eprintln!("{}", crate::i18n::translate("utwget.recursive_done"));
                    }
                }
                Ok(ut_retriever::RecursiveExitStatus::NoUrlsFound) => {
                    if self.config.verbose >= 1 {
                        eprintln!("{}", crate::i18n::translate("utwget.no_urls_found"));
                    }
                    overall_status = ExitStatus::Error;
                }
                Ok(ut_retriever::RecursiveExitStatus::Error) => {
                    overall_status = ExitStatus::Error;
                }
                Err(e) => {
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!("utwget: error during recursive download: {}", e);
                    }
                    overall_status = ExitStatus::Error;
                }
            }
        }

        // 架构 #7：汇总递归下载统计（审查 §4.9：此处曾有重复块——
        // stats 被累加两次，summary 字节/文件数双倍上报）
        let (rb, rf) = recursive_retriever.stats();
        self.recursive_bytes += rb;
        self.recursive_files += rf;

        // Perform link conversion if requested
        if self.config.convert_links {
            self.convert_downloaded_links(&recursive_retriever);
        }

        // Persist cookies and HSTS collected during the recursive crawl.
        recursive_retriever.retriever_mut().save_state();

        self.print_summary();

        Ok(overall_status)
    }

    /// Run recursive download with parallel workers.
    ///
    /// Uses `RecursiveRetriever::retrieve_tree_parallel` with N worker threads.
    /// Each worker has its own `Retriever` instance but shares the TLS connection
    /// pool and `UrlQueue` via `Arc<Mutex<>>`.
    fn run_recursive_parallel(
        &mut self,
        urls: &[String],
        num_workers: usize,
        throttle: std::sync::Arc<ut_retriever::RetrievalThrottle>,
    ) -> Result<ExitStatus, WgetError> {
        // stderr probe — see the comment in App::new (审查架构9).
        let is_interactive = io::stderr().is_terminal();
        let progress = if !self.config.quiet {
            let style = self.config.progress.style;
            let force_noscroll = !is_interactive;
            ut_progress::create_progress_display_with_bps(
                style,
                force_noscroll,
                self.config.report_bps,
            )
        } else {
            ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true)
        };

        let mut recursive_retriever = RecursiveRetriever::new(self.config.clone(), progress);
        // 审查 P1-2.2：进程级共享节流器注入——并行 worker 共享同一
        // 节流器，聚合请求率 = 1/wait。
        recursive_retriever.set_throttle(throttle);
        let mut overall_status = ExitStatus::Success;

        for start_url in urls {
            let parsed = match ParsedUrl::parse(start_url) {
                Ok(p) => p,
                Err(e) => {
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!("utwget: {}", e);
                    }
                    continue;
                }
            };

            if self.config.verbose >= 1 {
                eprintln!(
                    "{}",
                    crate::i18n::translate_with_args(
                        "utwget.starting_parallel",
                        &[
                            ("workers", num_workers.to_string()),
                            ("url", parsed.display()),
                        ]
                    )
                );
            }

            match recursive_retriever
                .retrieve_tree_parallel(&parsed.display_with_credentials(), num_workers)
            {
                Ok(ut_retriever::RecursiveExitStatus::Success) => {
                    if self.config.verbose >= 1 {
                        eprintln!("{}", crate::i18n::translate("utwget.parallel_done"));
                    }
                }
                Ok(ut_retriever::RecursiveExitStatus::NoUrlsFound) => {
                    if self.config.verbose >= 1 {
                        eprintln!("{}", crate::i18n::translate("utwget.no_urls_found"));
                    }
                    overall_status = ExitStatus::Error;
                }
                Ok(ut_retriever::RecursiveExitStatus::Error) => {
                    overall_status = ExitStatus::Error;
                }
                Err(e) => {
                    if self.config.verbose >= 1 || self.config.debug {
                        eprintln!("utwget: error during parallel recursive download: {}", e);
                    }
                    overall_status = ExitStatus::Error;
                }
            }
        }

        // 架构 #7：汇总递归下载统计
        let (rb, rf) = recursive_retriever.stats();
        self.recursive_bytes += rb;
        self.recursive_files += rf;

        // Perform link conversion if requested
        if self.config.convert_links {
            self.convert_downloaded_links(&recursive_retriever);
        }

        // Persist cookies and HSTS collected during the recursive crawl.
        recursive_retriever.retriever_mut().save_state();

        self.print_summary();

        Ok(overall_status)
    }

    /// Run in Metalink mode.
    ///
    /// Processes the provided URLs as Metalink resources. Supports:
    /// * Reading a local `.metalink` or `.meta4` file via `--input-metalink`.
    /// * Downloading a Metalink resource over HTTP when `--metalink-over-http`
    ///   is set and the response indicates a Metalink document.
    /// * Treating each URL directly as a Metalink file.
    ///
    /// This method is only compiled when the `metalink` feature is enabled.
    ///
    /// # Arguments
    /// * `urls` — The slice of URL strings to process.
    ///
    /// # Returns
    /// The combined `ExitStatus` for all Metalink files processed.
    #[cfg(feature = "metalink")]
    fn run_metalink(&mut self, urls: &[String]) -> Result<ExitStatus, WgetError> {
        let output_dir = self
            .config
            .dir_prefix
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("."));

        // Handle input metalink file
        let input_file = self.config.metalink.input_file.clone();
        if let Some(ref metalink_file) = input_file {
            return self.process_metalink_file(metalink_file, &output_dir);
        }

        // Handle metalink-over-http
        let over_http = self.config.metalink.over_http;
        if over_http {
            for url_str in urls {
                let parsed =
                    ParsedUrl::parse(url_str).map_err(|e| WgetError::UrlParse(format!("{}", e)))?;

                // 审查 P2-3.9：HEAD-first（GNU texi:524-527 "Issues HTTP
                // HEAD request instead of GET"、http.c
                // send_head_first+METALINK_METADATA）——先以 HEAD 提取
                // 元数据再决定路径；此前全量 GET 后才嗅探（存在元数据
                // 时白白下载整个文件）。
                let probe = match self.retriever.retrieve_head_probe(url_str) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        // HEAD 失败 → 回退普通 GET（GNU http.c:4551-4557
                        // HEAD 500/501 与失败均回退）。
                        if self.config.verbose >= 1 {
                            eprintln!("utwget: HEAD probe failed for {}: {}", url_str, e);
                        }
                        None
                    }
                };

                if let Some(ref probe) = probe {
                    // RFC 6249 Link/Digest 头 → Metalink 模式（GNU
                    // "Metalink headers found. Switching to Metalink mode."，
                    // http.c:4534-4536）。
                    if !probe.link_headers.is_empty() || !probe.digest_headers.is_empty() {
                        let local_name = self
                            .retriever
                            .output_name_for_url(&parsed.display())
                            .unwrap_or_else(|_| "metalink-file".to_string());
                        if let Some(mfile) = build_metalink_from_http(
                            &local_name,
                            &probe.link_headers,
                            &probe.digest_headers,
                        ) {
                            eprintln!(
                                "{}",
                                crate::i18n::translate_with_args(
                                    "utwget.metalink_http_info",
                                    &[
                                        ("mirrors", mfile.resources.len().to_string()),
                                        ("digests", mfile.hashes.len().to_string()),
                                    ]
                                )
                            );
                            return self.process_metalink_files(vec![mfile], &output_dir);
                        }
                    }
                    // Content-Type 是 .meta4 文档 → 该 URL 的 body 是
                    // metalink 文档 → GET 后按 .meta4 处理。
                    let ct = probe
                        .content_type
                        .as_deref()
                        .unwrap_or("")
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if ct == "application/metalink4+xml" || ct == "application/metalink+xml" {
                        match self.retriever.retrieve(&parsed.display_with_credentials()) {
                            Ok(RetrieveOutcome::Success(body_result)) => {
                                if let Some(ref local_file) = body_result.local_file {
                                    return self.process_metalink_file(local_file, &output_dir);
                                }
                            }
                            Err(e) => {
                                if self.config.verbose >= 1 {
                                    eprintln!("utwget: error downloading {}: {}", url_str, e);
                                }
                                return Ok(ExitStatus::Error);
                            }
                            _ => {}
                        }
                        continue;
                    }
                    // HEAD 500/501 → 回退普通 GET（GNU http.c:4551-4557）。
                    if probe.status == 500 || probe.status == 501 {
                        // fall through to ordinary download below
                    } else {
                        // 审查 P2-3.9：无有效 Metalink 元数据 → 回退普通
                        // HTTP 下载（GNU texi:527 / http.c:4524-4530
                        // "Could not find Metalink data in HTTP response.
                        // Downloading file using HTTP GET."）。此前全量
                        // GET 后嗅探、无回退语义。
                        match self.retriever.retrieve(&parsed.display_with_credentials()) {
                            Ok(RetrieveOutcome::Success(_)) => {}
                            Err(e) => {
                                let wg_err: WgetError = e.into();
                                if self.config.verbose >= 1 {
                                    eprintln!("utwget: error downloading {}: {}", url_str, wg_err);
                                }
                                self.worst_status = ExitStatus::aggregate(
                                    self.worst_status,
                                    ExitStatus::from_error(&wg_err),
                                );
                            }
                            _ => {}
                        }
                        continue;
                    }
                }

                // HEAD 探测失败（连接错误等）→ 回退普通 GET 下载。
                match self.retriever.retrieve(&parsed.display_with_credentials()) {
                    Ok(RetrieveOutcome::Success(_)) => {}
                    Err(e) => {
                        let wg_err: WgetError = e.into();
                        if self.config.verbose >= 1 {
                            eprintln!("utwget: error downloading {}: {}", url_str, wg_err);
                        }
                        self.worst_status = ExitStatus::aggregate(
                            self.worst_status,
                            ExitStatus::from_error(&wg_err),
                        );
                    }
                    _ => {}
                }
            }
            return Ok(if self.worst_status > ExitStatus::Success {
                self.worst_status
            } else {
                ExitStatus::Success
            });
        }

        // Process URLs as Metalink files directly
        for url_str in urls {
            let parsed =
                ParsedUrl::parse(url_str).map_err(|e| WgetError::UrlParse(format!("{}", e)))?;

            match self.retriever.retrieve(&parsed.display_with_credentials()) {
                Ok(RetrieveOutcome::Success(body_result)) => {
                    if let Some(ref local_file) = body_result.local_file {
                        return self.process_metalink_file(local_file, &output_dir);
                    }
                }
                Err(e) => {
                    if self.config.verbose >= 1 {
                        eprintln!("utwget: error downloading metalink: {}", e);
                    }
                    return Ok(ExitStatus::Error);
                }
                _ => {}
            }
        }

        Ok(ExitStatus::Success)
    }

    /// Parse and process a local Metalink file.
    ///
    /// Opens the file at `metalink_path`, parses its Metalink XML content,
    /// and downloads each referenced file using a `MetalinkDownloader`.
    ///
    /// This method is only compiled when the `metalink` feature is enabled.
    ///
    /// # Arguments
    /// * `metalink_path` — Path to the local `.metalink` or `.meta4` file.
    /// * `output_dir` — Directory into which downloaded files are placed.
    ///
    /// # Returns
    /// * `ExitStatus::Success` if all files were downloaded.
    /// * `ExitStatus::Error` if any file failed.
    #[cfg(feature = "metalink")]
    fn process_metalink_file(
        &mut self,
        metalink_path: &std::path::Path,
        output_dir: &std::path::Path,
    ) -> Result<ExitStatus, WgetError> {
        if self.config.verbose >= 1 {
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.processing_metalink",
                    &[("path", metalink_path.display().to_string()),]
                )
            );
        }

        let file = fs::File::open(metalink_path)
            .map_err(|e| WgetError::MetalinkParse(format!("cannot open metalink file: {}", e)))?;
        let reader = std::io::BufReader::new(file);

        let metalink_files = MetalinkParser::parse(reader)
            .map_err(|e| WgetError::MetalinkParse(format!("parse error: {}", e)))?;

        let status = self.process_metalink_files(metalink_files, output_dir)?;

        // Remove the metalink file itself after processing when
        // --delete-after is set (GNU wget retr.c:1297-1302 removes the
        // retrieved file in retrieve_from_file under the same condition).
        if self.config.delete_after {
            match fs::remove_file(metalink_path) {
                Ok(()) => {
                    if self.config.verbose >= 1 {
                        eprintln!(
                            "{}",
                            crate::i18n::translate_with_args(
                                "utwget.removing",
                                &[("path", metalink_path.display().to_string()),]
                            )
                        );
                    }
                }
                Err(e) => eprintln!(
                    "{}",
                    crate::i18n::translate_with_args(
                        "utwget.failed_unlink",
                        &[
                            ("path", metalink_path.display().to_string()),
                            ("error", e.to_string()),
                        ]
                    )
                ),
            }
        }

        Ok(status)
    }

    /// 审查 §5.2-a：Metalink 文件列表的下载管线（XML 解析与下载分离，
    /// 供 metalink-over-http 的内存 MetalinkFile 复用同一下载管线）。
    fn process_metalink_files(
        &mut self,
        metalink_files: Vec<ut_metalink::parser::MetalinkFile>,
        output_dir: &std::path::Path,
    ) -> Result<ExitStatus, WgetError> {
        use ut_metalink::MetalinkError;

        if self.config.verbose >= 1 {
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.found_files_in_metalink",
                    &[("count", metalink_files.len().to_string()),]
                )
            );
        }

        // 审查 §5.2-a：--metalink-index 消费（GNU cmd_number_inf）——
        // None/0 = 全部；N = 第 N 个文件（1-based），越界报错。
        let metalink_files: Vec<_> = match self.config.metalink.index {
            Some(n) if n > 0 => {
                let idx = (n - 1) as usize;
                match metalink_files.get(idx) {
                    Some(f) => vec![f.clone()],
                    None => {
                        return Err(WgetError::MetalinkParse(format!(
                            "metalink-index {} out of range ({} file(s))",
                            n,
                            metalink_files.len()
                        )));
                    }
                }
            }
            _ => metalink_files,
        };

        // Review bug#10: IN-PROCESS mirror downloads (GNU wget metalink.c
        // downloads mirrors in-process). The previous closure spawned
        // `utwget -O <path> <url>` as a SUBPROCESS:
        //   - options had to be re-serialized to CLI flags
        //     (inherit_metalink_options — a table that already drifted and
        //     never forwarded WARC/cookies);
        //   - the cookie jar / HSTS store / DNS cache were lost across the
        //     process boundary;
        //   - stderr was swallowed by .output() (progress invisible);
        //   - every spawn re-parsed CLI + wgetrc.
        // We now build a Retriever per mirror from the FULL parent config
        // (output_document overridden to the mirror's target path, exactly
        // like `-O`) and adopt the parent's session context, so cookies
        // received from one mirror are visible to the rest and persisted
        // by App::save_state() at exit.
        let parent_config = self.config.clone();
        let session = self.retriever.session_context();

        let download_fn = move |url: &str, path: &std::path::Path| -> Result<(), MetalinkError> {
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.downloading_to",
                    &[
                        ("url", url.to_string()),
                        ("path", path.display().to_string()),
                    ]
                )
            );

            let mut cfg = (*parent_config).clone();
            // Force the output path (mirror downloads go to a caller-managed
            // temp file before checksum verification + atomic rename).
            cfg.output_document = Some(path.to_path_buf());

            let progress =
                ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
            let mut retriever = ut_retriever::Retriever::new(std::sync::Arc::new(cfg), progress);
            retriever.adopt_session_context(session.clone());

            match retriever.retrieve_with_retry(url) {
                Ok(ut_retriever::RetrieveOutcome::Success(_)) => Ok(()),
                Ok(other) => Err(MetalinkError::Download(format!(
                    "download of {} did not produce a file: {:?}",
                    url, other
                ))),
                Err(e) => Err(MetalinkError::Download(format!(
                    "download of {} failed: {}",
                    url, e
                ))),
            }
        };

        let mut downloader = MetalinkDownloader::new(download_fn);
        // Mirror selection preferences (--preferred-location /
        // --preferred-protocols): the downloader already implements the
        // filtering/sorting, it just was never wired up.
        if let Some(ref loc) = self.config.metalink.preferred_location {
            downloader = downloader.with_location(loc.clone());
        }
        if !self.config.metalink.preferred_protocols.is_empty() {
            downloader =
                downloader.with_protocols(self.config.metalink.preferred_protocols.clone());
        }
        // 审查 P1-2.6：--keep-badhash 接线（此前 no-op）。
        if self.config.metalink.keep_badhash {
            downloader = downloader.with_keep_badhash(true);
        }
        let mut overall_status = ExitStatus::Success;

        for metalink_file in &metalink_files {
            if self.config.verbose >= 1 {
                eprintln!(
                    "{}",
                    crate::i18n::translate_with_args(
                        "utwget.downloading_to",
                        &[
                            ("url", metalink_file.name.clone()),
                            (
                                "path",
                                metalink_file
                                    .size
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| "unknown".to_string())
                            ),
                        ]
                    )
                );
            }

            match downloader.download(metalink_file, output_dir) {
                Ok(result) => {
                    self.urls_downloaded += 1;
                    if self.config.verbose >= 1 {
                        eprintln!(
                            "{}",
                            crate::i18n::translate_with_args(
                                "utwget.downloaded_info",
                                &[
                                    ("url", result.file_path.display().to_string()),
                                    ("size", result.bytes_downloaded.to_string()),
                                    (
                                        "checksum",
                                        if result.checksum_verified {
                                            crate::i18n::translate("utwget.checksum_verified")
                                        } else {
                                            crate::i18n::translate("utwget.checksum_unverified")
                                        }
                                    ),
                                ]
                            )
                        );
                    }
                }
                Err(e) => {
                    if self.config.verbose >= 1 {
                        eprintln!(
                            "{}",
                            crate::i18n::translate_with_args(
                                "utwget.error_downloading",
                                &[
                                    ("url", metalink_file.name.clone()),
                                    ("error", e.to_string()),
                                ]
                            )
                        );
                    }
                    overall_status = ExitStatus::Error;
                }
            }
        }

        self.print_summary();

        Ok(overall_status)
    }

    /// Expand a URL template or shorthand into its full form.
    ///
    /// Currently this is a pass-through; it returns the URL string unchanged.
    /// In the future it may support brace expansion or prefix defaults.
    ///
    /// # Arguments
    /// * `url` — The raw URL string as provided by the user.
    ///
    /// # Returns
    /// The expanded (or unchanged) URL string.
    fn expand_url(&self, url: &str) -> String {
        url.to_string()
    }

    /// Parse a local HTML file and extract all linked URLs.
    ///
    /// Used when `--force-html` is active and one of the "URLs" is actually
    /// a path to a local HTML file.
    ///
    /// # Arguments
    /// * `path` — Path to the local HTML file.
    ///
    /// # Returns
    /// A vector of URL strings extracted from the HTML content.
    ///
    /// # Errors
    /// Returns `WgetError::FileNotFound` if the file does not exist, or
    /// `WgetError::Other` if HTML parsing fails.
    fn read_html_file_urls(&self, path: &Path) -> Result<Vec<String>, WgetError> {
        let content =
            fs::read_to_string(path).map_err(|_| WgetError::FileNotFound(path.to_path_buf()))?;
        let extractor = ut_html::HtmlExtractor;
        let opts = ut_html::url_position::ExtractOptions::default();
        let mut cursor = Cursor::new(content.as_bytes());
        let base = self.config.base_url.as_deref().unwrap_or("");
        let links = ut_html::ContentExtractor::extract_urls(&extractor, &mut cursor, base, &opts)
            .map_err(|e| WgetError::ProtocolIo(format!("HTML parse error: {}", e)))?;
        // Resolve relative links against --base (or leave as-is when unset):
        // GNU wget applies -B to URLs found in -i -F input files (init.c).
        Ok(links
            .into_iter()
            .map(|l| {
                if l.link_type == ut_html::url_position::LinkType::Relative {
                    match ParsedUrl::parse(base) {
                        Ok(b) => match b.merge(&l.url) {
                            Ok(u) => u.display(),
                            Err(_) => l.url,
                        },
                        Err(_) => l.url,
                    }
                } else {
                    l.url
                }
            })
            .collect())
    }

    /// Print the final download summary to stderr.
    ///
    /// The summary includes total bytes downloaded, number of files, and the
    /// elapsed wall-clock time. This is a no-op when `--quiet` is active or
    /// when verbose mode is not enabled.
    fn print_summary(&self) {
        if self.config.quiet {
            return;
        }

        let elapsed = self.start_time.elapsed();
        // 架构 #7：递归路径统计与单 URL 路径合并
        let total = self.retriever.total_downloaded() + self.recursive_bytes;
        let files = self.urls_downloaded as u64 + self.recursive_files;

        if self.config.verbose >= 1 {
            eprintln!("{}", crate::i18n::translate("utwget.progress_finished"));
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.progress_downloaded",
                    &[
                        ("bytes", ut_progress::format_size(total)),
                        ("files", files.to_string()),
                    ]
                )
            );
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.progress_time",
                    &[("duration", ut_progress::format_duration(elapsed)),]
                )
            );
        }
    }

    /// Persist session state (cookies, HSTS) to disk.
    ///
    /// Should be called after all downloads complete, regardless of success
    /// or failure, so that accumulated cookies and HSTS entries are not lost.
    pub fn save_state(&mut self) {
        self.retriever.save_state();
    }
}

/// 审查 §5.2-a：从 RFC 6249 Metalink/HTTP 信号头构造内存 MetalinkFile：
/// - `Link: <URL>; rel=duplicate; pri=N; geo=xx` → 镜像资源（GNU
///   metalink_from_http http.c:2644-2710 以 Link/Digest 头为权威信号）
/// - `Digest: SHA-256=..., MD5=...`（RFC 3230，base64 值）→ 校验和
fn build_metalink_from_http(
    local_name: &str,
    link_headers: &[String],
    digest_headers: &[String],
) -> Option<ut_metalink::parser::MetalinkFile> {
    use base64::Engine as _;
    use ut_metalink::checksum::{ChecksumType, FileChecksum};
    use ut_metalink::parser::{MetalinkFile, MetalinkResource};

    let mut resources = Vec::new();
    for link in link_headers {
        // Link: <URL>; rel=duplicate; pri=1; pref; geo=gb
        let url = link
            .trim()
            .trim_start_matches('<')
            .split('>')
            .next()
            .unwrap_or("")
            .trim();
        if url.is_empty() {
            continue;
        }
        let attrs = link.split(';').skip(1);
        let mut is_duplicate = false;
        let mut pri = None;
        let mut location = None;
        for attr in attrs {
            let attr = attr.trim();
            if let Some(v) = attr.strip_prefix("rel=") {
                if v.trim().eq_ignore_ascii_case("duplicate") {
                    is_duplicate = true;
                }
            } else if let Some(v) = attr.strip_prefix("pri=") {
                pri = v.trim().parse::<i32>().ok();
            } else if let Some(v) = attr.strip_prefix("geo=") {
                location = Some(v.trim().to_ascii_uppercase());
            }
        }
        if is_duplicate {
            resources.push(MetalinkResource {
                url: url.to_string(),
                type_: url.split("://").next().map(|s| s.to_ascii_uppercase()),
                preference: pri,
                max_connections: None,
                location,
            });
        }
    }

    let mut hashes = Vec::new();
    for digest in digest_headers {
        // Digest: SHA-256=base64, MD5=base64
        for pair in digest.split(',') {
            let pair = pair.trim();
            let Some((alg, val)) = pair.split_once('=') else {
                continue;
            };
            let alg = alg.trim().to_ascii_lowercase();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(val.trim())
                .ok()?;
            use std::fmt::Write as _;
            let mut hex = String::with_capacity(decoded.len() * 2);
            for b in &decoded {
                let _ = write!(hex, "{:02x}", b);
            }
            let hash_type = match alg.as_str() {
                "md5" => ChecksumType::Md5,
                "sha" | "sha-1" | "sha1" => ChecksumType::Sha1,
                "sha-256" | "sha256" => ChecksumType::Sha256,
                "sha-512" | "sha512" => ChecksumType::Sha512,
                _ => continue,
            };
            hashes.push(FileChecksum {
                hash_type,
                expected: hex,
            });
        }
    }

    if resources.is_empty() && hashes.is_empty() {
        return None;
    }

    Some(MetalinkFile {
        name: local_name.to_string(),
        size: None,
        hashes,
        pieces: Vec::new(),
        resources,
        identity: None,
        version: None,
        description: None,
        signature: None,
    })
}
