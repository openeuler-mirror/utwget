//! Recursive download implementation.
//!
//! This module provides the `RecursiveRetriever` struct for downloading entire
//! website trees by following links in HTML and CSS files. It handles:
//! - Depth-limited recursion
//! - Host spanning control
//! - robots.txt compliance
//! - URL filtering (accept/reject patterns)
//! - Page requisites (images, stylesheets, etc.)

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::ProgressDisplay;
use log::{debug, warn};
use ut_core::url::ParsedUrl;
use ut_core::{Config, RobotParser, Scheme};
use ut_html::css_extractor::CssExtractor;
use ut_html::html_extractor::HtmlExtractor;
use ut_html::types::ContentExtractor;
use ut_html::url_position::{ExtractOptions, LinkType, UrlPosition};

use crate::download_registry::DownloadRegistry;
use crate::retriever::Retriever;
use crate::types::{content_type_is_css, content_type_is_html, RetrieveError, RetrieveOutcome};
use crate::url_queue::{QueueEntry, UrlQueue};

/// Exit status for a recursive retrieval operation.
///
/// Distinct from `utwget_cli::app::RecursiveExitStatus` (the process-wide exit
/// code enum) to avoid the name collision flagged in the architecture
/// review (arch 6.3-6).
///
/// Indicates the overall result of a recursive download session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecursiveExitStatus {
    /// All downloads completed successfully.
    Success,
    /// One or more downloads encountered errors.
    Error,
    /// No URLs were found to download.
    NoUrlsFound,
}

/// RAII guard for the parallel-recursive `active_count` atomic: decrements
/// on drop, so EVERY exit path of the worker loop body (quota break,
/// visited/robots continue, retrieve error, normal completion) reliably
/// decrements the counter. A leak would keep active_count > 0 forever, and
/// all workers would then spin in the queue-empty wait loop instead of
/// exiting (process hang).
///
/// The matching INCREMENT does NOT happen here: it is performed inside the
/// queue-lock critical section together with the pop (see the worker loop).
/// Incrementing at guard-construction time left a window where the URL was
/// already popped but active_count was still 0, so another worker could
/// observe "queue empty && active_count == 0" and exit for good, losing
/// every URL the popped entry would have pushed (lost subtrees, review
/// bug#1).
///
/// 审查 §3.2：drop 时附带 `notify_all` ——活跃 worker 减员同样是等待方
/// 需要感知的事件（队列空但 active>0 的 worker 在等减员或 push）。
struct ActiveGuard<'a>(&'a AtomicUsize, Option<&'a Condvar>);

impl<'a> ActiveGuard<'a> {
    /// Wrap a counter whose increment ALREADY happened (atomically with the
    /// queue pop, under the queue lock). The guard only decrements on drop.
    fn adopted(counter: &'a AtomicUsize, cv: Option<&'a Condvar>) -> ActiveGuard<'a> {
        ActiveGuard(counter, cv)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
        if let Some(cv) = self.1 {
            cv.notify_all();
        }
    }
}

/// Test-only accessor exercising the private [`ActiveGuard`] from the
/// integration test suite (`tests/unit_tests/recursive_parallel.rs`).
/// Simulates the production sequence — increment (as the worker loop does
/// atomically with the pop) followed by a decrement-on-drop guard.
#[doc(hidden)]
pub fn test_guard(counter: &AtomicUsize) -> impl Drop + '_ {
    counter.fetch_add(1, Ordering::Relaxed);
    ActiveGuard::adopted(counter, None)
}

/// Recursive downloader for retrieving entire website trees.
///
/// The `RecursiveRetriever` coordinates the download of a URL and all linked
/// resources, following links in HTML and CSS files up to a configurable depth.
/// It integrates with the URL queue, robots.txt parser, and URL filters.
///
/// # Features
///
/// - Depth-limited recursion (`-l` / `--level`)
/// - Host spanning control (`-H` / `--span-hosts`)
/// - robots.txt compliance (`--use-robots`)
/// - URL filtering (`-A` / `-R` accept/reject patterns)
/// - Page requisites (`-p` / `--page-requisites`)
/// - Spider mode (`--spider`)
///
/// # Example
///
/// ```no_run
/// use ut_retriever::RecursiveRetriever;
/// use ut_core::Config;
/// use std::sync::Arc;
///
/// let config = Arc::new(Config::default());
/// let progress = Box::new(ut_retriever::progress_port::NoopProgress);
/// let mut retriever = RecursiveRetriever::new(config, progress);
/// let result = retriever.retrieve_tree("http://example.com/");
/// ```
pub struct RecursiveRetriever {
    /// Core retriever for individual downloads.
    retriever: Retriever,
    /// HTML link extractor.
    html_extractor: HtmlExtractor,
    /// CSS URL extractor.
    css_extractor: CssExtractor,
    /// 架构 #7（功能实测）：递归下载统计（字节数/文件数），串行与并行
    /// 路径共用，供 CLI 最终汇总打印。
    stats_bytes: std::sync::Arc<std::sync::atomic::AtomicU64>,
    stats_files: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The parsed start URL, used as the --no-parent reference point.
    /// `None` before `retrieve_tree` is first called.
    start_url: Option<ParsedUrl>,
    /// Spider 结果回调（审查 §4.6-M14）。由 [`Spider::spider`] 安装，
    /// worker 循环每次检索后回报 outcome。
    spider_callback: Option<SpiderOutcomeCallback>,
    /// 审查 P1-2.2：检索间全局节流器（--wait/--random-wait）。默认由
    /// config 构建；CLI 可经 `set_throttle` 注入进程级共享实例——
    /// 并行 worker 共享同一节流器 → 聚合请求率 = 1/wait（此前
    /// per-worker sleep 是 N/wait）。
    throttle: Arc<crate::throttle::RetrievalThrottle>,
}

impl RecursiveRetriever {
    /// Create a new recursive retriever with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Shared configuration reference containing recursive options.
    /// * `progress` - Progress display for reporting download status.
    ///
    /// # Returns
    ///
    /// A new `RecursiveRetriever` instance.
    pub fn new(config: Arc<Config>, progress: Box<dyn ProgressDisplay>) -> Self {
        let retriever = Retriever::new(config.clone(), progress);
        let throttle = Arc::new(crate::throttle::RetrievalThrottle::new(
            config.wait,
            config.random_wait,
        ));
        RecursiveRetriever {
            retriever,
            html_extractor: HtmlExtractor,
            css_extractor: CssExtractor,
            stats_bytes: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            stats_files: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            start_url: None,
            spider_callback: None,
            throttle,
        }
    }

    /// Install/clear the spider outcome callback（审查 §4.6-M14）。
    pub fn set_spider_callback(&mut self, cb: Option<SpiderOutcomeCallback>) {
        self.spider_callback = cb;
    }

    /// 审查 P1-2.2：注入进程级共享节流器——CLI 层把同一实例共享到
    /// 串行多 URL 循环 / 递归引擎 / `-j` 并发 worker（GNU
    /// first_retrieval 是进程级静态标志；per-URL 重建会让每个起始
    /// URL 的首个检索都免睡）。
    pub fn set_throttle(&mut self, throttle: Arc<crate::throttle::RetrievalThrottle>) {
        self.throttle = throttle;
    }

    /// Recursive download of an entire URL tree — the SERIAL entry point.
    ///
    /// 审查 §3.2 完全合一：串行路径不再有独立的循环实现——它与并行
    /// 路径共用 [`run_worker_loop`]（同一套 pop/守卫/Condvar 语义、
    /// robots/acc-rej 豁免规则、quota/重定向/304 处理与 --wait 语义），
    /// 区别仅在 `num_workers == 1` 时于当前线程内联执行，从而保留
    /// CLI 配置的进度显示。两路行为分叉从机制上不可能再出现。
    ///
    /// # Arguments
    ///
    /// * `start_url` - The starting URL for the recursive download.
    ///
    /// # Returns
    ///
    /// - `Ok(RecursiveExitStatus::Success)` if downloads completed successfully.
    /// - `Ok(RecursiveExitStatus::Error)` if some downloads failed.
    /// - `Ok(RecursiveExitStatus::NoUrlsFound)` if no URLs were downloaded.
    pub fn retrieve_tree(&mut self, start_url: &str) -> Result<RecursiveExitStatus, RetrieveError> {
        self.retrieve_tree_internal(start_url, 1)
    }

    /// Parallel recursive download using N worker threads.
    ///
    /// Each worker has its own `Retriever` instance (sharing the TLS connection
    /// pool, download registry, session state and quota counter via `Arc`),
    /// but the `UrlQueue` is shared via `Arc<Mutex<UrlQueue>>`. URL
    /// deduplication happens at the queue level (blacklist in push()).
    ///
    /// Link extraction is performed in the worker that downloaded the file,
    /// then new URLs are pushed back into the shared queue.
    ///
    /// This method is used when `-j N` (N > 1) is specified with recursive mode.
    /// The worker loop itself is IDENTICAL to the serial path
    /// ([`Self::retrieve_tree`]) — see [`run_worker_loop`].
    ///
    /// # Arguments
    ///
    /// * `start_url` - The starting URL for the recursive download.
    /// * `num_workers` - Number of parallel download workers.
    ///
    /// # Returns
    ///
    /// - `Ok(RecursiveExitStatus::Success)` if downloads completed successfully.
    /// - `Ok(RecursiveExitStatus::Error)` if some downloads failed.
    /// - `Ok(RecursiveExitStatus::NoUrlsFound)` if no URLs were downloaded.
    pub fn retrieve_tree_parallel(
        &mut self,
        start_url: &str,
        num_workers: usize,
    ) -> Result<RecursiveExitStatus, RetrieveError> {
        self.retrieve_tree_internal(start_url, num_workers.max(1))
    }

    /// 审查 §3.2 完全合一的公共骨架：构建共享状态，`num_workers == 1`
    /// 时内联执行 worker 循环（串行），否则起 N 个 worker 线程（并行）。
    fn retrieve_tree_internal(
        &mut self,
        start_url: &str,
        num_workers: usize,
    ) -> Result<RecursiveExitStatus, RetrieveError> {
        let parsed = ParsedUrl::parse(start_url).map_err(RetrieveError::Protocol)?;

        let max_depth = self.retriever.config().recursive.max_level;
        let queue = Arc::new(Mutex::new(UrlQueue::new(max_depth)));
        let error_flag = Arc::new(AtomicBool::new(false));
        let any_downloaded = Arc::new(AtomicBool::new(false));
        let active_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // 审查 §3.2：Condvar 替换 10ms 忙轮询——队列空且仍有活跃 worker
        // 的 worker 在条件变量上等待 push/减员通知；250ms 超时兜底防漏
        // 通知。push 点与 ActiveGuard::drop 均会 notify_all。
        let queue_cv = Arc::new(Condvar::new());

        // Seed the queue with the start URL.
        // 审查 §4.6-L32：种子恒 expect_html:true 使非 HTML 起始文件
        // （PNG 等）被强行走 HTML 提取。按扩展名判定（与响应后的
        // detect_content_type 一致）；无扩展名/常见文档后缀仍视为 HTML
        //（wget 对起始 URL 默认按 HTML 处理）。
        {
            let seed_path = parsed.file.to_ascii_lowercase();
            let seed_is_html = !seed_path.contains('.')
                || seed_path.ends_with(".html")
                || seed_path.ends_with(".htm")
                || seed_path.ends_with(".xhtml")
                || seed_path.ends_with(".php")
                || seed_path.ends_with(".asp")
                || seed_path.ends_with(".aspx")
                || seed_path.ends_with(".jsp")
                || seed_path.ends_with(".cgi")
                || seed_path.ends_with("/");
            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
            q.push(QueueEntry {
                url: start_url.to_string(),
                referer: None,
                depth: 0,
                expect_html: seed_is_html,
                expect_css: false,
                redirect_count: 0,
                inline_requisite: false,
                redirect_follow: false,
            });
        }

        self.start_url = Some(parsed.clone());

        // Shared robots.txt state: per-"host:port" fetched content (None =
        // no/failing robots.txt) plus one parser loaded with every host's
        // rules. The previous per-worker boolean cache was never populated
        // at all, so parallel mode silently skipped robots checks, and a
        // boolean cannot express path-specific rules anyway.
        let robots_store: Arc<Mutex<HashMap<String, Option<String>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let robots_parser = Arc::new(Mutex::new(RobotParser::new(
            self.retriever
                .config()
                .http
                .user_agent
                .as_deref()
                .unwrap_or(ut_core::config::DEFAULT_USER_AGENT),
        )));

        // Get config and TLS pool for cloning to each worker
        let config = self.retriever.config_arc_clone();
        // H-6: share ONE download registry across all workers
        // (cross-worker dedupe + conversion).
        let shared_registry: Arc<std::sync::Mutex<DownloadRegistry>> =
            self.retriever.registry_arc_clone();

        // Build start_url for each worker to use as --no-parent reference
        let start_url_parsed = Arc::new(parsed);

        // Review bug#2: one shared bytes counter so --quota is enforced
        // against the SESSION total. Previously each worker compared its
        // own `total_downloaded` against the quota, so N workers could
        // collectively download N×quota.
        let shared_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // 串行内联路径同样挂接共享计数（携带既有本地字节，配额口径不变）。
        self.retriever.set_shared_downloaded(shared_bytes.clone());

        let shared = WorkerShared {
            queue,
            queue_cv: queue_cv.clone(),
            active_count,
            error_flag: error_flag.clone(),
            any_downloaded: any_downloaded.clone(),
            robots_store,
            robots_parser,
            config: config.clone(),
            start_url_parsed,
            max_depth,
            max_redirect: config.max_redirect,
            throttle: self.throttle.clone(),
        };

        if num_workers <= 1 {
            // 完全合一：串行 = worker-loop 内联执行——保留 CLI 配置的
            // 进度显示与主线程语义（无额外线程）。
            run_worker_loop(
                &mut self.retriever,
                &self.html_extractor,
                &self.css_extractor,
                &shared,
                self.stats_bytes.clone(),
                self.stats_files.clone(),
                self.spider_callback.as_mut(),
            );
        } else {
            // Review bug#4: all workers adopt the parent retriever's session
            // state (cookie jar / netrc / HSTS). Previously each worker
            // loaded its own copies from disk: cookies received by one
            // worker were invisible to the others, and worker cookies were
            // never persisted (only the parent's save_state ran at exit).
            let session_ctx = self.retriever.session_context();
            let tls_pool = self.retriever.connection_pool_clone();

            // Spawn workers, DEGRADING gracefully when the thread limit is
            // hit (arch 4.2): the previous .expect() aborted the entire
            // crawl on ResourceUnavailable (ulimit), even though one
            // successful worker is strictly better than none.
            let worker_handles: Vec<_> = (0..num_workers)
                .filter_map(|worker_id| {
                    let shared = WorkerShared {
                        queue: shared.queue.clone(),
                        queue_cv: shared.queue_cv.clone(),
                        active_count: shared.active_count.clone(),
                        error_flag: shared.error_flag.clone(),
                        any_downloaded: shared.any_downloaded.clone(),
                        robots_store: shared.robots_store.clone(),
                        robots_parser: shared.robots_parser.clone(),
                        config: shared.config.clone(),
                        start_url_parsed: shared.start_url_parsed.clone(),
                        max_depth: shared.max_depth,
                        max_redirect: shared.max_redirect,
                        throttle: shared.throttle.clone(),
                    };
                    let tls_pool = tls_pool.clone();
                    let shared_registry = shared_registry.clone();
                    let shared_bytes = shared_bytes.clone();
                    let session_ctx = session_ctx.clone();
                    let stats_bytes_local = self.stats_bytes.clone();
                    let stats_files_local = self.stats_files.clone();

                    std::thread::Builder::new()
                        .name(format!("recursive-worker-{}", worker_id))
                        .spawn(move || {
                            // Each worker has its own Retriever + extractors.
                            // The TLS pool is shared via Arc
                            // (TlsConnectionPool::Clone).
                            let progress = Box::new(crate::progress_port::NoopProgress);
                            let mut retriever = Retriever::with_connection_pool(
                                shared.config.clone(), progress, tls_pool,
                            );
                            // H-6: share ONE download registry across all
                            // workers (see above).
                            retriever.set_shared_registry(shared_registry.clone());
                            // Review bug#2: enforce --quota against the
                            // session-wide byte total, not this worker's
                            // count.
                            retriever.set_shared_downloaded(shared_bytes.clone());
                            // Review bug#4: adopt the parent's cookie/netrc/
                            // HSTS session so Set-Cookie received by any
                            // worker is visible everywhere and persisted on
                            // exit.
                            retriever.adopt_session_context(session_ctx.clone());

                            run_worker_loop(
                                &mut retriever,
                                &HtmlExtractor,
                                &CssExtractor,
                                &shared,
                                stats_bytes_local,
                                stats_files_local,
                                None,
                            );
                        })
                        .map_err(|e| {
                            warn!(
                                "failed to spawn worker thread {} ({}); continuing with fewer workers",
                                worker_id, e
                            );
                            e
                        })
                        .ok()
                })
                .collect();

            // Wait for all workers to finish
            for handle in worker_handles {
                let _ = handle.join();
            }
        }

        let had_errors = shared.error_flag.load(Ordering::Relaxed);
        let downloaded = shared.any_downloaded.load(Ordering::Relaxed);

        if !downloaded {
            Ok(RecursiveExitStatus::NoUrlsFound)
        } else if had_errors {
            Ok(RecursiveExitStatus::Error)
        } else {
            Ok(RecursiveExitStatus::Success)
        }
    }

    /// Get a reference to the underlying retriever.
    ///
    /// # Returns
    ///
    /// A reference to the `Retriever` used for individual downloads.
    pub fn retriever(&self) -> &Retriever {
        &self.retriever
    }

    /// Get a mutable reference to the underlying retriever.
    ///
    /// # Returns
    ///
    /// A mutable reference to the `Retriever` used for individual downloads.
    /// 递归下载统计：(总字节数, 文件数)（架构 #7）。
    pub fn stats(&self) -> (u64, u64) {
        (
            self.stats_bytes.load(std::sync::atomic::Ordering::Relaxed),
            self.stats_files.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub fn retriever_mut(&mut self) -> &mut Retriever {
        &mut self.retriever
    }
}

/// Detect content type from file extension.
///
/// Maps common file extensions to their MIME types. This is used when
/// the Content-Type header is not available (e.g., for local files
/// during recursive downloads).
///
/// # Arguments
///
/// * `path` - The file path to examine.
///
/// # Returns
///
/// A MIME type string based on the file extension, or
/// `application/octet-stream` for unknown extensions.
/// 按 URL 路径后缀判定 MIME（spider 内存体没有本地文件路径）。
fn detect_content_type_from_name(url_path: &str) -> String {
    let name = url_path.split('?').next().unwrap_or(url_path);
    let ext = name.rsplit('.').next().map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html") | Some("htm") | Some("xhtml") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

fn detect_content_type(path: &std::path::Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());

    match ext.as_deref() {
        Some("html") | Some("htm") | Some("xhtml") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        Some("js") | Some("mjs") => "application/javascript".to_string(),
        Some("json") => "application/json".to_string(),
        Some("xml") => "text/xml".to_string(),
        Some("txt") => "text/plain".to_string(),
        Some("pdf") => "application/pdf".to_string(),
        Some("png") => "image/png".to_string(),
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("svg") => "image/svg+xml".to_string(),
        Some("ico") => "image/x-icon".to_string(),
        Some("webp") => "image/webp".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

/// Whether two URL schemes are "similar" per GNU wget's
/// `schemes_are_similar_p` (src/url.c): equal, or an http/https pair. Used by
/// `--no-parent` to decide whether a link is on the same logical site.
fn schemes_are_similar(a: Scheme, b: Scheme) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (Scheme::Http, Scheme::Https) | (Scheme::Https, Scheme::Http)
    )
}

/// Check if `child_dir` is within the subtree of `start_dir`, matching GNU
/// wget's `subdir_p()` (src/utils.c). GNU wget stores directory paths *without*
/// a trailing slash, but Rust's `ParsedUrl::dir` keeps one, so trailing slashes
/// are trimmed before the byte-wise prefix comparison.
///
/// Returns `true` when `child_dir` equals `start_dir` or begins with
/// `start_dir` immediately followed by `/`. An empty `start_dir` (the site
/// root) matches every directory.
fn is_subdir(start_dir: &str, child_dir: &str, ignore_case: bool) -> bool {
    let d1 = start_dir.trim_end_matches('/');
    let d2 = child_dir.trim_end_matches('/');
    if d1.is_empty() {
        return true;
    }
    let b1 = d1.as_bytes();
    let b2 = d2.as_bytes();
    let mut i = 0;
    if !ignore_case {
        while i < b1.len() && i < b2.len() && b1[i] == b2[i] {
            i += 1;
        }
    } else {
        while i < b1.len()
            && i < b2.len()
            && b1[i].to_ascii_lowercase() == b2[i].to_ascii_lowercase()
        {
            i += 1;
        }
    }
    i == b1.len() && (i == b2.len() || b2[i] == b'/')
}

// ============ Static helper functions for parallel recursive download ============

/// Fetch robots.txt content into a private temp file and read it back.
///
/// Shared by the sequential and parallel paths. The download is redirected
/// to an exclusively-created temp file via a scoped `output_document`
/// override, so robots.txt never lands in the output tree or in the
/// download registry's local-path map (GNU wget keeps it in a scratch file
/// and unlinks it, recur.c:761-772).
fn fetch_robots_content(retriever: &mut Retriever, robots_url: &str) -> Option<String> {
    // Exclusively create the temp file to claim an unpredictable name —
    // no symlink-race window against a pre-planted path.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp =
        std::env::temp_dir().join(format!("utwget-robots-{}-{:x}", std::process::id(), nanos));
    if std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .is_err()
    {
        return None;
    }

    // Scoped output-document override (M9): route the sub-fetch to the
    // temp file, then restore the caller's setting unconditionally
    // (straight-line code — no early return between set and restore).
    let saved_doc = retriever.set_output_document(Some(tmp.clone()));
    let result = retriever.retrieve(robots_url);
    retriever.set_output_document(saved_doc);

    // 架构 C3：robots.txt 的内部抓取经 retrieve() 被注册进下载注册表
    // （register_download），而临时文件随后即被删除——页面若显式链接
    // robots.txt，--convert-links 会把该链接转换为指向已删除临时文件
    // 的相对路径。这里把注册项撤掉（wget 的 robots 抓取走独立的
    // res_fetch，从不进入 convert 流程）。
    retriever.registry().remove_download(robots_url);

    // Size cap (arch L3): robots.txt is network-sourced; a hostile server
    // must not be able to balloon memory with an unbounded file.
    const MAX_ROBOTS_SIZE: u64 = 16 * 1024 * 1024;
    let content = match std::fs::metadata(&tmp) {
        Ok(m) if m.len() > MAX_ROBOTS_SIZE => {
            log::warn!("robots.txt larger than {} bytes; ignoring", MAX_ROBOTS_SIZE);
            None
        }
        _ => std::fs::read_to_string(&tmp).ok(),
    };
    let _ = std::fs::remove_file(&tmp);
    match result {
        Ok(RetrieveOutcome::Success(_)) => content,
        _ => None,
    }
}

/// Whether a filename has an HTML suffix (GNU wget utils.c has_html_suffix_p):
/// ".html", ".htm" (case-insensitive).
fn has_html_suffix_p(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
}

/// Apply the -A/-R acc/rej rules the way GNU wget does (recur.c:695-720
/// download_child rule 6 + utils.c acceptable):
///
/// - glob patterns match the URL's **file (basename)** part, not the whole
///   URL (the previous code passed the full URL as the filename, so e.g.
///   `-A 'index*'` never matched);
/// - the rules are skipped entirely for directories (empty file part) and
///   for **non-leaf HTML** documents, which can lead to other files that do
///   need to be downloaded — a leaf is a child at the last allowed level;
///   `-p` always implies non-leaf because requisites may overstep the
///   depth limit;
/// - structural filters (domains, regexes, -I/-X) always apply.
fn passes_acc_rej_rules(
    filter: &ut_core::regex_filter::CompositeFilter,
    url: &str,
    entry_depth: u32,
    config: &Config,
) -> bool {
    let file = ParsedUrl::parse(url).map(|p| p.file).unwrap_or_default();
    // Directories (no file name to match) are not subject to acc/rej.
    if file.is_empty() {
        return true;
    }
    let non_leaf_html = has_html_suffix_p(&file)
        && (config.recursive.max_level.is_none()
            // 审查 §3.2-M8：wget（recur.c:703-713）的 non-leaf 豁免按
            // 子深度为 child_depth ≤ reclevel-1，即 entry_depth <
            // max_level。旧实现写成 entry_depth+1 < max_level（等价
            // entry_depth ≤ max_level-2），在 depth==reclevel-1 这一层
            // 错误地施加了 -A/-R 过滤。
            || entry_depth < config.recursive.max_level.unwrap()
            || config.page_requisites);
    filter.is_accepted_html_exempt(url, &file, non_leaf_html)
}

/// Append a rejected URL to `--reject-log` (parallel worker version of
/// `log_rejected_url`).
///
/// Workers cannot reach the `RecursiveRetriever` method, so the log write is
/// duplicated here. Line-sized O_APPEND writes are atomic on POSIX, so
/// concurrent workers cannot interleave mid-line.
fn log_rejected_url_static(config: &Config, url: &str, reason: &str) {
    if let Some(ref reject_log_path) = config.reject_log {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(reject_log_path)
        {
            let _ = writeln!(file, "{}: {}", url, reason);
        }
    }
}

/// Robots.txt check shared by the unified worker loop (串行内联与并行
/// worker 均经此处检查——robots_store/parser 挂在 WorkerShared 上).
///
/// Robots content is stored per "host:port" (wget keys robots records by
/// host+port, recur.c res_get_specs). On the first URL for a host the
/// worker fetches robots.txt into a private temp file (never the output
/// tree) and loads it into the shared parser; path-specific rules are then
/// evaluated per URL. A concurrent first-encounter may fetch twice —
/// benign, the last write wins.
///
/// For FTP URLs robots checking is skipped. Returns `true` when robots
/// checking is disabled or no rule disallows the URL.
fn check_robots_parallel(
    url: &str,
    config: &Config,
    store: &Arc<Mutex<HashMap<String, Option<String>>>>,
    parser: &Arc<Mutex<RobotParser>>,
    retriever: &mut Retriever,
) -> bool {
    let parsed = match ParsedUrl::parse(url) {
        Ok(p) => p,
        Err(_) => return true,
    };

    if parsed.scheme == Scheme::Ftp {
        return true;
    }

    if !config.recursive.use_robots {
        return true;
    }

    let host_lc = parsed.host.to_ascii_lowercase();
    let host_key = format!("{}:{}", host_lc, parsed.port);

    // Double-checked lazy fetch: avoid the network on the hot path.
    // 审查 §4.2-H3：needs_fetch 必须同时检查 TTL 过期——此前只查
    // contains_key，key 一旦插入不再刷新；运行超过 ROBOTS_CACHE_TTL
    // 的长爬取在过期后 is_allowed 恒返回 None → unwrap_or(true) →
    // robots 限制整体失效且永不恢复。TTL 过期后重新抓取。
    // 审查 P0-4：锁序统一为 store → parser——needs_fetch 块此前
    // 先锁 parser 再锁 store，更新块先锁 store 再锁 parser，两并行
    // worker 各持其一可互等（死锁窗口）。全库其余锁点无嵌套。
    let needs_fetch = {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        let p = parser.lock().unwrap_or_else(|e| e.into_inner());
        !s.contains_key(&host_key) || p.is_stale(&host_key)
    };
    if needs_fetch {
        let robots_url = format!(
            "{}://{}:{}/robots.txt",
            parsed.scheme.as_str(),
            host_lc,
            parsed.port
        );
        let content = fetch_robots_content(retriever, &robots_url);
        if content.is_none() {
            // 审查 §4.2-H3：刷新失败时显式警告（限制随之失效）。
            // 审查 P2-3.13：文案与实现对齐——失败条目插入 None 后
            // needs_fetch 恒为 false（contains_key 命中、is_stale 对
            // 缺失解析器恒 false），本会话内不再重试抓取（GNU res.c
            // 同语义：robots.txt 不可达 = 无限制且缓存空结果）；仅在
            // ROBOTS_CACHE_TTL 过期后由 is_stale 重新触发抓取。此前
            // 文案称 "until next successful fetch" 但实现无重取路径，
            // 误导读者。
            warn!(
                "robots.txt fetch failed for {}; robots restrictions lifted for this session (will retry after cache TTL expiry)",
                host_key
            );
        }
        // 锁序 store → parser（与 needs_fetch 块一致）。
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        let mut p = parser.lock().unwrap_or_else(|e| e.into_inner());
        p.invalidate(&host_key);
        if let Some(ref c) = content {
            p.load(&host_key, c);
        }
        s.insert(host_key.clone(), content);
    }

    parser
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_allowed(&host_key, url)
        .unwrap_or(true)
}

/// Append a rejected URL to `--reject-log` (parallel worker version of
/// `log_rejected_url`).

/// Extract links from a downloaded file — the SINGLE implementation used
/// by both the sequential and the parallel recursive paths (审查 §3.2:
/// the previous method/free-fn pair had drifted).
fn extract_links_from_file(
    local_path: &std::path::Path,
    base_url: &str,
    entry: &QueueEntry,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    config: &Config,
) -> Option<Vec<UrlPosition>> {
    if !local_path.exists() {
        return None;
    }

    let mut file = std::fs::File::open(local_path).ok()?;
    let parsed_url = ParsedUrl::parse(base_url).ok()?;

    let base = parsed_url.display();
    let opts = ExtractOptions {
        // 审查 §5.1-高2：--remote-encoding 消费（此前死配置——全库
        // 无消费者；非 UTF-8 页面的 URL 提取损坏）。
        default_encoding: config.iri.remote_encoding.clone(),
        follow_tags: config.recursive.follow_tags.clone(),
        ignore_tags: config.recursive.ignore_tags.clone(),
        strict_comments: config.recursive.strict_comments,
        ..Default::default()
    };

    let content_type = detect_content_type(local_path);
    let results = if content_type_is_html(Some(&content_type)) || entry.expect_html {
        html_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else if content_type_is_css(Some(&content_type)) || entry.expect_css {
        css_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else {
        return None;
    };

    Some(results)
}

/// Extract links from an in-memory document（spider 模式：wget
/// --spider 取回文档到内存解析，不入盘）。与
/// [`extract_links_from_file`] 共享解析逻辑。
fn extract_links_from_bytes(
    content: &[u8],
    base_url: &str,
    entry: &QueueEntry,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    config: &Config,
) -> Option<Vec<UrlPosition>> {
    let mut file = std::io::Cursor::new(content);
    let parsed_url = ParsedUrl::parse(base_url).ok()?;

    let base = parsed_url.display();
    let opts = ExtractOptions {
        // 审查 §5.1-高2：--remote-encoding 消费（此前死配置——全库
        // 无消费者；非 UTF-8 页面的 URL 提取损坏）。
        default_encoding: config.iri.remote_encoding.clone(),
        follow_tags: config.recursive.follow_tags.clone(),
        ignore_tags: config.recursive.ignore_tags.clone(),
        strict_comments: config.recursive.strict_comments,
        ..Default::default()
    };

    let content_type = detect_content_type_from_name(base_url);
    let results = if content_type_is_html(Some(&content_type)) || entry.expect_html {
        html_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else if content_type_is_css(Some(&content_type)) || entry.expect_css {
        css_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else {
        return None;
    };

    Some(results)
}

/// Compute the effective document base URL from extracted links.
///
/// When the page declares `<base href="...">`, relative links (including
/// relative meta-refresh targets) must resolve against it instead of the
/// document URL (GNU wget html-url.c `tag_handle_base`). The first `<base>`
/// wins, matching browser behavior. Returns `None` when the page has no
/// usable base or the base cannot be merged into an absolute URL.
fn effective_base_url(links: &[UrlPosition], document_url: &str) -> Option<String> {
    let base_link = links.iter().find(|l| l.link_type == LinkType::BaseHref)?;
    let doc = ParsedUrl::parse(document_url).ok()?;
    doc.merge(&base_link.url).ok().map(|u| u.display())
}

/// 审查 §3.2：Success/NotModified 之后的"下钻"单一实现。串行/并行两路
/// 此前各有两份复制的 dash_p_leaf 判定 + 提取 + 入队逻辑（共 4 份），
/// 全部收敛到这里。
///
/// GNU wget (recur.c:390-408) allows -p to exceed the maximum depth by up
/// to 2 pseudo-levels for inline links (dash_p_leaf_HTML); at the leaf
/// level only inline links are followed (recur.c:470).
///
/// The caller holds the queue lock (parallel) or owns the queue (serial);
/// `queue` is the locked/unwrapped view.
#[allow(clippy::too_many_arguments)]
fn descend_and_enqueue_into(
    local_path: Option<&std::path::Path>,
    body_mem: Option<&[u8]>,
    url_str: &str,
    entry: &QueueEntry,
    queue: &mut UrlQueue,
    max_depth: Option<u32>,
    config: &Config,
    start_url: &ParsedUrl,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
) {
    let depth_limit = max_depth.unwrap_or(u32::MAX);
    let at_or_beyond_limit = entry.depth >= depth_limit;
    let dash_p_leaf = config.page_requisites
        && at_or_beyond_limit
        && (entry.depth == depth_limit || entry.depth == depth_limit.saturating_add(1));
    let descend = entry.depth < depth_limit || dash_p_leaf;
    if !descend {
        return;
    }
    // 链接来源：磁盘文件（常规下载）或内存体（spider 模式，wget
    // --spider 取回文档解析后丢弃）。
    let links = match (local_path, body_mem) {
        (Some(lpath), _) => {
            extract_links_from_file(lpath, url_str, entry, html_extractor, css_extractor, config)
        }
        (None, Some(bytes)) => {
            extract_links_from_bytes(bytes, url_str, entry, html_extractor, css_extractor, config)
        }
        (None, None) => None,
    };
    let Some(links) = links else {
        return;
    };
    // <base href> overrides the merge base for relative links on this page
    // (first one wins, like browsers and wget).
    let doc_base = effective_base_url(&links, url_str);
    for link in &links {
        if link.meta_disallow_follow {
            continue;
        }
        if dash_p_leaf && !link.inline {
            continue;
        }
        enqueue_child(
            link,
            url_str,
            entry.depth,
            queue,
            start_url,
            config,
            doc_base.as_deref(),
        );
    }
}

/// Enqueue a child URL for recursive download — the SINGLE implementation
/// used by both the sequential and the parallel recursive paths (审查
/// §3.2: the previous method/free-fn pair had drifted). Applies wget's
/// download_child gates: span-hosts (rule 7), --relative, --no-parent,
/// --https-only, --follow-ftp, convert_only.
fn enqueue_child(
    link: &UrlPosition,
    parent_url: &str,
    parent_depth: u32,
    queue: &mut UrlQueue,
    start_url: &ParsedUrl,
    config: &Config,
    base_url: Option<&str>,
) {
    let parent_parsed = match ParsedUrl::parse(parent_url) {
        Ok(p) => p,
        Err(_) => return,
    };

    let absolute_url = match link.link_type {
        LinkType::BaseHref => {
            // Document metadata, not a downloadable resource (see
            // enqueue_child — GNU wget html-url.c tag_handle_base).
            return;
        }
        LinkType::Relative | LinkType::CssImport | LinkType::RefreshRedirect => {
            // Resolve against <base href> when the document declares one,
            // else against the document URL itself.
            let merged = if let Some(base) = base_url {
                ParsedUrl::parse(base)
                    .ok()
                    .and_then(|b| b.merge(&link.url).ok())
            } else {
                parent_parsed.merge(&link.url).ok()
            };
            match merged {
                Some(u) => u.display(),
                None => return,
            }
        }
        _ => link.url.clone(),
    };

    if queue.is_visited(&absolute_url) {
        return;
    }

    let child_parsed = match ParsedUrl::parse(&absolute_url) {
        Ok(p) => p,
        Err(_) => return,
    };

    // Span hosts check（架构 R4：同串行——仅 scheme 相似时比较 host，
    // wget recur.c:724-732 rule 7）
    if schemes_are_similar(child_parsed.scheme, parent_parsed.scheme)
        && !config.recursive.span_hosts
        && child_parsed.host.to_ascii_lowercase() != parent_parsed.host.to_ascii_lowercase()
    {
        return;
    }

    // Relative only check
    if config.recursive.relative_only
        && link.link_type != LinkType::Relative
        && link.link_type != LinkType::CssImport
    {
        return;
    }

    // No-parent check — with the same guards as the sequential path
    // (enqueue_child, mirroring wget recur.c:663-678): the check only
    // applies when the child is on the same logical site as the start
    // URL (schemes similar, host matches, port matches when schemes are
    // identical), and page requisites (inline resources) are exempt in
    // -p mode. The previous unconditional is_subdir wrongly rejected
    // requisites and cross-host children under -H -np.
    if config.recursive.no_parent {
        let schemes_similar = schemes_are_similar(child_parsed.scheme, start_url.scheme);
        let host_match = child_parsed.host.eq_ignore_ascii_case(&start_url.host);
        // GNU wget skips the port test when the schemes differ (e.g.
        // http vs https), because their default ports legitimately differ.
        let port_ok =
            child_parsed.scheme != start_url.scheme || child_parsed.port == start_url.port;
        let page_reqs_inline = config.page_requisites && link.inline;
        if schemes_similar
            && host_match
            && port_ok
            && !page_reqs_inline
            && !is_subdir(&start_url.dir, &child_parsed.dir, config.ignore_case)
        {
            return;
        }
    }

    // HTTPS-only check
    if config.http.https_only && !child_parsed.scheme.is_secure() {
        return;
    }

    // FTP following check
    // wget rule 1 (recur.c:627-636): FTPS is gated by --follow-ftp
    // exactly like FTP.
    if (child_parsed.scheme == Scheme::Ftp || child_parsed.scheme == Scheme::Ftps)
        && !config.ftp.follow_ftp
    {
        return;
    }

    // 架构 H-tag2：同上——convert_only（form[action]）不入队下载。
    if link.convert_only {
        return;
    }

    queue.push(QueueEntry {
        url: absolute_url,
        referer: Some(parent_url.to_string()),
        depth: parent_depth + 1,
        expect_html: link.expect_html,
        expect_css: link.expect_css,
        redirect_count: 0,
        // Inline requisites may overstep the depth limit by one level
        // when -p is on (GNU wget dash_p_leaf_HTML, recur.c).
        inline_requisite: config.page_requisites && link.inline,
        redirect_follow: false,
    });
}

// ─────────────────────────────────────────────────────────────────
// 审查 §3.2 完全合一：串行与并行共用同一个 worker 循环。
// ─────────────────────────────────────────────────────────────────

/// Worker 循环的全部共享状态（串行内联与并行线程共用同一结构）。
/// Spider 结果回调（审查 §4.6-M14）：Spider::spider() 此前只跑
/// retrieve_tree 后克隆空统计——record_* 全工程无调用点，
/// broken-link 报告名存实亡。现在 worker 循环把 outcome 回报给回调。
pub type SpiderOutcomeCallback = Box<dyn FnMut(&str, &OutcomeSnapshot) + Send + 'static>;

/// 单次检索结果的快照（给 spider 回调，不引入完整类型依赖）。
#[derive(Debug, Clone)]
pub struct OutcomeSnapshot {
    pub url: String,
    pub outcome: OutcomeKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutcomeKind {
    Success,
    NotModified,
    Redirected(String),
    SpiderOnly,
    Error(String),
}

struct WorkerShared {
    /// 共享 URL 队列（blacklist 去重 + 深度限制）。
    queue: Arc<Mutex<UrlQueue>>,
    /// 队列条件变量：push/减员通知，消除忙轮询。
    queue_cv: Arc<Condvar>,
    /// 正在处理 URL 的 worker 数（bug#1 不变量：自增与 pop 同临界区）。
    active_count: Arc<AtomicUsize>,
    /// 任一下载失败 / 超过 --max-redirect / quota 触发 → Error。
    error_flag: Arc<AtomicBool>,
    /// 至少一个 URL 被下载（含 304 命中，§3.2-L27）。
    any_downloaded: Arc<AtomicBool>,
    /// 共享 robots.txt 内容（host:port → 内容/None）。
    robots_store: Arc<Mutex<HashMap<String, Option<String>>>>,
    /// 共享 robots 解析器（装载所有 host 的规则）。
    robots_parser: Arc<Mutex<RobotParser>>,
    /// 克隆到 worker 的配置（串行内联时即主 retriever 的配置）。
    config: Arc<Config>,
    /// --no-parent 参照点（起始 URL）。
    start_url_parsed: Arc<ParsedUrl>,
    /// 递归深度上限（--level）。
    max_depth: Option<u32>,
    /// 重定向链上限（--max-redirect）。
    max_redirect: u32,
    /// 审查 P1-2.2：检索间全局节流器——所有 worker 共享同一实例，
    /// 聚合请求率 = 1/wait（此前 per-worker sleep 是 N/wait）。
    throttle: Arc<crate::throttle::RetrievalThrottle>,
}

/// 单个 worker 的主循环——串行（`num_workers == 1`，主线程内联执行，
/// 保留 CLI 进度显示）与并行（每线程一个 Retriever）唯一实现。
///
/// 调用方须已完成共享装配：`set_shared_registry`（跨 worker 去重）、
/// `set_shared_downloaded`（bug#2 会话配额）；并行 worker 另需
/// `adopt_session_context`（bug#4 会话共享）。
fn run_worker_loop(
    retriever: &mut Retriever,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    shared: &WorkerShared,
    stats_bytes: Arc<AtomicU64>,
    stats_files: Arc<AtomicU64>,
    mut spider_cb: Option<&mut SpiderOutcomeCallback>,
) {
    loop {
        // Pop next URL from shared queue. The
        // active_count increment happens in the SAME
        // critical section as the pop (review bug#1):
        // incrementing later at guard-construction time
        // let another worker observe "queue empty &&
        // active_count == 0" between the two, exit for
        // good, and lose every URL the popped entry was
        // about to push (lost subtrees with -j >= 2).
        // Relaxed ordering suffices: the queue mutex's
        // release/acquire edge orders the increment
        // before any other worker's empty-queue
        // observation.
        // 审查 §3.2：pop 与等待在同一个锁上——队列为空
        // 且仍有活跃 worker 时在 Condvar 上等待 push/
        // 减员通知（250ms 超时兜底），替代旧 10ms 忙
        // 轮询。谓词在锁内复查，保持 bug#1 的不变量。
        let entry = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                match q.pop() {
                    Some(e) => {
                        shared.active_count.fetch_add(1, Ordering::Relaxed);
                        break Some(e);
                    }
                    None => {
                        if shared.active_count.load(Ordering::Relaxed) == 0 {
                            // No workers are processing;
                            // queue is truly done.
                            break None;
                        }
                        let (guard, _) = shared
                            .queue_cv
                            .wait_timeout(q, std::time::Duration::from_millis(250))
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        q = guard;
                    }
                }
            }
        };

        let Some(entry) = entry else {
            break;
        };

        // RAII guard: decrement on EVERY exit path of the
        // loop body (quota break, visited/robots continue,
        // retrieve error, normal completion). The previous
        // manual fetch_sub at the end of the loop was
        // skipped by three early-exit paths, permanently
        // inflating active_count and hanging all workers
        // in the queue-empty wait loop above. The matching
        // increment already happened atomically with the
        // pop; drop notifies waiters.
        let _active = ActiveGuard::adopted(&shared.active_count, Some(&shared.queue_cv));

        let url_str = entry.url.clone();

        // Check quota (session-wide total, review bug#2)
        if let Some(quota) = shared.config.quota {
            if retriever.session_downloaded() >= quota {
                warn!("quota exceeded, stopping");
                // 审查 §3.2-L28：quota 触发置 Error，
                // 与串行路径统一（wget QUOTEXC → exit 1）。
                shared.error_flag.store(true, Ordering::Relaxed);
                break;
            }
        }

        // Check if visited (download registry)
        if retriever.download_registry().is_visited(&url_str) {
            continue;
        }

        // Check robots (shared store + parser across
        // workers; fetch on first encounter per host:port)
        // 审查 §3.2-M6：与串行路径统一——start URL
        //（depth 0）豁免 robots（wget 只在
        // download_child 里查 robots）；重定向 target
        // 豁免重过滤（§3.2-M7）。此前并行路径对种子
        // URL 也查 robots，被禁时整个爬取静默空转。
        if entry.depth > 0
            && !entry.redirect_follow
            && !check_robots_parallel(
                &url_str,
                &shared.config,
                &shared.robots_store,
                &shared.robots_parser,
                retriever,
            )
        {
            debug!("URL not allowed by filter/robots: {}", url_str);
            log_rejected_url_static(&shared.config, &url_str, "not allowed by filter/robots");
            continue;
        }

        // Check accept/reject filters (-A/-R/--accept-regex/
        // --reject-regex/-D/-I/-X). P0 fix: the parallel
        // path previously skipped the CompositeFilter
        // entirely, so workers downloaded URLs the user
        // explicitly excluded. The sequential path applies
        // the same check; both mirror wget's
        // download_child filtering (recur.c:695-720).
        // The start URL (depth 0) and redirect targets
        // (§3.2-M7) are exempt, like wget.
        if entry.depth > 0
            && !entry.redirect_follow
            && !passes_acc_rej_rules(
                retriever.url_filter(),
                &url_str,
                entry.depth,
                &shared.config,
            )
        {
            debug!("URL filtered out: {}", url_str);
            log_rejected_url_static(
                &shared.config,
                &url_str,
                "filtered by accept/reject patterns",
            );
            continue;
        }

        // Download
        // 完全合一：此 match 是串行/并行唯一的 outcome 处理（spider
        // 模式不下钻 = 原串行语义；304 计入 any_downloaded = 两路
        // 统一后的 wget 语义）。
        let report = |cb: &mut Option<&mut SpiderOutcomeCallback>, snap: OutcomeSnapshot| {
            if let Some(cb) = cb.as_deref_mut() {
                cb(&snap.url, &snap);
            }
        };
        // 审查 P1-2.2：检索前等待到下一节拍——所有 worker 共享同一
        // 节流器，聚合请求率 = 1/wait（此前 per-worker sleep 在循环
        // 尾部，N 个 worker 各自独立等待，聚合率 ≈ N/wait）。
        // 被过滤/robots 拒绝的 URL 不检索，不消耗节拍。
        shared.throttle.acquire();
        match retriever.retrieve_new_chain_with_retry(&url_str) {
            Ok(RetrieveOutcome::Success(body_result)) => {
                shared.any_downloaded.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::Success,
                    },
                );
                // 架构 #7：累加下载统计
                stats_bytes.fetch_add(body_result.bytes_read, std::sync::atomic::Ordering::Relaxed);
                stats_files.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // 审查 §4.6-M14 补完：spider 模式与常规模式都下钻——
                // wget --spider 取回文档解析链接、逐个检查子 URL（body
                // 走内存）；此前不下钻使递归 spider 止步于种子 URL。
                if body_result.local_file.is_some() || body_result.body_mem.is_some() {
                    let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    descend_and_enqueue_into(
                        body_result.local_file.as_deref(),
                        body_result.body_mem.as_deref(),
                        &url_str,
                        &entry,
                        &mut q,
                        shared.max_depth,
                        &shared.config,
                        &shared.start_url_parsed,
                        html_extractor,
                        css_extractor,
                    );
                    // 唤醒等队列的 worker。
                    shared.queue_cv.notify_all();
                }
            }
            Ok(RetrieveOutcome::NotModified) => {
                // §3.2-L27/R5：304 计入 any_downloaded（wget
                // `-N --mirror` 全 304 → exit 0），并从本地副本下钻。
                shared.any_downloaded.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::NotModified,
                    },
                );
                let local = retriever.download_registry().get_local(&url_str).cloned();
                if let Some(lpath) = local {
                    let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    descend_and_enqueue_into(
                        Some(&lpath),
                        None,
                        &url_str,
                        &entry,
                        &mut q,
                        shared.max_depth,
                        &shared.config,
                        &shared.start_url_parsed,
                        html_extractor,
                        css_extractor,
                    );
                    shared.queue_cv.notify_all();
                }
            }
            Ok(RetrieveOutcome::Redirected(target)) => {
                let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                // Arch 6.3-4: count redirect hops and enforce
                // --max-redirect (a server returning an unbounded chain
                // of distinct redirect URLs would never terminate).
                let next_hops = entry.redirect_count + 1;
                if next_hops <= shared.max_redirect {
                    if !q.is_visited(&target) {
                        q.push(QueueEntry {
                            url: target,
                            referer: Some(url_str.clone()),
                            depth: entry.depth,
                            expect_html: entry.expect_html,
                            expect_css: entry.expect_css,
                            redirect_count: next_hops,
                            inline_requisite: false,
                            redirect_follow: true,
                        });
                        // 唤醒等队列的 worker。
                        shared.queue_cv.notify_all();
                    }
                } else {
                    warn!(
                        "max redirects ({}) exceeded following {} -- not re-queuing {}",
                        shared.max_redirect, url_str, target
                    );
                    shared.error_flag.store(true, Ordering::Relaxed);
                }
            }
            Ok(RetrieveOutcome::SpiderOnly) => {
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::SpiderOnly,
                    },
                );
                // 审查 §4.3-M6：-nc 命中已存在文件后仍下钻——GNU
                // recur.c 对 noclobber 命中的本地文件照常解析入队。
                // 此前 SpiderOnly 不提取链接，镜像/补抓场景被跳过页面
                // 的子链接不跟进；304 路径反而正确下钻，行为不对称。
                if let Some(local) = retriever.chain_output_path() {
                    if local.exists() {
                        let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                        descend_and_enqueue_into(
                            Some(&local),
                            None,
                            &url_str,
                            &entry,
                            &mut q,
                            shared.max_depth,
                            &shared.config,
                            &shared.start_url_parsed,
                            html_extractor,
                            css_extractor,
                        );
                        shared.queue_cv.notify_all();
                    }
                }
            }
            Err(e) => {
                warn!("error retrieving {}: {}", url_str, e);
                shared.error_flag.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::Error(e.to_string()),
                    },
                );
            }
        }

        // _active guard drops here: active_count is
        // decremented AFTER all queue pushes so other
        // workers don't exit early.
    }
}

#[cfg(test)]
mod no_parent_tests {
    use super::is_subdir;

    #[test]
    fn same_directory_is_allowed() {
        assert!(is_subdir("/a/b/", "/a/b/", false));
        assert!(is_subdir("/a/b", "/a/b", false));
    }

    #[test]
    fn child_subdirectory_is_allowed() {
        assert!(is_subdir("/a/b/", "/a/b/c/", false));
        assert!(is_subdir("/a/b/", "/a/b/c/d/", false));
    }

    #[test]
    fn parent_directory_is_rejected() {
        assert!(!is_subdir("/a/b/", "/a/", false));
        assert!(!is_subdir("/a/b/", "/", false));
    }

    #[test]
    fn sibling_directory_is_rejected() {
        assert!(!is_subdir("/a/b/", "/a/c/", false));
        assert!(!is_subdir("/a/b/", "/a/bc/", false));
    }

    #[test]
    fn root_start_matches_everything() {
        assert!(is_subdir("", "/anything/here/", false));
        assert!(is_subdir("/", "/a/b/c/", false));
    }

    #[test]
    fn ignore_case_comparison() {
        assert!(is_subdir("/A/B/", "/a/b/c/", true));
        assert!(!is_subdir("/A/B/", "/a/c/", true));
    }
}
