//! Recursive download implementation.
//!
//! This module provides the `RecursiveRetriever` struct for downloading entire
//! website trees by following links in HTML and CSS files. It handles:
//! - Depth-limited recursion
//! - Host spanning control
//! - robots.txt compliance
//! - URL filtering (accept/reject patterns)
//! - Page requisites (images, stylesheets, etc.)
//!
//! 审查 4.2a：调度（ActiveGuard/WorkerShared/run_worker_loop）、
//! robots 检查、过滤器应用与链接提取拆分至子模块——本文件保留
//! 编排（RecursiveRetriever/树遍历/入队）。

mod extract;
mod filters;
mod robots;
mod scheduler;

use extract::{effective_base_url, extract_links_from_bytes, extract_links_from_file};
use filters::is_subdir;
pub use scheduler::test_guard;
use scheduler::{run_worker_loop, WorkerShared};

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::ProgressDisplay;
use log::warn;
use ut_core::url::ParsedUrl;
use ut_core::{Config, RobotParser, Scheme};
use ut_html::css_extractor::CssExtractor;
use ut_html::html_extractor::HtmlExtractor;
use ut_html::url_position::{LinkType, UrlPosition};

use crate::download_registry::DownloadRegistry;
use crate::retriever::Retriever;
use crate::types::RetrieveError;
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

/// Whether a filename has an HTML suffix (GNU wget utils.c has_html_suffix_p):
/// ".html", ".htm" (case-insensitive).
fn has_html_suffix_p(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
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

/// Append a rejected URL to `--reject-log` (parallel worker version of
/// `log_rejected_url`).
///
/// Workers cannot reach the `RecursiveRetriever` method, so the log write is
/// duplicated here. Line-sized O_APPEND writes are atomic on POSIX, so
/// concurrent workers cannot interleave mid-line.
pub(super) fn log_rejected_url_static(config: &Config, url: &str, reason: &str) {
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
