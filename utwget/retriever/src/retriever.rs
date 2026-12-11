//! File retriever implementation.
//!
//! This module provides the main `Retriever` struct for downloading files
//! from HTTP, HTTPS, FTP, and FTPS URLs.

use crate::ProgressDisplay;
use log::{debug, info, warn};
use std::fs::{self, File};
#[cfg(feature = "warc")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use ut_core::url::ParsedUrl;
#[cfg(feature = "hsts")]
use ut_core::HstsStore;
use ut_core::{CompositeFilter, Config, CookieJar, NetrcDb, Scheme, WgetError};
use ut_http::auth::AuthDispatcher;

use crate::download_registry::DownloadRegistry;
use crate::tls_pool::TlsConnectionPool;
use crate::types::{ProtocolState, RetrieveError, RetrieveOutcome};
use crate::utils::{is_url_proxied, rotate_backups};

#[cfg(feature = "warc")]
use ut_warc::WarcWriterImpl;

/// 审查 P0-1：进程级 WARC writer 注册表——键为 base 路径（规范化父
/// 目录加文件名），值为 `Weak<Mutex<WarcWriterImpl>>`。并行 worker
/// 构造 Retriever 时复用既有 writer（否则各自 `File::create` 同一
/// 路径互相截断）；持 `Weak` 而非 `Arc`，最后一个强引用释放时
/// writer 的 `Drop → close()`（元数据/CDX 记录）仍会执行。
#[cfg(feature = "warc")]
static WARC_WRITERS: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<PathBuf, std::sync::Weak<std::sync::Mutex<WarcWriterImpl>>>,
    >,
> = std::sync::OnceLock::new();

/// 取得（或首次创建）与 `base_path` 绑定的进程级共享 WARC writer。
///
/// 返回 `(writer, created)`：`created == true` 表示本调用首次创建了
/// writer，调用方应执行一次性配置（--warc-keep-log / CDX 去重表装载）；
/// 复用方跳过这些配置（此前已由创建方完成）。
///
/// # Errors
///
/// 首次创建失败（目录不可写等）时返回 `WarcError`。
#[cfg(feature = "warc")]
#[allow(clippy::too_many_arguments)]
fn shared_warc_writer(
    base_path: &Path,
    gzip_enabled: bool,
    digest_enabled: bool,
    max_size: Option<u64>,
    cdx_enabled: bool,
    tempdir: Option<PathBuf>,
    user_headers: Vec<String>,
    use_robots: bool,
) -> Result<(Arc<std::sync::Mutex<WarcWriterImpl>>, bool), ut_warc::WarcError> {
    let registry =
        WARC_WRITERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut registry = registry.lock().unwrap_or_else(|e| e.into_inner());

    // 键规范化：文件尚不存在时 canonicalize 会失败——改为规范化父目录
    // 后拼接文件名（`./x` 与 `x`、绝对/相对拼写归一）；父目录也不存在
    // 时（首次 `File::create` 同样会失败）退回原始路径。
    let key = match base_path.parent() {
        Some(parent) => parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf())
            .join(base_path.file_name().unwrap_or_default()),
        None => base_path.to_path_buf(),
    };

    if let Some(existing) = registry.get(&key) {
        if let Some(writer) = existing.upgrade() {
            return Ok((writer, false));
        }
        // 最后一个引用已释放（close 已跑过）——移除死条目，重建。
        registry.remove(&key);
    }

    let writer = Arc::new(std::sync::Mutex::new(WarcWriterImpl::with_options(
        base_path.to_path_buf(),
        gzip_enabled,
        digest_enabled,
        max_size,
        cdx_enabled,
        tempdir,
        user_headers,
        use_robots,
    )?));
    registry.insert(key, Arc::downgrade(&writer));
    Ok((writer, true))
}

/// Process-wide DNS cache, keyed by hostname.
///
// 2026-09-09: DNS cache + is_private_ip 已抽取到 dns.rs 模块。
// 原进程级 DNS_CACHE / DNS_CACHE_TTL / dns_cache() / is_private_ip() 已迁移。

/// Main file retriever for downloading URLs.
///
/// The `Retriever` handles all aspects of downloading files including:
/// - HTTP/HTTPS/FTP/FTPS protocol support
/// - Cookie management
/// - Authentication (Basic, Digest, NTLM)
/// - Proxy support
/// - Rate limiting
/// - Resume support
/// - WARC archiving
///
/// # Example
///
/// ```
/// use std::sync::Arc;
/// use ut_retriever::Retriever;
/// use ut_core::Config;
///
/// let config = Arc::new(Config::default());
/// let progress = Box::new(ut_retriever::progress_port::NoopProgress);
/// let mut retriever = Retriever::new(config, progress);
/// let result = retriever.retrieve("https://example.com/file.txt");
/// ```
pub struct Retriever {
    /// Shared application configuration, containing all options.
    pub(crate) config: Arc<Config>,
    /// Progress display for reporting download progress to the user.
    pub(crate) progress: Box<dyn ProgressDisplay>,
    /// Shared session state (cookie jar / .netrc / HSTS). Behind
    /// `Arc<Mutex<>>` so multiple Retrievers can adopt the SAME session
    /// state (review bug#4): previously every parallel/batch worker loaded
    /// its own jar, cookies received by one worker were invisible to the
    /// others, and worker cookies were never persisted.
    /// See `retriever/session.rs::SessionContext` (arch review §3.1).
    session: SessionContext,
    /// Composite filter for URL inclusion/exclusion rules.
    url_filter: CompositeFilter,
    /// Registry tracking downloaded files and URL redirections.
    ///
    /// Shared behind `Arc<Mutex<>>` so parallel recursive workers
    /// (`Retriever::with_connection_pool` + `set_shared_registry`) can
    /// dedupe URLs across workers. Access through `registry()` which
    /// transparently handles the shared/inlined distinction.
    download_registry: std::sync::Arc<std::sync::Mutex<DownloadRegistry>>,
    /// Dispatcher for handling HTTP authentication challenges (Basic, Digest, NTLM).
    auth_dispatcher: AuthDispatcher,
    /// Total bytes downloaded across all requests in this session.
    pub(crate) total_downloaded: u64,
    /// Optional cross-worker bytes counter (review bug#2): parallel
    /// recursive workers share one `Arc<AtomicU64>` so quota enforcement
    /// sees the SESSION total instead of each worker's private count
    /// (previously N workers could collectively download N×--quota).
    /// Local `total_downloaded` still tracks per-retriever bytes for
    /// reporting; `session_downloaded()` is the quota-facing total.
    shared_downloaded: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// Optional WARC writer for archiving downloaded content.
    ///
    /// 审查 P0-1：并行 worker（递归并行 / `-j` 并发）各自以同一 config
    /// 构造 Retriever，若每个实例独占 writer，会对同一路径各自
    /// `File::create`（截断语义）——记录互相覆盖/交错，产物损坏。
    /// 因此 writer 放入进程级共享注册表（`shared_warc_writer`），同一
    /// base 路径全进程仅一个实例，`Arc<Mutex<>>` 跨 worker 共享、
    /// 序列化写入；注册表持 `Weak` 以保留 `Drop → close()` 的
    /// close-once 语义（元数据/CDX 记录仍只在最后一个引用释放时写）。
    #[cfg(feature = "warc")]
    warc: Option<Arc<std::sync::Mutex<WarcWriterImpl>>>,
    /// 审查 §4.7-M2：最近一次 WARC Request 记录的 UUID——response
    /// 记录写 WARC-Concurrent-To 关联请求/响应对。
    #[cfg(feature = "warc")]
    last_request_id: Option<String>,
    /// Connection pool for reusing TCP and TLS connections.
    connection_pool: TlsConnectionPool,
    /// 审查 §3.1：响应头已读、正文未消费的 wire 状态（leftover+body
    /// 源、连接归还信息、keep-alive、请求方法）。send 侧整体构造、消费
    /// 侧整体 take()——替代此前 4 个独立 pending_* 字段的隐式状态通道
    /// （early-return 漏消费会让上一次响应的 leftover 污染下一次请求）。
    /// 见 `retriever/body.rs::InFlightResponse`。
    inflight: Option<InFlightResponse>,
    /// 架构 #12：当前传输的续传起点，finish 时并入 bar 计数。生命周期
    /// 与单次传输绑定（传输开始时设置、finalize 时取走），不属于
    /// InFlightResponse 的 wire 状态。
    transfer_resume_for_bar: Option<u64>,
    /// 审查 §4.3-M1：重试续传——无 -c 时重试从上次收到的字节继续
    /// （GNU http.c:4395-4408 "continue where the previous try left
    /// off"）。数据流式落盘，文件大小即已接收字节；gzip 解压路径的
    /// 落盘字节是解压后尺寸、Range 语义不适用（该场景维持从头重下）。
    retry_resume_from: Option<u64>,
    /// 最近一次传输是否经 gzip 解压（retry_resume_from 的门控）。
    transfer_was_decompressed: bool,
    /// IP of the server the most recent connection reached (for
    /// WARC-IP-Address, report 8.1-2). Captured in create_tcp_stream
    /// (&self method → Cell).
    last_server_ip: std::cell::Cell<Option<String>>,
    /// Recursion guard for FTP directory downloads: retrieve_ftp descends
    /// into subdirectories through nested retrieve calls, and without a cap
    /// a pathological server (deep tree) could overflow the stack. The
    /// registry's visited-check breaks *cycles*; this caps absolute depth.
    pub(crate) ftp_dir_depth: std::cell::Cell<u32>,
    /// 审查 P2-3.5：FTP 控制连接会话缓存（GNU ccon 复用语义）——
    /// 递归 FTP 每条目不再新建控制连接。取走/存回由 ftp.rs 的
    /// `take_ftp_session`/`store_ftp_session` 管理。
    pub(crate) ftp_session: Option<crate::ftp::FtpSession>,
    /// Redirect hops followed within the CURRENT redirect chain (session
    /// state). Arch 6.6-8: the `state.redirect_count` check in
    /// retrieve_inner never fired because every hop created a fresh
    /// ProtocolState; the session-level counter makes the
    /// --max-redirect guard real at the retriever layer too (the CLI layer
    /// counts separately and remains authoritative for exit codes).
    chain_redirect_count: u32,
    /// 架构 #3（功能实测）：重定向链首个 URL 派生的输出路径——
    /// 后续跳沿用，保证最终文件名与原版 wget 一致。
    chain_output_path: Option<std::path::PathBuf>,
    /// Hosts (host:port) that completed a successful Basic 401 exchange.
    /// Later requests to these hosts send Basic credentials preemptively,
    /// mirroring wget's basic_authed_hosts (http.c:421-460, 2500).
    basic_authed_hosts: std::collections::HashSet<String>,
    /// URLs that were redirected from a POST/非GET request with 301/302/303,
    /// and therefore must be fetched with GET (and without body), per RFC 9110.
    redirect_get_method_urls: std::collections::HashSet<String>,
    /// Session-level "method suspended" flag for the current redirect chain
    /// (GNU wget retr.c:838-858 SUSPEND_METHOD clears opt.method/body for
    /// the whole chain). Unlike the URL-keyed set above, this survives an
    /// HSTS http→https rewrite between hops: the set is keyed by the
    /// redirect target string recorded BEFORE the rewrite, while
    /// build_request_options checks the effective (post-rewrite) URL —
    /// a mismatch re-attached the POST body and replayed it (P1-13).
    /// Cleared at every chain start and by `clear_redirect_state`.
    redirect_method_suspended: bool,
}

impl Retriever {
    /// Create a new Retriever with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Shared configuration reference.
    /// * `progress` - Progress display for showing download progress.
    ///
    /// # Returns
    ///
    /// A new `Retriever` instance.
    pub fn new(config: Arc<Config>, progress: Box<dyn ProgressDisplay>) -> Self {
        Self::with_connection_pool(config, progress, TlsConnectionPool::new(5))
    }

    /// Create a Retriever that shares a TLS connection pool with other Retriever
    /// instances.
    ///
    /// 用于 `-j N` 并发场景：多个 `spawn_blocking` 任务 clone 同一个
    /// `TlsConnectionPool`，传入此构造器后所有 Retriever 共享同一池，从而
    /// 真正复用 keep-alive 连接。`TlsConnectionPool` 内部用 `Arc<Mutex<>>`
    /// 实现 Clone，clone 仅增加引用计数。
    /// Load cookies from `--load-cookies` file (if configured).
    ///
    /// 架构 SS-9：与 HSTS 加载端同型的同 fd 权限检查——world-writable
    /// 的 cookie 文件可被本机任意用户注入/替换会话 cookie（保存端
    /// 此前已有 0600 at-open-time，读端一直无校验）。检查到危险权限
    /// 时拒绝加载并告警（非致命：仅丢失会话 cookie，不中断下载）。
    fn load_cookie_jar(config: &Config) -> CookieJar {
        let mut jar = CookieJar::new();
        if let Some(ref cookie_file) = config.cookie.input_file {
            if cookie_file.exists() {
                match File::open(cookie_file) {
                    Ok(file) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = file.metadata().map(|m| m.permissions().mode()).unwrap_or(0);
                            if mode & 0o002 != 0 {
                                warn!(
                                    "cookie file {} is world-writable; refusing to load (security)",
                                    cookie_file.display()
                                );
                                eprintln!(
                                    "utwget: WARNING: cookie file {} is world-writable; refusing to load (security)",
                                    cookie_file.display()
                                );
                                return jar;
                            }
                        }
                        if let Err(e) = jar.load_from_reader(file) {
                            warn!("failed to load cookies: {}", e);
                        }
                    }
                    Err(e) => warn!(
                        "failed to open cookie file {}: {}",
                        cookie_file.display(),
                        e
                    ),
                }
            }
        }
        jar
    }

    pub fn with_connection_pool(
        config: Arc<Config>,
        progress: Box<dyn ProgressDisplay>,
        pool: TlsConnectionPool,
    ) -> Self {
        let cookie_jar = Self::load_cookie_jar(&config);

        // Load .netrc if enabled (default: enabled, --no-netrc disables)
        let mut netrc = NetrcDb::new();
        if config.use_netrc {
            if let Some(home) = std::env::var_os("HOME") {
                let netrc_path = PathBuf::from(home).join(".netrc");
                if netrc_path.exists() {
                    // 审查 §4.6-L19：凭据源失效时静默吞错——401 无从
                    // 排查。load_from_file 内部仅 debug 级；此处 warn。
                    if let Err(e) = netrc.load_from_file(&netrc_path) {
                        log::warn!("failed to load {}: {}", netrc_path.display(), e);
                    }
                }
            }
        }

        // Load HSTS store from the configured file, or ~/.wget-hsts by default.
        #[cfg(feature = "hsts")]
        let hsts_store = {
            let mut store = HstsStore::new();
            if config.hsts.enabled {
                let hsts_path = config.hsts.file.clone().or_else(|| {
                    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wget-hsts"))
                });
                if let Some(ref path) = hsts_path {
                    if let Err(e) = store.load_from_file(path) {
                        warn!("failed to load HSTS from {}: {}", path.display(), e);
                    }
                }
            }
            store
        };

        let mut url_filter = CompositeFilter::new();
        if !config.recursive.domains.is_empty() || !config.recursive.exclude_domains.is_empty() {
            url_filter.add(ut_core::regex_filter::DomainFilter::new(
                config.recursive.domains.clone(),
                config.recursive.exclude_domains.clone(),
            ));
        }
        // Accept/reject pattern filters (-A / -R / --accept-regex / --reject-regex)
        if !config.recursive.accept_patterns.is_empty() {
            url_filter.add_leaf_rule(ut_core::regex_filter::PatternAcceptFilter::new(
                config.recursive.accept_patterns.clone(),
                config.ignore_case,
            ));
        }
        if !config.recursive.reject_patterns.is_empty() {
            url_filter.add_leaf_rule(ut_core::regex_filter::PatternRejectFilter::new(
                config.recursive.reject_patterns.clone(),
                config.ignore_case,
            ));
        }
        if let Some(ref re) = config.recursive.accept_regex {
            if let Ok(filter) = ut_core::regex_filter::RegexAcceptFilter::new(re) {
                url_filter.add(filter);
            }
        }
        if let Some(ref re) = config.recursive.reject_regex {
            if let Ok(filter) = ut_core::regex_filter::RegexRejectFilter::new(re) {
                url_filter.add(filter);
            }
        }
        // Include/exclude directory filters (-I / -X)
        if !config.recursive.include_directories.is_empty() {
            url_filter.add(ut_core::regex_filter::IncludeDirectoryFilter::new(
                config.recursive.include_directories.clone(),
            ));
        }
        if !config.recursive.exclude_directories.is_empty() {
            url_filter.add(ut_core::regex_filter::ExcludeDirectoryFilter::new(
                config.recursive.exclude_directories.clone(),
            ));
        }

        let session = SessionContext {
            cookie_jar: std::sync::Arc::new(std::sync::Mutex::new(cookie_jar)),
            netrc: std::sync::Arc::new(std::sync::Mutex::new(netrc)),
            #[cfg(feature = "hsts")]
            hsts: std::sync::Arc::new(std::sync::Mutex::new(hsts_store)),
        };

        let mut retriever = Retriever {
            config,
            progress,
            session,
            url_filter,
            download_registry: std::sync::Arc::new(std::sync::Mutex::new(DownloadRegistry::new())),
            auth_dispatcher: AuthDispatcher::new(),
            total_downloaded: 0,
            shared_downloaded: None,
            #[cfg(feature = "warc")]
            warc: None,
            #[cfg(feature = "warc")]
            last_request_id: None,
            connection_pool: pool,
            inflight: None,
            transfer_resume_for_bar: None,
            retry_resume_from: None,
            transfer_was_decompressed: false,
            basic_authed_hosts: std::collections::HashSet::new(),
            redirect_get_method_urls: std::collections::HashSet::new(),
            redirect_method_suspended: false,
            chain_redirect_count: 0,
            // 架构 #3（功能实测）：重定向链首个 URL 派生的输出路径——
            // 后续跳沿用，保证最终文件名与原版 wget 一致。
            chain_output_path: None,
            last_server_ip: std::cell::Cell::new(None),
            ftp_dir_depth: std::cell::Cell::new(0),
            ftp_session: None,
        };

        #[cfg(feature = "warc")]
        {
            if retriever.config.warc.enabled {
                let warc_path = retriever
                    .config
                    .warc
                    .filename
                    .clone()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("wget-warc"));
                // 审查 P0-1：writer 走进程级注册表——并行 worker 复用同一
                // writer 而非各自 `File::create` 同一路径（互相截断）。
                match shared_warc_writer(
                    &warc_path,
                    retriever.config.warc.compression,
                    retriever.config.warc.digests,
                    retriever.config.warc.max_size,
                    retriever.config.warc.cdx,
                    retriever.config.warc.tempdir.clone(),
                    retriever.config.warc.user_headers.clone(),
                    retriever.config.recursive.use_robots,
                ) {
                    Ok((shared, created)) => {
                        if created {
                            // 一次性配置仅在首次创建时执行；复用方（并行
                            // worker）跳过——此前已由创建方设置。
                            let mut w = shared.lock().unwrap_or_else(|e| e.into_inner());
                            // --warc-keep-log: write MANIFEST/arguments metadata
                            // records on close (report 9.1-5; wget warc_write_metadata).
                            if retriever.config.warc.keep_log {
                                w.set_keep_log(true);
                            }
                            // --warc-dedup=FILE: load the CDX dedup table
                            // (GNU wget warc_load_cdx_dedup_file).
                            if let Some(ref dedup_file) = retriever.config.warc.cdx_dedup_filename {
                                match w.load_cdx_dedup_file(Path::new(dedup_file)) {
                                    Ok(n) => debug!("WARC dedup: {} CDX entries loaded", n),
                                    Err(e) => {
                                        warn!(
                                            "failed to load WARC dedup file {}: {}",
                                            dedup_file, e
                                        )
                                    }
                                }
                            }
                        }
                        retriever.warc = Some(shared);
                    }
                    Err(e) => warn!("failed to initialize WARC writer: {}", e),
                }
            }
        }

        retriever
    }

    /// Download a file from the given URL.
    ///
    /// This is the main entry point for single-URL downloads. It parses the URL
    /// and delegates to the internal retrieval logic.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to download.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` indicating success, redirection, or other result.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the URL cannot be parsed or the download fails.
    pub fn retrieve(&mut self, url: &str) -> Result<RetrieveOutcome, RetrieveError> {
        // New independent download → redirect chain starts fresh.
        self.chain_redirect_count = 0;
        self.chain_output_path = None;
        // Do NOT clear redirect_get_method_urls here — it must persist
        // across the redirect chain (retrieve → RetrieveOutcome::Redirected
        // → retrieve again) so that build_request_options sees the URL
        // marked for GET method downgrade. The set is cleared in the
        // public entry points (run/run_all) before a new independent
        // download starts.
        let parsed = ParsedUrl::parse(url).map_err(RetrieveError::Protocol)?;
        self.retrieve_parsed(&parsed, None)
    }

    /// Download a file from the given URL with automatic retry on failure.
    ///
    /// Retries the download up to `config.tries` times, with exponential backoff
    /// between attempts. Only retryable errors (timeouts, connection refused, etc.)
    /// trigger a retry.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to download.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` on success.
    ///
    /// # Errors
    ///
    /// Returns the last `RetrieveError` encountered after all retries are exhausted.
    pub fn retrieve_with_retry(&mut self, url: &str) -> Result<RetrieveOutcome, RetrieveError> {
        // New independent download → redirect chain starts fresh. Redirect
        // FOLLOW-UPS arrive through this same entry point (the CLI calls it
        // again with the Location URL), so the chain counter is incremented
        // in retrieve_inner on each Redirected outcome and must NOT be
        // reset here — only `retrieve()` (chain start) resets it.
        self.retry_loop(url, false)
    }

    /// Like [`Retriever::retrieve_with_retry`], but treats the URL as a
    /// brand-new top-level download: the redirect chain counter is reset
    /// before the first attempt.
    ///
    /// This is the entry point for recursive downloads: each queued URL is
    /// an independent chain, and without the reset the counter would
    /// accumulate across the whole crawl until `--max-redirect` is
    /// spuriously exceeded. The CLI keeps using
    /// `retrieve_with_retry` for redirect follow-ups, where persistence is
    /// required.
    pub fn retrieve_new_chain_with_retry(
        &mut self,
        url: &str,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        self.retry_loop(url, true)
    }

    /// Core retrieval logic shared by all download entry points.
    ///
    /// Checks quota and wait settings, resolves the effective URL, determines
    /// the output path, checks for existing files, computes resume position,
    /// and dispatches to the appropriate protocol handler (HTTP or FTP).
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL to download.
    /// * `state` - Mutable protocol state tracking retries, redirects, and resume position.
    /// * `referer` - Optional referer URL string.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` on success.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if any step of the download fails.
    pub(crate) fn retrieve_inner(
        &mut self,
        url: &ParsedUrl,
        state: &mut ProtocolState,
        referer: Option<&str>,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        self.check_quota()?;

        // 审查 §4.6-M5：--wait 是「检索之间」的等待（retr.c
        // sleep_between_retrievals），首次检索不 sleep。此前这里在每次
        // retrieve_inner 首试前 sleep + 递归循环每条目后再 sleep = 双倍
        // wait。递归循环侧的等待（run_worker_loop）已按 wget 语义实现
        // （--random-wait 抖动 URL 之间、重试退避走 calculate_backoff），
        // 此处的 per-URL 前置 sleep 删除。

        info!("--{}", url.display_safe());

        let mut effective_url = match self.resolve_effective_url(url) {
            Some(u) => u,
            None => url.clone(),
        };

        // Apply HSTS policy: upgrade HTTP to HTTPS when the host has an
        // active HSTS entry (RFC 6797). This happens before any request is
        // sent, so the upgrade is transparent to the rest of the pipeline.
        #[cfg(feature = "hsts")]
        {
            if self.config.hsts.enabled {
                let upgraded = self
                    .session
                    .hsts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .should_upgrade(
                        &effective_url.host,
                        effective_url.port,
                        effective_url.scheme,
                    );
                if upgraded != effective_url.scheme {
                    debug!("HSTS: upgrading {} to HTTPS", effective_url.display());
                    effective_url.scheme = upgraded;
                    if effective_url.port == Scheme::Http.default_port() {
                        effective_url.port = Scheme::Https.default_port();
                    }
                }
            }
        }

        // Choose the URL used to derive the local file path.
        //
        // GNU wget 默认 (--trust-server-names 关闭) 用**原始** URL 路径作为
        // 本地文件名基础；重定向后的 host/path 不影响本地文件名。仅当
        // 用户显式传 `--trust-server-names` 时才使用 effective_url（重定向
        // 最终 URL）。Content-Disposition 头的文件名提取由 --content-disposition
        // 单独控制，与 trust_server_names 正交。
        //
        // 参考: GNU wget src/http.c: establish_location() 与
        // src/retr.c: retrieve_url() 中对 opt.trust_server_names 的判断。
        let path_source_url: &ParsedUrl = if self.config.trust_server_names {
            &effective_url
        } else {
            url
        };

        // 架构 #3（功能实测）：GNU wget 对重定向链沿用**原始 URL** 的
        // 输出文件名——此前每次跳转都按重定向目标重命名。链首记录
        // 一次路径，后续所有跳转/重试沿用。
        let output_path = match self.chain_output_path.clone() {
            Some(p) => p,
            None => {
                let p = self.determine_output_path(path_source_url)?;
                self.chain_output_path = Some(p.clone());
                p
            }
        };

        // Debug: log output_path
        debug!("determine_output_path returned: {:?}", output_path);
        debug!("config.output_document: {:?}", self.config.output_document);

        if self.check_existing(&output_path, path_source_url)? {
            return Ok(RetrieveOutcome::SpiderOnly);
        }

        // 审查 §4.6-M12：resume 计算必须先于 --backups rotate——rotate
        // 把 file 移到 file.1 后 compute_resume_position 发现文件不存在
        // → resume=0 → -c 全量重下。wget 的 restval 在 rotate/open 之前
        // 确定（http.c:2541-2556）。rotate 仅在无续传时执行。
        // 审查 §4.3-M1：重试续传优先（重试循环按上次已接收字节设置），
        // 无覆盖时按 -c 的常规计算。
        let resume_pos = match self.retry_resume_from.take() {
            Some(pos) => pos,
            None => self.compute_resume_position(&output_path)?,
        };
        state.resume_position = resume_pos;

        if output_path.exists() {
            let n_backups = self.config.backups.unwrap_or(0);
            if n_backups > 0 && resume_pos == 0 {
                debug!("file exists, rotating backups for: {:?}", output_path);
                rotate_backups(&output_path, n_backups);
            } else if n_backups > 0 {
                debug!("resuming from {} — skipping backup rotation", resume_pos);
            }
        }

        // 审查 P0-5：--post-file/--body-file 读取失败 fatal（GNU
        // http.c:1999-2008 FILEBADFILE）——不再静默降级为空 body。
        let mut opts = self.build_request_options(&effective_url, referer, Some(resume_pos))?;

        match effective_url.scheme {
            Scheme::Http | Scheme::Https => {
                self.retrieve_http(&effective_url, &mut opts, state, &output_path)
            }
            Scheme::Ftp | Scheme::Ftps => {
                // FTP through an HTTP proxy (GNU wget ftp_retr_http_loop,
                // ftp.c): the proxy receives `GET ftp://[user[:pass]@]host/
                // port/path` and performs the FTP transfer itself. Only
                // plain FTP is proxied — FTPS cannot be tunneled through an
                // HTTP proxy (wget has no support either), so it goes direct.
                if effective_url.scheme == Scheme::Ftp
                    && self.config.proxy.use_proxy
                    && is_url_proxied(&effective_url, &self.config)
                {
                    return self.retrieve_ftp_via_http_proxy(&effective_url, &output_path);
                }
                // FTP glob expansion: when globbing is enabled and the URL's
                // filename contains wildcard characters, list the directory and
                // download each matching file individually.
                if self.config.ftp.glob && ftp_url_has_glob(&effective_url) {
                    self.retrieve_ftp_glob(&effective_url, referer)
                } else {
                    self.retrieve_ftp(&effective_url, &mut opts, state, &output_path)
                }
            }
        }
    }
}
// 2026-09-09: HTTP 响应解析函数（stream_response_body / read_response_head 等）
// 已抽取到 response.rs 模块。
use body::InFlightResponse;

mod body;
mod connect;
mod fs_sink;
mod http_flow;
mod retry;
mod session;
mod ui;
mod warc_sink;
mod wire;

use self::session::SessionContext;

/// Whether a URL's file part contains glob metacharacters
/// (`*`, `?`, `[`), indicating FTP glob expansion is needed.
pub(crate) fn ftp_url_has_glob(url: &ParsedUrl) -> bool {
    url.file.contains('*') || url.file.contains('?') || url.file.contains('[')
}

/// Filter a list of directory entries against a glob pattern, honoring
/// `--ignore-case`. `.`/`..` are always dropped. Sorted by name for
/// deterministic download order.
pub(crate) fn filter_glob_entries(
    entries: &[ut_ftp::FtpEntry],
    pattern: &str,
    ignore_case: bool,
) -> Vec<ut_ftp::FtpEntry> {
    let mut matched: Vec<ut_ftp::FtpEntry> = entries
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .filter(|e| {
            if ignore_case {
                ut_core::regex_filter::glob_match(
                    &e.name.to_ascii_lowercase(),
                    &pattern.to_ascii_lowercase(),
                )
            } else {
                ut_core::regex_filter::glob_match(&e.name, pattern)
            }
        })
        .cloned()
        .collect();
    matched.sort_by(|a, b| a.name.cmp(&b.name));
    matched
}

// 2026-09-09: is_private_ip() 已迁移到 dns.rs 模块。

// 2026-09-09: BodyReadResult / stream_response_body / read_until_eof /
// read_response_head / try_parse_from_buf / read_one_response_head 已迁移到
// response.rs 模块。

impl Retriever {
    /// Returns a clone of the shared registry `Arc`.
    ///
    /// Used by parallel recursive workers to install the same registry into
    /// every worker via [`Self::set_shared_registry`].
    pub fn registry_arc_clone(&self) -> std::sync::Arc<std::sync::Mutex<DownloadRegistry>> {
        self.download_registry.clone()
    }

    /// Replace this Retriever's registry with the given shared one.
    ///
    /// After this call, `is_visited` / `register_download` on `self` are
    /// visible to every other Retriever sharing the same Arc (and vice
    /// versa) — the cross-worker dedupe for parallel recursion (H-6).
    pub fn set_shared_registry(
        &mut self,
        registry: std::sync::Arc<std::sync::Mutex<DownloadRegistry>>,
    ) {
        self.download_registry = registry;
    }

    /// Take a snapshot clone of the download registry (for conversion).
    pub fn snapshot_registry(&self) -> DownloadRegistry {
        self.registry().clone()
    }

    /// Get the total number of bytes downloaded so far (this retriever only).
    pub fn total_downloaded(&self) -> u64 {
        self.total_downloaded
    }

    /// Share a bytes counter across workers (parallel recursion): after this
    /// call every `add_downloaded` also accumulates into `counter`, and all
    /// quota checks (`session_downloaded`, `check_quota`) account for the
    /// session-wide total (review bug#2). Bytes downloaded before the sharing
    /// was set up are carried into the counter so the session total stays
    /// monotonic. Local `total_downloaded` still tracks per-retriever bytes
    /// for reporting only.
    pub fn set_shared_downloaded(&mut self, counter: std::sync::Arc<std::sync::atomic::AtomicU64>) {
        // Carry over bytes downloaded before the sharing was set up so the
        // session total stays monotonic.
        let prior = self.total_downloaded;
        counter.fetch_add(prior, std::sync::atomic::Ordering::Relaxed);
        self.shared_downloaded = Some(counter);
    }

    /// Quota-facing total: the shared cross-worker counter when sharing is
    /// enabled (it already includes this retriever's pre-setup bytes via the
    /// carry-over), otherwise the local count. Reading only the shared
    /// counter avoids double-counting, since `add_downloaded` feeds both.
    pub fn session_downloaded(&self) -> u64 {
        match &self.shared_downloaded {
            Some(shared) => shared.load(std::sync::atomic::Ordering::Relaxed),
            None => self.total_downloaded,
        }
    }

    /// 审查 P2-3.4：会话字节计数器的 Arc 句柄——传输中的配额检查闭包
    /// 需要实时读共享计数（其他 worker 的下载随时累加），快照会漏计。
    pub(crate) fn session_counter(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.shared_downloaded.clone().unwrap_or_else(|| {
            // 无共享时用本地计数的近似句柄——单 worker 场景
            // add_downloaded 更新本地字段，此处包装一个每读即取
            // 的桩不可行；退回共享 Arc（set_shared_downloaded 在
            // 递归/并发路径总会建立）。
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(self.total_downloaded))
        })
    }

    /// Record `bytes` downloaded: into the local counter (reporting) and,
    /// when sharing is enabled, into the shared session counter (quota).
    pub(crate) fn add_downloaded(&mut self, bytes: u64) {
        self.total_downloaded += bytes;
        if let Some(shared) = &self.shared_downloaded {
            shared.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// 审查 P2-3.9：URL 派生的本地文件名（pub 访问器）——metalink-
    /// over-http 的 HEAD-first 元数据路径需要（GNU metalink_from_http
    /// mfile->name = hs->local_file 或 url_file_name）。
    ///
    /// # Errors
    ///
    /// URL 解析失败或文件名派生失败时返回 `WgetError`。
    pub fn output_name_for_url(&self, url: &str) -> Result<String, WgetError> {
        let parsed = ParsedUrl::parse(url).map_err(|e| WgetError::UrlParse(e.to_string()))?;
        let path = self
            .determine_output_path(&parsed)
            .map_err(WgetError::from)?;
        Ok(path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "metalink-file".to_string()))
    }

    /// Get a handle to the session cookie jar. The jar lives behind
    /// `Arc<Mutex<>>` so parallel/batch workers can adopt the same session
    /// state via [`SessionContext`] (review bug#4).
    pub fn cookie_jar(&self) -> std::sync::Arc<std::sync::Mutex<CookieJar>> {
        self.session.cookie_jar.clone()
    }

    /// Get a reference to the URL filter.
    pub fn url_filter(&self) -> &CompositeFilter {
        &self.url_filter
    }

    /// Clear per-download redirect state.
    ///
    /// Should be called before starting an independent download (not a
    /// redirect follow-up) to prevent the `redirect_get_method_urls` set
    /// from a previous download bleeding into a new one.
    pub fn clear_redirect_state(&mut self) {
        self.redirect_get_method_urls.clear();
        self.redirect_method_suspended = false;
    }

    /// Get a reference to the application configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 审查 §4.3-M6：SpiderOnly（-nc 命中已存在文件）时供递归层取
    /// 最近链首的输出路径下钻（GNU recur.c 对 noclobber 命中的本地
    /// 文件照常解析入队）。
    pub(crate) fn chain_output_path(&self) -> Option<std::path::PathBuf> {
        self.chain_output_path.clone()
    }

    /// Temporarily override `output_document` for an internal sub-fetch
    /// (the robots.txt temp-file download), returning the previous value.
    ///
    /// The config lives in an `Arc` shared with parallel workers, so the
    /// first mutation clones the inner value (`Arc::make_mut`) — the
    /// override is scoped to THIS retriever and never leaks into other
    /// workers. The caller MUST restore the returned value right after
    /// the sub-fetch:
    ///
    /// ```text
    /// let saved = retriever.set_output_document(Some(tmp));
    /// let result = retriever.retrieve(url);
    /// retriever.set_output_document(saved);
    /// ```
    ///
    /// This replaces the former `config_mut()` accessor (架构 M9): a full
    /// `&mut Config` invited unscoped mutations of the entire tree; the
    /// only legitimate use was this output-document override, so the API
    /// now encodes exactly that.
    pub(crate) fn set_output_document(
        &mut self,
        doc: Option<std::path::PathBuf>,
    ) -> Option<std::path::PathBuf> {
        let cfg = Arc::make_mut(&mut self.config);
        std::mem::replace(&mut cfg.output_document, doc)
    }

    /// Clone the shared `Arc<Config>` for use in a parallel worker.
    pub fn config_arc_clone(&self) -> Arc<Config> {
        self.config.clone()
    }

    /// Clone the shared TLS connection pool for use in a parallel worker.
    ///
    /// `TlsConnectionPool` uses `Arc<Mutex<...>>` internally, so cloning is
    /// cheap (reference count increment) and all clones share the same pool.
    pub fn connection_pool_clone(&self) -> TlsConnectionPool {
        self.connection_pool.clone()
    }

    /// Persist session state to disk.
    ///
    /// Saves cookies to `--save-cookies` file (if configured) and the HSTS
    /// cache to `--hsts-file` (or `~/.wget-hsts` by default) when HSTS is
    /// enabled. Errors are logged as warnings rather than propagated, so a
    /// save failure never masks the download result.
    pub fn save_state(&self) {
        // Save cookies: the session jar is shared with any parallel/batch
        // workers (review bug#4), so this single save persists every
        // worker's session updates.
        if let Some(ref cookie_file) = self.config.cookie.output_file {
            // 0600 must be applied AT OPEN TIME (mode(0o600)): the previous
            // open-then-chmod sequence left a world/group-readable window
            // containing session auth tokens (arch M2 — same fix as the
            // HSTS writer, hsts.rs).
            let jar = self
                .session
                .cookie_jar
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                match fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(cookie_file)
                {
                    Ok(file) => {
                        if let Err(e) =
                            jar.save_to_writer(file, self.config.cookie.keep_session_cookies)
                        {
                            warn!("failed to save cookies to {}: {}", cookie_file.display(), e);
                        }
                    }
                    Err(e) => warn!(
                        "failed to create cookie file {}: {}",
                        cookie_file.display(),
                        e
                    ),
                }
            }
            #[cfg(not(unix))]
            {
                match fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(cookie_file)
                {
                    Ok(file) => {
                        if let Err(e) =
                            jar.save_to_writer(file, self.config.cookie.keep_session_cookies)
                        {
                            warn!("failed to save cookies to {}: {}", cookie_file.display(), e);
                        }
                    }
                    Err(e) => warn!(
                        "failed to create cookie file {}: {}",
                        cookie_file.display(),
                        e
                    ),
                }
            }
        }

        // Save HSTS store
        #[cfg(feature = "hsts")]
        {
            if self.config.hsts.enabled {
                let hsts_path = self.config.hsts.file.clone().or_else(|| {
                    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wget-hsts"))
                });
                if let Some(ref path) = hsts_path {
                    let store = self.session.hsts.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = store.save_to_file(path) {
                        warn!("failed to save HSTS to {}: {}", path.display(), e);
                    }
                }
            }
        }
    }
}

/// Key for the basic-auth host memory (P2-2): lowercase "host:port".
fn basic_auth_host_key(host: &str, port: u16) -> String {
    format!("{}:{}", host.to_ascii_lowercase(), port)
}

/// Split a serialized HTTP/1.1 request into (headers, body) for a WARC
/// Request record: the wire is `request line CRLF headers CRLF CRLF body`.
/// `headers` keeps its terminating CRLF (write_request re-adds the blank
/// line); `body` is the request payload (empty for GET/HEAD).
#[cfg(feature = "warc")]
fn split_request_wire(wire: &[u8]) -> (&[u8], &[u8]) {
    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
    let line_end = find(wire, b"\r\n").unwrap_or(0);
    let head_end = find(wire, b"\r\n\r\n").unwrap_or(wire.len());
    (
        &wire[line_end + 2..head_end + 2],
        &wire[(head_end + 4).min(wire.len())..],
    )
}

#[cfg(test)]
mod shared_downloaded_tests {
    use super::Retriever;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn silent_retriever() -> Retriever {
        let progress = Box::new(crate::progress_port::NoopProgress);
        Retriever::new(Arc::new(ut_core::Config::default()), progress)
    }

    /// 回归（审查高危#2）：并行 worker 必须共享会话级字节计数，
    /// 否则 N 个 worker 各自对比 --quota，总量可达 N×quota。
    #[test]
    fn session_downloaded_aggregates_shared_counter() {
        let shared = Arc::new(AtomicU64::new(0));
        let mut r1 = silent_retriever();
        let mut r2 = silent_retriever();
        r1.set_shared_downloaded(shared.clone());
        r2.set_shared_downloaded(shared.clone());

        // 两个 worker 各下载 700/300 字节：会话总量必须反映两者之和。
        r1.add_downloaded(700);
        r2.add_downloaded(300);

        assert_eq!(r1.session_downloaded(), 1000);
        assert_eq!(r2.session_downloaded(), 1000);
        // 本地计数仍按 worker 分开（供统计上报）。
        assert_eq!(r1.total_downloaded(), 700);
        assert_eq!(r2.total_downloaded(), 300);
        assert_eq!(shared.load(Ordering::Relaxed), 1000);
    }

    #[test]
    fn set_shared_downloaded_carries_over_prior_local_bytes() {
        let shared = Arc::new(AtomicU64::new(0));
        let mut r = silent_retriever();
        r.add_downloaded(50);
        // 共享计数建立时，先前已下载的字节并入会话总量，保持单调。
        r.set_shared_downloaded(shared.clone());
        assert_eq!(r.session_downloaded(), 50);
        r.add_downloaded(10);
        assert_eq!(r.session_downloaded(), 60);
        assert_eq!(shared.load(Ordering::Relaxed), 60);
    }

    #[test]
    fn without_sharing_session_equals_local() {
        let mut r = silent_retriever();
        r.add_downloaded(42);
        assert_eq!(r.session_downloaded(), r.total_downloaded());
    }
}

#[cfg(all(test, feature = "warc"))]
mod warc_writer_sharing_tests {
    use super::Retriever;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    /// 唯一临时路径（temp 虚拟目录下以 进程号+原子计数 隔离，避免
    /// 注册表全局键跨测试碰撞）。
    fn unique_warc_path(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "utwget-warc-share-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ))
    }

    fn warc_retriever(path: &std::path::Path) -> Retriever {
        let mut config = ut_core::Config::default();
        config.warc.enabled = true;
        config.warc.filename = Some(path.to_string_lossy().into_owned());
        let progress = Box::new(crate::progress_port::NoopProgress);
        Retriever::new(std::sync::Arc::new(config), progress)
    }

    fn warc_writer_ptr(r: &Retriever) -> Option<*const Mutex<ut_warc::WarcWriterImpl>> {
        r.warc.as_ref().map(|w| Arc::as_ptr(w))
    }

    /// 回归（审查 P0-1）：并行 worker 各自构造 Retriever 时必须复用
    /// 同一 WARC writer——此前每个实例对同一路径各自 `File::create`
    /// （截断语义），记录互相覆盖/交错。同一 base 路径 → 同一实例；
    /// 不同路径 → 不同实例。
    #[test]
    fn same_path_shares_one_writer() {
        let path = unique_warc_path("same");
        let r1 = warc_retriever(&path);
        let r2 = warc_retriever(&path);

        let p1 = warc_writer_ptr(&r1).expect("warc writer must exist");
        let p2 = warc_writer_ptr(&r2).expect("warc writer must exist");
        assert!(std::ptr::eq(p1, p2), "same base path must share ONE writer");
    }

    #[test]
    fn distinct_paths_get_distinct_writers() {
        let a = warc_retriever(&unique_warc_path("distinct-a"));
        let b = warc_retriever(&unique_warc_path("distinct-b"));

        let pa = warc_writer_ptr(&a).expect("warc writer must exist");
        let pb = warc_writer_ptr(&b).expect("warc writer must exist");
        assert!(
            !std::ptr::eq(pa, pb),
            "distinct paths must not share writers"
        );
    }

    /// 注册表持 Weak：仍存活时复用（强引用存活 → 升级成功）；最后一个
    /// 强引用释放后（Drop → close 已执行），注册表条目失效 → 后续同
    /// 路径构造重建可用 writer。
    #[test]
    fn registry_rebuilds_after_last_ref_dropped() {
        let path = unique_warc_path("rebuild");
        {
            let r1 = warc_retriever(&path);
            let first: Arc<Mutex<ut_warc::WarcWriterImpl>> = r1.warc.clone().expect("warc writer");
            // 仍有一个强引用存活 → 复用而非重建。
            let r2 = warc_retriever(&path);
            assert!(
                Arc::ptr_eq(r2.warc.as_ref().expect("warc writer"), &first),
                "writer still alive → must be reused, not recreated"
            );
            drop(r1);
            drop(r2);
            drop(first); // 最后一个强引用 → Drop → close（flush + CDX）执行。
        }
        // close-once 语义：最后一个引用释放后 WARC 文件已 flush 落盘。
        let warc_file = std::path::PathBuf::from(format!("{}.warc.gz", path.to_string_lossy()));
        assert!(warc_file.exists(), "Drop → close must flush the WARC file");
        // 注册表条目已失效（Weak 死）→ 下次同路径构造重建可用 writer。
        let r3 = warc_retriever(&path);
        assert!(
            r3.warc.is_some(),
            "closed writer must be rebuilt for new retriever"
        );
    }
}
