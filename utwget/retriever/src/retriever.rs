//! File retriever implementation.
//!
//! This module provides the main `Retriever` struct for downloading files
//! from HTTP, HTTPS, FTP, and FTPS URLs.

use crate::{FinishStatus, ProgressDisplay};
use log::{debug, info, warn};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use ut_core::url::ParsedUrl;
#[cfg(feature = "hsts")]
use ut_core::HstsStore;
use ut_core::{CompositeFilter, Config, CookieJar, NetrcDb, Scheme, WgetError};
use ut_http::auth::AuthDispatcher;

use crate::download_registry::DownloadRegistry;
use crate::tls_pool::TlsConnectionPool;
use crate::types::{BodyResult, ProtocolState, RetrieveError, RetrieveOutcome};
use crate::utils::{is_url_proxied, rotate_backups};

#[cfg(feature = "warc")]
use ut_warc::WarcWriterImpl;

#[cfg(feature = "warc")]
static WARC_WRITERS: std::sync::OnceLock<WarcRegistry> = std::sync::OnceLock::new();

/// Shareable WARC writer registry handle type (process-global by default).
#[cfg(feature = "warc")]
pub(crate) type WarcRegistry = std::sync::Arc<
    std::sync::Mutex<
        std::collections::HashMap<PathBuf, std::sync::Weak<std::sync::Mutex<WarcWriterImpl>>>,
    >,
>;

/// The process-wide WARC writer registry.
#[cfg(feature = "warc")]
pub(crate) fn process_warc_registry() -> &'static WarcRegistry {
    WARC_WRITERS.get_or_init(|| {
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()))
    })
}

/// Drop all process-wide shared WARC writers (their `Drop` closes them).
/// Used by [`crate::reset_process_state`].
#[cfg(feature = "warc")]
pub(crate) fn clear_warc_writers() {
    if let Ok(mut map) = process_warc_registry().lock() {
        map.clear();
    }
}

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
    registry: &WarcRegistry,
    base_path: &Path,
    gzip_enabled: bool,
    digest_enabled: bool,
    max_size: Option<u64>,
    cdx_enabled: bool,
    tempdir: Option<PathBuf>,
    user_headers: Vec<String>,
    use_robots: bool,
) -> Result<(Arc<std::sync::Mutex<WarcWriterImpl>>, bool), ut_warc::WarcError> {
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
/// use std::sync::Arc;
/// use ut_retriever::Retriever;
/// use ut_core::Config;
///
/// let config = Arc::new(Config::default());
/// let progress = Box::new(ut_retriever::progress_port::NoopProgress);
/// let mut retriever = Retriever::new(config, progress);
/// let result = retriever.retrieve("https://example.com/file.txt");
pub struct Retriever {
    /// Shared application configuration, containing all options.
    pub(crate) config: Arc<Config>,
    /// Progress display for reporting download progress to the user.
    pub(crate) progress: Box<dyn ProgressDisplay>,
    /// Engine-scoped, injectable shared resources: the unified connector,
    /// the TLS/HTTP-2 connection pools, the WARC writer registry and the
    /// shared session state (cookies / .netrc / HSTS).
    pub(crate) ctx: EngineContext,
    /// Session-scoped mutable state (HTTP auth + download accounting).
    pub(crate) session: SessionState,
    /// Per-transfer mutable state (in-flight response / resume / redirect
    /// chain + FTP recursion/session).
    pub(crate) request: RequestState,
    /// Per-run WARC writer handle + request-id linking (see [`WarcSink`]).
    ///
    /// 因此 writer 放入进程级共享注册表（`shared_warc_writer`），同一
    /// base 路径全进程仅一个实例，`Arc<Mutex<>>` 跨 worker 共享、
    /// 序列化写入；注册表持 `Weak` 以保留 `Drop → close()` 的
    /// close-once 语义（元数据/CDX 记录仍只在最后一个引用释放时写）。
    #[cfg(feature = "warc")]
    pub(crate) warc_sink: warc_sink::WarcSink,
}

/// Session-scoped mutable state.
///
/// Lives across the requests of one session: HTTP authentication state and
/// the download accounting used for quota enforcement.
#[derive(Default)]
pub(crate) struct SessionState {
    pub(crate) auth: AuthState,
    pub(crate) policy: DownloadPolicy,
}

/// Per-transfer mutable state.
///
/// The scratch state of the current transfer (`TransferState`) plus the FTP
/// recursion guard and cached control connection (`FtpState`).
#[derive(Default)]
pub(crate) struct RequestState {
    pub(crate) transfer: TransferState,
    pub(crate) ftp: FtpState,
}

/// State scoped to a single redirect chain.
#[derive(Default)]
struct RedirectChain {
    /// Redirect hops followed within the current chain.
    redirect_count: u32,
    /// Output path resolved for the current chain.
    output_path: Option<std::path::PathBuf>,
    /// URLs redirected from a POST/non-GET request with 301/302/303, which
    /// must therefore be fetched with GET (and without body), per RFC 9110.
    get_method_urls: std::collections::HashSet<String>,
    /// Chain-level "method suspended" flag (survives an HSTS http→https
    /// rewrite between hops, where the URL-keyed set would not match).
    method_suspended: bool,
}

/// Per-transfer scratch state.
///
/// Groups the state that describes the *current* transfer and its redirect
/// chain: the in-flight response, the resume bookkeeping and the chain
/// counters/downgrade set. Kept together so this scratch state is explicit
/// (and reset as a unit) instead of being spread across the `Retriever` god
/// object.
#[derive(Default)]
pub(crate) struct TransferState {
    /// 见 `retriever/body.rs::InFlightResponse`。
    inflight: Option<InFlightResponse>,
    transfer_resume_for_bar: Option<u64>,
    retry_resume_from: Option<u64>,
    /// 最近一次传输是否经 gzip 解压（retry_resume_from 的门控）。
    transfer_was_decompressed: bool,
    /// IP of the server the most recent connection reached. Captured in
    /// `create_tcp_stream` (`&self` method → Cell).
    last_server_ip: std::cell::Cell<Option<String>>,
    /// State for the current redirect chain (hop counter, resolved output
    /// path, and the method-downgrade bookkeeping).
    chain: RedirectChain,
}

/// Session download accounting.
///
/// Owns the per-retriever byte counter and the optional cross-worker shared
/// counter that quota enforcement reads. Quota *policy* (the configured limit
/// and the exceeded check) stays on the engine; this type is only the
/// accounting side, so it can be reasoned about and tested on its own.
#[derive(Default)]
pub(crate) struct DownloadPolicy {
    total_downloaded: u64,
    shared_downloaded: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
}

impl DownloadPolicy {
    fn total_downloaded(&self) -> u64 {
        self.total_downloaded
    }

    fn set_shared_downloaded(&mut self, counter: std::sync::Arc<std::sync::atomic::AtomicU64>) {
        // Carry over bytes downloaded before the sharing was set up so the
        // session total stays monotonic.
        let prior = self.total_downloaded;
        counter.fetch_add(prior, std::sync::atomic::Ordering::Relaxed);
        self.shared_downloaded = Some(counter);
    }

    fn session_downloaded(&self) -> u64 {
        match &self.shared_downloaded {
            Some(shared) => shared.load(std::sync::atomic::Ordering::Relaxed),
            None => self.total_downloaded,
        }
    }

    fn session_counter(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.shared_downloaded.clone().unwrap_or_else(|| {
            // 无共享时用本地计数的近似句柄——单 worker 场景
            // add 更新本地字段，此处包装一个每读即取的桩不可行；
            // 退回共享 Arc（set_shared_downloaded 在递归/并发路径总会建立）。
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(self.total_downloaded))
        })
    }

    fn add(&mut self, bytes: u64) {
        self.total_downloaded += bytes;
        if let Some(shared) = &self.shared_downloaded {
            shared.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// FTP-specific session state.
///
/// `dir_depth` guards directory recursion (a pathological deep tree would
/// otherwise overflow the stack; the download registry's visited-check only
/// breaks *cycles*); `session` caches the control connection for reuse.
#[derive(Default)]
pub(crate) struct FtpState {
    /// Absolute FTP directory recursion depth.
    pub(crate) dir_depth: std::cell::Cell<u32>,
    /// Cached FTP/FTPS control connection.
    pub(crate) session: Option<crate::ftp::FtpSession>,
}

/// Per-session HTTP authentication state.
#[derive(Default)]
pub(crate) struct AuthState {
    /// Dispatcher for handling HTTP authentication challenges (Basic, Digest,
    /// NTLM).
    dispatcher: AuthDispatcher,
    /// Hosts (host:port) that completed a successful Basic 401 exchange.
    /// Later requests to these hosts send Basic credentials preemptively.
    basic_authed_hosts: std::collections::HashSet<String>,
}

/// Engine-scoped, injectable shared resources.
///
/// Groups everything that outlives a single request and may be shared across
/// workers: the unified connector (config + DNS cache), the TLS connection
/// pool, the HTTP/2 connection pool, the WARC writer registry and the shared
/// session state (cookies / .netrc / HSTS).
///
/// Constructing this explicitly — rather than seeding each field from process
/// globals inline inside `Retriever` — makes the engine's shared state
/// visible and gives embedders a single injection point via
/// [`Retriever::with_engine_context`].
pub struct EngineContext {
    /// Unified connector: config + DNS cache + resolve/connect pipeline.
    pub(crate) connector: ut_net::Connector,
    /// TLS/TCP keep-alive pool shared by `-j N` workers.
    pub(crate) connection_pool: TlsConnectionPool,
    /// HTTP/2 connection pool (process-global by default).
    #[cfg(feature = "http2")]
    pub(crate) h2_pool: std::sync::Arc<crate::h2_integration::H2ConnectionPool>,
    /// WARC writer registry (process-global by default).
    #[cfg(feature = "warc")]
    pub(crate) warc_registry: WarcRegistry,
    /// Shared session state (cookie jar / .netrc / HSTS).
    pub(crate) session: SessionContext,
    /// Composite URL include/exclude filter (derived from `config`).
    pub(crate) url_filter: ut_core::CompositeFilter,
    /// Registry tracking downloaded files and URL redirections.
    ///
    /// Shared behind `Arc<Mutex<>>` so parallel recursive workers can dedupe
    /// URLs across workers (`set_shared_registry`). Access through
    /// [`Retriever::registry`].
    pub(crate) download_registry: std::sync::Arc<std::sync::Mutex<DownloadRegistry>>,
    /// Stop token: process-global by default (signalled by the CLI handler);
    /// injectable so embedded runs/tests get an isolated flag.
    pub(crate) stop: crate::stop::StopToken,
}

impl EngineContext {
    /// Build a context with a fresh TLS connection pool, sharing the
    /// process-global DNS cache / HTTP/2 pool / WARC registry.
    pub fn new(config: Arc<Config>) -> Self {
        Self::with_connection_pool(config, TlsConnectionPool::new(5))
    }

    /// Build a context reusing an existing TLS connection pool (so `-j N`
    /// workers actually share keep-alive connections).
    pub fn with_connection_pool(config: Arc<Config>, connection_pool: TlsConnectionPool) -> Self {
        let session = SessionContext {
            cookie_jar: std::sync::Arc::new(std::sync::Mutex::new(load_cookie_jar(&config))),
            netrc: std::sync::Arc::new(std::sync::Mutex::new(load_netrc(&config))),
            #[cfg(feature = "hsts")]
            hsts: std::sync::Arc::new(std::sync::Mutex::new(load_hsts(&config))),
        };
        let url_filter = build_url_filter(&config);
        Self {
            connector: ut_net::Connector::from_config(config),
            connection_pool,
            #[cfg(feature = "http2")]
            h2_pool: crate::h2_integration::h2_pool_handle(),
            #[cfg(feature = "warc")]
            warc_registry: process_warc_registry().clone(),
            session,
            url_filter,
            download_registry: std::sync::Arc::new(std::sync::Mutex::new(DownloadRegistry::new())),
            stop: crate::stop::StopToken::process_global(),
        }
    }

    /// Use an explicit stop token instead of the process-global one.
    pub fn with_stop_token(mut self, stop: crate::stop::StopToken) -> Self {
        self.stop = stop;
        self
    }
}

/// Load the cookie jar from `--load-cookies` (fail-closed when the file is
/// world-writable, matching the rest of the engine's file handling).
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
                            {
                                use std::io::Write as _;
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "utwget: WARNING: cookie file {} is world-writable; refusing to load (security)",
                                    cookie_file.display()
                                );
                            }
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

/// Load `.netrc` when enabled (default enabled; `--no-netrc` disables).
fn load_netrc(config: &Config) -> NetrcDb {
    let mut netrc = NetrcDb::new();
    if config.use_netrc {
        if let Some(home) = std::env::var_os("HOME") {
            let netrc_path = PathBuf::from(home).join(".netrc");
            if netrc_path.exists() {
                if let Err(e) = netrc.load_from_file(&netrc_path) {
                    log::warn!("failed to load {}: {}", netrc_path.display(), e);
                }
            }
        }
    }
    netrc
}

/// Load the HSTS store (`--hsts-file` / `~/.wget-hsts`) when enabled.
#[cfg(feature = "hsts")]
fn load_hsts(config: &Config) -> HstsStore {
    let mut store = HstsStore::new();
    if config.hsts.enabled {
        let hsts_path = config
            .hsts
            .file
            .clone()
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wget-hsts")));
        if let Some(ref path) = hsts_path {
            if let Err(e) = store.load_from_file(path) {
                warn!("failed to load HSTS from {}: {}", path.display(), e);
            }
        }
    }
    store
}

/// Build the composite URL filter from the recursive include/exclude rules
/// (`-D/-H`, `-A/-R`, `--accept-regex/--reject-regex`, `-I/-X`).
fn build_url_filter(config: &Config) -> CompositeFilter {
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
    url_filter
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
        Self::with_engine_context(
            config.clone(),
            progress,
            EngineContext::with_connection_pool(config, TlsConnectionPool::new(5)),
        )
    }

    /// Create a Retriever that shares a TLS connection pool with other Retriever
    /// instances.
    ///
    /// 用于 `-j N` 并发场景：多个 `spawn_blocking` 任务 clone 同一个
    /// `TlsConnectionPool`，传入此构造器后所有 Retriever 共享同一池，从而
    /// 真正复用 keep-alive 连接。`TlsConnectionPool` 内部用 `Arc<Mutex<>>`
    /// 实现 Clone，clone 仅增加引用计数。
    pub fn with_connection_pool(
        config: Arc<Config>,
        progress: Box<dyn ProgressDisplay>,
        pool: TlsConnectionPool,
    ) -> Self {
        Self::with_engine_context(
            config.clone(),
            progress,
            EngineContext::with_connection_pool(config, pool),
        )
    }

    /// Create a Retriever with an explicit [`EngineContext`].
    ///
    /// This is the injection point for embedding: pass a context that owns
    /// isolated DNS cache / connection pools / WARC registry to stop runs
    /// from sharing process-global state.
    pub fn with_engine_context(
        config: Arc<Config>,
        progress: Box<dyn ProgressDisplay>,
        ctx: EngineContext,
    ) -> Self {
        let mut retriever = Retriever {
            config,
            progress,
            ctx,
            session: SessionState::default(),
            request: RequestState::default(),
            #[cfg(feature = "warc")]
            warc_sink: warc_sink::WarcSink::new(),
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
                match shared_warc_writer(
                    &retriever.ctx.warc_registry,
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
                            // records on close .
                            if retriever.config.warc.keep_log {
                                w.set_keep_log(true);
                            }
                            // --warc-dedup=FILE: load the CDX dedup table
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
                        retriever.warc_sink.set_writer(Some(shared));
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
        // Independent download: the redirect chain (counter, output path and
        // method-downgrade set) starts fresh. Redirect follow-ups go through
        // `retrieve_with_retry`, which preserves this state across hops.
        self.request.transfer.chain.redirect_count = 0;
        self.request.transfer.chain.output_path = None;
        self.clear_redirect_state();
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
                    .ctx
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
        // 本地文件名基础；重定向后的 host/path 不影响本地文件名。仅当
        // 用户显式传 `--trust-server-names` 时才使用 effective_url（重定向
        // 最终 URL）。Content-Disposition 头的文件名提取由 --content-disposition
        // 单独控制，与 trust_server_names 正交。
        //
        let path_source_url: &ParsedUrl = if self.config.trust_server_names {
            &effective_url
        } else {
            url
        };

        let output_path = match self.request.transfer.chain.output_path.clone() {
            Some(p) => p,
            None => {
                let p = self.determine_output_path(path_source_url)?;
                self.request.transfer.chain.output_path = Some(p.clone());
                p
            }
        };

        // Debug: log output_path
        debug!("determine_output_path returned: {:?}", output_path);
        debug!("config.output_document: {:?}", self.config.output_document);

        if self.check_existing(&output_path, path_source_url)? {
            return Ok(RetrieveOutcome::SpiderOnly);
        }

        let resume_pos = match self.request.transfer.retry_resume_from.take() {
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

        let mut opts = self.build_request_options(&effective_url, referer, Some(resume_pos))?;

        match effective_url.scheme {
            Scheme::Http | Scheme::Https => {
                self.retrieve_http(&effective_url, &mut opts, state, &output_path)
            }
            Scheme::Ftp | Scheme::Ftps => {
                // port/path` and performs the FTP transfer itself. Only
                // plain FTP is proxied — FTPS cannot be tunneled through an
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
pub mod fs_sink;
mod http_flow;
pub mod retry;
mod session;
pub(crate) mod sink;
mod ui;
mod warc_sink;
pub mod wire;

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
        self.ctx.download_registry.clone()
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
        self.ctx.download_registry = registry;
    }

    /// Take a snapshot clone of the download registry (for conversion).
    pub fn snapshot_registry(&self) -> DownloadRegistry {
        self.registry().clone()
    }

    /// Get the total number of bytes downloaded so far (this retriever only).
    pub fn total_downloaded(&self) -> u64 {
        self.session.policy.total_downloaded()
    }

    /// Share a bytes counter across workers (parallel recursion): after this
    /// call every `add_downloaded` also accumulates into `counter`, and all
    /// quota checks (`session_downloaded`, `check_quota`) account for the
    /// session-wide total . Bytes downloaded before the sharing
    /// was set up are carried into the counter so the session total stays
    /// monotonic. Local `total_downloaded` still tracks per-retriever bytes
    /// for reporting only.
    pub fn set_shared_downloaded(&mut self, counter: std::sync::Arc<std::sync::atomic::AtomicU64>) {
        self.session.policy.set_shared_downloaded(counter);
    }

    /// Quota-facing total: the shared cross-worker counter when sharing is
    /// enabled (it already includes this retriever's pre-setup bytes via the
    /// carry-over), otherwise the local count. Reading only the shared
    /// counter avoids double-counting, since `add_downloaded` feeds both.
    pub fn session_downloaded(&self) -> u64 {
        self.session.policy.session_downloaded()
    }

    pub(crate) fn session_counter(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.session.policy.session_counter()
    }

    /// Record `bytes` downloaded: into the local counter (reporting) and,
    /// when sharing is enabled, into the shared session counter (quota).
    #[doc(hidden)]
    pub fn add_downloaded(&mut self, bytes: u64) {
        self.session.policy.add(bytes);
    }

    /// `Some(err)` when the session total exceeds `--quota`. `>= u64::MAX`
    /// means no quota is configured.
    pub(crate) fn quota_exceeded_after_transfer(&self) -> Option<RetrieveError> {
        if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
            return Some(RetrieveError::Protocol(WgetError::QuotaExceeded {
                downloaded: self.session_downloaded(),
                quota: self.config.quota.unwrap_or(0),
            }));
        }
        None
    }

    /// Shared transfer-end accounting for the HTTP and FTP single-file paths:
    /// finish the progress bar (with the display-only `progress_downloaded`),
    /// record the freshly read `bytes_read` and enforce `--quota`.
    pub(crate) fn finalize_transfer_accounting(
        &mut self,
        progress_downloaded: u64,
        bytes_read: u64,
        elapsed: std::time::Duration,
    ) -> Result<(), RetrieveError> {
        self.progress.finish(FinishStatus::Success {
            downloaded: progress_downloaded,
            elapsed,
        });
        self.add_downloaded(bytes_read);
        if let Some(err) = self.quota_exceeded_after_transfer() {
            return Err(err);
        }
        Ok(())
    }

    /// Shared transfer-end suffix for the HTTP and FTP single-file paths:
    /// note the (absent) permission metadata, honor `--delete-after` and build
    /// the final [`BodyResult`]. `output_path` is the *final* local path (after
    /// any `--adjust-extension` rename).
    pub(crate) fn finalize_local_file(
        &self,
        output_path: &Path,
        bytes_read: u64,
        link_headers: Vec<String>,
        digest_headers: Vec<String>,
        elapsed: std::time::Duration,
        content_type: Option<String>,
    ) -> BodyResult {
        // Neither HTTP responses nor single-file FTP RETR carry permission
        // metadata, so applying a default mode would only widen a restrictive
        // umask.
        if self.config.preserve_permissions {
            log::debug!(
                "no permission metadata on this transfer; skipping apply_permissions for {}",
                output_path.display()
            );
        }
        if self.config.delete_after {
            if let Err(e) = fs::remove_file(output_path) {
                warn!("failed to delete file after download: {}", e);
            }
        }
        BodyResult {
            bytes_read,
            link_headers,
            digest_headers,
            elapsed,
            local_file: if self.config.delete_after {
                None
            } else {
                Some(output_path.to_path_buf())
            },
            content_type,
            body_mem: None,
        }
    }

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
    /// state via [`SessionContext`] .
    pub fn cookie_jar(&self) -> std::sync::Arc<std::sync::Mutex<CookieJar>> {
        self.ctx.session.cookie_jar.clone()
    }

    /// Get a reference to the URL filter.
    pub fn url_filter(&self) -> &CompositeFilter {
        &self.ctx.url_filter
    }

    /// Clear per-download redirect state.
    ///
    /// Should be called before starting an independent download (not a
    /// redirect follow-up) to prevent the `redirect_get_method_urls` set
    /// from a previous download bleeding into a new one.
    pub fn clear_redirect_state(&mut self) {
        self.request.transfer.chain.get_method_urls.clear();
        self.request.transfer.chain.method_suspended = false;
    }

    /// Get a reference to the application configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn chain_output_path(&self) -> Option<std::path::PathBuf> {
        self.request.transfer.chain.output_path.clone()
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
    ///
    /// This replaces the former `config_mut()` accessor : a full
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
        self.ctx.connection_pool.clone()
    }

    /// Persist session state to disk.
    ///
    /// Saves cookies to `--save-cookies` file (if configured) and the HSTS
    /// enabled. Errors are logged as warnings rather than propagated, so a
    /// save failure never masks the download result.
    pub fn save_state(&self) {
        // Save cookies: the session jar is shared with any parallel/batch
        // workers , so this single save persists every
        // worker's session updates.
        if let Some(ref cookie_file) = self.config.cookie.output_file {
            // 0600 must be applied AT OPEN TIME (mode(0o600)): the previous
            // open-then-chmod sequence left a world/group-readable window
            // containing session auth tokens (arch M2 — same fix as the
            // HSTS writer, hsts.rs).
            let jar = self
                .ctx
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
                    let store = self
                        .ctx
                        .session
                        .hsts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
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
        r.warc.as_ref().map(Arc::as_ptr)
    }

    /// 回归：并行 worker 各自构造 Retriever 时必须复用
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
