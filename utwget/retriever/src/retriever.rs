//! File retriever implementation.
//!
//! This module provides the main `Retriever` struct for downloading files
//! from HTTP, HTTPS, FTP, and FTPS URLs.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use log::{debug, info, warn};
use rand::Rng;
use ut_core::url::ParsedUrl;
use ut_core::{
    CompositeFilter, Config, CookieJar, NetrcDb, Scheme, WgetError,
};
#[cfg(feature = "hsts")]
use ut_core::HstsStore;
use ut_http::auth::{AuthChallenge, AuthDispatcher, AuthScheme};
#[cfg(feature = "http2")]
use ut_http::h2::H2BodyStream;
use ut_http::request::{build_request, HttpRequest};
use ut_http::response::{HeaderMap, HttpResponse};
use ut_net::TlsConnector;
use ut_progress::ProgressDisplay;

use crate::download_registry::DownloadRegistry;
use crate::protocol::apply_rate_limit;
use crate::tls_pool::TlsConnectionPool;
use crate::types::{
    determine_document_flags,
    parse_http_date, BodyResult, DocumentFlags, ProtocolState, RequestOptions,
    ResponseMeta, RetrieveError, RetrieveOutcome,
};
use crate::utils::{
    adjust_file_extension, apply_file_timestamp, base64_encode, build_proxy_request, is_retryable,
    is_url_proxied, parse_content_disposition, resolve_proxy, rotate_backups, sanitize_filename,
    serialize_headers,
};

#[cfg(feature = "warc")]
use ut_warc::WarcWriterImpl;

/// Process-wide DNS cache, keyed by hostname.
///
// 2026-09-09: DNS cache + is_private_ip 已抽取到 dns.rs 模块。
// 原进程级 DNS_CACHE / DNS_CACHE_TTL / dns_cache() / is_private_ip() 已迁移。

use crate::dns::{is_private_ip, dns_cache, DNS_CACHE_TTL};

/// Shared per-session state: cookie jar, .netrc credentials and the HSTS
/// store. Retriever owns these behind `Arc<Mutex<>>`; `session_context()`
/// snapshots the handles and `adopt_session_context()` points a second
/// Retriever at the SAME instances, so parallel recursive workers and
/// concurrent batch workers share login state and persist it on exit
/// (review bug#4 — previously every worker loaded its own copy, cookies
/// received by one worker were invisible to the others, and worker
/// cookies were never saved).
#[derive(Clone)]
pub struct SessionContext {
    /// Shared cookie jar handle.
    pub cookie_jar: std::sync::Arc<std::sync::Mutex<CookieJar>>,
    /// Shared .netrc database handle.
    pub netrc: std::sync::Arc<std::sync::Mutex<NetrcDb>>,
    /// Shared HSTS store handle.
    #[cfg(feature = "hsts")]
    pub hsts: std::sync::Arc<std::sync::Mutex<HstsStore>>,
}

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
/// let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
/// let mut retriever = Retriever::new(config, progress);
/// let result = retriever.retrieve("https://example.com/file.txt");
/// ```
pub struct Retriever {
    /// Shared application configuration, containing all options.
    pub(crate) config: Arc<Config>,
    /// Progress display for reporting download progress to the user.
    pub(crate) progress: Box<dyn ProgressDisplay>,
    /// Cookie jar for managing received and sent cookies.
    ///
    /// Behind `Arc<Mutex<>>` so multiple Retrievers can adopt the SAME
    /// session state (review bug#4): previously every parallel/batch
    /// worker loaded its own jar, cookies received by one worker were
    /// invisible to the others, and worker cookies were never persisted.
    cookie_jar: std::sync::Arc<std::sync::Mutex<CookieJar>>,
    /// .netrc credentials database for automatic authentication.
    netrc: std::sync::Arc<std::sync::Mutex<NetrcDb>>,
    /// HSTS (HTTP Strict Transport Security) cache for HTTPS upgrade policy.
    #[cfg(feature = "hsts")]
    hsts: std::sync::Arc<std::sync::Mutex<HstsStore>>,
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
    #[cfg(feature = "warc")]
    warc: Option<WarcWriterImpl>,
    /// Connection pool for reusing TCP and TLS connections.
    connection_pool: TlsConnectionPool,
    /// Buffered leftover bytes and body reader from the last HTTP response head read.
    pending_body_reader: Option<(Vec<u8>, BodySource)>,
    /// Return info for the current pending body reader, used to return the
    /// connection to the TLS pool after the body is consumed (Keep-Alive).
    pending_return_info: Option<ReturnInfo>,
    /// Whether the current pending response allows keep-alive connection reuse.
    pending_keep_alive: bool,
    /// 架构 #12：当前传输的续传起点，finish 时并入 bar 计数。
    pending_resume_for_bar: Option<u64>,
    /// IP of the server the most recent connection reached (for
    /// WARC-IP-Address, report 8.1-2). Captured in create_tcp_stream
    /// (&self method → Cell).
    last_server_ip: std::cell::Cell<Option<String>>,
    /// Recursion guard for FTP directory downloads: retrieve_ftp descends
    /// into subdirectories through nested retrieve calls, and without a cap
    /// a pathological server (deep tree) could overflow the stack. The
    /// registry's visited-check breaks *cycles*; this caps absolute depth.
    pub(crate) ftp_dir_depth: std::cell::Cell<u32>,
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
    /// The HTTP method of the current request, used to skip body reading
    /// for HEAD responses (RFC 7230 §3.3: a HEAD response has no body).
    pending_method: ut_core::types::HttpMethod,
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
                            let mode = file
                                .metadata()
                                .map(|m| m.permissions().mode())
                                .unwrap_or(0);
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
                    Err(e) => warn!("failed to open cookie file {}: {}", cookie_file.display(), e),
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
                    let _ = netrc.load_from_file(&netrc_path);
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
            ));
        }
        if !config.recursive.reject_patterns.is_empty() {
            url_filter.add_leaf_rule(ut_core::regex_filter::PatternRejectFilter::new(
                config.recursive.reject_patterns.clone(),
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

        let mut retriever = Retriever {
            config,
            progress,
            cookie_jar: std::sync::Arc::new(std::sync::Mutex::new(cookie_jar)),
            netrc: std::sync::Arc::new(std::sync::Mutex::new(netrc)),
            #[cfg(feature = "hsts")]
            hsts: std::sync::Arc::new(std::sync::Mutex::new(hsts_store)),
            url_filter,
            download_registry: std::sync::Arc::new(std::sync::Mutex::new(DownloadRegistry::new())),
            auth_dispatcher: AuthDispatcher::new(),
            total_downloaded: 0,
            shared_downloaded: None,
            #[cfg(feature = "warc")]
            warc: None,
            connection_pool: pool,
            pending_body_reader: None,
            pending_return_info: None,
            pending_keep_alive: false,
            pending_resume_for_bar: None,
            pending_method: ut_core::types::HttpMethod::Get,
            basic_authed_hosts: std::collections::HashSet::new(),
            redirect_get_method_urls: std::collections::HashSet::new(),
            redirect_method_suspended: false,
            chain_redirect_count: 0,
            // 架构 #3（功能实测）：重定向链首个 URL 派生的输出路径——
            // 后续跳沿用，保证最终文件名与原版 wget 一致。
            chain_output_path: None,
            last_server_ip: std::cell::Cell::new(None),
            ftp_dir_depth: std::cell::Cell::new(0),
        };

        #[cfg(feature = "warc")]
        {
            if retriever.config.warc.enabled {
                let warc_path = retriever.config.warc.filename.clone()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("wget-warc"));
                match WarcWriterImpl::with_options(
                    warc_path,
                    retriever.config.warc.compression,
                    retriever.config.warc.digests,
                    retriever.config.warc.max_size,
                    retriever.config.warc.cdx,
                    retriever.config.warc.tempdir.clone(),
                    retriever.config.warc.user_headers.clone(),
                    retriever.config.recursive.use_robots,
                ) {
                    Ok(mut w) => {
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
                                Err(e) => warn!("failed to load WARC dedup file {}: {}", dedup_file, e),
                            }
                        }
                        retriever.warc = Some(w);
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

    /// Shared retry loop for `retrieve_with_retry` /
    /// `retrieve_new_chain_with_retry`.
    fn retry_loop(
        &mut self,
        url: &str,
        reset_chain: bool,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        if reset_chain {
            self.chain_redirect_count = 0;
            self.chain_output_path = None;
            // A fresh chain also starts with an unsuspended method (wget
            // retr.c SUSPEND_METHOD scope is one retrieve_url chain).
            self.redirect_method_suspended = false;
        }
        let parsed = ParsedUrl::parse(url).map_err(RetrieveError::Protocol)?;
        // wget 语义：--tries=0 表示无限重试（retr.c 中 opt.tries==0 时
        // count >= opt.tries 永不成立；帮助文本 "0 for unlimited"）。
        // 此前 0..0 会一次都不尝试。
        let max_tries = if self.config.tries == 0 {
            u32::MAX
        } else {
            self.config.tries
        };

        let mut last_error = None;

        for attempt in 0..max_tries {
            // Reset state for each retry attempt (redirect_count etc. should not persist)
            let mut state = ProtocolState {
                retry_count: attempt,
                ..Default::default()
            };

            match self.retrieve_inner(&parsed, &mut state, None) {
                Ok(outcome) => return Ok(outcome),
                Err(e) => {
                    let retryable = is_retryable(&e, &self.config);
                    if retryable && attempt + 1 < max_tries {
                        let wait = self.calculate_backoff(attempt);
                        info!("retry {} after {:?}: {}", attempt + 1, wait, e);
                        std::thread::sleep(wait);
                        last_error = Some(e);
                        continue;
                    }
                    last_error = Some(e);
                    break;
                }
            }
        }

        Err(last_error.unwrap_or(RetrieveError::Protocol(
            WgetError::Other("unknown error".into()),
        )))
    }

    /// Retrieve a URL that has already been parsed, with an optional referer.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL to download.
    /// * `referer` - Optional referer URL string.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` on success.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the download fails.
    fn retrieve_parsed(
        &mut self,
        url: &ParsedUrl,
        referer: Option<&str>,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let mut state = ProtocolState::default();
        self.retrieve_inner(url, &mut state, referer)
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

        // Wait before download if --wait is set
        if let Some(wait_duration) = self.config.wait {
            if state.retry_count == 0 {
                // Only wait on first attempt, not on retries
                debug!("waiting {:?} before download", wait_duration);
                std::thread::sleep(wait_duration);
            }
        }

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

        // When file exists and will be overwritten, rotate the old file into
        // backups (file -> file.1 -> file.2 -> ... -> file.N) while still
        // writing the new content to the original path — matches GNU wget
        // --backups behavior.
        if output_path.exists() {
            let n_backups = self.config.backups.unwrap_or(0);
            if n_backups > 0 {
                debug!("file exists, rotating backups for: {:?}", output_path);
                rotate_backups(&output_path, n_backups);
            }
        }

        let resume_pos = self.compute_resume_position(&output_path)?;
        state.resume_position = resume_pos;

        let mut opts = self.build_request_options(&effective_url, referer, Some(resume_pos));
        self.pending_method = opts.method;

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

    /// Retrieve an FTP URL through an HTTP proxy.
    ///
    /// Mirrors GNU wget's `ftp_retr_http_loop` (ftp.c): the proxy is sent
    /// `GET ftp://[user[:pass]@]host[:port]/path HTTP/1.1` with an absolute
    /// request URI, and the proxy performs the FTP transfer itself. Proxy
    /// credentials are sent as Basic auth (http.c:1962-1970). Resume is
    /// impossible through the proxy (no REST support), so the file is
    /// always fetched whole. `Connection: close` keeps the exchange
    /// one-shot — FTP proxying is rare enough that pooling adds no value.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` on connection, protocol, or file errors.
    fn retrieve_ftp_via_http_proxy(
        &mut self,
        url: &ParsedUrl,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let start = Instant::now();
        let proxy = resolve_proxy(url, &self.config);
        info!("using FTP-over-HTTP proxy {}:{}", proxy.host, proxy.port);

        // Absolute ftp:// URI for the proxy. wget includes the URL's
        // userinfo in the request target (ftp.c:452-470).
        let mut target = "ftp://".to_string();
        if let Some(ref user) = url.user {
            target.push_str(user);
            if let Some(ref pass) = url.password {
                target.push(':');
                target.push_str(pass);
            }
            target.push('@');
        }
        target.push_str(&url.host);
        target.push(':');
        target.push_str(&url.port.to_string());
        target.push_str(&url.full_path());

        let mut req = HttpRequest::new(
            ut_core::types::HttpMethod::Get,
            target,
            url.host_header(),
        );
        let user_agent = self.config.http.user_agent.as_deref().unwrap_or(ut_core::config::DEFAULT_USER_AGENT);
        req.header("User-Agent", user_agent);
        req.header("Accept", "*/*");
        req.header("Connection", "close");
        // Proxy authentication (Basic), distinct from the FTP target's creds.
        // 协议审查 X2：仅有用户名时也发 Basic（密码按空处理），此前
        // 缺密码即静默不发。
        if let Some(ref user) = proxy.user {
            let pass = proxy.password.as_ref().map(|p| p.as_str()).unwrap_or("");
            let creds = crate::utils::base64_encode(&format!("{}:{}", user.as_str(), pass));
            req.header("Proxy-Authorization", format!("Basic {}", creds));
        }

        let mut stream = self.create_tcp_stream(&proxy.host, proxy.port)?;
        stream
            .write_all(&req.serialize().map_err(RetrieveError::Io)?)
            .map_err(RetrieveError::Io)?;
        stream.flush().map_err(RetrieveError::Io)?;

        let (response, leftover) = read_response_head(&mut stream)?;
        if response.status_code != 200 {
            // A proxy that cannot reach the FTP server typically answers
            // 404/502/504; surface the status like an HTTP error.
            return Err(RetrieveError::Protocol(WgetError::Http {
                status: response.status_code,
                message: format!("FTP proxy error for {}", url.display()),
            }));
        }

        // Open the output file (full download; no resume through a proxy).
        let file = crate::utils::open_output_file(output_path, true, false)
            .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, output_path)))?;
        let mut rate_writer = apply_rate_limit(file, self.config.limit_rate);

        let total_size = if self.config.ignore_length {
            None
        } else {
            response.content_length()
        };
        self.progress.reset();
        self.progress.begin_with_output_path(
            &url.display(),
            &output_path.to_string_lossy(),
            total_size,
            Some(0),
        );

        // The response head reader may have consumed body bytes that
        // arrived in the same TCP segment as the head — feed them back
        // before reading from the socket, or the body appears truncated.
        let body_reader: Box<dyn Read + Send> = if leftover.is_empty() {
            Box::new(stream)
        } else {
            Box::new(std::io::Cursor::new(leftover).chain(stream))
        };
        let mut source = BodySource::Plain(body_reader);
        let body_result = stream_response_body(
            &mut source,
            &mut rate_writer,
            &response,
            self.progress.as_mut(),
            0,
            self.config.ignore_length,
        )?;

        let elapsed = start.elapsed();
        self.progress.finish(ut_progress::FinishStatus::Success {
            downloaded: body_result.bytes,
            elapsed,
        });

        let result = BodyResult {
            bytes_read: body_result.bytes,
            elapsed: start.elapsed(),
            local_file: if self.config.delete_after { None } else { Some(output_path.to_path_buf()) },
            content_type: response.headers.content_type().map(|s| s.to_string()),
        };
        Ok(RetrieveOutcome::Success(result))
    }

    /// Perform an HTTP or HTTPS download.
    fn retrieve_http(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let start = Instant::now();
        let (cookie_str, creds, req) = self.prepare_request(url, opts);

        debug!("HTTP request: {} {}", req.method, req.path);
        self.log_request_phase(url, &req);

        // Try HTTP/2 if enabled and applicable. On success the real response
        // (status/headers/body) flows into the same handling as HTTP/1.1 below
        // (server-response, cookies, redirects, auth, file writing). Any failure
        // falls back to HTTP/1.1.
        let response = self.send_request(url, &req)?;

        self.log_response_phase(&response);

        // Cookie + HSTS processing runs for EVERY response, including
        // spider/HEAD ones — wget handles Set-Cookie (http.c:3535-3561)
        // and Strict-Transport-Security (http.c:3676-3690) in gethttp
        // regardless of --spider. The previous spider early-return below
        // skipped both.
        self.update_session_state(url, &response);

        // 304 Not Modified：无论 spider 与否都是"文件未变"（wget 的
        // 304 处理先于 spider 分支；架构 H-4 后 304 不再被 is_redirect
        // 吞掉，需在此显式处理）。304 body 实际为 header-only，按
        // keep-alive 纪律小 body 排空后连接可复用。
        if response.not_modified() {
            self.discard_pending_body(&response, 64 * 1024);
            self.progress.finish(ut_progress::FinishStatus::NotModified(None));
            return Ok(RetrieveOutcome::NotModified);
        }

        // Spider mode: if response is successful, report file exists and return
        // without downloading the body (matches wget --spider behavior).
        // Redirects are handled in the redirect block below so the spider does
        // follow the chain (wget --spider follows redirects too).
        if self.config.recursive.spider && !response.is_redirect() {
            if response.status_code >= 200 && response.status_code < 300 {
                // wget-compatible spider output via i18n (GNU wget http.c:
                // "Remote file exists."); the previous hardcoded Chinese
                // bypassed the i18n system entirely.
                eprintln!("{}", ut_core::i18n::translate("utwget.spider_exists"));
                return Ok(RetrieveOutcome::SpiderOnly);
            } else {
                return Err(RetrieveError::Response(WgetError::Http {
                    status: response.status_code,
                    message: response.reason.clone(),
                }));
            }
        }

        // Authentication retry loop (up to 3 rounds for NTLM's extra
        // round trip) — see handle_auth_retry.
        let response = self.handle_auth_retry(url, opts, state, response, cookie_str.as_deref(), creds.as_ref())?;

        let ct = response.headers.content_type().map(|s| s.to_string());
        let resp_meta = self.http_response_to_meta(&response, ct.as_deref());

        // 架构 H-4：仅在有 Location 时才进入重定向处理——wget 对无
        // Location 的 3xx 按普通响应继续（http.c），原实现会构造
        // Redirected(原 URL) 触发同一 URL 循环重取直至 max-redirect。
        if response.is_redirect() && response.location().is_some() {
            return self.handle_redirect(url, opts, state, &response);
        }

        // -N fallback: the server may have IGNORED If-Modified-Since and
        // answered 200 with the full entity. GNU wget compares the remote
        // Last-Modified against the local timestamp and (when known) the
        // local size: remote not newer + sizes match → nothing to retrieve
        // (http.c:4003-4026 "Server file has not changed on remote server
        // since last download."). The previous behavior unconditionally
        // re-downloaded and overwrote the local file. `if_modified_since`
        // being set implies the local file existed when the request was
        // built (build_request_options derives it from its mtime).
        if self.config.timestamping && self.config.if_modified_since {
            if let (Some(local_t), Some(remote_lm)) =
                (opts.if_modified_since, resp_meta.last_modified)
            {
                if remote_lm <= local_t {
                    let local_len = fs::metadata(output_path).map(|m| m.len()).ok();
                    let remote_len = response.content_length();
                    // wget: (contlen == -1 || contlen == orig_file_size)
                    let size_ok = match (remote_len, local_len) {
                        (Some(r), Some(l)) => r == l,
                        (None, _) => true,
                        (Some(_), None) => false,
                    };
                    if size_ok {
                        info!(
                            "Server file not newer than local file {} -- not retrieving.",
                            output_path.display()
                        );
                        self.discard_pending_body(&response, 64 * 1024);
                        // 架构 #11：-N 跳过用 wget 专属文案（含本地路径）
                        self.progress.finish(ut_progress::FinishStatus::NotModified(
                            Some(ut_progress::status::timestamp_skip_line(output_path)),
                        ));
                        return Ok(RetrieveOutcome::NotModified);
                    }
                }
            }
        }

        // For 4xx errors (except 416 Range Not Satisfiable), never save the body
        // to match wget behavior: error responses are not written to disk.
        // --content-on-error overrides this and keeps the error body.
        if response.is_client_error()
            && response.status_code != 416
            && !opts.content_on_error
        {
            self.progress.finish(ut_progress::FinishStatus::Error(format!(
                "错误 {}：{}。",
                response.status_code,
                response.reason
            )));
            return Err(RetrieveError::Response(WgetError::Http {
                status: response.status_code,
                message: response.reason.clone(),
            }));
        }

        if response.is_server_error() && !opts.content_on_error {
            return Err(RetrieveError::Response(WgetError::Http {
                status: response.status_code,
                message: response.reason.clone(),
            }));
        }

        // 架构 #4（功能实测）：长度/保存行移到错误与重定向分流**之后**——
        // 404 等错误响应不会先打印"长度/正在保存至"再报错（输出流
        // 自相矛盾）；wget 仅在真正要保存时打印（http.c）。
        self.log_transfer_plan(&response, output_path, state.resume_position);

        // Content-Disposition 文件名、目录创建（--no/--force-directories）
        // 与 --unlink：见 resolve_output_location（架构 M3）。
        let output_path = self.resolve_output_location(&response, output_path)?;


        // Handle --start-pos: use configured start position or computed resume position
        let mut effective_resume_pos = self.config.start_position.unwrap_or(state.resume_position);
        state.resume_position = effective_resume_pos;

        // Validate the resume offset against the actual response.
        //
        // - 416 Range Not Satisfiable: the local file already covers the
        //   requested range (wget treats this as "file already fully
        //   retrieved; nothing to do"). Never write the 416 body to the file.
        if response.status_code == 416 {
            // 416: the local file already covers the requested range —
            // drain the (small) body and keep the connection alive.
            self.discard_pending_body(&response, 64 * 1024);
            self.progress.finish(ut_progress::FinishStatus::NotModified(None));
            let result = BodyResult {
                bytes_read: 0,
                elapsed: start.elapsed(),
                local_file: (!self.config.delete_after).then(|| output_path.to_path_buf()),
                content_type: response.headers.content_type().map(|s| s.to_string()),
            };
            return Ok(RetrieveOutcome::Success(result));
        }
        // - 200 (server ignored our Range): the response is the full entity.
        //   If the local file already has that many bytes it is complete;
        //   otherwise restart from scratch instead of appending the full
        //   body to the partial file (which would corrupt it).
        //   架构 H-12：完整性判定用 wget 的 `restval >= contlen` 语义
        //   （http.c:4030——本地文件不小于远端即视为已完整）；此前用
        //   严格相等，本地文件比远端大时（远端文件被截断/替换为更小
        //   版本）会重启下载而非判定完整。
        else if effective_resume_pos > 0 && response.status_code == 200 {
            let remote_len = response.content_length();
            let complete = remote_len.map(|len| effective_resume_pos >= len).unwrap_or(false);
            if !complete {
                warn!(
                    "server ignored Range request, restarting download of {} from scratch",
                    output_path.display()
                );
                effective_resume_pos = 0;
                state.resume_position = 0;
            } else {
                self.progress.finish(ut_progress::FinishStatus::AlreadyExists);
                let result = BodyResult {
                    bytes_read: 0,
                    elapsed: start.elapsed(),
                    local_file: if self.config.delete_after { None } else { Some(output_path.to_path_buf()) },
                    content_type: resp_meta.content_type.clone(),
                };
                return Ok(RetrieveOutcome::Success(result));
            }
        }
        // - 206 (Partial Content): verify the server honored our exact offset.
        //   If Content-Range does not start where we asked, bail out: the
        //   response body is only the tail fragment the server chose to send,
        //   and falling through to the truncated open below would destroy the
        //   existing file and replace it with that fragment (P0-5). GNU wget
        //   quits with RANGEERR and leaves the local file untouched
        //   (http.c:4056-4063).
        else if effective_resume_pos > 0 && response.status_code == 206 {
            let server_start = response.content_range_start();
            if server_start != Some(effective_resume_pos) {
                warn!(
                    "server returned Content-Range {:?}, requested resume from {}; \
                     the Range request was misunderstood by the server, quitting \
                     (local file left untouched)",
                    server_start, effective_resume_pos
                );
                return Err(RetrieveError::Response(WgetError::RangeMismatch));
            }
        }

        let resume_for_open = effective_resume_pos;

        // GNU wget treats -O - as "write to stdout". When output_document
        // is "-", we write the body to stdout instead of opening a file.
        let write_to_stdout = output_path == std::path::Path::new("-");

        let mut file: Box<dyn io::Write> = if write_to_stdout {
            Box::new(io::BufWriter::with_capacity(IO_BUFFER_SIZE, io::stdout()))
        } else {
            Box::new(
                io::BufWriter::with_capacity(
                    IO_BUFFER_SIZE,
                    crate::utils::open_output_file(&output_path, resume_for_open == 0, resume_for_open > 0)
                        .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, &output_path)))?,
                )
            )
        };

        // Use Content-Length for progress, unless ignore_length is set
        let total_size = if self.config.ignore_length {
            None
        } else {
            resp_meta.content_length.and_then(|cl| cl.checked_add(effective_resume_pos))
        };

        self.progress.reset();
        self.pending_resume_for_bar = Some(effective_resume_pos);
        self.progress.begin_with_output_path(&url.display(), &output_path.to_string_lossy(), total_size, Some(effective_resume_pos));

        // --save-headers: prepend the raw response head to the OUTPUT file
        // ahead of the body (GNU wget http.c:1709-1712 writes `head` into
        // fp when restval == 0), not a `.headers` sidecar file. Only for
        // fresh downloads — a resumed file must not grow a second head.
        if self.config.http.save_headers && resume_for_open == 0 {
            let mut head = format!(
                "{} {} {}\r\n",
                response.version, response.status_code, response.reason
            );
            for (k, v) in response.headers.iter() {
                head.push_str(&format!("{}: {}\r\n", k, v));
            }
            head.push_str("\r\n");
            file.write_all(head.as_bytes()).map_err(RetrieveError::Io)?;
        }

        let mut body_bytes_read = 0u64;
        if let Some((leftover, mut source)) = self.pending_body_reader.take() {
            // HEAD responses have no body (RFC 7230 §3.3). Skip body
            // reading entirely to avoid hanging on a non-existent body
            // when the server sends Content-Length but no data.
            if self.pending_method == ut_core::types::HttpMethod::Head {
                debug!("HEAD response: skipping body read");
                // Drain any leftover bytes (should be empty for HEAD).
                body_bytes_read = 0;
                // Connection is reusable (no body to drain).
                if self.pending_keep_alive {
                    if let Some((host, port)) = self.pending_return_info.take() {
                        match source {
                            BodySource::Tls(mut t) => {
                                if let Some(conn) = t.take_inner() {
                                    self.connection_pool.put_tls(&host, port, conn);
                                }
                            }
                            BodySource::Tcp(tcp) => {
                                self.connection_pool.put_tcp(&host, port, tcp);
                            }
                            _ => {}
                        }
                    }
                }
            } else {
            // Determine if the response body is compressed (Content-Encoding).
            // If so, wrap the writer in a flate2 decompressor so that compressed
            // bytes read from the transport are decompressed before hitting disk.
            // This must happen AFTER de-chunking (handled inside stream_response_body),
            // since Content-Encoding applies to the entity body, not the transfer.
            // 决策三重门控见 should_decompress_gzip（架构 H-5）。
            let encoding = response.headers.get("Content-Encoding");
            let writer: Box<dyn io::Write> = match encoding {
                #[cfg(feature = "compression")]
                Some(e) if crate::utils::should_decompress_gzip(
                    Some(e),
                    self.config.compression,
                    &url.file,
                ) => {
                    debug!("decompressing gzip response body");
                    Box::new(flate2::write::GzDecoder::new(file))
                }
                _ => Box::new(file),
            };

            // 限速：将 writer 用 RateLimitedWriter 包装，使 --limit-rate
            // 对 HTTP/HTTPS 下载也生效（此前仅 FTP 路径应用了限速）。
            let mut writer: Box<dyn io::Write> =
                apply_rate_limit(writer, self.config.limit_rate);

            let stream_result = stream_response_body(
                &mut io::Cursor::new(leftover).chain(&mut source),
                &mut writer,
                &response,
                &mut *self.progress,
                state.resume_position,
                self.config.ignore_length,
            );
            // Flush the (possibly decompressing) writer before dropping, so all
            // pending decompressed bytes are written to the underlying file.
            // A flush failure (e.g. disk full) means the file on disk is
            // truncated. Propagate this as an error so the caller doesn't
            // report a "successful" download with a truncated file.
            if let Err(e) = writer.flush() {
                log::warn!("flush error after body write: {}", e);
                self.pending_return_info = None;
                self.pending_keep_alive = false;
                return Err(RetrieveError::Io(e));
            }
            // On success, try to return the connection to the pool for Keep-Alive.
            // On error, drop the connection (do not reuse potentially-broken connections).
            match stream_result {
                Ok(result) => {
                    body_bytes_read = result.bytes;
                    // Only reuse the connection if the body was fully drained
                    // (Content-Length complete or chunked terminator). EOF-delimited
                    // or truncated bodies mean the server closed the connection;
                    // attempting to reuse it would yield stale bytes or immediate EOF.
                    if self.pending_keep_alive && result.connection_reusable {
                        if let Some((host, port)) = self.pending_return_info.take() {
                            match source {
                                BodySource::Tls(mut t) => {
                                    if let Some(conn) = t.take_inner() {
                                        debug!("returning TLS connection to pool for {}:{}", host, port);
                                        self.connection_pool.put_tls(&host, port, conn);
                                    }
                                }
                                BodySource::Tcp(tcp) => {
                                    debug!("returning TCP connection to pool for {}:{}", host, port);
                                    self.connection_pool.put_tcp(&host, port, tcp);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Err(err) => {
                    // Body read failed: connection may be in an inconsistent state.
                    // Discard it (do not return to pool) and propagate the error.
                    self.pending_return_info = None;
                    self.pending_keep_alive = false;
                    return Err(err);
                }
            }
            } // end else (non-HEAD)
        }
        // Note: file (wrapped in BufWriter, possibly in a decompressor) was
        // flushed and dropped inside the if-let above. If pending_body_reader
        // was None, file is dropped at end of function with no data to write.

        let elapsed = start.elapsed();
        self.finalize_success(url, &response, &resp_meta, &output_path, body_bytes_read, elapsed, state)
    }

    // ─────────────────────────────────────────────────────────────
    // retrieve_http 的阶段方法（架构 M3：原 913 行巨型函数按阶段拆分，
    // 每个方法对应一个职责边界；控制流与提取前逐行等价）。
    // ─────────────────────────────────────────────────────────────

    /// Content-Disposition 文件名覆盖（--content-disposition）、目录创建
    /// （--no-directories / --force-directories / 默认逐级创建）与
    /// --unlink 预删除。返回最终输出路径。
    fn resolve_output_location(
        &mut self,
        response: &HttpResponse,
        output_path: &Path,
    ) -> Result<PathBuf, RetrieveError> {
        // Determine output path, considering Content-Disposition header.
        // 架构 H-1：用户显式指定 -O/--output-document 时忽略 CD（GNU
        // wget http.c:2319 同语义——-O 是用户的明确意图，服务器返回的
        // 文件名不得覆盖它，包括 -O - 写 stdout 的场景）。CD 仅在
        // 输出路径为自动推导时生效。
        let output_path = if self.config.content_disposition
            && self.config.output_document.is_none()
        {
            // Try to get filename from Content-Disposition header
            let content_disp_filename = response.headers.get("Content-Disposition")
                .and_then(parse_content_disposition);

            if let Some(ref filename) = content_disp_filename {
                // Sanitize filename to prevent path traversal attacks
                let safe_filename = sanitize_filename(filename);
                debug!("using filename from Content-Disposition: {} (sanitized from: {})", safe_filename, filename);
                let mut new_path = output_path.parent().unwrap_or(Path::new(".")).to_path_buf();
                new_path.push(&safe_filename);
                new_path
            } else {
                output_path.to_path_buf()
            }
        } else {
            output_path.to_path_buf()
        };

        // Handle directory creation based on --no-directories / --force-directories
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                if self.config.no_directories {
                    // --no-directories: don't create directory hierarchy
                    // Only create if parent already exists
                    if !parent.exists() {
                        return Err(RetrieveError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("directory {} does not exist (--no-directories)", parent.display())
                        )));
                    }
                } else {
                    // --force-directories 或默认路径：创建目录层级。
                    // 逐级拒绝符号链接组件（架构 SS-3）：create_dir_all
                    // 会跟随中间符号链接，多用户机器上预置
                    // `out/host/dir -> ~/.ssh` 可劫持整个下载树。
                    crate::utils::create_dir_all_nofollow(parent).map_err(|e| {
                        RetrieveError::Io(io::Error::new(e.kind(), format!("cannot create {:?}: {}", parent, e)))
                    })?;
                }
            }
        }

        // Remove existing file if --unlink is set
        if self.config.unlink && output_path.exists() {
            fs::remove_file(&output_path).map_err(RetrieveError::Io)?;
        }

        Ok(output_path)
    }

    /// 下载成功收尾：进度完成行、配额检查、服务器时间戳、WARC 记录、
    /// xattr、--adjust-extension 重命名、下载注册表（--convert-links）、
    /// --preserve-permissions、--delete-after，构造 Success outcome。
    // 参数面 = 成功收尾上下文（架构 M3 拆分保持行为优先）。
    #[allow(clippy::too_many_arguments)]
    fn finalize_success(
        &mut self,
        url: &ParsedUrl,
        response: &HttpResponse,
        resp_meta: &ResponseMeta,
        output_path: &Path,
        body_bytes_read: u64,
        elapsed: std::time::Duration,
        state: &mut ProtocolState,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        // 架构 #2（功能实测）：-nv 的 wget 一行式结果
        // （retr.c:1068: "TIMESTAMP URL:size [..] -> "file" [1]"）。
        // Silent 进度条不打印 finish 行，这里补上单行摘要。
        if !self.config.quiet && self.config.verbose == 0 {
            let total_shown = resp_meta.content_length.unwrap_or(body_bytes_read);
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            eprintln!(
                "{} URL:{} [{}/{}] -> \"{}\" [1]",
                ts,
                url.display(),
                body_bytes_read,
                total_shown,
                output_path.display()
            );
        }
        // 架构 #12：finish 的 downloaded 含续传起点（wget 显示
        // [102400/102400] 全量计数）。
        self.progress.finish(ut_progress::FinishStatus::Success {
            downloaded: body_bytes_read + self.pending_resume_for_bar.take().unwrap_or(0),
            elapsed,
        });

        self.add_downloaded(body_bytes_read);
        if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
            // 架构 F7：配额超限中止（wget QUOTEXC），此前仅 warn。
            return Err(RetrieveError::Protocol(WgetError::QuotaExceeded {
                downloaded: self.session_downloaded(),
                quota: self.config.quota.unwrap_or(0),
            }));
        }
        state.last_content_length = Some(body_bytes_read);
        state.head_done = true;

        self.apply_server_timestamp(output_path, resp_meta);

        #[cfg(feature = "warc")]
        self.write_warc_record(&url.display(), response, resp_meta, output_path);

        // Set extended attributes if enabled
        if self.config.xattr {
            let metadata = crate::xattr::FileMetadata {
                url: url.display(),
                content_type: resp_meta.content_type.clone(),
                last_modified: resp_meta.last_modified.as_ref().map(|dt| dt.to_rfc2822()),
                etag: resp_meta.etag.clone(),
            };
            if let Err(e) = crate::xattr::set_xattr(output_path, &metadata) {
                log::warn!("failed to set xattr on {}: {}", output_path.display(), e);
            }
        }

        // Adjust file extension based on Content-Type if --adjust-extension is set.
        // This renames the file on disk, so it must happen before the registry
        // records the local path (used later by --convert-links).
        let final_output_path = if self.config.adjust_extension {
            adjust_file_extension(output_path, resp_meta.content_type.as_deref())
        } else {
            output_path.to_path_buf()
        };

        // Register the *final* local path so link conversion resolves to it.
        self.registry().register_download(&url.display(), &final_output_path);
        // Track Content-Type-classified documents for --convert-links
        // (wget's downloaded_html_set / downloaded_css_set, convert.c:197-198):
        // a page served as `index.php` or extensionless must still be
        // converted. The conversion loop falls back to extension checks for
        // non-HTTP sources (e.g. FTP).
        if let Some(ct) = resp_meta.content_type.as_deref() {
            let ct_lc = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if ct_lc == "text/html" || ct_lc == "application/xhtml+xml" {
                self.registry().mark_html(&final_output_path);
            } else if ct_lc == "text/css" {
                self.registry().mark_css(&final_output_path);
            }
        }

        // Preserve permissions if enabled
        if self.config.preserve_permissions {
            // For HTTP, we don't have direct permission info, use default
            let perms = crate::xattr::RemotePermissions::default();
            if let Err(e) = crate::xattr::apply_permissions(&final_output_path, &perms) {
                log::warn!("failed to set permissions on {}: {}", final_output_path.display(), e);
            }
        }

        // Delete file after download if --delete-after is set
        if self.config.delete_after {
            if let Err(e) = fs::remove_file(&final_output_path) {
                warn!("failed to delete file after download: {}", e);
            }
        }

        let result = BodyResult {
            bytes_read: body_bytes_read,
            elapsed,
            local_file: if self.config.delete_after { None } else { Some(final_output_path) },
            content_type: resp_meta.content_type.clone(),
        };

        Ok(RetrieveOutcome::Success(result))
    }

    /// 准备初始请求：清理过期 Cookie、解析凭据、构建抢先式认证头
    /// （--auth-no-challenge 或本会话已 401 过的 host，wget
    /// maybe_send_basic_creds，http.c:421-460）并构建 HTTP 请求。
    fn prepare_request(
        &mut self,
        url: &ParsedUrl,
        opts: &RequestOptions,
    ) -> (Option<String>, Option<ut_core::types::Credentials>, HttpRequest) {
        // Remove expired cookies before each request
        let cookie_str = {
            let mut jar = self.cookie_jar.lock().unwrap_or_else(|e| e.into_inner());
            jar.remove_expired();
            jar.serialize_for_header(&url.host, &url.path, url.scheme)
        };
        let creds = self.resolve_credentials(url);
        let auth_header = if opts.auth_without_challenge {
            if let Some(ref c) = creds {
                let method = opts.method.as_str();
                self.auth_dispatcher.preemptive_auth(c, &url.full_path(), method)
            } else {
                None
            }
        } else if self
            .basic_authed_hosts
            .contains(&basic_auth_host_key(&url.host, url.port))
        {
            // Preemptive Basic for a host that already completed a 401
            // exchange in this session (wget maybe_send_basic_creds,
            // http.c:421-460) — saves the repeated challenge round-trip.
            creds.as_ref().map(|c| {
                format!(
                    "Basic {}",
                    base64_encode(&format!("{}:{}", c.username, c.password.as_str()))
                )
            })
        } else {
            None
        };

        let req = build_request(
            url,
            &self.config,
            &opts.headers,
            Some(opts.method),
            opts.post_data.clone().or(opts.body_data.clone()),
            opts.range_start,
            opts.if_modified_since.as_ref(),
            opts.if_none_match.as_deref(),
            cookie_str.as_deref(),
            auth_header.as_deref(),
            opts.use_proxy,
        );
        (cookie_str, creds, req)
    }

    /// 请求阶段 UI：时间戳行、--debug 请求头打印（脱敏）、DNS 解析与
    /// 连接显示。纯显示，无状态修改。
    fn log_request_phase(&self, url: &ParsedUrl, req: &HttpRequest) {
        // 架构 #2（功能实测）：-nv（verbose==0）时抑制横幅/DNS/连接
        // 显示——wget -nv 仅保留每 URL 一行结果（wget 文案 gate:
        // opt.verbose）。此前这些行只 gate --quiet，-nv 无效。
        if !self.config.quiet && self.config.verbose > 0 {
            let now = Local::now();
            let display_url = url.display().trim_end_matches('#').to_string();
            eprintln!("--{}--  {}", now.format("%Y-%m-%d %H:%M:%S"), display_url);
        }

        // Debug: show request headers (mask sensitive values)
        if self.config.debug {
            eprintln!("---请求头---");
            eprintln!("{} {} HTTP/1.1", req.method, req.path);
            eprintln!("Host: {}", url.host);
            for (key, value) in req.headers.iter() {
                let display_value = if key.eq_ignore_ascii_case("Authorization")
                    || key.eq_ignore_ascii_case("Proxy-Authorization")
                {
                    // Mask credentials: show scheme but hide the actual token
                    let parts: Vec<&str> = value.splitn(2, ' ').collect();
                    if parts.len() == 2 {
                        format!("{} ****", parts[0])
                    } else {
                        "****".to_string()
                    }
                } else if key.eq_ignore_ascii_case("Cookie")
                    || key.eq_ignore_ascii_case("Set-Cookie")
                {
                    // Session cookies are credentials too — mask the value
                    // (M-security: the previous code echoed them verbatim,
                    // leaking sessions into pasted debug logs).
                    "****".to_string()
                } else {
                    value.clone()
                };
                eprintln!("{}: {}", key, display_value);
            }
            eprintln!("---请求头结束---");
        }

        // 架构 #2：DNS/连接显示同样受 -nv 抑制
        if !self.config.quiet && self.config.verbose > 0 {
            let host = &url.host;
            let port = url.port;
            // 架构 #10（功能实测）：IP 字面量无 DNS 解析——wget 跳过
            // "正在解析主机"步骤直接显示连接行。
            if url.host.parse::<std::net::IpAddr>().is_ok() {
                eprintln!("正在连接 {}|{}|:{}... ", host, host, port);
                eprintln!("已连接。");
                return;
            }
            eprint!("正在解析主机 {} ({})... ", host, host);
            // Resolve through the shared DNS cache (M24): the display path
            // previously called to_socket_addrs() directly, doubling every
            // download's DNS traffic (the connect path caches; this one
            // didn't).
            let resolved = if self.config.no_dns_cache {
                crate::dns::resolve_with_timeout(
                    host,
                    port,
                    self.config.dns_timeout.or(self.config.timeout),
                )
            } else {
                match crate::dns::cache_lookup(host, port) {
                    Some(addrs) => Ok(addrs),
                    None => {
                        let result = crate::dns::resolve_with_timeout(
                            host,
                            port,
                            self.config.dns_timeout.or(self.config.timeout),
                        );
                        if let Ok(ref addrs) = result {
                            if !addrs.is_empty() {
                                crate::dns::cache_insert(host, port, addrs.clone());
                            }
                        }
                        result
                    }
                }
            };
            let first_ip = match resolved {
                Ok(addrs) => {
                    let ip_list: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
                    let first = ip_list.first().cloned().unwrap_or_default();
                    eprintln!("{}", ip_list.join(", "));
                    first
                }
                Err(_) => {
                    eprintln!("（解析失败）");
                    String::new()
                }
            };

            eprint!("正在连接 {} ({})|{}|:{}... ", host, host, first_ip, port);
            eprintln!("已连接。");
        }
    }

    /// 发送请求：优先 HTTP/2（feature 门控，连接失败回退 HTTP/1.1；
    /// 请求已发出后的错误是终态——静默重试会双重执行非幂等方法）。
    /// 副作用：设置 pending_body_reader / pending_keep_alive /
    /// pending_return_info，供正文读取阶段消费。
    fn send_request(&mut self, url: &ParsedUrl, req: &HttpRequest) -> Result<HttpResponse, RetrieveError> {
        #[cfg(feature = "http2")]
        {
            let mut h2_response: Option<(HttpResponse, H2BodyStream)> = None;
            // HTTP/2 streaming (arch item 2): bodies stream to disk through
            // H2BodyStream — no in-memory cap, so EVERY method (GET/HEAD/
            // POST/PUT/DELETE) is eligible. The fallback boundary is exactly
            // "request not yet sent" (connect errors → HTTP/1.1) vs "sent"
            // (send errors → terminal): transparently re-running after the
            // request went out would double-execute non-idempotent methods.
            if crate::h2_integration::should_use_http2(url, &self.config) {
                debug!("attempting HTTP/2 for {}", url.display());
                match crate::h2_integration::H2Retriever::connect(url, &self.config) {
                    Ok(mut h2_retriever) => match h2_retriever.send_request_streaming(req) {
                        Ok((r, reader)) => {
                            info!("HTTP/2 response {} for {}", r.status_code, url.display());
                            h2_response = Some((r, reader));
                        }
                        // The request went out; a silent HTTP/1.1 retry
                        // here would double-execute it. Terminal.
                        Err(e) => {
                            return Err(e);
                        }
                    },
                    Err(e) => {
                        debug!("HTTP/2 connection failed, falling back to HTTP/1.1: {}", e);
                    }
                }
            }
            match h2_response {
                Some((r, reader)) => {
                    // The body streams from the h2 RecvStream — no buffering.
                    self.pending_body_reader =
                        Some((Vec::new(), BodySource::Plain(Box::new(reader))));
                    self.pending_return_info = None;
                    self.pending_keep_alive = false;
                    Ok(r)
                }
                None => {
                    let (r, leftover, source, return_info) = self.do_http_request(req, url)?;
                    self.pending_keep_alive = r.keep_alive() && return_info.is_some();
                    self.pending_return_info = return_info;
                    self.pending_body_reader = Some((leftover, source));
                    Ok(r)
                }
            }
        }
        #[cfg(not(feature = "http2"))]
        {
            let (r, leftover, source, return_info) = self.do_http_request(req, url)?;
            self.pending_keep_alive = r.keep_alive() && return_info.is_some();
            self.pending_return_info = return_info;
            self.pending_body_reader = Some((leftover, source));
            Ok(r)
        }
    }

    /// 响应阶段 UI：--debug 响应头打印与 --server-response 头打印
    /// （LOG_ALWAYS 语义，绕过 --quiet；http.c:881/3491）。
    ///
    /// 审查（安全详评）：Set-Cookie 的值是会话令牌，-S/--debug 输出常被
    /// 粘贴进 issue/日志系统——只掩码值，保留 cookie 名与属性以便排障
    /// （请求侧早已掩码，此处对齐）。
    fn log_response_phase(&self, response: &HttpResponse) {
        if self.config.debug {
            eprintln!("---响应头---");
            eprintln!("{} {} {}", response.version, response.status_code, response.reason);
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                eprintln!("{}: {}", key, display);
            }
            eprintln!("---响应头结束---");
        }

        // Show server response headers if --server-response is enabled.
        // This must come BEFORE the spider early-return so that
        // `wget -S --spider` prints the headers (matching GNU wget).
        //
        // GNU wget prints the response via LOG_ALWAYS (http.c:881
        // print_response_line), so --server-response bypasses --quiet:
        // `wget -q -S` still shows the headers. All lines, including the
        // status line, are prefixed with two spaces (http.c:3491 passes
        // "  " as the prefix to print_server_response).
        if self.config.server_response {
            eprintln!("  {} {} {}", response.version, response.status_code, response.reason);
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                eprintln!("  {}: {}", key, display);
            }
        }
    }

    /// 会话状态更新：Set-Cookie 入 jar + HSTS 策略记录。
    /// 对每个响应执行（包括 spider/HEAD），wget 在 gethttp 中同样
    /// 不因 --spider 跳过（http.c:3535-3561 / 3676-3690）。
    fn update_session_state(&mut self, url: &ParsedUrl, response: &HttpResponse) {
        self.process_cookies(url, &response.headers);

        // Process HSTS policy from the Strict-Transport-Security header.
        // Only HTTPS responses can establish HSTS policy (RFC 6797 §8.1).
        #[cfg(feature = "hsts")]
        {
            if self.config.hsts.enabled && url.scheme == Scheme::Https {
                if let Some(sts) = response.headers.get("strict-transport-security") {
                    self.hsts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .add_from_header(&url.host, url.port, sts);
                }
            }
        }
    }

    /// 传输计划显示：Content-Length 摘要与"正在保存至"行。
    fn log_transfer_plan(&self, response: &HttpResponse, output_path: &Path, resume_from: u64) {
        // 架构 #2：-nv（verbose==0）抑制长度/保存行。
        if !self.config.quiet && self.config.verbose > 0 {
            if let Some(len) = response.content_length() {
                let human = ut_progress::format_size(len);
                let ct = response.headers.content_type().unwrap_or("unknown");
                // 架构 #12（功能实测）：-c 续传时显示"剩余 Y"
                //（wget http.c: "Length: 102400 (100K), 62400 remaining"）。
                let remaining = resume_from;
                if remaining > 0 && len > remaining {
                    eprintln!("长度：{} ({})，剩余 {} [{}]", len, human, len - remaining, ct);
                } else {
                    eprintln!("长度：{} ({}) [{}]", len, human, ct);
                }
            }

            // 保存目标显示完整路径——-O /dev/null 此前显示为 "null"
            //（file_name 截断）。
            // 架构 #13（功能实测）：-O - 写 stdout 时 wget 显示
            // "STDOUT"。
            let display_target = if output_path == std::path::Path::new("-") {
                "STDOUT".to_string()
            } else {
                format!("\"{}\"", output_path.display())
            };
            eprintln!("正在保存至: {}", display_target);
        }
    }

    /// 认证重试循环（401）。支持多轮往返的方案（NTLM 需要 2 次额外
    /// 交换），最多 3 轮。挑战按强度排序 NTLM > Digest > Bearer >
    /// Basic（wget http.c:2407-2445），防止向 `Basic, Digest` 并存的
    /// 服务器发送 Basic 降级。返回最终（可能已重试的）响应。
    // 参数面 = 401 重试上下文（url/opts/state/response/cookie/凭据），
    // 收拢为结构体属于后续 API 重构（架构 M3 拆分保持行为优先）。
    #[allow(clippy::too_many_arguments)]
    fn handle_auth_retry(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        mut response: HttpResponse,
        cookie_str: Option<&str>,
        creds: Option<&ut_core::types::Credentials>,
    ) -> Result<HttpResponse, RetrieveError> {
        let mut auth_round = 0u32;
        const MAX_AUTH_ROUNDS: u32 = 3;
        while response.status_code == 401 && creds.is_some() && auth_round < MAX_AUTH_ROUNDS {
            auth_round += 1;
            // Drain the 401 response body so the connection can go back to
            // the pool for the authenticated retry, instead of being
            // discarded by the pending_body_reader overwrite below (GNU
            // wget skip_short_body, http.c). Only bodies with a known,
            // bounded Content-Length are drained; anything else (chunked,
            // EOF-delimited, huge) drops the connection as before.
            self.discard_pending_body(&response, 64 * 1024);
            let www_auth = response.headers.www_authenticate();
            if www_auth.is_empty() {
                break;
            }
            // 架构 H-8：逐头解析——拼接会破坏 quoted-string 内含逗号的
            // realm（`Basic realm="a, b"`）。
            let mut challenges = AuthChallenge::from_www_authenticate_headers(&www_auth);
            // Try the strongest challenge first: NTLM > Digest > Basic
            // (GNU wget http.c:2407-2445 stops scanning at NTLM as "the
            // most secure" challenge). The previous header-order iteration
            // sent Basic credentials to a server advertising
            // `Basic, Digest` — a security downgrade. Stable sort keeps
            // the relative order of equal-strength challenges.
            challenges.sort_by_key(|c| match c.scheme {
                AuthScheme::Ntlm => 0,
                AuthScheme::Digest => 1,
                AuthScheme::Bearer => 2,
                AuthScheme::Basic => 3,
            });
            let mut auth_succeeded = false;
            for challenge in &challenges {
                // Log stale nonce — server says credentials are fine but nonce expired
                if challenge.stale == Some(true) {
                    debug!("nonce is stale for {}, retrying with new nonce", url.display());
                }
                if let Some(c) = creds {
                    if let Ok(Some(auth_val)) = self.auth_dispatcher.authenticate(
                        challenge,
                        c,
                        opts.method.as_str(),
                        &url.full_path(),
                        opts.post_data.as_deref(),
                    ) {
                        let retry_req = build_request(
                            url,
                            &self.config,
                            &opts.headers,
                            Some(opts.method),
                            opts.post_data.clone().or(opts.body_data.clone()),
                            opts.range_start,
                            opts.if_modified_since.as_ref(),
                            opts.if_none_match.as_deref(),
                            cookie_str,
                            Some(&auth_val),
                            opts.use_proxy,
                        );
                        response = {
                            let (r, leftover, source, return_info) = self.do_http_request(&retry_req, url)?;
                            self.pending_keep_alive = r.keep_alive() && return_info.is_some();
                            self.pending_return_info = return_info;
                            self.pending_body_reader = Some((leftover, source));
                            r
                        };
                        state.auth_finished = true;
                        self.update_session_state(url, &response);
                        auth_succeeded = true;
                        // Register Basic-authenticated hosts so later
                        // requests to the same host:port send credentials
                        // preemptively (wget register_basic_auth_host
                        // http.c:2500) — without the memory every request
                        // in a session/recursive crawl repeats the 401
                        // round-trip.
                        if challenge.scheme == AuthScheme::Basic {
                            self.basic_authed_hosts
                                .insert(basic_auth_host_key(&url.host, url.port));
                        }
                        break; // try next auth round (may be another 401 for NTLM)
                    }
                }
            }
            if !auth_succeeded {
                break; // no challenge succeeded, give up
            }
        }
        Ok(response)
    }

    /// 重定向处理（调用方保证 response.is_redirect()）。
    /// 链级计数（--max-redirect）、POST/303 方法降级（RFC 9110，
    /// wget http.c:3912-3933）、--https-only 降级阻断、跨主机/跨
    /// scheme 告警、私有 IP SSRF 告警与 --block-private-redirects
    /// 阻断、小 body 排空后连接复用。返回 Redirected(原始目标)。
    fn handle_redirect(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        response: &HttpResponse,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        state.redirect_count += 1;
        // Arch 6.6-8: also track the hop at SESSION level. The per-hop
        // ProtocolState dies between CLI-level follow-ups, so the check
        // below previously never accumulated; chain_redirect_count
        // survives across retrieve_with_retry calls within one chain
        // (reset only at chain start in retrieve()).
        self.chain_redirect_count += 1;
        if self.chain_redirect_count > self.config.max_redirect {
            self.chain_redirect_count = 0; // next independent download starts clean
            return Err(RetrieveError::Response(WgetError::TooManyRedirects {
                max: self.config.max_redirect,
            }));
        }
        if let Some(location) = response.location() {
            let redirect_url = url.merge(location).map_err(RetrieveError::Protocol)?;

            // RFC 9110: when a POST is redirected with 301/302/303, the
            // follow-up request must be a GET without a body.  GNU wget
            // (http.c:3912-3933) only downgrades POST to GET for 301/302;
            // other custom methods (PUT, DELETE, etc.) are preserved.
            // 303 always downgrades to GET; 307/308 always preserve.
            let method_is_post = opts.method == ut_core::types::HttpMethod::Post;
            if method_is_post && (response.status_code == 301
                || response.status_code == 302
                || response.status_code == 303)
            {
                debug!(
                    "{} redirect for POST: follow-up will use GET without body",
                    response.status_code
                );
                self.redirect_get_method_urls.insert(redirect_url.display());
                // Chain-level suspension (wget SUSPEND_METHOD): also set
                // the session flag so the downgrade survives an HSTS
                // scheme rewrite of the target URL between hops.
                self.redirect_method_suspended = true;
            }
            // For non-POST methods with 303, also downgrade to GET.
            if opts.method != ut_core::types::HttpMethod::Get
                && opts.method != ut_core::types::HttpMethod::Head
                && response.status_code == 303
            {
                self.redirect_get_method_urls.insert(redirect_url.display());
                self.redirect_method_suspended = true;
            }

            // Security: block HTTPS -> HTTP downgrade when --https-only is set
            if self.config.http.https_only && !redirect_url.scheme.is_secure() {
                warn!("blocking HTTPS->HTTP downgrade (https_only): {} -> {}",
                    url.display(), redirect_url.display());
                return Err(RetrieveError::Protocol(WgetError::Other(
                    format!("HTTPS->HTTP redirect blocked (--https-only): {}", redirect_url.display())
                )));
            }

            // Warn about cross-scheme or cross-host redirects for security awareness
            if url.scheme != redirect_url.scheme {
                warn!("Cross-scheme redirect: {} -> {}", url.scheme, redirect_url.scheme);
            }
            if url.host != redirect_url.host {
                debug!("Cross-host redirect: {} -> {}", url.host, redirect_url.host);
            }

            // SSRF awareness: warn if redirect targets a private/loopback address.
            // GNU wget 默认跟随所有重定向（包括私有 IP），保持兼容性不阻断。
            // 但通过 eprintln! 直接打到 stderr 让用户立即看到 —— 这是一个
            // 重要的安全信号：如果该 URL 来自不可信来源（如用户输入或上游
            // 重定向链），SSRF 攻击者可能借此触达云元数据端点（169.254.169.254）、
            // 内网服务、loopback 上的管理端口。
            //
            // --block-private-redirects 启用时阻断而非仅警告。
            // is_private_ip 覆盖 loopback（V4/V6）、IPv4-mapped IPv6
            // （::ffff:127.0.0.1 等已归一化为内嵌 IPv4 再分类）与
            // ULA/link-local，无需再单独检查 is_loopback。
            if let Ok(ref ip) = std::net::IpAddr::from_str(&redirect_url.host) {
                if is_private_ip(ip) {
                    // 同时打 log 和 stderr，因为 warn! 在 -q 模式下被静音，
                    // 而 SSRF 是用户应该始终看到的安全信号。
                    warn!("SSRF risk: redirect targets private/loopback IP {}: {}",
                        ip, redirect_url.display());
                    eprintln!("utwget: WARNING: redirect to private/loopback IP {} (potential SSRF): {}",
                        ip, redirect_url.display());

                    // --block-private-redirects: 阻断重定向到私有 IP
                    if self.config.block_private_redirects {
                        return Err(RetrieveError::Protocol(WgetError::Other(
                            format!("redirect to private/loopback IP {} blocked (--block-private-redirects): {}",
                                ip, redirect_url.display())
                        )));
                    }
                }
            }

            self.registry().register_redirection(&url.display(), &redirect_url.display());
            self.progress.set_redirected(&redirect_url.display());
            info!("redirected to {}", redirect_url.display());
            // Drain the (usually tiny) redirect body so the keep-alive
            // connection returns to the pool for the next hop — wget
            // skip_short_body's exactly this before following
            // (http.c:3866-3875). Without it every redirect hop opened
            // a fresh TCP/TLS connection.
            self.discard_pending_body(response, 64 * 1024);
            // The outcome carries the RAW target (wget passes mynewloc
            // unmasked internally, retr.c:1000-1013): the caller
            // re-fetches it, and a masked string would turn embedded
            // credentials into literal "***:***" userinfo that
            // resolve_credentials would then treat as real ones
            // (P2-5). Logging above stays masked for safety.
            return Ok(RetrieveOutcome::Redirected(
                redirect_url.display_with_credentials(),
            ));
        }
        // 协议审查 R2：3xx 但无 Location——此前返回 Redirected(原
        // URL)，一旦未来调用点漏掉 location().is_some() 前置检查就会
        // 同 URL 循环重取直至 max-redirect（潜在死循环）。wget 的行为
        // 是报 "ERROR: Redirection (%d) without location." 并按
        // WRONGCODE 终态处理（http.c:4502-4505，exit 8）。对齐：
        // 返回带状态码的 Http 错误，不再构造自引用重定向。
        Err(RetrieveError::Response(WgetError::Http {
            status: response.status_code,
            message: format!(
                "redirection ({}) without location",
                response.status_code
            ),
        }))
    }


    /// Send an HTTP request and receive the response.
    ///
    /// Handles direct connections and proxy connections (including CONNECT tunneling
    /// for HTTPS over proxy). Wraps connections with TLS when the URL scheme is HTTPS.
    ///
    /// # Arguments
    ///
    /// * `request` - The constructed HTTP request to send.
    /// * `url` - The target URL (used to determine scheme, host, and port).
    ///
    /// # Returns
    ///
    /// An `HttpResponse` containing the server's response.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if connection, TLS handshake, or request/response I/O fails.
    fn do_http_request(
        &mut self,
        request: &HttpRequest,
        url: &ParsedUrl,
    ) -> Result<(HttpResponse, Vec<u8>, BodySource, Option<ReturnInfo>), RetrieveError> {
        let host = &url.host;
        let port = url.port;

        // WARC Request record (审查功能5：write_request 此前从未在生产
        // 路径调用)。每个 HTTP/1.1 交换各写一条，先于对应 Response——
        // 对 WARC 语义（请求在前）且覆盖重定向跳。H2 无 HTTP/1.1 线上
        // 格式，不记录。
        #[cfg(feature = "warc")]
        self.write_warc_request_record(request, url);

        let use_proxy = self.config.proxy.use_proxy && is_url_proxied(url, &self.config);

        if use_proxy {
            let proxy = resolve_proxy(url, &self.config);
            let proxy_host = proxy.host.clone();
            let proxy_port = proxy.port;
            // Use URL-embedded credentials as fallback for --proxy-user/--proxy-password
            let proxy_user = self.config.proxy.proxy_user.as_deref()
                .or(proxy.user.as_ref().map(|s| s.as_str()));
            let proxy_pass = self
                .config
                .proxy
                .proxy_password
                .as_ref()
                .map(|p| p.as_str())
                .or(proxy.password.as_ref().map(|s| s.as_str()));
            debug!("connecting via proxy {}:{}", proxy_host, proxy_port);

            let mut stream = self.create_tcp_stream(&proxy_host, proxy_port)?;

            if url.scheme.is_secure() {
                // Use HTTP CONNECT method to establish tunnel for HTTPS
                let (tunneled_stream, leftover) = self.establish_connect_tunnel(&mut stream, host, port, proxy_user, proxy_pass)?;
                debug!("CONNECT tunnel established for {}:{} ({} leftover bytes)", host, port, leftover.len());

                // Now wrap with TLS, injecting leftover bytes so the TLS layer sees them first
                let tls_config = ut_net::tls::TlsConfig::from_core(&self.config.tls);
                let tls_connector = ut_net::tls::RustlsConnector::new();
                let mut tls_stream = tls_connector.connect(
                    Box::new(ut_net::transport::TcpTransport::with_prefix(tunneled_stream, leftover)),
                    host,
                    port,
                    &tls_config,
                ).map_err(|e| RetrieveError::Protocol(WgetError::Tls(ut_core::error::TlsError::HandshakeFailed(e.to_string()))))?;

                // Send request over TLS
                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!("HTTPS request over proxy tunnel:\n{}", crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized)));
                // Transport::write has write-all semantics by contract:
                // rustls_impl.rs absorbs the whole buffer via
                // writer().write_all() and then drains every pending TLS
                // record (looping on partial TCP writes). Do NOT "fix" this
                // to io::Write::write_all — Box<dyn Transport> is not
                // std::io::Write.
                // 协议审查 Y2：请求写出后失败是终态（RequestWriteFailed），
                // 不进入重试——重试会重放可能已到达服务器的非幂等请求。
                tls_stream.write(&serialized).map_err(|e| RetrieveError::Protocol(WgetError::RequestWriteFailed(e.to_string())))?;

                let (response, leftover) = {
                    let mut reader = TransportRead::new(&mut tls_stream);
                    read_response_head(&mut reader)?
                };
                // Proxy tunnel: not returned to the direct-host TLS pool.
                let source = BodySource::Tls(OwnedTransportRead::new(tls_stream));
                Ok((response, leftover, source, None))
            } else {
                // Plain HTTP over proxy
                let proxy_req = build_proxy_request(
                    request,
                    &url.host,
                    url.port,
                    proxy_user,
                    proxy_pass,
                );
                let serialized = proxy_req.serialize().map_err(RetrieveError::Io)?;
                stream.write_all(&serialized).map_err(RetrieveError::Io)?;
                stream.flush().map_err(RetrieveError::Io)?;

                let (response, leftover) = read_response_head(&mut stream)?;
                let source = BodySource::Plain(Box::new(stream));
                Ok((response, leftover, source, None))
            }
        } else {
            debug!("connecting to {}:{}", host, port);

            if url.scheme.is_secure() {
                // Try to reuse a pooled TLS connection (Keep-Alive)
                let mut tls_stream = if let Some(pooled) = self.connection_pool.get_tls(host, port) {
                    debug!("reusing pooled TLS connection to {}:{}", host, port);
                    pooled
                } else {
                    let stream = self.create_tcp_stream(host, port)?;
                    let tls_config = ut_net::tls::TlsConfig::from_core(&self.config.tls);
                    let tls_connector = ut_net::tls::RustlsConnector::new();
                    tls_connector.connect(
                        Box::new(ut_net::transport::TcpTransport::new(stream)),
                        host,
                        port,
                        &tls_config,
                    ).map_err(|e| RetrieveError::Protocol(WgetError::Tls(ut_core::error::TlsError::HandshakeFailed(e.to_string()))))?
                };

                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!("HTTPS request:\n{}", crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized)));
                // write-all semantics: see the proxy-tunnel call site above.
                // 协议审查 Y2：写出后失败终态，不重放（RequestWriteFailed）。
                tls_stream.write(&serialized).map_err(|e| RetrieveError::Protocol(WgetError::RequestWriteFailed(e.to_string())))?;

                let (response, leftover) = {
                    let mut reader = TransportRead::new(&mut tls_stream);
                    read_response_head(&mut reader)?
                };
                // Direct HTTPS: connection can be returned to the (host, port) TLS pool
                // after the body is consumed, if the server allows keep-alive.
                let source = BodySource::Tls(OwnedTransportRead::new(tls_stream));
                Ok((response, leftover, source, Some((host.clone(), port))))
            } else {
                let mut stream = self.create_tcp_stream(host, port)?;
                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!("HTTP request:\n{}", crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized)));
                stream.write_all(&serialized).map_err(RetrieveError::Io)?;
                stream.flush().map_err(RetrieveError::Io)?;

                let (response, leftover) = read_response_head(&mut stream)?;
                let source = BodySource::Tcp(stream);
                // Direct HTTP: connection can be returned to the TCP pool
                // after the body is consumed, if the server allows keep-alive.
                Ok((response, leftover, source, Some((host.clone(), port))))
            }
        }
    }

}
// 2026-09-09: HTTP 响应解析函数（stream_response_body / read_response_head 等）
// 已抽取到 response.rs 模块。
mod connect;

use self::connect::{BodySource, OwnedTransportRead, ReturnInfo, TransportRead};
use crate::response::{
    IO_BUFFER_SIZE,
    stream_response_body, read_response_head,
};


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
    let mut matched: Vec<ut_ftp::FtpEntry> = entries.iter()
        .filter(|e| e.name != "." && e.name != "..")
        .filter(|e| {
            if ignore_case {
                ut_core::regex_filter::glob_match(&e.name.to_ascii_lowercase(), &pattern.to_ascii_lowercase())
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
    /// Build the set of request options for a given URL.
    ///
    /// Configures method, proxy usage, authentication, headers, range start,
    /// and If-Modified-Since based on the current configuration and state.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed target URL.
    /// * `referer` - Optional referer URL.
    /// * `resume_pos` - Optional byte position for resume.
    ///
    /// # Returns
    ///
    /// A populated `RequestOptions` struct.
    fn build_request_options(
        &self,
        url: &ParsedUrl,
        referer: Option<&str>,
        resume_pos: Option<u64>,
    ) -> RequestOptions {
        let mut opts = RequestOptions {
            method: self.config.http.method.unwrap_or(ut_core::types::HttpMethod::Get),
            ..Default::default()
        };
        // --spider: GNU wget issues HEAD instead of GET to check existence
        // without downloading the body (http.c:1861). Only override when
        // the user hasn't explicitly set --method.
        if self.config.recursive.spider
            && self.config.http.method.is_none()
        {
            opts.method = ut_core::types::HttpMethod::Head;
        }
        // RFC 9110: after a 301/302/303 redirect of a POST (or other unsafe
        // method), the client must follow up with GET and no body. Such target
        // URLs are recorded in redirect_get_method_urls when the redirect is
        // processed, and enforced here for the follow-up request. The
        // session-level flag additionally covers the case where HSTS rewrote
        // the scheme between hops (the URL-keyed check would miss).
        if self.redirect_method_suspended
            || self.redirect_get_method_urls.contains(&url.display())
        {
            opts.method = ut_core::types::HttpMethod::Get;
            opts.post_data = None;
            opts.body_data = None;
        }
        opts.use_proxy = self.config.proxy.use_proxy;
        opts.auth_without_challenge = self.config.auth_without_challenge;
        opts.save_headers = self.config.http.save_headers;
        opts.content_on_error = self.config.http.content_on_error;

        if let Some(r) = referer.or(self.config.http.referer.as_deref()) {
            opts.referer = Some(r.to_string());
        }

        // Only set range_start if resume_pos > 0 (actual resume, not initial download)
        if let Some(pos) = resume_pos {
            if pos > 0 {
                opts.range_start = Some(pos);
            }
        }

        // GNU wget sends If-Modified-Since only when BOTH timestamping (-N)
        // AND if_modified_since are true (http.c:4319-4323). Without -N,
        // timestamping is false so no conditional GET is sent — the default
        // "always re-download" behavior is preserved.
        if self.config.timestamping && self.config.if_modified_since {
            if let Ok(metadata) = fs::metadata(self.determine_output_path(url).unwrap_or_default()) {
                if let Ok(mtime) = metadata.modified() {
                    opts.if_modified_since = Some(mtime.into());
                }
            }
        }

        // Populate request body from config.
        // --post-data/--post-file auto-set method=POST in the CLI layer
        // (see app.rs); --body-data/--body-file require --method.
        // Both feed into opts.post_data/opts.body_data which build_request
        // passes to the wire (see http/src/request.rs).
        if let Some(ref data) = self.config.http.post_data {
            opts.post_data = Some(data.clone());
        } else if let Some(ref path) = self.config.http.post_file {
            match fs::read(path) {
                Ok(data) => opts.post_data = Some(data),
                Err(e) => log::warn!("post-file {:?} read error: {}", path, e),
            }
        }

        if let Some(ref data) = self.config.http.body_data {
            opts.body_data = Some(data.clone());
        } else if let Some(ref path) = self.config.http.body_file {
            match fs::read(path) {
                Ok(data) => opts.body_data = Some(data),
                Err(e) => log::warn!("body-file {:?} read error: {}", path, e),
            }
        }

        opts
    }

    /// Determine the local filesystem path for a downloaded URL.
    ///
    /// Applies `--output-document`, protocol directory prefix,
    /// directory cut count, and `--directory-prefix` rules.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL to generate a filename for.
    ///
    /// # Returns
    ///
    /// A `PathBuf` pointing to the local output path.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the URL cannot be converted to a filename.
    fn determine_output_path(&self, url: &ParsedUrl) -> Result<PathBuf, RetrieveError> {
        if let Some(ref doc) = self.config.output_document {
            return Ok(doc.clone());
        }

        // Build the local path from the URL's directory and filename.
        // GNU wget creates the directory structure when recursive (-r) or
        // --force-directories (-x) is active; otherwise it saves flat with
        // just the filename. --no-host-directories (-nH) suppresses the
        // leading host directory.
        //
        // --no-directories (-nd) forces a flat layout (just the filename)
        // and takes precedence over both -r and -x, matching GNU wget's
        // `opt.ftp_dirstruct` / dirstruct handling (init.c, utils.c).
        let create_dirs = (self.config.recursive.enabled || self.config.force_directories)
            && !self.config.no_directories;

        let file_name = if url.file.is_empty() { "index.html".to_string() } else { url.file.clone() };
        let r = &self.config.filename_restrictions;
        let restrictions_active = self.config.restrict_file_names.is_some()
            || (r.restrict_os, r.restrict_ctrl_chars, r.restrict_nonascii, r.case_restriction)
                != (ut_core::types::RestrictOs::default(), true, false, ut_core::types::CaseRestriction::None);
        let sanitize = move |s: &str| -> String {
            let mut name = if restrictions_active {
                ut_core::utils::safe_filename_with_restrictions(
                    s, r.restrict_os, r.restrict_ctrl_chars, r.restrict_nonascii, r.case_restriction,
                )
            } else {
                ut_core::utils::safe_filename(s)
            };
            if name == "." || name == ".." {
                name = "_".to_string();
            }
            name
        };
        let safe_file = sanitize(&file_name);

        // Directory components from url.dir, sanitized and with --cut-dirs applied.
        let dir_parts: Vec<String> = url.dir.split('/')
            .filter(|s| !s.is_empty())
            .map(&sanitize)
            // Final guard: never allow a ".." component into the path, even
            // if it somehow survived normalization (e.g. from a malformed dir).
            .filter(|s| s != ".." && s != ".")
            .collect();
        let cut = if self.config.cut_dirs > 0 {
            (self.config.cut_dirs as usize).min(dir_parts.len())
        } else {
            0
        };
        let kept_dirs = &dir_parts[cut..];

        let mut path = PathBuf::new();

        // Host directory (unless -nH or saving flat without -r/-x)
        if !self.config.no_host_directories && create_dirs {
            // 架构 #6（功能实测）：非默认端口时目录名附加 ":port"
            //（wget url.c:1782-1794 scheme_default_port 比较）——同主机
            // 不同端口此前会写到同一目录互相覆盖。
            let default_port = url.scheme.default_port();
            let host_dir = if url.port != default_port {
                format!("{}:{}", url.host, url.port)
            } else {
                url.host.clone()
            };
            path.push(sanitize(&host_dir));
        }

        // Protocol directory (--protocol-directories)
        if self.config.protocol_directories {
            path.push(url.scheme.as_str());
        }

        // URL directory components (only when creating directory structure)
        if create_dirs {
            for dir in kept_dirs {
                path.push(dir);
            }
        }

        path.push(&safe_file);

        // --directory-prefix (-P)
        if let Some(ref prefix) = self.config.dir_prefix {
            path = prefix.join(path);
        }

        Ok(path)
    }

    /// Check whether a file already exists and whether it should be skipped.
    ///
    /// Returns `true` if the file exists and should not be overwritten
    /// (e.g., `--noclobber` is set), `false` otherwise.
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path to check.
    /// * `_url` - The parsed URL (currently unused).
    ///
    /// # Returns
    ///
    /// `true` if the download should be skipped.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if filesystem metadata reading fails.
    fn check_existing(&mut self, path: &Path, _url: &ParsedUrl) -> Result<bool, RetrieveError> {
        if !path.exists() {
            return Ok(false);
        }

        if self.config.noclobber {
            info!("file already exists; not clobbering: {}", path.display());
            self.progress.finish(ut_progress::FinishStatus::AlreadyExists);
            return Ok(true);
        }

        if !self.config.continue_download && !self.config.timestamping {
            return Ok(false);
        }

        Ok(false)
    }

    /// Compute the byte position from which to resume a download.
    ///
    /// Returns the size of the existing file if `--continue` is set and
    /// the file exists, or `0` otherwise.
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path to check.
    ///
    /// # Returns
    ///
    /// The byte position for resume.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if filesystem metadata cannot be read.
    fn compute_resume_position(&self, path: &Path) -> Result<u64, RetrieveError> {
        if !self.config.continue_download || !path.exists() {
            return Ok(0);
        }
        let metadata = fs::metadata(path).map_err(RetrieveError::Io)?;
        if metadata.len() > 0 {
            debug!("resuming from position {}", metadata.len());
            Ok(metadata.len())
        } else {
            Ok(0)
        }
    }

    /// Resolve the effective URL by following any previously registered redirects.
    ///
    /// # Arguments
    ///
    /// * `url` - The original parsed URL.
    ///
    /// # Returns
    ///
    /// `Some(ParsedUrl)` if a redirect target is found, `None` otherwise.
    fn resolve_effective_url(&self, url: &ParsedUrl) -> Option<ParsedUrl> {
        self.registry().resolve_redirect(&url.display())
            .and_then(|s| ParsedUrl::parse(&s).ok())
    }

    /// Check whether the download quota has been exceeded.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError::Quota` if `--quota` is set and the total
    /// downloaded bytes meets or exceeds the quota.
    fn check_quota(&self) -> Result<(), RetrieveError> {
        if let Some(quota) = self.config.quota {
            if self.session_downloaded() >= quota {
                return Err(RetrieveError::Quota);
            }
        }
        Ok(())
    }

    /// Resolve authentication credentials for the given URL.
    ///
    /// Checks, in order: `--http-user`/`--http-password`, URL-embedded credentials,
    /// and the `.netrc` database.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL.
    ///
    /// # Returns
    ///
    /// `Some(Credentials)` if credentials are found, `None` otherwise.
    fn resolve_credentials(&self, url: &ParsedUrl) -> Option<ut_core::types::Credentials> {
        // GNU wget precedence (http.c:1946-1958): URL-embedded user:pass
        // wins over --http-user/--http-password, then .netrc. The previous
        // order preferred the config over the URL, so the two tools picked
        // different credentials when both were supplied.
        if let (Some(ref u), Some(ref p)) = (&url.user, &url.password) {
            return Some(ut_core::types::Credentials::new(u.clone(), p.as_str()));
        }
        if let (Some(ref u), Some(ref p)) = (&self.config.http.user, &self.config.http.password) {
            return Some(ut_core::types::Credentials::new(u.clone(), p.as_str()));
        }
        self.netrc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(&url.host)
    }

    /// Process Set-Cookie headers from an HTTP response and update the cookie jar.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL that returned the response.
    /// * `headers` - The HTTP response headers.
    fn process_cookies(&mut self, url: &ParsedUrl, headers: &HeaderMap) {
        if !self.config.cookie.enabled {
            return;
        }
        for cookie_header in headers.set_cookies() {
            // RFC 6265bis §5.5：非安全连接收到的 cookie 不得覆写 Secure cookie
            self.cookie_jar
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .parse_set_cookie(
                    cookie_header,
                    &url.host,
                    &url.path,
                    url.scheme.is_secure(),
                );
        }
    }

    /// Convert an HTTP response into a `ResponseMeta` struct for further processing.
    ///
    /// Extracts status code, content length, content type, timestamps,
    /// etag, location, server, accept-ranges, and document flags.
    ///
    /// # Arguments
    ///
    /// * `response` - The HTTP response.
    /// * `ct` - Optional content-type string.
    ///
    /// # Returns
    ///
    /// A `ResponseMeta` with parsed metadata.
    fn http_response_to_meta(&self, response: &HttpResponse, ct: Option<&str>) -> ResponseMeta {
        let mut flags = determine_document_flags(ct, response.status_code);

        if response.headers.accept_ranges() {
            flags |= DocumentFlags::ACCEPT_RANGES;
        }

        let last_modified = response.headers.last_modified()
            .and_then(parse_http_date);

        let etag = response.headers.etag().map(|s| s.to_string());

        let location = response.location().map(|s| s.to_string());

        let server = response.headers.server().map(|s| s.to_string());

        let content_length = response.content_length();

        ResponseMeta {
            status_code: response.status_code,
            http_version: Some(response.version.clone()),
            content_length,
            content_type: ct.map(|s| s.to_string()),
            last_modified,
            accept_ranges: response.headers.accept_ranges(),
            location,
            etag,
            server,
            document_flags: flags,
            keep_alive: response.keep_alive(),
        }
    }

    /// Apply the server-provided Last-Modified timestamp to the local file.
    ///
    /// Only applies when `--use-server-timestamps` is enabled (the default).
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path.
    /// * `meta` - The response metadata containing the timestamp.
    fn apply_server_timestamp(&self, path: &Path, meta: &ResponseMeta) {
        if !self.config.use_server_timestamps {
            return;
        }
        if let Some(lm) = meta.last_modified {
            apply_file_timestamp(path, lm);
        }
    }

    /// Write a WARC record for the downloaded response.
    ///
    /// Only active when the `warc` feature is enabled and a WARC writer
    /// has been initialized.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL string.
    /// * `response` - The HTTP response.
    /// * `meta` - The response metadata.
    ///
    /// Write a WARC Request record for the outgoing HTTP/1.1 exchange
    /// (see module docs and the review's feature-completeness item).
    #[cfg(feature = "warc")]
    fn write_warc_request_record(&mut self, request: &HttpRequest, url: &ParsedUrl) {
        if self.warc.is_none() {
            return;
        }
        let wire = match request.serialize() {
            Ok(w) => w,
            Err(e) => {
                warn!("WARC: failed to serialize request: {}", e);
                return;
            }
        };
        let (header_bytes, body) = split_request_wire(&wire);
        if let Some(ref mut warc) = self.warc {
            if let Err(e) = warc.write_request(
                &url.display(),
                &request.method.to_string(),
                header_bytes,
                body,
                Utc::now(),
            ) {
                warn!("WARC request write failed: {}", e);
            }
        }
    }

    #[cfg(feature = "warc")]
    fn write_warc_record(
        &mut self,
        url: &str,
        response: &HttpResponse,
        meta: &ResponseMeta,
        output_path: &std::path::Path,
    ) {
        if let Some(ref mut warc) = self.warc {
            let date = Utc::now();
            let header_bytes = serialize_headers(&response.headers);
            // Read the response body from the downloaded file so the WARC
            // record contains the full response (GNU wget writes the full
            // response body to WARC).  If the file is not available or too
            // large, record an empty payload with the headers preserved.
            let body_bytes = if output_path.exists() {
                match std::fs::read(output_path) {
                    Ok(data) => data,
                    Err(e) => {
                        warn!("WARC: failed to read body from {}: {}", output_path.display(), e);
                        Vec::new()
                    }
                }
            } else {
                Vec::new()
            };
            let ct = meta.content_type.as_deref().unwrap_or("application/octet-stream");
            let server_ip = self.last_server_ip.replace(None);
            let http_version = meta.http_version.as_deref().unwrap_or("HTTP/1.1");
            if let Err(e) = warc.write_response(url, http_version, response.status_code, &header_bytes, &body_bytes, ct, date, server_ip.as_deref()) {
                warn!("WARC write failed: {}", e);
            }
        }
    }

    /// Returns a locked handle to the download registry.
    ///
    /// The registry lives behind `Arc<Mutex<>>` so it can be shared across
    /// parallel recursive workers (H-6); single-threaded callers use it
    /// exactly as before through this guard.
    pub(crate) fn registry(&self) -> std::sync::MutexGuard<'_, DownloadRegistry> {
        self.download_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Get a locked handle to the download registry.
    pub fn download_registry(&self) -> std::sync::MutexGuard<'_, DownloadRegistry> {
        self.registry()
    }

    /// Share this Retriever's registry with another Retriever.
    ///
    /// Used by parallel recursive workers: all workers observe each other's
    /// downloads, so a resource already fetched by one worker is skipped by
    /// the rest (`is_visited` is a cross-worker check, not per-worker).
    pub fn share_registry_with(&mut self, other: &Self) {
        self.download_registry = other.download_registry.clone();
    }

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

    /// Record `bytes` downloaded: into the local counter (reporting) and,
    /// when sharing is enabled, into the shared session counter (quota).
    pub(crate) fn add_downloaded(&mut self, bytes: u64) {
        self.total_downloaded += bytes;
        if let Some(shared) = &self.shared_downloaded {
            shared.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Get a handle to the session cookie jar. The jar lives behind
    /// `Arc<Mutex<>>` so parallel/batch workers can adopt the same session
    /// state via [`SessionContext`] (review bug#4).
    pub fn cookie_jar(&self) -> std::sync::Arc<std::sync::Mutex<CookieJar>> {
        self.cookie_jar.clone()
    }

    /// Snapshot the session state handles (cookies, netrc, HSTS) for
    /// sharing with other Retrievers.
    pub fn session_context(&self) -> SessionContext {
        SessionContext {
            cookie_jar: self.cookie_jar.clone(),
            netrc: self.netrc.clone(),
            #[cfg(feature = "hsts")]
            hsts: self.hsts.clone(),
        }
    }

    /// Adopt a shared session context: from this point the retriever reads
    /// and writes the SAME cookie jar / netrc / HSTS instances as the
    /// retriever the context was snapshotted from (review bug#4).
    pub fn adopt_session_context(&mut self, ctx: SessionContext) {
        self.cookie_jar = ctx.cookie_jar;
        self.netrc = ctx.netrc;
        #[cfg(feature = "hsts")]
        {
            self.hsts = ctx.hsts;
        }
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

    /// Discard the pending response body, returning the connection to the
    /// pool when possible.
    ///
    /// Used before an authenticated retry after a 401: the challenge body is
    /// dead weight, but the underlying connection can be reused if the body
    /// is fully consumed. Only bodies with a known Content-Length within
    /// `max` are drained (the typical small HTML challenge page); chunked,
    /// EOF-delimited, or oversized bodies drop the connection (previous
    /// behavior). Mirrors GNU wget's skip_short_body (http.c).
    fn discard_pending_body(&mut self, response: &HttpResponse, max: u64) {
        let Some((leftover, mut source)) = self.pending_body_reader.take() else {
            return;
        };
        let content_length = response.headers.content_length();
        let is_chunked = response.is_chunked();

        // 连接可复用的判定与归还。
        let mut reusable = self.pending_keep_alive;

        // 协议审查 H2：204/205/304 按定义无 body（RFC 9110）——即使
        // 服务器在 304 中回显 Content-Length 也不排空，否则 keep-alive
        // 下每个条件请求阻塞至 --read-timeout。与 stream_response_body
        // 的纯头处理（response.rs）保持一致：连接头部位留空即可复用。
        if response.status_code == 204
            || response.status_code == 205
            || response.status_code == 304
        {
            // fall through to the pool-return block below; nothing to drain
        } else if let Some(len) = content_length {
            // 架构 H-13（CL 路径，原行为）：已知且 ≤max 的 body 直接
            // 排空到 EOF 期望字节数。
            if len <= max {
                let mut remaining = len.saturating_sub(leftover.len() as u64);
                let mut tmp = [0u8; 8192];
                while remaining > 0 {
                    let want = (remaining as usize).min(tmp.len());
                    match source.read(&mut tmp[..want]) {
                        Ok(0) => break,
                        Ok(n) => remaining -= n as u64,
                        Err(_) => {
                            reusable = false;
                            break;
                        }
                    }
                }
                if remaining > 0 {
                    reusable = false;
                }
            } else {
                reusable = false;
            }
        } else if is_chunked {
            // 架构 H-13：chunked 的 401/304/416 响应此前一律弃连——
            // wget 的 skip_short_body 支持 chunked 跳过（http.c）。现在
            // chunked body 在预算内逐块排空到终止块，连接可复用；超
            // 预算或解析失败仍弃连。
            let mut reader = io::Cursor::new(leftover).chain(&mut source);
            let mut chunked = ut_http::chunked::ChunkedReader::new(&mut reader);
            let mut budget: u64 = max;
            let mut terminated = false;
            loop {
                match chunked.read_next_chunk() {
                    Ok(Some(chunk)) => {
                        if chunk.len() as u64 > budget {
                            break; // 超预算：放弃排空
                        }
                        budget -= chunk.len() as u64;
                    }
                    Ok(None) => {
                        terminated = true; // 终止块已到，连接干净
                        break;
                    }
                    Err(_) => break, // 解析失败：放弃
                }
            }
            if !terminated {
                reusable = false;
            }
        } else {
            // EOF-delimited body：只能读到对端关闭，连接不可复用。
            reusable = false;
        }

        if reusable {
            if let Some((host, port)) = self.pending_return_info.take() {
                match source {
                    BodySource::Tls(mut t) => {
                        if let Some(conn) = t.take_inner() {
                            self.connection_pool.put_tls(&host, port, conn);
                        }
                    }
                    BodySource::Tcp(tcp) => {
                        self.connection_pool.put_tcp(&host, port, tcp);
                    }
                    _ => {}
                }
            }
        }
        self.pending_keep_alive = false;
        self.pending_return_info = None;
    }

    /// Get a reference to the application configuration.
    pub fn config(&self) -> &Config {
        &self.config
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
    pub(crate) fn set_output_document(&mut self, doc: Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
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
            let jar = self.cookie_jar.lock().unwrap_or_else(|e| e.into_inner());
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
                    Err(e) => warn!("failed to create cookie file {}: {}", cookie_file.display(), e),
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
                    Err(e) => warn!("failed to create cookie file {}: {}", cookie_file.display(), e),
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
                    let store = self.hsts.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = store.save_to_file(path) {
                        warn!("failed to save HSTS to {}: {}", path.display(), e);
                    }
                }
            }
        }
    }

    /// Calculate the backoff duration for retry attempts.
    ///
    /// Uses exponential backoff with an optional random jitter
    /// (when `--random-wait` is enabled), capped at 60 seconds.
    ///
    /// # Arguments
    ///
    /// * `attempt` - The zero-based retry attempt number.
    ///
    /// # Returns
    ///
    /// The duration to wait before the next retry.
    /// Sleep between retry attempts, mirroring GNU wget's
    /// sleep_between_retrievals (retr.c:1333-1375):
    ///
    /// - `--waitretry` with retry N (1-based): linear backoff — sleep
    ///   N-1 seconds, capped at --waitretry. The previous exponential
    ///   ×2^attempt schedule diverged from wget's documented linear
    ///   behavior.
    /// - otherwise `--wait`: fixed interval; with `--random-wait` a
    ///   random duration in [0.5×wait, 1.5×wait] (the previous jitter of
    ///   0..500 ms bore no relation to the configured wait).
    fn calculate_backoff(&self, attempt: u32) -> Duration {
        // `attempt` is 0-based here; wget's `count` is the 1-based retry
        // number, so count = attempt + 2 for a retry sleep.
        let count = attempt + 2;
        if let Some(waitretry) = self.config.wait_retry {
            let capped_secs = waitretry.as_secs();
            let secs = if count as u64 <= capped_secs {
                count as u64 - 1
            } else {
                capped_secs
            };
            return Duration::from_secs(secs.max(1));
        }
        if let Some(wait) = self.config.wait {
            if !self.config.random_wait {
                return wait;
            }
            // random_float() in wget yields [0, 1): 0.5 + r ∈ [0.5, 1.5).
            let r: f64 = rand::thread_rng().gen_range(0.0..1.0);
            let secs = (0.5 + r) * wait.as_secs_f64();
            return Duration::from_secs_f64(secs);
        }
        Duration::ZERO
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
    (&wire[line_end + 2..head_end + 2], &wire[(head_end + 4).min(wire.len())..])
}

#[cfg(test)]
mod shared_downloaded_tests {
    use super::Retriever;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn silent_retriever() -> Retriever {
        let progress =
            ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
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
