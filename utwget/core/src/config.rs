//! Configuration types and settings for utwget.
//!
//! This module defines all configuration structures used throughout the
//! application, including HTTP, FTP, TLS, proxy, and recursive download settings.

use crate::types::{
    AddressFamily, CaseRestriction, CheckCertMode, CompressionMode, HttpMethod, KeyFileType,
    ProgressStyle, RestrictOs, SecureProtocol,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// Main configuration structure for utwget.
///
/// This struct holds all settings that control the behavior of the downloader,
/// including network settings, authentication, proxy configuration, and
/// recursive download options.
///
/// # Example
///
/// ```
/// use ut_core::Config;
///
/// let config = Config::default();
/// assert_eq!(config.tries, 20);
/// ```
/// Default `User-Agent` value (GNU wget identity). Single source of truth:
/// the config default and every `.unwrap_or(...)` fallback derive from this
/// const so the version string cannot drift between call sites
/// （审查架构5：此前 4 处硬编码 + config 默认值各写一份）。
pub const DEFAULT_USER_AGENT: &str = "Wget/1.21.4";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Verbosity level (-v, -q options)
    pub verbose: i32,
    /// Suppress all output (--quiet)
    pub quiet: bool,
    /// Number of retries (--tries)
    pub tries: u32,
    /// Retry on connection refused (--retry-connrefused)
    pub retry_connrefused: bool,
    /// Retry on host resolution errors (--retry-on-host-error)
    pub retry_on_host_error: bool,
    /// HTTP status codes to retry on (--retry-on-http-error)
    pub retry_on_http_error: Vec<u16>,
    /// Run in background mode (--background)
    pub background: bool,
    /// Log output file (-o / --output-file). "-" means stdout.
    pub output_file: Option<PathBuf>,
    /// Append (instead of truncate) to log file (-a / --append-output).
    pub append_output: Option<PathBuf>,
    /// Enable debug output (--debug)
    pub debug: bool,
    /// Print server response headers (--server-response)
    pub server_response: bool,

    /// Output file path (--output-document)
    pub output_document: Option<PathBuf>,
    /// Input file with URLs to download (--input-file)
    pub input_filename: Option<PathBuf>,
    /// Force treating input as HTML (--force-html)
    pub force_html: bool,
    /// Directory prefix for downloaded files (--directory-prefix)
    pub dir_prefix: Option<PathBuf>,
    /// Don't overwrite existing files (--no-clobber)
    pub noclobber: bool,
    /// Remove file before overwriting (--unlink)
    pub unlink: bool,
    /// Number of backup files to rotate (--backups)
    pub backups: Option<u32>,
    /// Continue partial downloads (--continue)
    pub continue_download: bool,
    /// Starting byte position for download (--start-pos)
    pub start_position: Option<u64>,
    /// Use timestamping for conditional downloads (--timestamping)
    pub timestamping: bool,
    /// Send If-Modified-Since header (--if-modified-since)
    pub if_modified_since: bool,
    /// Use server timestamps for local files (--use-server-timestamps)
    pub use_server_timestamps: bool,
    /// Download quota in bytes (--quota)
    pub quota: Option<u64>,
    /// Maximum download rate in bytes/sec (--limit-rate)
    pub limit_rate: Option<u64>,
    /// Wait time between downloads (--wait)
    pub wait: Option<Duration>,
    /// Number of concurrent downloads (utwget extension, --concurrency/-j)
    pub concurrent_downloads: usize,
    /// Wait time between retries (--waitretry)
    pub wait_retry: Option<Duration>,
    /// Use random wait times (--random-wait)
    pub random_wait: bool,
    /// Delete downloaded files after completion (--delete-after)
    pub delete_after: bool,
    /// Use Content-Disposition header for filename (--content-disposition)
    pub content_disposition: bool,
    /// Send authentication without waiting for challenge (--auth-no-challenge)
    pub auth_without_challenge: bool,
    /// Use .netrc file for credentials (--no-netrc disables)
    pub use_netrc: bool,
    /// Trust server names when redirecting (--trust-server-names)
    pub trust_server_names: bool,
    /// Report bandwidth in bits/s (--report-speed=bits)
    pub report_bps: bool,
    /// Block redirects to private/loopback IP addresses (--block-private-redirects)
    /// utwget 扩展选项（GNU wget 不支持）。默认 false 保持 wget 兼容性。
    /// 启用时重定向到 127.0.0.0/8 / 10/8 / 172.16/12 / 192.168/16 / 169.254/16
    /// 等私有地址段会被阻断而非仅警告。
    pub block_private_redirects: bool,

    /// HTTP-specific configuration
    pub http: HttpConfig,
    /// FTP-specific configuration
    pub ftp: FtpConfig,
    /// TLS/SSL configuration
    pub tls: TlsConfig,
    /// Recursive download configuration
    pub recursive: RecursiveConfig,
    /// WARC archive configuration
    pub warc: WarcConfig,
    /// Metalink configuration
    pub metalink: MetalinkConfig,
    /// HSTS (HTTP Strict Transport Security) configuration
    #[cfg(feature = "hsts")]
    pub hsts: HstsConfig,
    /// Cookie configuration
    pub cookie: CookieConfig,
    /// Proxy configuration
    pub proxy: ProxyConfig,
    /// Progress display configuration
    pub progress: ProgressConfig,
    /// Filename restriction settings
    pub filename_restrictions: FilenameRestrictions,
    /// IRI (Internationalized Resource Identifier) configuration
    pub iri: IriConfig,
    /// Compression mode for downloads
    #[cfg(feature = "compression")]
    pub compression: CompressionMode,
    /// Base URL for resolving relative URLs in input files (--base)
    pub base_url: Option<String>,

    /// Preferred address family for DNS resolution (--prefer-family)
    pub prefer_family: AddressFamily,
    /// Force IPv4 only (--inet4-only)
    pub force_ipv4: bool,
    /// Force IPv6 only (--inet6-only)
    pub force_ipv6: bool,

    /// Convert links for local viewing (--convert-links)
    pub convert_links: bool,
    /// Only convert filename portion of URLs (--convert-file-only)
    pub convert_file_only: bool,
    /// Backup files before converting (--backup-converted)
    pub backup_converted: bool,
    /// Adjust file extensions based on Content-Type (--adjust-extension)
    pub adjust_extension: bool,
    /// Download all page requisites (--page-requisites)
    pub page_requisites: bool,

    /// Ignore Content-Length header (--ignore-length)
    pub ignore_length: bool,
    /// Ignore case in pattern matching (--ignore-case)
    pub ignore_case: bool,

    /// Store metadata in file extended attributes (xattr)
    pub xattr: bool,
    /// Preserve permissions of remote files
    pub preserve_permissions: bool,

    /// Maximum number of redirects to follow (--max-redirect)
    pub max_redirect: u32,
    /// Global timeout for all operations (--timeout)
    pub timeout: Option<Duration>,
    /// Connection establishment timeout (--connect-timeout)
    pub connect_timeout: Option<Duration>,
    /// Read operation timeout (--read-timeout)
    pub read_timeout: Option<Duration>,
    /// DNS resolution timeout (--dns-timeout)
    pub dns_timeout: Option<Duration>,
    /// Disable DNS caching (--no-dns-cache)
    pub no_dns_cache: bool,

    /// Local address to bind for outgoing connections (--bind-address)
    pub bind_address: Option<String>,
    /// Don't create host directories (--no-host-directories)
    pub no_host_directories: bool,
    /// Create protocol directories (--protocol-directories)
    pub protocol_directories: bool,
    /// Don't create a directory hierarchy (--no-directories)
    pub no_directories: bool,
    /// Force creation of directory hierarchy (--force-directories)
    pub force_directories: bool,
    /// Number of directory levels to cut from path (--cut-dirs)
    pub cut_dirs: u32,
    /// Log rejected URLs to file (--reject-log)
    pub reject_log: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            verbose: -1,
            quiet: false,
            tries: 20,
            retry_connrefused: false,
            retry_on_host_error: false,
            retry_on_http_error: Vec::new(),
           background: false,
            output_file: None,
            append_output: None,
           debug: false,
            server_response: false,

            output_document: None,
            input_filename: None,
            force_html: false,
            dir_prefix: None,
            noclobber: false,
            unlink: false,
            backups: None,
            continue_download: false,
            start_position: None,
            timestamping: false,
            if_modified_since: true,
            use_server_timestamps: true,
            quota: None,
            limit_rate: None,
            wait: None,
            concurrent_downloads: 1,
            wait_retry: Some(Duration::from_secs(10)),
            random_wait: false,
            delete_after: false,
            content_disposition: false,
            auth_without_challenge: false,
            use_netrc: true, // Default: use .netrc
            trust_server_names: false,
            report_bps: false,
            block_private_redirects: false,

            http: HttpConfig::default(),
            ftp: FtpConfig::default(),
            tls: TlsConfig::default(),
            recursive: RecursiveConfig::default(),
            warc: WarcConfig::default(),
            metalink: MetalinkConfig::default(),
            #[cfg(feature = "hsts")]
            hsts: HstsConfig::default(),
            cookie: CookieConfig::default(),
            proxy: ProxyConfig::default(),
            progress: ProgressConfig::default(),
            filename_restrictions: FilenameRestrictions::default(),
            iri: IriConfig::default(),
            #[cfg(feature = "compression")]
            // Match GNU wget default (init.c:460): compression none. wget
            // only advertises `Accept-Encoding: gzip` when the user explicitly
            // passes --compression auto/gzip. Defaulting to Auto here caused
            // utwget to advertise gzip by default, diverging from original
            // wget which sends `Accept-Encoding: identity` by default.
            compression: CompressionMode::None,
            base_url: None,

            prefer_family: AddressFamily::Unspecified,
            force_ipv4: false,
            force_ipv6: false,

            convert_links: false,
            convert_file_only: false,
            backup_converted: false,
            adjust_extension: false,
            page_requisites: false,

            ignore_length: false,
            ignore_case: false,

            xattr: false,
            preserve_permissions: false,

            max_redirect: 20,
            timeout: None,
            connect_timeout: None,
            read_timeout: Some(Duration::from_secs(900)),
            dns_timeout: None,
            no_dns_cache: false,

            bind_address: None,
            no_host_directories: false,
            protocol_directories: false,
            no_directories: false,
            force_directories: false,
            cut_dirs: 0,
            reject_log: None,
        }
    }
}

/// HTTP protocol configuration.
///
/// Contains settings specific to HTTP downloads, including authentication,
/// headers, request methods, and user agent settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpConfig {
    /// HTTP authentication username (--http-user)
    pub user: Option<String>,
    /// HTTP authentication password (--http-password). Zeroized on drop
    /// (arch L1) — the config struct is cloned freely. Debug is redacted
    /// and serialization skipped (review bug#9).
    #[serde(skip_serializing)]
    pub password: Option<crate::types::Secret>,
    /// Additional HTTP headers to send (--header)
    pub headers: Vec<String>,
    /// Use persistent HTTP connections (--keep-alive)
    pub keep_alive: bool,
    /// HTTP request method (--method)
    pub method: Option<HttpMethod>,
    /// POST data as bytes (--post-data)
    pub post_data: Option<Vec<u8>>,
    /// POST data from file (--post-file)
    pub post_file: Option<PathBuf>,
    /// Request body data as bytes (--body-data)
    pub body_data: Option<Vec<u8>>,
    /// Request body data from file (--body-file)
    pub body_file: Option<PathBuf>,
    /// User-Agent header value (--user-agent)
    pub user_agent: Option<String>,
    /// Referer header value (--referer)
    pub referer: Option<String>,
    /// Save HTTP headers to output file (--save-headers)
    pub save_headers: bool,
    /// Output content even on HTTP error (--content-on-error)
    pub content_on_error: bool,
    /// Only follow HTTPS links (--https-only)
    pub https_only: bool,
    /// Default page name for directory URLs (--default-page)
    pub default_page: String,
    /// Force HTTP/2 usage (--http2)
    pub force_http2: bool,
    /// Force HTTP/1.1 usage (--http1.1)
    pub force_http1_1: bool,
    /// Don't use server-side cache (--no-cache)
    pub no_cache: bool,
    /// External askpass program (--use-askpass)
    pub use_askpass: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            user: None,
            password: None,
            headers: Vec::new(),
            keep_alive: true,
            method: None,
            post_data: None,
            post_file: None,
            body_data: None,
            body_file: None,
            user_agent: None,
            referer: None,
            save_headers: false,
            content_on_error: false,
            https_only: false,
            default_page: "index.html".to_string(),
            force_http2: false,
            force_http1_1: false,
            no_cache: false,
            use_askpass: None,
        }
    }
}

/// FTP protocol configuration.
///
/// Contains settings specific to FTP downloads, including authentication,
/// passive/active mode, and FTPS (FTP over SSL/TLS) options.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FtpConfig {
    /// FTP authentication username (--ftp-user)
    pub user: Option<String>,
    /// FTP authentication password (--ftp-password). Zeroized on drop
    /// (arch L1). Debug is redacted and serialization skipped (review
    /// bug#9).
    #[serde(skip_serializing)]
    pub password: Option<crate::types::Secret>,
    /// Use passive FTP mode (--passive-ftp)
    pub passive: bool,
    /// Enable globbing for FTP URLs (--glob)
    pub glob: bool,
    /// Retrieve symbolic links as files (--retr-symlinks).
    ///
    /// GNU wget 1.21.4 默认 **true**（init.c:435-449，2014-09-07 起）：
    /// 本地符号链接会受恶意 FTP 服务器的 .listing 符号链接攻击
    /// （攻击者可在目标系统创建任意文件/目录/符号链接甚至设置权限），
    /// 故默认检索指向的文件、不在本地创建符号链接。关闭（wgetrc
    /// `retr-symlinks = off`）才恢复本地 symlink 行为。审查 §4.3-M7：
    /// 此前默认 false 是 2014 年前的不安全默认。
    pub retrieve_symlinks: bool,
    /// Follow FTP links from HTML documents (--follow-ftp)
    pub follow_ftp: bool,
    /// Remove .listing files after download (--remove-listing)
    pub remove_listing: bool,
    /// Generate HTML directory listings (--htmlify)
    pub htmlify: bool,
    /// Use implicit FTPS (port 990)
    pub ftps_implicit: bool,
    /// Resume SSL/TLS session for data connection
    pub ftps_resume_ssl: bool,
    /// Use cleartext for data connection
    pub ftps_clear_data: bool,
    /// Fallback to FTP if FTPS not supported
    pub ftps_fallback: bool,
}

impl Default for FtpConfig {
    fn default() -> Self {
        FtpConfig {
            user: None,
            password: None,
            passive: true,
            glob: true,
            retrieve_symlinks: true,
            follow_ftp: false,
            remove_listing: true,
            htmlify: true,
            ftps_implicit: false,
            ftps_resume_ssl: true,
            ftps_clear_data: false,
            ftps_fallback: false,
        }
    }
}

/// TLS/SSL security configuration.
///
/// Contains settings for secure connections, including certificate verification,
/// client certificates, and protocol version selection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Secure protocol version to use (--secure-protocol)
    pub secure_protocol: SecureProtocol,
    /// Certificate verification mode (--check-certificate)
    pub check_certificate: CheckCertMode,
    /// Client certificate file path (--certificate)
    pub cert_file: Option<PathBuf>,
    /// Private key file path (--private-key)
    pub private_key: Option<PathBuf>,
    /// Client certificate file type (--certificate-type)
    pub cert_type: KeyFileType,
    /// Private key file type (--private-key-type)
    pub private_key_type: KeyFileType,
    /// CA certificates directory (--ca-directory)
    pub ca_directory: Option<PathBuf>,
    /// CA certificate bundle file (--ca-certificate)
    pub ca_cert: Option<PathBuf>,
    /// Certificate revocation list file (--crl-file)
    pub crl_file: Option<PathBuf>,
    /// Pinned public key for certificate verification (--pinnedpubkey)
    pub pinned_pubkey: Option<String>,
    /// Cipher suite specification (--ciphers)
    pub ciphers: Option<String>,
    /// TLS 握手超时上界（审查 §4.5-A5：--connect-timeout 传播到同步
    /// TLS 握手——此前握手靠 socket SO_RCVTIMEO 兜底，read-timeout
    /// 默认 900s；H2 路径已套 connect_timeout，两路径语义不一致）。
    pub connect_timeout: Option<std::time::Duration>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        TlsConfig {
            secure_protocol: SecureProtocol::Auto,
            check_certificate: CheckCertMode::On,
            connect_timeout: None,
            cert_file: None,
            private_key: None,
            cert_type: KeyFileType::Pem,
            private_key_type: KeyFileType::Pem,
            ca_directory: None,
            ca_cert: None,
            crl_file: None,
            pinned_pubkey: None,
            ciphers: None,
        }
    }
}

/// Recursive download configuration.
///
/// Contains settings for recursive site downloading, including depth limits,
/// URL filtering, and robots.txt handling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecursiveConfig {
    /// Enable recursive downloading (--recursive)
    pub enabled: bool,
    /// Maximum recursion depth (--level)
    pub max_level: Option<u32>,
    /// Span to other hosts (--span-hosts)
    pub span_hosts: bool,
    /// Don't ascend to parent directory (--no-parent)
    pub no_parent: bool,
    /// Only follow relative links (--relative)
    pub relative_only: bool,
    /// HTML tags whose links to follow (--follow-tags)
    pub follow_tags: Vec<String>,
    /// HTML tags whose links to ignore (--ignore-tags)
    pub ignore_tags: Vec<String>,
    /// Strict HTML comment parsing (--strict-comments). GNU wget default:
    /// false (browser-lenient comment termination).
    pub strict_comments: bool,
    /// Filename patterns to accept (--accept)
    pub accept_patterns: Vec<String>,
    /// Filename patterns to reject (--reject)
    pub reject_patterns: Vec<String>,
    /// Regex pattern to accept URLs (--accept-regex)
    pub accept_regex: Option<String>,
    /// Regex flavor for --accept-regex/--reject-regex (--regex-type).
    /// Only "posix" (the `regex` crate, Rust default) is supported;
    /// "pcre" is rejected at startup with a clear error because adding a
    /// PCRE2 dependency for a niche flag is not justified (report 9.1-2:
    /// the flag was previously accepted and ignored entirely).
    pub regex_type: Option<String>,
    /// Regex pattern to reject URLs (--reject-regex)
    pub reject_regex: Option<String>,
    /// Domains to follow (--domains)
    pub domains: Vec<String>,
    /// Domains to exclude (--exclude-domains)
    pub exclude_domains: Vec<String>,
    /// Directory patterns to include (--include-directories)
    pub include_directories: Vec<String>,
    /// Directory patterns to exclude (--exclude-directories)
    pub exclude_directories: Vec<String>,
    /// Spider mode - don't download, just check (--spider)
    pub spider: bool,
    /// Respect robots.txt rules (--use-robots)
    pub use_robots: bool,
}

impl Default for RecursiveConfig {
    fn default() -> Self {
        RecursiveConfig {
            enabled: false,
            max_level: Some(5),
            span_hosts: false,
            no_parent: false,
            relative_only: false,
            follow_tags: vec![
                "a".into(),
                "applet".into(),
                "area".into(),
                "audio".into(),
                "base".into(),
                "bgsound".into(),
                "body".into(),
                "embed".into(),
                "fig".into(),
                "form".into(),
                "frame".into(),
                "iframe".into(),
                "img".into(),
                "input".into(),
                "layer".into(),
                "link".into(),
                "meta".into(),
                "object".into(),
                "overlay".into(),
                "script".into(),
                "source".into(),
                "table".into(),
                "td".into(),
                "th".into(),
                "track".into(),
                "video".into(),
            ],
            ignore_tags: Vec::new(),
            strict_comments: false,
            accept_patterns: Vec::new(),
            reject_patterns: Vec::new(),
            regex_type: None,
            accept_regex: None,
            reject_regex: None,
            domains: Vec::new(),
            exclude_domains: Vec::new(),
            include_directories: Vec::new(),
            exclude_directories: Vec::new(),
            spider: false,
            use_robots: true,
        }
    }
}

/// WARC (Web ARChive) configuration.
///
/// Contains settings for creating WARC archive files during downloads,
/// including compression, digests, and CDX indexing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WarcConfig {
    /// Enable WARC file creation (--warc-file)
    pub enabled: bool,
    /// Base filename for WARC files
    pub filename: Option<String>,
    /// Temporary directory for WARC writing (--warc-tempdir)
    pub tempdir: Option<PathBuf>,
    /// Maximum WARC file size in bytes (--warc-max-size)
    pub max_size: Option<u64>,
    /// Enable WARC compression (--warc-compression)
    pub compression: bool,
    /// Enable digest computation (--warc-digests)
    pub digests: bool,
    /// Enable CDX index file creation (--warc-cdx)
    pub cdx: bool,
    /// Keep log file in WARC (--warc-keep-log)
    pub keep_log: bool,
    /// Additional WARC headers (--warc-header)
    pub user_headers: Vec<String>,
    /// CDX deduplication filename (--warc-dedup)
    pub cdx_dedup_filename: Option<String>,
}

impl Default for WarcConfig {
    fn default() -> Self {
        WarcConfig {
            enabled: false,
            filename: None,
            tempdir: None,
            max_size: None,
            compression: true,
            digests: true,
            cdx: false,
            keep_log: true,
            user_headers: Vec::new(),
            cdx_dedup_filename: None,
        }
    }
}

/// Metalink configuration.
///
/// Contains settings for Metalink download support, which enables
/// downloading from multiple mirrors with automatic verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct MetalinkConfig {
    /// Enable Metalink processing (--metalink)
    pub enabled: bool,
    /// Use Metalink over HTTP headers (--metalink-over-http)
    pub over_http: bool,
    /// Input Metalink file path (--input-metalink)
    pub input_file: Option<PathBuf>,
    /// Preferred mirror location (--preferred-location, e.g. "CN")
    pub preferred_location: Option<String>,
    /// Allowed mirror protocols in priority order (--preferred-protocols)
    pub preferred_protocols: Vec<String>,
    /// 审查 §5.2-a：--metalink-index（GNU cmd_number_inf init.c:259）——
    /// None/0 = 处理全部文件；N = 第 N 个（1-based）。
    pub index: Option<i32>,
    /// Keep bad-hash files（--keep-badhash，GNU init.c "keepbadhash"）：
    /// 校验失败的下载保留为 `<name>.badhash`（唯一化），否则删除。
    pub keep_badhash: bool,
}

/// HSTS (HTTP Strict Transport Security) configuration.
///
/// Contains settings for HSTS caching, which remembers sites that
/// should only be accessed via HTTPS.
#[cfg(feature = "hsts")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HstsConfig {
    /// Enable HSTS support (--hsts)
    pub enabled: bool,
    /// HSTS cache file path (--hsts-file)
    pub file: Option<PathBuf>,
}

#[cfg(feature = "hsts")]
impl Default for HstsConfig {
    fn default() -> Self {
        HstsConfig {
            enabled: true,
            file: None,
        }
    }
}

/// Cookie handling configuration.
///
/// Contains settings for cookie persistence, including input/output files
/// and session cookie handling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CookieConfig {
    /// Enable cookie support (--cookies)
    pub enabled: bool,
    /// Cookie input file path (--load-cookies)
    pub input_file: Option<PathBuf>,
    /// Cookie output file path (--save-cookies)
    pub output_file: Option<PathBuf>,
    /// Keep session cookies when saving (--keep-session-cookies)
    pub keep_session_cookies: bool,
}

impl Default for CookieConfig {
    fn default() -> Self {
        CookieConfig {
            enabled: true,
            input_file: None,
            output_file: None,
            keep_session_cookies: false,
        }
    }
}

/// Proxy configuration.
///
/// Contains settings for HTTP, HTTPS, and FTP proxies,
/// including authentication and proxy bypass rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Enable proxy usage (--use-proxy)
    pub use_proxy: bool,
    /// HTTP proxy URL (--http-proxy)
    pub http_proxy: Option<String>,
    /// HTTPS proxy URL (--https-proxy)
    pub https_proxy: Option<String>,
    /// FTP proxy URL (--ftp-proxy)
    pub ftp_proxy: Option<String>,
    /// Hosts to bypass proxy (--no-proxy)
    pub no_proxy: Vec<String>,
    /// Proxy authentication username (--proxy-user)
    pub proxy_user: Option<String>,
    /// Proxy authentication password (--proxy-password). Debug is redacted
    /// and serialization skipped (review bug#9).
    #[serde(skip_serializing)]
    pub proxy_password: Option<crate::types::Secret>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            use_proxy: true,
            http_proxy: None,
            https_proxy: None,
            ftp_proxy: None,
            no_proxy: Vec::new(),
            proxy_user: None,
            proxy_password: None,
        }
    }
}

/// Progress display configuration.
///
/// Contains settings for progress bar style and behavior.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct ProgressConfig {
    /// Progress display style (--progress)
    pub style: ProgressStyle,
    /// Force non-scrolling progress display (--no-scroll)
    pub force_noscroll: bool,
    /// 审查 §5.4-中1：--show-progress——quiet 模式下也显示进度条
    /// （GNU main.c:1633-1646 明确支持 -q --show-progress）。
    pub show_progress: bool,
}

/// Filename restriction configuration.
///
/// Contains settings for restricting characters in downloaded filenames
/// to ensure compatibility with different operating systems.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilenameRestrictions {
    /// OS-specific filename restrictions (--restrict-file-names)
    pub restrict_os: RestrictOs,
    /// Restrict control characters in filenames
    pub restrict_ctrl_chars: bool,
    /// Restrict non-ASCII characters in filenames
    pub restrict_nonascii: bool,
    /// Case restriction mode for filenames
    pub case_restriction: CaseRestriction,
}

impl Default for FilenameRestrictions {
    fn default() -> Self {
        FilenameRestrictions {
            restrict_os: RestrictOs::default(),
            restrict_ctrl_chars: true,
            restrict_nonascii: false,
            case_restriction: CaseRestriction::None,
        }
    }
}

/// IRI (Internationalized Resource Identifier) configuration.
///
/// Contains settings for handling internationalized URLs with non-ASCII characters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IriConfig {
    /// Enable IRI support (--iri)
    pub enabled: bool,
    /// Remote server encoding (--remote-encoding)
    pub remote_encoding: Option<String>,
    /// Local encoding for filenames (--local-encoding)
    pub locale: Option<String>,
}

impl Default for IriConfig {
    fn default() -> Self {
        IriConfig {
            enabled: true,
            remote_encoding: None,
            locale: None,
        }
    }
}

// 2026-09-08: 全仓库零 impl 的 ConfigProvider trait 已删除。
// 如未来需要多源配置抽象，可在 ut_core 重新引入；当前直接用 Arc<Config> 已够。
