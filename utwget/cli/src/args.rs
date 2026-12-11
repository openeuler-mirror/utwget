//! Command-line argument parsing for utwget.
//!
//! This module defines the `Args` struct which represents all command-line options
//! supported by utwget. The struct is derived from `clap::Parser` and provides
//! compatibility with GNU wget's command-line interface.
//!
//! # Option Categories
//!
//! The options are organized into the following categories:
//! - Startup: version, help, background, execute
//! - Logging: output-file, quiet, verbose, debug
//! - Download: tries, timeout, continue, output-document
//! - Directories: directory-prefix, cut-dirs, no-directories
//! - HTTP: user-agent, headers, cookies, authentication
//! - HTTPS/TLS: certificates, protocols, ciphers
//! - FTP: user, password, passive mode
//! - Recursive: level, accept/reject patterns
//! - WARC: archiving options
//! - Metalink: metalink download options

use std::path::PathBuf;

use clap::Parser;

/// Command-line arguments for utwget.
///
/// This struct captures all options supported by utwget, providing full
/// compatibility with GNU wget 1.21.4. Options are parsed using clap's
/// derive macro, with custom handling for wget-style argument placement.
///
/// # Argument Ordering
///
/// Unlike typical CLI tools, GNU wget allows options to appear anywhere
/// on the command line, including after URLs. The `main` module handles
/// this by rearranging arguments before parsing.
///
/// # Example
///
/// ```bash
/// utwget -r -l 3 -A "*.html" http://example.com
/// ```
#[derive(Parser, Debug)]
#[command(name = "utwget", version, about = "The non-interactive network downloader", long_about = None, disable_version_flag = true, disable_help_flag = true)]
#[command(arg_required_else_help = false)]
pub struct Args {
    /// Display the version of Wget and exit.
    #[arg(short = 'V', long = "version")]
    pub version: bool,

    /// Print help message and exit.
    #[arg(short = 'h', long = "help")]
    pub help: bool,

    /// Print help message and exit (short form with '?'').
    #[arg(short = '?')]
    pub help_short: bool,

    /// Go to background after startup.
    #[arg(short = 'b', long = "background")]
    pub background: bool,

    /// Execute a `.wgetrc`-style command.
    ///
    /// Can be specified multiple times. Each command should be in the form `key=value`.
    #[arg(short = 'e', long = "execute", num_args = 1)]
    pub execute: Vec<String>,

    /// Log messages to FILE instead of stderr.
    #[arg(short = 'o', long = "output-file")]
    pub output_file: Option<PathBuf>,

    /// Append messages to FILE instead of overwriting.
    #[arg(short = 'a', long = "append-output")]
    pub append_output: Option<PathBuf>,

    /// Print lots of debugging information.
    #[arg(short = 'd', long = "debug")]
    pub debug: bool,

    /// Quiet mode - suppress all output.
    #[arg(short = 'q', long = "quiet", conflicts_with = "verbose")]
    pub quiet: bool,

    /// Be verbose (this is the default).
    #[arg(short = 'v', long = "verbose", conflicts_with = "quiet")]
    pub verbose: bool,

    /// Turn off verboseness without being completely quiet.
    #[arg(long = "no-verbose")]
    pub no_verbose: bool,

    /// Read URLs from FILE, one per line.
    ///
    /// Lines starting with '#' are treated as comments and ignored.
    #[arg(short = 'i', long = "input-file")]
    pub input_file: Option<PathBuf>,

    /// Treat input file as HTML, extracting URLs from links.
    #[arg(short = 'F', long = "force-html")]
    pub force_html: bool,

    /// Resolve HTML input-file links relative to URL.
    ///
    /// Used with `-i -F` to provide a base URL for relative links.
    #[arg(short = 'B', long = "base")]
    pub base: Option<String>,

    /// Specify an alternate configuration file to read.
    #[arg(long = "config")]
    pub config_file: Option<PathBuf>,

    /// Disable loading of any configuration file.
    #[arg(long = "no-config")]
    pub no_config: bool,

    /// Enable recursive downloading.
    #[arg(short = 'r', long = "recursive")]
    pub recursive: bool,

    /// Maximum recursion depth (0 or 'inf' for infinite).
    /// 审查 §4.2-H4：Option 化（默认 5 由 Config 提供，wgetrc 的
    /// level 设置不再被 clap 默认值冲掉）。
    #[arg(short = 'l', long = "level", value_parser = parse_level_opt)]
    pub level: Option<u32>,

    /// Download all page requisites (images, stylesheets, etc.).
    #[arg(short = 'p', long = "page-requisites")]
    pub page_requisites: bool,

    /// Delete downloaded files after downloading them.
    #[arg(long = "delete-after")]
    pub delete_after: bool,

    /// Convert links in downloaded files to point to local files.
    #[arg(short = 'k', long = "convert-links")]
    pub convert_links: bool,

    /// Back up original files before converting links (as .orig).
    #[arg(short = 'K', long = "backup-converted")]
    pub backup_converted: bool,

    /// Only convert the filename part of URLs, not the full path.
    #[arg(long = "convert-file-only")]
    pub convert_file_only: bool,

    /// Mirror mode: equivalent to -N -r -l inf --no-remove-listing.
    #[arg(short = 'm', long = "mirror")]
    pub mirror: bool,

    /// Turn on timestamping: don't re-retrieve files unless newer.
    #[arg(short = 'N', long = "timestamping")]
    pub timestamping: bool,

    /// Skip downloads that would overwrite existing files.
    #[arg(long = "no-clobber")]
    pub no_clobber: bool,

    /// Allow downloads that would overwrite existing files (default).
    /// GNU optional_argument（main.c:289）：`--clobber` = on，
    /// `--clobber=off` = off（审查 P2-3.16——此前不接受 =off 形式）。
    #[arg(
        long = "clobber",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub clobber: Option<bool>,

    /// Remove file before overwriting (unlink instead of truncate).
    #[arg(long = "unlink")]
    pub unlink: bool,

    /// Rotate up to N backup files before writing.
    /// GNU wget's OPT_BOOLEAN: --backups (no value) defaults to 1,
    /// --backups=N sets count to N.
    // 使用 require_equals=true 确保值仅通过 --backups=N 传入，
    // 不会吞掉下一个非 `-` 开头的参数（通常是 URL）。
    #[arg(long = "backups", num_args = 0..=1, default_missing_value = "1", require_equals = true)]
    pub backups: Option<u32>,

    /// Continue getting a partially-downloaded file.
    #[arg(short = 'c', long = "continue")]
    pub continue_download: bool,

    /// Start downloading from zero-based byte position OFFSET.
    #[arg(long = "start-pos")]
    pub start_pos: Option<u64>,

    /// Write all documents to FILE (concatenated).
    #[arg(short = 'O', long = "output-document", value_name = "FILE")]
    pub output_document: Option<PathBuf>,

    /// Save files to PREFIX/... instead of current directory.
    #[arg(short = 'P', long = "directory-prefix")]
    pub directory_prefix: Option<PathBuf>,

    /// Ignore NUMBER remote directory components when saving.
    #[arg(long = "cut-dirs")]
    pub cut_dirs: Option<u32>,

    /// Restrict characters in file names to those allowed by OS.
    ///
    /// Valid values: unix, windows, nocontrol, ascii, lowercase, uppercase.
    #[arg(long = "restrict-file-names")]
    pub restrict_file_names: Option<String>,

    /// Set retrieval quota to NUMBER bytes (may use K, M, G suffixes).
    #[arg(short = 'Q', long = "quota")]
    pub quota: Option<String>,

    /// Limit download rate to RATE bytes per second.
    ///
    /// Examples: 100K, 1M, 500k.
    #[arg(long = "limit-rate")]
    pub limit_rate: Option<String>,

    /// Wait SECONDS between retrievals.
    #[arg(short = 'w', long = "wait")]
    pub wait: Option<f64>,

    /// Wait 1..SECONDS between retries of a retrieval.
    #[arg(long = "waitretry")]
    pub wait_retry: Option<f64>,

    /// Wait randomly from 0.5*WAIT to 1.5*WAIT seconds between retrievals.
    #[arg(long = "random-wait")]
    pub random_wait: bool,

    /// Set number of retries to NUMBER (0 for unlimited).
    /// 审查 §4.2-H4：Option 化——仅当 CLI 显式给值时覆盖 Config（此前
    /// clap 默认 20 无条件冲掉 wgetrc 的 tries 设置）。
    #[arg(short = 't', long = "tries")]
    pub tries: Option<u32>,

    /// Retry even if connection is refused.
    #[arg(long = "retry-connrefused")]
    pub retry_connrefused: bool,

    /// Comma-separated list of HTTP error codes to retry on.
    ///
    /// Example: --retry-on-http-error=404,500
    ///
    /// 审查 §4.3-M8：缺 value_delimiter 时逗号串整体 parse 失败
    /// exit 2——与 preferred-protocols（args.rs:746-747）一致补上。
    #[arg(long = "retry-on-http-error", value_delimiter = ',')]
    pub retry_on_http_error: Vec<u16>,

    /// Retry on host errors (DNS failure, no route to host, etc.).
    #[arg(long = "retry-on-host-error")]
    pub retry_on_host_error: bool,

    /// Don't download anything, just check for existence.
    #[arg(long = "spider")]
    pub spider: bool,

    /// Set all timeout values to SECONDS.
    #[arg(short = 'T', long = "timeout")]
    pub timeout: Option<f64>,

    /// Set the connect timeout to SECONDS.
    #[arg(long = "connect-timeout")]
    pub connect_timeout: Option<f64>,

    /// Set the read timeout to SECONDS.
    #[arg(long = "read-timeout")]
    pub read_timeout: Option<f64>,

    /// Set the DNS lookup timeout to SECONDS.
    #[arg(long = "dns-timeout")]
    pub dns_timeout: Option<f64>,

    /// Honor the Content-Disposition header when choosing local file names.
    #[arg(long = "content-disposition")]
    pub content_disposition: bool,

    /// Send Basic HTTP authentication without waiting for server challenge.
    #[arg(long = "auth-no-challenge")]
    pub auth_no_challenge: bool,

    /// Save HTML/CSS documents with proper extensions (.html, .css).
    #[arg(short = 'E', long = "adjust-extension")]
    pub adjust_extension: bool,

    /// Deprecated alias for --adjust-extension.
    #[arg(long = "html-extension", hide = true)]
    pub html_extension: bool,

    /// Set HTTP authentication user.
    #[arg(long = "http-user")]
    pub http_user: Option<String>,

    /// Set HTTP authentication password.
    #[arg(long = "http-password")]
    pub http_password: Option<String>,

    /// Set both FTP and HTTP user to USER.
    #[arg(long = "user")]
    pub user: Option<String>,

    /// Set both FTP and HTTP password to PASS.
    #[arg(long = "password")]
    pub password: Option<String>,

    /// Prompt for password interactively.
    #[arg(long = "ask-password")]
    pub ask_password: bool,

    /// Specify external program to prompt for password.
    ///
    /// Uses SSH_ASKPASS convention if no COMMAND is specified.
    #[arg(long = "use-askpass")]
    pub use_askpass: Option<String>,

    /// Don't try to obtain credentials from .netrc file.
    #[arg(long = "no-netrc")]
    pub no_netrc: bool,

    /// Try to obtain credentials from .netrc file (default).
    #[arg(long = "netrc")]
    pub netrc: bool,

    /// Identify as AGENT instead of Wget/VERSION.
    #[arg(short = 'U', long = "user-agent")]
    pub user_agent: Option<String>,

    /// Disable IRI (Internationalized Resource Identifier) support.
    #[arg(long = "no-iri")]
    pub no_iri: bool,

    /// Enable IRI support (default).
    #[arg(long = "iri")]
    pub iri: bool,

    /// Set local encoding for IRI (e.g., UTF-8).
    #[arg(long = "local-encoding")]
    pub local_encoding: Option<String>,

    /// Set default remote encoding for IRI.
    #[arg(long = "remote-encoding")]
    pub remote_encoding: Option<String>,

    /// Don't use conditional If-Modified-Since GET requests.
    #[arg(long = "no-if-modified-since")]
    pub no_if_modified_since: bool,

    /// Use conditional If-Modified-Since GET requests (with -N).
    #[arg(long = "if-modified-since")]
    pub if_modified_since: bool,

    /// Don't set local file timestamp from server's Last-Modified.
    #[arg(long = "no-use-server-timestamps")]
    pub no_use_server_timestamps: bool,

    /// Set local file timestamp from server's Last-Modified (default).
    #[arg(long = "use-server-timestamps")]
    pub use_server_timestamps: bool,

    /// Print server response headers.
    #[arg(short = 'S', long = "server-response")]
    pub server_response: bool,

    /// Save HTTP headers to file before content.
    #[arg(long = "save-headers")]
    pub save_headers: bool,

    /// Output received content even on server errors (4xx, 5xx).
    #[arg(long = "content-on-error")]
    pub content_on_error: bool,

    /// Insert STRING among the HTTP headers.
    ///
    /// Can be specified multiple times. Example: --header="X-Custom: value"
    #[arg(long = "header", num_args = 1)]
    pub header: Vec<String>,

    /// Include 'Referer: URL' header in HTTP request.
    #[arg(long = "referer")]
    pub referer: Option<String>,

    /// Use POST method; send STRING as the data.
    #[arg(long = "post-data")]
    pub post_data: Option<String>,

    /// Use POST method; send contents of FILE as the data.
    #[arg(long = "post-file")]
    pub post_file: Option<PathBuf>,

    /// Use HTTP method in the request (GET, POST, PUT, etc.).
    #[arg(long = "method")]
    pub method: Option<String>,

    /// Send STRING as data. Requires --method to be set.
    #[arg(long = "body-data")]
    pub body_data: Option<String>,

    /// Send contents of FILE as data. Requires --method to be set.
    #[arg(long = "body-file")]
    pub body_file: Option<PathBuf>,

    /// Maximum number of redirections allowed per page.
    /// 审查 §4.2-H4：Option 化（默认 20 由 Config 提供）。
    #[arg(long = "max-redirect")]
    pub max_redirect: Option<u32>,

    /// Comma-separated list of HTML tags to follow when recursing.
    #[arg(long = "follow-tags")]
    pub follow_tags: Option<String>,

    /// Comma-separated list of HTML tags to ignore when recursing.
    #[arg(long = "ignore-tags")]
    pub ignore_tags: Option<String>,

    /// Comma-separated list of HTML tags to reject when recursing (synonym for --ignore-tags).
    #[arg(long = "reject-tags")]
    pub reject_tags: Option<String>,

    /// Comma-separated list of accepted file extensions/patterns.
    #[arg(short = 'A', long = "accept")]
    pub accept: Option<String>,

    /// Comma-separated list of rejected file extensions/patterns.
    #[arg(short = 'R', long = "reject")]
    pub reject: Option<String>,

    /// Regular expression matching accepted URLs.
    #[arg(long = "accept-regex")]
    pub accept_regex: Option<String>,

    /// Regular expression matching rejected URLs.
    #[arg(long = "reject-regex")]
    pub reject_regex: Option<String>,

    /// Regular expression type: posix (default) or pcre.
    #[arg(long = "regex-type")]
    pub regex_type: Option<String>,

    /// Turn on strict (SGML) handling of HTML comments.
    #[arg(long = "strict-comments")]
    pub strict_comments: bool,

    /// Comma-separated list of accepted domains.
    #[arg(short = 'D', long = "domains")]
    pub domains: Option<String>,

    /// Comma-separated list of rejected domains.
    #[arg(long = "exclude-domains")]
    pub exclude_domains: Option<String>,

    /// Follow FTP links from HTML documents when recursing.
    #[arg(long = "follow-ftp")]
    pub follow_ftp: bool,

    /// Go to foreign hosts when recursing.
    #[arg(short = 'H', long = "span-hosts")]
    pub span_hosts: bool,

    /// Follow relative links only.
    #[arg(short = 'L', long = "relative")]
    pub relative: bool,

    /// Don't ascend to the parent directory when recursing.
    #[arg(long = "no-parent")]
    pub no_parent: bool,

    /// Ascend to the parent directory when recursing (default).
    /// GNU optional_argument（main.c:383）：`--parent` = on，
    /// `--parent=off` = off（审查 P2-3.16）。
    #[arg(
        long = "parent",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub parent: Option<bool>,

    /// Comma-separated list of directories to include when recursing.
    #[arg(short = 'I', long = "include-directories")]
    pub include_directories: Option<String>,

    /// Comma-separated list of directories to exclude when recursing.
    #[arg(short = 'X', long = "exclude-directories")]
    pub exclude_directories: Option<String>,

    /// Don't create host-prefixed directories.
    #[arg(long = "no-host-directories")]
    pub no_host_directories: bool,

    /// Create host-prefixed directories (default).
    #[arg(long = "host-directories")]
    pub host_directories: bool,

    /// Use protocol name in directory path (http/, https/).
    #[arg(long = "protocol-directories")]
    pub protocol_directories: bool,

    /// Don't create a directory hierarchy.
    #[arg(long = "no-directories")]
    pub no_directories: bool,

    /// Create a directory hierarchy (default).
    #[arg(long = "directories")]
    pub directories: bool,

    /// Force creation of directory hierarchy.
    #[arg(long = "force-directories")]
    pub force_directories: bool,

    /// Don't validate the server's SSL/TLS certificate.
    #[arg(long = "no-check-certificate")]
    pub no_check_certificate: bool,

    /// Validate the server's SSL/TLS certificate (default).
    #[arg(long = "check-certificate")]
    pub check_certificate: bool,

    /// Client certificate file for SSL/TLS authentication.
    #[arg(long = "certificate")]
    pub certificate: Option<PathBuf>,

    /// Client certificate type: PEM (default) or DER.
    #[arg(long = "certificate-type")]
    pub certificate_type: Option<String>,

    /// Private key file for SSL/TLS authentication.
    #[arg(long = "private-key")]
    pub private_key: Option<PathBuf>,

    /// Private key type: PEM (default) or DER.
    #[arg(long = "private-key-type")]
    pub private_key_type: Option<String>,

    /// File containing the bundle of CA certificates.
    #[arg(long = "ca-certificate")]
    pub ca_certificate: Option<PathBuf>,

    /// Directory with hash list of CA certificates.
    #[arg(long = "ca-directory")]
    pub ca_directory: Option<PathBuf>,

    /// File containing certificate revocation list (CRL).
    #[arg(long = "crl-file")]
    pub crl_file: Option<PathBuf>,

    /// Public key file or base64 SHA256 hashes for pinning.
    #[arg(long = "pinnedpubkey")]
    pub pinnedpubkey: Option<String>,

    /// Choose secure protocol: auto, SSLv3, TLSv1, TLSv1_1, TLSv1_2, TLSv1_3, PFS.
    #[arg(long = "secure-protocol")]
    pub secure_protocol: Option<String>,

    /// Force HTTP/2 usage (utwget extension).
    #[arg(long = "http2")]
    pub http2: bool,

    /// Force HTTP/1.1 usage (disable HTTP/2).
    #[arg(long = "http1.1")]
    pub http1_1: bool,

    /// Set cipher suite priority string (OpenSSL/GnuTLS syntax).
    #[arg(long = "ciphers")]
    pub ciphers: Option<String>,

    /// Only follow secure HTTPS links.
    #[arg(long = "https-only")]
    pub https_only: bool,

    /// Set FTP authentication user.
    #[arg(long = "ftp-user")]
    pub ftp_user: Option<String>,

    /// Set FTP authentication password.
    #[arg(long = "ftp-password")]
    pub ftp_password: Option<String>,

    /// Don't remove temporary '.listing' files after FTP transfers.
    #[arg(long = "no-remove-listing")]
    pub no_remove_listing: bool,

    /// Remove temporary '.listing' files after FTP transfers (default).
    #[arg(long = "remove-listing")]
    pub remove_listing: bool,

    /// Turn off FTP file name globbing (wildcard expansion).
    #[arg(long = "no-glob")]
    pub no_glob: bool,

    /// Enable FTP file name globbing (default).
    #[arg(long = "glob")]
    pub glob: bool,

    /// Disable passive FTP transfer mode (use active mode).
    #[arg(long = "no-passive-ftp")]
    pub no_passive_ftp: bool,

    /// Enable passive FTP transfer mode (default).
    #[arg(long = "passive-ftp")]
    pub passive_ftp: bool,

    /// Use implicit FTPS (SSL/TLS from start, default port 990).
    #[arg(long = "ftps-implicit")]
    pub ftps_implicit: bool,

    /// Resume SSL/TLS session when opening FTP data connection.
    #[arg(long = "ftps-resume-ssl")]
    pub ftps_resume_ssl: bool,

    /// Use cleartext for FTPS data connection (only control channel encrypted).
    #[arg(long = "ftps-clear-data-connection")]
    pub ftps_clear_data_connection: bool,

    /// Fallback to plain FTP if FTPS is not supported by server.
    #[arg(long = "ftps-fallback-to-ftp")]
    pub ftps_fallback_to_ftp: bool,

    /// Generate HTML directory listing for FTP URLs (--htmlify, GNU
    /// main.c:342；htmlify 默认 true，此为显式 on/off 前的形式).
    #[arg(long = "htmlify")]
    pub htmlify: bool,

    /// When recursing, retrieve symbolic links as files (not directories).
    #[arg(long = "retr-symlinks")]
    pub retr_symlinks: bool,

    /// Disable HTTP keep-alive (persistent connections).
    #[arg(long = "no-http-keep-alive")]
    pub no_http_keep_alive: bool,

    /// Enable HTTP keep-alive (default).
    #[arg(long = "http-keep-alive")]
    pub http_keep_alive: bool,

    /// Don't use HTTP cookies.
    #[arg(long = "no-cookies")]
    pub no_cookies: bool,

    /// Use HTTP cookies (default).
    #[arg(long = "cookies")]
    pub cookies: bool,

    /// Load cookies from FILE before the session.
    #[arg(long = "load-cookies")]
    pub load_cookies: Option<PathBuf>,

    /// Save cookies to FILE after the session.
    #[arg(long = "save-cookies")]
    pub save_cookies: Option<PathBuf>,

    /// Load and save session (non-permanent) cookies.
    #[arg(long = "keep-session-cookies")]
    pub keep_session_cookies: bool,

    /// Disable HTTP Strict Transport Security (HSTS).
    #[arg(long = "no-hsts")]
    pub no_hsts: bool,

    /// Enable HTTP Strict Transport Security (HSTS, default).
    #[arg(long = "hsts")]
    pub hsts: bool,

    /// Path of HSTS database file (overrides default).
    #[arg(long = "hsts-file")]
    pub hsts_file: Option<PathBuf>,

    /// Whether to use robots.txt files (on/off).
    #[arg(long = "use-robots")]
    pub use_robots: Option<bool>,

    /// Whether to use proxy (on/off).
    #[arg(long = "use-proxy")]
    pub use_proxy: Option<bool>,

    /// HTTP proxy URL.
    #[arg(long = "http-proxy")]
    pub http_proxy: Option<String>,

    /// HTTPS proxy URL.
    #[arg(long = "https-proxy")]
    pub https_proxy: Option<String>,

    /// FTP proxy URL.
    #[arg(long = "ftp-proxy")]
    pub ftp_proxy: Option<String>,

    /// Proxy authentication user.
    #[arg(long = "proxy-user")]
    pub proxy_user: Option<String>,

    /// Proxy authentication password.
    #[arg(long = "proxy-password")]
    pub proxy_password: Option<String>,

    /// Disable proxy completely.
    #[arg(long = "no-proxy")]
    pub no_proxy: bool,

    /// 审查 §5.8：`-Y on/off`（GNU main.c:401 proxy__compat 的 deprecated
    /// 短选项）——与 --proxy/--no-proxy 同义。
    #[arg(short = 'Y', hide = true)]
    pub proxy_compat: Option<String>,

    // ── 审查 §5.8：GNU 已知但 utwget 未实现/过时的选项——接受并
    //    告警忽略（不按未知选项 fatal），与 wgetrc 的 KEY_ACCEPT_IGNORE
    //    同型。──
    /// --keep-badhash（GNU --adjust-extension 配套；utwget 的
    /// --adjust-extension 不做哈希检查，选项接受但无消费者）。
    #[arg(long = "keep-badhash", hide = true)]
    pub keep_badhash: bool,
    /// --egd-file（SSL 熵源——现代 OpenSSL 已移除 EGD，过时）。
    #[arg(long = "egd-file", hide = true)]
    pub egd_file: Option<PathBuf>,
    /// --random-file（SSL 随机源文件，过时）。
    #[arg(long = "random-file", hide = true)]
    pub random_file: Option<PathBuf>,
    /// --dot-style（GNU deprecated 的 dot 进度参数）。
    #[arg(long = "dot-style", hide = true)]
    pub dot_style: Option<String>,
    /// --bind-dns-address / --dns-servers（c-ares 本地 DNS 绑定——
    /// GNU 亦条件编译；utwget 不含 c-ares，接受但告警忽略）。
    #[arg(long = "bind-dns-address", hide = true)]
    pub bind_dns_address: Option<String>,
    #[arg(long = "dns-servers", hide = true)]
    pub dns_servers: Option<String>,

    /// Enable proxy (default).
    #[arg(long = "proxy")]
    pub proxy: bool,

    /// Save request/response data to WARC file (.warc.gz).
    /// 审查 §5.2-a：--metalink-index（GNU cmd_number_inf init.c:1129-1137
    /// ——inf = 0 = 全部）。
    #[arg(long = "metalink-index", value_parser = parse_metalink_index)]
    pub metalink_index: Option<i32>,

    #[arg(long = "warc-file")]
    pub warc_file: Option<String>,

    /// Maximum size of WARC files (e.g. 100K, 2.5G, inf).
    #[arg(long = "warc-max-size")]
    pub warc_maxsize: Option<String>,

    /// Write CDX index files for WARC.
    #[arg(long = "warc-cdx")]
    pub warc_cdx: bool,

    /// Load a CDX file for deduplication (--warc-dedup=FILE).
    ///
    /// When a response payload digest matches an entry in the given CDX
    /// index, a revisit record is written instead of a full duplicate
    /// (GNU wget warc.c:1061). The file is the .cdx produced by a previous
    /// run with --warc-cdx.
    #[arg(long = "warc-dedup", value_name = "FILE")]
    pub warc_dedup: Option<String>,

    /// Enable GZIP compression for WARC files.
    #[arg(long = "warc-compression")]
    pub warc_compression: bool,

    /// Enable SHA1 digest computation for WARC records.
    #[arg(long = "warc-digests")]
    pub warc_digests: bool,

    /// Store log file in WARC record.
    #[arg(long = "warc-keep-log")]
    pub warc_keep_log: bool,

    /// Disable GZIP compression for WARC files.
    #[arg(long = "no-warc-compression")]
    pub no_warc_compression: bool,

    /// Disable SHA1 digest computation for WARC records.
    #[arg(long = "no-warc-digests")]
    pub no_warc_digests: bool,

    /// Don't store log file in WARC record.
    #[arg(long = "no-warc-keep-log")]
    pub no_warc_keep_log: bool,

    /// Location for temporary files created by WARC writer.
    #[arg(long = "warc-tempdir")]
    pub warc_temp_dir: Option<PathBuf>,

    /// Number of concurrent downloads (utwget extension).
    #[arg(long = "concurrency", short = 'j', default_value = "1")]
    pub concurrency: usize,

    /// Insert STRING into the warcinfo record.
    ///
    /// Can be specified multiple times.
    #[arg(long = "warc-header", num_args = 1)]
    pub warc_header: Vec<String>,

    /// Use Metalink from HTTP response headers.
    #[arg(long = "metalink-over-http")]
    pub metalink_over_http: bool,

    /// Read Metalink description from FILE.
    #[arg(long = "input-metalink")]
    pub input_metalink: Option<PathBuf>,

    /// Prefer mirrors located in the given country/locale code.
    #[arg(long = "preferred-location")]
    pub preferred_location: Option<String>,

    /// Comma-separated list of allowed mirror protocols in priority order.
    #[arg(long = "preferred-protocols", value_delimiter = ',')]
    pub preferred_protocols: Vec<String>,

    /// Output as Metalink format (deprecated).
    #[arg(long = "metalink")]
    pub metalink: bool,

    /// Progress indicator style: bar, dot, none.
    /// 审查 §4.2-H4：Option 化——未给出时不覆盖 wgetrc 的 progress
    /// 样式（此前默认 "bar" 无条件冲掉 wgetrc 的 progress = dot）。
    #[arg(long = "progress")]
    pub progress: Option<String>,

    /// Display progress bar in any verbosity mode.
    #[arg(long = "show-progress")]
    pub show_progress: bool,

    /// Disable caching of DNS lookups.
    #[arg(long = "no-dns-cache")]
    pub no_dns_cache: bool,

    /// Enable caching of DNS lookups (default).
    #[arg(long = "dns-cache")]
    pub dns_cache: bool,

    /// Disable server-side cache (send Cache-Control: no-cache).
    #[arg(long = "no-cache")]
    pub no_cache: bool,

    /// Enable server-side cache (default).
    #[arg(long = "cache")]
    pub cache: bool,

    /// Bind to ADDRESS (hostname or IP) on local host for outgoing connections.
    #[arg(long = "bind-address")]
    pub bind_address: Option<String>,

    /// Compression type (auto, gzip, none).
    #[arg(long = "compression")]
    pub compression: Option<String>,

    /// Disable compression.
    #[arg(long = "no-compression")]
    pub no_compression: bool,

    /// Connect only to IPv4 addresses.
    #[arg(short = '4', long = "inet4-only")]
    pub inet4_only: bool,

    /// Connect only to IPv6 addresses.
    #[arg(short = '6', long = "inet6-only")]
    pub inet6_only: bool,

    /// Prefer address family: IPv4, IPv6, or none.
    #[arg(long = "prefer-family")]
    pub prefer_family: Option<String>,

    /// Use server-provided file names instead of deriving from URL.
    #[arg(long = "trust-server-names")]
    pub trust_server_names: bool,

    /// Block redirects to private/loopback IP addresses (SSRF protection).
    /// utwget extension; GNU wget does not have this option.
    #[arg(long = "block-private-redirects")]
    pub block_private_redirects: bool,

    /// Output bandwidth as TYPE: bits or bytes.
    #[arg(long = "report-speed")]
    pub report_speed: Option<String>,

    /// Change default page name (normally 'index.html').
    #[arg(long = "default-page")]
    pub default_page: Option<String>,

    /// Set robots.txt handling: on or off (GNU robots wgetrc variable).
    #[arg(long = "robots")]
    pub robots: Option<String>,

    /// Log reasons for URL rejection to FILE.
    #[arg(long = "rejected-log")]
    pub reject_log: Option<PathBuf>,

    /// Ignore 'Content-Length' header field.
    #[arg(long = "ignore-length")]
    pub ignore_length: bool,

    /// Ignore case when matching files and directories.
    #[arg(long = "ignore-case")]
    pub ignore_case: bool,

    /// Store metadata in file extended attributes (xattr).
    #[arg(long = "xattr")]
    pub xattr: bool,

    /// Preserve permissions of remote files.
    #[arg(long = "preserve-permissions")]
    pub preserve_permissions: bool,

    /// URLs to download.
    ///
    /// Multiple URLs can be specified. Options can appear anywhere
    /// on the command line, not just before URLs.
    pub urls: Vec<String>,

    // ---- Hidden --no-FOO negation flags ----
    // GNU wget auto-generates --no-FOO for every boolean option (main.c:540-548).
    // The rearrange_args preprocessor converts --no-foo → --_no-foo for any
    // boolean option that lacks an explicit --no-foo declaration in args.rs.
    // These hidden flags are then handled in apply_args to set the
    // corresponding config field to false.
    #[arg(long = "_no-recursive", hide = true)]
    pub _no_recursive: bool,
    #[arg(long = "_no-quiet", hide = true)]
    pub _no_quiet: bool,
    #[arg(long = "_no-debug", hide = true)]
    pub _no_debug: bool,
    #[arg(long = "_no-background", hide = true)]
    pub _no_background: bool,
    #[arg(long = "_no-mirror", hide = true)]
    pub _no_mirror: bool,
    #[arg(long = "_no-timestamping", hide = true)]
    pub _no_timestamping: bool,
    #[arg(long = "_no-continue", hide = true)]
    pub _no_continue: bool,
    #[arg(long = "_no-page-requisites", hide = true)]
    pub _no_page_requisites: bool,
    #[arg(long = "_no-convert-links", hide = true)]
    pub _no_convert_links: bool,
    #[arg(long = "_no-backup-converted", hide = true)]
    pub _no_backup_converted: bool,
    #[arg(long = "_no-convert-file-only", hide = true)]
    pub _no_convert_file_only: bool,
    #[arg(long = "_no-delete-after", hide = true)]
    pub _no_delete_after: bool,
    #[arg(long = "_no-content-disposition", hide = true)]
    pub _no_content_disposition: bool,
    #[arg(long = "_no-auth-no-challenge", hide = true)]
    pub _no_auth_no_challenge: bool,
    #[arg(long = "_no-content-on-error", hide = true)]
    pub _no_content_on_error: bool,
    #[arg(long = "_no-save-headers", hide = true)]
    pub _no_save_headers: bool,
    #[arg(long = "_no-https-only", hide = true)]
    pub _no_https_only: bool,
    #[arg(long = "_no-span-hosts", hide = true)]
    pub _no_span_hosts: bool,
    #[arg(long = "_no-relative", hide = true)]
    pub _no_relative: bool,
    #[arg(long = "_no-protocol-directories", hide = true)]
    pub _no_protocol_directories: bool,
    #[arg(long = "_no-force-directories", hide = true)]
    pub _no_force_directories: bool,
    #[arg(long = "_no-retr-symlinks", hide = true)]
    pub _no_retr_symlinks: bool,
    #[arg(long = "_no-retry-connrefused", hide = true)]
    pub _no_retry_connrefused: bool,
    #[arg(long = "_no-retry-on-host-error", hide = true)]
    pub _no_retry_on_host_error: bool,
    #[arg(long = "_no-spider", hide = true)]
    pub _no_spider: bool,
    #[arg(long = "_no-strict-comments", hide = true)]
    pub _no_strict_comments: bool,
    #[arg(long = "_no-trust-server-names", hide = true)]
    pub _no_trust_server_names: bool,
    #[arg(long = "_no-unlink", hide = true)]
    pub _no_unlink: bool,
    #[arg(long = "_no-xattr", hide = true)]
    pub _no_xattr: bool,
    #[arg(long = "_no-preserve-permissions", hide = true)]
    pub _no_preserve_permissions: bool,
    #[arg(long = "_no-backups", hide = true)]
    pub _no_backups: bool,
    #[arg(long = "_no-follow-ftp", hide = true)]
    pub _no_follow_ftp: bool,
    #[arg(long = "_no-show-progress", hide = true)]
    pub _no_show_progress: bool,
    #[arg(long = "_no-keep-session-cookies", hide = true)]
    pub _no_keep_session_cookies: bool,
    #[arg(long = "_no-parent", hide = true)]
    pub _no_parent: bool,
    #[arg(long = "_no-clobber", hide = true)]
    pub _no_clobber: bool,
    #[arg(long = "_no-directories", hide = true)]
    pub _no_directories: bool,
    #[arg(long = "_no-host-directories", hide = true)]
    pub _no_host_directories: bool,
    #[arg(long = "_no-remove-listing", hide = true)]
    pub _no_remove_listing: bool,
    #[arg(long = "_no-glob", hide = true)]
    pub _no_glob: bool,
    #[arg(long = "_no-passive-ftp", hide = true)]
    pub _no_passive_ftp: bool,
    #[arg(long = "_no-check-certificate", hide = true)]
    pub _no_check_certificate: bool,
    #[arg(long = "_no-iri", hide = true)]
    pub _no_iri: bool,
    #[arg(long = "_no-netrc", hide = true)]
    pub _no_netrc: bool,
    #[arg(long = "_no-cache", hide = true)]
    pub _no_cache: bool,
    #[arg(long = "_no-use-server-timestamps", hide = true)]
    pub _no_use_server_timestamps: bool,
    #[arg(long = "_no-if-modified-since", hide = true)]
    pub _no_if_modified_since: bool,
    #[arg(long = "_no-cookies", hide = true)]
    pub _no_cookies: bool,
    #[arg(long = "_no-hsts", hide = true)]
    pub _no_hsts: bool,
    #[arg(long = "_no-dns-cache", hide = true)]
    pub _no_dns_cache: bool,
    #[arg(long = "_no-http-keep-alive", hide = true)]
    pub _no_http_keep_alive: bool,
    #[arg(long = "_no-compression", hide = true)]
    pub _no_compression: bool,
}

/// Parse the `--level` argument: accepts a number or "inf" (which maps to 0
/// for unlimited depth, matching GNU wget's `cmd_number_inf`).
fn parse_level_opt(input: &str) -> Result<u32, String> {
    // clap 对 Option<u32> 字段要求 value parser 产出内层类型 u32；
    // "inf" → 0 哨兵（config_mapping 把 0 换算为 None=无限），缺省
    // 才是真正的 None（不覆盖 Config/wgetrc 默认值，H4）。
    if input.eq_ignore_ascii_case("inf") {
        return Ok(0);
    }
    input
        .parse::<u32>()
        .map_err(|_| format!("invalid level '{}' (expected a number or 'inf')", input))
}

// ============================================================================
// Option metadata introspection (arch 6.3-11)
// ============================================================================

/// Long option names that take a separate value, derived from clap's own
/// definition of [`Args`].
///
/// Single source of truth for `rearrange_args` (main.rs): the hardcoded
/// ~60-entry list there drifted from this struct (e.g. `-j` missing),
/// silently misclassifying an option's value as a URL. By reading clap's
/// generated `Command` metadata the two can never diverge again.
pub fn long_options_with_value() -> Vec<String> {
    use clap::CommandFactory as _;
    let cmd = Args::command();
    let mut out = Vec::new();
    for arg in cmd.get_arguments() {
        let takes_value = matches!(
            arg.get_action(),
            clap::builder::ArgAction::Set | clap::builder::ArgAction::Append
        );
        if !takes_value {
            continue;
        }
        // Positional args (URLs) have no long name.
        if let Some(long) = arg.get_long() {
            out.push(long.to_string());
        }
    }
    out
}

/// Short option characters that take a separate value, derived from clap.
pub fn short_options_with_value() -> Vec<char> {
    use clap::CommandFactory as _;
    let cmd = Args::command();
    let mut out = Vec::new();
    for arg in cmd.get_arguments() {
        let takes_value = matches!(
            arg.get_action(),
            clap::builder::ArgAction::Set | clap::builder::ArgAction::Append
        );
        if !takes_value {
            continue;
        }
        if let Some(short) = arg.get_short() {
            out.push(short);
        }
    }
    out
}

/// Boolean option names (no value) that support the GNU `--no-FOO`
/// negative form, derived from clap.
///
/// `rearrange_args` converts an unknown `--no-FOO` into the hidden
/// `--_no-foo` flag; the hardcoded boolean list there is replaced by this
/// introspection so newly declared bool flags are handled automatically.
pub fn boolean_option_names() -> Vec<String> {
    use clap::CommandFactory as _;
    let cmd = Args::command();
    let mut out = Vec::new();
    for arg in cmd.get_arguments() {
        let takes_value = matches!(
            arg.get_action(),
            clap::builder::ArgAction::Set | clap::builder::ArgAction::Append
        );
        if takes_value {
            continue;
        }
        if let Some(long) = arg.get_long() {
            // Skip the --no-* forms themselves and hidden internal flags.
            if long.starts_with("no-") || long.starts_with('_') {
                continue;
            }
            out.push(long.to_string());
        }
    }
    out
}

/// All declared long option names (including `--no-*` forms), derived
/// from clap. Used by `rearrange_args` to distinguish a declared
/// `--no-FOO` (accepted by clap) from one that needs the hidden-flag
/// rewrite (arch 6.3-11).
pub fn declared_long_options() -> Vec<String> {
    use clap::CommandFactory as _;
    let cmd = Args::command();
    cmd.get_arguments()
        .filter_map(|arg| arg.get_long().map(|s| s.to_string()))
        .collect()
}

/// 审查 P2-3.16：--metalink-index 支持 `inf`（GNU cmd_number_inf
/// init.c:1129-1137——inf = 0 = 处理全部/选第一个好的）。
fn parse_metalink_index(s: &str) -> Result<i32, String> {
    if s.eq_ignore_ascii_case("inf") {
        return Ok(0);
    }
    s.parse::<i32>()
        .map_err(|e| format!("invalid metalink-index value '{}': {}", s, e))
}
