//! Type definitions for the retriever module.
//!
//! This module defines the core types used throughout the retriever,
//! including request options, response metadata, error types, and
//! document flags.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ut_core::types::HttpMethod;
use ut_core::WgetError;

bitflags::bitflags! {
    /// Flags describing document properties and retrieval behavior.
    ///
    /// These flags are used to track document characteristics and
    /// control how documents are processed during retrieval.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct DocumentFlags: u16 {
        /// Document is HTML content.
        const TEXT_HTML = 0x0001;
        /// Document is ready for retrieval.
        const RETRIEVAL_OK = 0x0002;
        /// Only HEAD request needed.
        const HEAD_ONLY = 0x0004;
        /// Do not cache this document.
        const NO_CACHE = 0x0008;
        /// Server accepts range requests.
        const ACCEPT_RANGES = 0x0010;
        /// HTML extension was added to filename.
        const HTML_EXT_ADDED = 0x0020;
        /// Document is CSS content.
        const TEXT_CSS = 0x0040;
        /// Conditional request (If-Modified-Since).
        const IF_MODIFIED = 0x0080;
        /// Document contains Metalink metadata.
        const METALINK_META = 0x0100;
    }
}

/// Options for constructing an HTTP/FTP request.
///
/// This struct holds all configurable parameters for a single request,
/// including method, headers, authentication, and conditional request options.
#[derive(Debug, Clone)]
pub struct RequestOptions {
    /// Whether to use a proxy for this request.
    pub use_proxy: bool,
    /// HTTP method (GET, POST, HEAD, etc.).
    pub method: HttpMethod,
    /// Additional headers to include in the request.
    pub headers: Vec<(String, String)>,
    /// POST data for form submissions.
    pub post_data: Option<Vec<u8>>,
    /// Request body data for custom methods.
    pub body_data: Option<Vec<u8>>,
    /// Referer header value.
    pub referer: Option<String>,
    /// Start position for range requests (resume).
    pub range_start: Option<u64>,
    /// If-Modified-Since header for conditional requests.
    pub if_modified_since: Option<DateTime<Utc>>,
    /// If-None-Match header for ETag-based conditional requests.
    pub if_none_match: Option<String>,
    /// Send authentication without waiting for challenge.
    pub auth_without_challenge: bool,
    /// Save response headers to a separate file.
    pub save_headers: bool,
    /// Return content even for error responses.
    pub content_on_error: bool,
}

impl Default for RequestOptions {
    fn default() -> Self {
        RequestOptions {
            use_proxy: true,
            method: HttpMethod::Get,
            headers: Vec::new(),
            post_data: None,
            body_data: None,
            referer: None,
            range_start: None,
            if_modified_since: None,
            if_none_match: None,
            auth_without_challenge: false,
            save_headers: false,
            content_on_error: false,
        }
    }
}

/// Metadata extracted from an HTTP response.
///
/// Contains all relevant information from the response headers and status
/// that is needed for download processing and link extraction.
#[derive(Debug, Clone)]
pub struct ResponseMeta {
    /// HTTP status code (e.g., 200, 404).
    pub status_code: u16,
    /// HTTP version of the actual response ("HTTP/1.0" / "HTTP/1.1") —
    /// used verbatim in WARC response record status lines (report 8.1-3:
    /// the previous hardcoded HTTP/1.1 falsified HTTP/1.0 captures).
    pub http_version: Option<String>,
    /// Content-Length header value, if present.
    pub content_length: Option<u64>,
    /// Content-Type header value, if present.
    pub content_type: Option<String>,
    /// Last-Modified header parsed as UTC datetime.
    pub last_modified: Option<DateTime<Utc>>,
    /// Whether Accept-Ranges header indicates range support.
    pub accept_ranges: bool,
    /// Location header for redirects.
    pub location: Option<String>,
    /// ETag header value.
    pub etag: Option<String>,
    /// Server header value.
    pub server: Option<String>,
    /// Document flags indicating content type and properties.
    pub document_flags: DocumentFlags,
    /// Whether the connection can be kept alive.
    pub keep_alive: bool,
    /// 审查 §5.2-a：全部 Link 头（RFC 6249 Metalink/HTTP 的权威信号，
    /// rel=duplicate 镜像 / rel=describedby 描述）。
    pub link_headers: Vec<String>,
    /// 审查 §5.2-a：全部 Digest 头（RFC 3230，SHA-256=/MD5= 校验和）。
    pub digest_headers: Vec<String>,
}

/// Result of downloading a response body.
///
/// Contains statistics about the download and the local file path.
#[derive(Debug, Clone)]
pub struct BodyResult {
    /// Number of bytes read from the response.
    pub bytes_read: u64,
    /// Time elapsed during the download.
    pub elapsed: Duration,
    /// Local file path where the content was saved, if not deleted.
    pub local_file: Option<PathBuf>,
    /// Content-Type of the response (needed by metalink-over-http
    /// detection and link extraction; report 8.2-2).
    pub content_type: Option<String>,
    /// 审查 §5.2-a：RFC 6249 Metalink/HTTP 信号（Link/Digest 头），
    /// 供 metalink-over-http 检测与内存 metalink 构造。
    pub link_headers: Vec<String>,
    /// 审查 §5.2-a：RFC 3230 Digest 头。
    pub digest_headers: Vec<String>,
    /// 审查 §4.6-M14 补完：spider 模式的文档体（内存，不入盘）——
    /// wget --spider 会取回文档解析链接后丢弃；无此字段则 spider
    /// 无法发现子链接，递归检查止步于种子 URL。
    pub body_mem: Option<Vec<u8>>,
}

/// State tracking for protocol operations.
///
/// Maintains counters and flags that persist across retries, redirects,
/// and authentication challenges during a single URL retrieval.
#[derive(Debug, Clone, Default)]
pub struct ProtocolState {
    /// Number of retry attempts made so far.
    pub retry_count: u32,
    /// Number of redirects followed so far.
    pub redirect_count: u32,
    /// Byte position for resume downloads.
    pub resume_position: u64,
    /// Whether a HEAD request has been completed.
    pub head_done: bool,
    /// Content-Length from the last response.
    pub last_content_length: Option<u64>,
    /// Whether NTLM authentication has been seen.
    pub ntlm_seen: bool,
    /// Whether authentication has completed successfully.
    pub auth_finished: bool,
}

/// Outcome of a URL retrieval operation.
///
/// Indicates the result of attempting to download a URL,
/// distinguishing between success, redirects, and other conditions.
#[derive(Debug)]
pub enum RetrieveOutcome {
    /// Download completed successfully with body result.
    Success(BodyResult),
    /// Resource not modified since last download (304 response).
    NotModified,
    /// URL redirected to a new location.
    Redirected(String),
    /// Spider mode: URL checked but not downloaded.
    SpiderOnly,
}

/// Error type for retrieval operations.
///
/// Categorizes errors by their source: protocol-level errors,
/// response errors, I/O errors, or quota violations.
#[derive(Debug, thiserror::Error)]
pub enum RetrieveError {
    /// Protocol-level error (connection, TLS, etc.).
    #[error("protocol error: {0}")]
    Protocol(#[from] WgetError),
    /// Response-level error (HTTP status, parsing, etc.).
    #[error("response error: {0}")]
    Response(WgetError),
    /// I/O error (file operations, network read/write).
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// FTP error, mapped losslessly into WgetError via From<FtpError>
    /// (arch 6.3-10: dedicated variants survive the boundary instead of
    /// being formatted into stringly-typed carriers).
    #[error(transparent)]
    Ftp(#[from] ut_ftp::FtpError),
    /// Download quota exceeded.
    #[error("quota exceeded")]
    Quota,
    /// No URLs found to download.
    #[error("no URLs to download")]
    NoUrls,
}

impl From<RetrieveError> for WgetError {
    fn from(err: RetrieveError) -> Self {
        match err {
            RetrieveError::Protocol(w) => w,
            RetrieveError::Response(w) => w,
            RetrieveError::Io(io_err) => WgetError::SocketError(io_err),
            RetrieveError::Ftp(e) => WgetError::from(e),
            // 架构 F7：映射到 QuotaExceeded（此前经 Other 兜底，
            // exit_status 表中的 QuotaExceeded 分支从未触发）。
            RetrieveError::Quota => WgetError::QuotaExceeded {
                downloaded: 0,
                quota: 0,
            },
            RetrieveError::NoUrls => WgetError::Other("no URLs to download".to_string()),
        }
    }
}

/// Trait for protocol implementations (HTTP, FTP).
///
/// Defines the interface that protocol handlers must implement to
/// work with the retriever. This abstraction allows the retriever
/// to work with different protocols uniformly.

/// Parse an HTTP date header value.
///
/// Supports multiple date formats:
/// - RFC 7231: `Tue, 15 Nov 1994 08:12:31 GMT`
/// - RFC 850: `Tuesday, 15-Nov-94 08:12:31 GMT`
/// - ANSI C: `Tue Nov 15 08:12:31 1994`
/// - ISO 8601: `1994-11-15T08:12:31Z`
///
/// # Arguments
///
/// * `s` - The date string to parse.
///
/// # Returns
///
/// `Some(DateTime<Utc>)` if parsing succeeds, `None` otherwise.
pub fn parse_http_date(s: &str) -> Option<DateTime<Utc>> {
    use chrono::NaiveDateTime;

    let s = s.trim();

    // Try RFC 7231 format: Tue, 15 Nov 1994 08:12:31 GMT
    if let Some(without_gmt) = s.strip_suffix(" GMT") {
        let formats = [
            "%a, %d %b %Y %H:%M:%S",
            "%A, %d-%b-%y %H:%M:%S",
            "%a, %d-%b-%Y %H:%M:%S",
            "%d %b %Y %H:%M:%S",
        ];
        for fmt in &formats {
            if let Ok(dt) = NaiveDateTime::parse_from_str(without_gmt, fmt) {
                return Some(DateTime::from_naive_utc_and_offset(dt, Utc));
            }
        }
    }

    // Try ISO 8601 format with Z suffix
    if let Some(without_z) = s.strip_suffix('Z') {
        let formats = ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%.f"];
        for fmt in &formats {
            if let Ok(dt) = NaiveDateTime::parse_from_str(without_z, fmt) {
                return Some(DateTime::from_naive_utc_and_offset(dt, Utc));
            }
        }
    }

    // Try parsing as NaiveDateTime for formats without timezone.
    // Per HTTP spec, dates without timezone are assumed to be in GMT/UTC.
    let naive_formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%d %b %Y %H:%M:%S",
    ];
    for fmt in &naive_formats {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(DateTime::from_naive_utc_and_offset(dt, Utc));
        }
    }

    None
}

/// Parse Content-Disposition header to extract filename.
///
/// Supports both `filename="..."` and RFC 6266 `filename*=...` formats.
/// The latter allows UTF-8 encoded filenames using percent-encoding.
///
/// # Arguments
///
/// * `s` - The Content-Disposition header value.
///
/// # Returns
///
/// `Some(String)` containing the filename if found, `None` otherwise.

/// Decode percent-encoded string.
///
/// Replaces `%XX` sequences with their corresponding bytes.
/// This is a fallback implementation for URL decoding.
///
/// # Arguments
///
/// * `s` - The percent-encoded string.
///
/// # Returns
///
/// `Ok(String)` with decoded content, or `Err` if UTF-8 decoding fails.

/// Check if content type indicates HTML content.
///
/// Compares the MIME type (ignoring parameters) to `text/html`.
///
/// # Arguments
///
/// * `ct` - Optional Content-Type header value.
///
/// # Returns
///
/// `true` if the content type is HTML, `false` otherwise.
pub fn content_type_is_html(ct: Option<&str>) -> bool {
    ct.map_or(false, |s| {
        let s = s.split(';').next().unwrap_or(s).trim();
        s.eq_ignore_ascii_case("text/html")
    })
}

/// Check if content type indicates CSS content.
///
/// Compares the MIME type (ignoring parameters) to `text/css`.
///
/// # Arguments
///
/// * `ct` - Optional Content-Type header value.
///
/// # Returns
///
/// `true` if the content type is CSS, `false` otherwise.
pub fn content_type_is_css(ct: Option<&str>) -> bool {
    ct.map_or(false, |s| {
        let s = s.split(';').next().unwrap_or(s).trim();
        s.eq_ignore_ascii_case("text/css")
    })
}

/// Check if content type indicates XML content.
///
/// Matches `application/xhtml+xml`, `application/xml`, or `text/xml`.
///
/// # Arguments
///
/// * `ct` - Optional Content-Type header value.
///
/// # Returns
///
/// `true` if the content type is XML, `false` otherwise.
pub fn content_type_is_xml(ct: Option<&str>) -> bool {
    ct.map_or(false, |s| {
        let s = s.split(';').next().unwrap_or(s).trim();
        s.eq_ignore_ascii_case("application/xhtml+xml")
            || s.eq_ignore_ascii_case("application/xml")
            || s.eq_ignore_ascii_case("text/xml")
    })
}

/// Determine document flags from content type and status code.
///
/// Sets appropriate flags based on the response characteristics:
/// - `TEXT_HTML` for HTML content
/// - `TEXT_CSS` for CSS content
/// - `RETRIEVAL_OK` for successful status codes (2xx)
///
/// # Arguments
///
/// * `ct` - Optional Content-Type header value.
/// * `status_code` - HTTP response status code.
///
/// # Returns
///
/// `DocumentFlags` with appropriate flags set.
pub fn determine_document_flags(ct: Option<&str>, status_code: u16) -> DocumentFlags {
    let mut flags = DocumentFlags::empty();
    if content_type_is_html(ct) {
        flags |= DocumentFlags::TEXT_HTML;
    }
    if content_type_is_css(ct) {
        flags |= DocumentFlags::TEXT_CSS;
    }
    if (200..300).contains(&status_code) {
        flags |= DocumentFlags::RETRIEVAL_OK;
    }
    flags
}

/// 审查 P2-3.9：`--metalink-over-http` 的 HEAD 元数据探测结果——
/// HEAD 响应头即元数据（Content-Type/Link/Digest），无 body 下载。
#[derive(Debug, Clone)]
pub struct HeadProbe {
    /// HEAD 响应状态码（500/501 → 调用方回退普通 GET，GNU http.c
    /// :4551-4557）。
    pub status: u16,
    pub content_type: Option<String>,
    /// RFC 6249 Link 头（rel=duplicate 镜像）。
    pub link_headers: Vec<String>,
    /// RFC 3230 Digest 头。
    pub digest_headers: Vec<String>,
}
