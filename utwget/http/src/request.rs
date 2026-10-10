//! HTTP request building and serialization.
//!
//! This module provides types and functions for constructing HTTP requests,
//! including request line, headers, and body.

use std::fmt;
use std::io::{self, Write};

/// HTTP protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// HTTP/1.0 - original version, no persistent connections by default.
    Http10,
    /// HTTP/1.1 - supports persistent connections and chunked encoding.
    Http11,
    /// HTTP/2 - binary protocol with multiplexing, header compression, and server push.
    Http2,
}

impl Default for HttpVersion {
    /// Returns HTTP/1.1 as the default version.
    fn default() -> Self {
        HttpVersion::Http11
    }
}

impl fmt::Display for HttpVersion {
    /// Formats the version as it appears in request/status lines.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpVersion::Http10 => f.write_str("HTTP/1.0"),
            HttpVersion::Http11 => f.write_str("HTTP/1.1"),
            HttpVersion::Http2 => f.write_str("HTTP/2"),
        }
    }
}

impl HttpVersion {
    /// Returns whether this version supports persistent connections.
    pub fn supports_keep_alive(&self) -> bool {
        matches!(self, HttpVersion::Http11 | HttpVersion::Http2)
    }

    /// Returns whether this version supports chunked transfer encoding.
    pub fn supports_chunked(&self) -> bool {
        matches!(self, HttpVersion::Http11)
    }

    /// Returns whether this is HTTP/2.
    pub fn is_http2(&self) -> bool {
        matches!(self, HttpVersion::Http2)
    }
}

/// Represents an HTTP request ready to be serialized and sent.
///
/// Contains the request line (method, path), headers, and optional body.
///
/// # Example
///
/// ```ignore
/// use ut_http::request::{HttpRequest, HttpVersion, HttpMethod};
///
/// let mut req = HttpRequest::new(
///     HttpMethod::Get,
///     "/path".to_string()
/// );
/// req.header("Accept", "*/*");
///
/// let bytes = req.serialize().unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// The HTTP method (GET, POST, etc.).
    pub method: crate::request::HttpMethod,
    /// The request path including query string.
    pub path: String,
    /// The HTTP version to use.
    pub version: HttpVersion,
    /// The request headers.
    pub headers: Vec<(String, String)>,
    /// The request body, if any.
    pub body: Option<Vec<u8>>,
}

impl HttpRequest {
    /// Creates a new HTTP request.
    ///
    /// # Arguments
    ///
    /// * `method` - The HTTP method.
    /// * `path` - The request path (e.g., `/path?query`).
    ///
    /// # Returns
    ///
    /// A new `HttpRequest` with no headers or body.
    pub fn new(method: crate::request::HttpMethod, path: String) -> Self {
        HttpRequest {
            method,
            path,
            version: HttpVersion::default(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// Adds a header to the request.
    ///
    /// Headers are added in order; duplicate headers are allowed.
    ///
    /// # Arguments
    ///
    /// * `key` - The header name.
    /// * `value` - The header value.
    pub fn header(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.headers.push((key.into(), value.into()));
    }

    /// Gets a header value by name (case-insensitive).
    ///
    /// Returns the first matching header if multiple exist.
    ///
    /// # Arguments
    ///
    /// * `key` - The header name to look up.
    ///
    /// # Returns
    ///
    /// The header value, or `None` if not found.
    pub fn get_header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// Removes all headers with the given name (case-insensitive).
    ///
    /// # Arguments
    ///
    /// * `key` - The header name to remove.
    pub fn remove_header(&mut self, key: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
    }

    /// Serializes the request to bytes ready to send over the network.
    ///
    /// The output includes the request line, all headers, a blank line,
    /// and the body if present.
    ///
    /// # Returns
    ///
    /// The serialized request bytes.
    pub fn serialize(&self) -> io::Result<Vec<u8>> {
        let mut buf: Vec<u8> = Vec::with_capacity(1024);

        // Encode the request target so raw spaces / control chars cannot
        // split the request line. Idempotent: already-encoded sequences
        // (e.g. from ParsedUrl::full_path) pass through unchanged.
        let safe_path = ut_core::url::encode_request_target(&self.path);
        write!(buf, "{} {} {}\r\n", self.method, safe_path, self.version)?;

        for (key, value) in &self.headers {
            // 审查 §4.3 低危：含 CR/LF 的头名/值此前"剥除后继续"——
            // `X-Injected\r\nHost: evil` 变成 X-InjectedHost，注入被
            // 阻止但语义被静默损毁（测试还断言了畸形结果）。内部
            // API 应拒绝非法输入：剥除仅保留为最后一道防线，拒绝
            // 才是主防线。
            let safe_key: String = key.chars().filter(|&c| c != '\r' && c != '\n').collect();
            let safe_value: String = value.chars().filter(|&c| c != '\r' && c != '\n').collect();
            if safe_key.len() != key.len() || safe_value.len() != value.len() {
                // 审查 §4.6-S3：丢弃 + warn 即序列化行为——此前的
                // debug_assert!(false) 与丢弃行为、与断言丢弃语义的
                // 测试（header_name_crlf_is_dropped_not_merged 等）
                // 自相矛盾，debug 构建下测试必失败。
                log::warn!("dropping header with CR/LF in name/value: {:?}", key);
                continue;
            }
            if safe_key.is_empty() {
                continue;
            }
            write!(buf, "{}: {}\r\n", safe_key, safe_value)?;
        }

        buf.extend_from_slice(b"\r\n");

        if let Some(ref body) = self.body {
            buf.extend_from_slice(body);
        }

        Ok(buf)
    }

    /// Parses the Content-Length header value.
    ///
    /// # Returns
    ///
    /// The content length, or `None` if the header is missing or invalid.
    pub fn content_length(&self) -> Option<u64> {
        self.get_header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
    }
}

/// Re-export HTTP method from core types.
pub use ut_core::types::HttpMethod;

/// Builds an HTTP request from a URL and configuration.
///
/// This function constructs a complete request with appropriate headers
/// based on the URL, configuration, and options provided.
///
/// # Arguments
///
/// * `url` - The parsed URL to request.
/// * `config` - The configuration for headers and settings.
/// * `extra_headers` - Additional headers to include.
/// * `method` - The HTTP method (defaults to GET).
/// * `body` - The request body, if any.
/// * `resume_from` - Byte offset for resuming a partial download.
/// * `if_modified_since` - Conditional request timestamp.
/// * `if_none_match` - Conditional request ETag.
/// * `cookies` - Cookie header value.
/// * `authorization` - Authorization header value.
///
/// # Returns
///
/// A complete `HttpRequest` ready to send.
// 参数面镜像 GNU wget http.c 的请求构建输入（11 项，1:1 对应选项），
// 结构体化属于 API 重构，超出 clippy 清理范围（架构 M10）。
#[allow(clippy::too_many_arguments)]
pub fn build_request(
    url: &ut_core::url::ParsedUrl,
    config: &ut_core::config::Config,
    extra_headers: &[(String, String)],
    method: Option<HttpMethod>,
    body: Option<Vec<u8>>,
    resume_from: Option<u64>,
    if_modified_since: Option<&chrono::DateTime<chrono::Utc>>,
    if_none_match: Option<&str>,
    cookies: Option<&str>,
    authorization: Option<&str>,
    // Per-request Referer（审查 §4.3-M5）：递归爬取传入父页面 URL，
    // 优先于 config 的 --referer（GNU set_referer 每请求覆写语义）。
    referer: Option<&str>,
    // Whether the request goes through an HTTP proxy (adds
    // Proxy-Connection: Keep-Alive, wget http.c:1983).
    use_proxy: bool,
) -> HttpRequest {
    let method = method.unwrap_or_else(|| config.http.method.unwrap_or(HttpMethod::Get));

    let path = url.full_path();
    // Use the bracketed (IPv6) / port-suffixed / sanitized host for the
    // Host header and CONNECT target.
    let host = url.host_header();

    let mut req = HttpRequest::new(method, path);

    let user_agent = config
        .http
        .user_agent
        .as_deref()
        .unwrap_or(ut_core::config::DEFAULT_USER_AGENT);
    req.header(crate::headers::USER_AGENT, user_agent);

    // Always add Host header for HTTP/1.1
    req.header(crate::headers::HOST, host);

    // GNU wget (http.c:1931) sends `Accept: */*` unconditionally for all
    // HTTP methods, not just GET/HEAD.
    req.header(crate::headers::ACCEPT, "*/*");

    #[cfg(feature = "compression")]
    {
        // Match GNU wget's Accept-Encoding behavior (http.c:1933-1937):
        //  - compression enabled  → "gzip" (never advertises deflate)
        //  - compression disabled → "identity"
        // The "deflate" token was previously advertised, causing servers to
        // send deflate-encoded bodies that differ from original wget's gzip
        // responses and break byte-level compatibility.
        match config.compression {
            ut_core::types::CompressionMode::Auto | ut_core::types::CompressionMode::Gzip => {
                req.header(crate::headers::ACCEPT_ENCODING, "gzip");
            }
            ut_core::types::CompressionMode::None => {
                req.header(crate::headers::ACCEPT_ENCODING, "identity");
            }
        }
    }
    #[cfg(not(feature = "compression"))]
    {
        req.header(crate::headers::ACCEPT_ENCODING, "identity");
    }

    if let Some(cookie_str) = cookies {
        req.header(crate::headers::COOKIE, cookie_str);
    }

    if let Some(auth) = authorization {
        req.header(crate::headers::AUTHORIZATION, auth);
    }

    if let Some(pos) = resume_from {
        req.header(crate::headers::RANGE, format!("bytes={}-", pos));
    }

    if let Some(dt) = if_modified_since {
        req.header(
            crate::headers::IF_MODIFIED_SINCE,
            dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string(),
        );
    }

    if let Some(etag) = if_none_match {
        req.header(crate::headers::IF_NONE_MATCH, etag);
    }

    if let Some(referer) = referer.or(config.http.referer.as_deref()) {
        req.header(crate::headers::REFERER, referer);
    }

    // Connection headers (GNU wget http.c:1977-1983): wget ALWAYS sends
    // `Connection: Keep-Alive` (default opt.http_keep_alive is true) and
    // `Proxy-Connection: Keep-Alive` when a proxy is in use. The previous
    // code only sent `Connection: close` for --no-http-keep-alive —
    // functionally equivalent on HTTP/1.1 but visible on the wire and to
    // HTTP/1.0 intermediaries (P2-13).
    if config.http.keep_alive {
        req.header(crate::headers::CONNECTION, "Keep-Alive");
        if use_proxy {
            req.header("Proxy-Connection", "Keep-Alive");
        }
    } else {
        req.header(crate::headers::CONNECTION, "close");
    }

    // --no-cache: send Cache-Control: no-cache + Pragma: no-cache
    // (GNU wget http.c:1903-1910 SEND_NOCACHE)
    if config.http.no_cache {
        req.header(crate::headers::CACHE_CONTROL, "no-cache");
        req.header(crate::headers::PRAGMA, "no-cache");
    }

    if let Some(ref data) = body {
        // GNU wget sets Content-Type: application/x-www-form-urlencoded
        // for --post-data/--post-file and --body-data/--body-file
        // (http.c:1991-1992). Don't override a user-supplied Content-Type.
        if req.get_header("Content-Type").is_none() {
            req.header(
                crate::headers::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
        }
        if req.get_header("Content-Length").is_none() {
            req.header(crate::headers::CONTENT_LENGTH, data.len().to_string());
        }
        req.body = Some(data.clone());
    } else if matches!(
        method,
        ut_core::types::HttpMethod::Post
            | ut_core::types::HttpMethod::Put
            | ut_core::types::HttpMethod::Patch
    ) {
        // 架构 H-2：无 body 的 POST/PUT/PATCH 显式发送
        // Content-Length: 0（wget http.c:2010-2015）。缺省时部分服务器
        // 挂起等待请求体，请求永不完成。
        if req.get_header("Content-Length").is_none() {
            req.header(crate::headers::CONTENT_LENGTH, "0");
        }
    }

    for (key, value) in extra_headers {
        req.header(key.clone(), value.clone());
    }

    for h in &config.http.headers {
        if let Some((k, v)) = crate::headers::parse_header_line(h) {
            req.header(k, v);
        }
    }

    req
}

#[cfg(test)]
mod serialize_tests {
    use super::*;

    #[test]
    fn header_name_crlf_is_dropped_not_merged() {
        let mut req = HttpRequest::new(HttpMethod::Get, "/".to_string());
        // 审查 §4.3：含 CR/LF 的头此前被剥除后继续发送
        //（X-Injected\r\nHost: evil → X-InjectedHost）——注入被阻止
        // 但语义被静默损毁。现在整头拒绝（不发送）。
        req.header("X-Injected\r\nHost: evil", "value");
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("\r\nHost: evil"),
            "CRLF injected into header name"
        );
        assert!(
            !text.contains("X-InjectedHost"),
            "header with CRLF must be dropped entirely"
        );
    }

    #[test]
    fn empty_header_name_after_sanitization_is_skipped() {
        let mut req = HttpRequest::new(HttpMethod::Get, "/".to_string());
        req.header("\r\n", "value");
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains(": value\r\n"),
            "empty header name was emitted"
        );
    }

    #[test]
    fn request_target_space_is_encoded() {
        let req = HttpRequest::new(HttpMethod::Get, "/a b".to_string());
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.starts_with("GET /a%20b HTTP/"),
            "raw space in request target not encoded"
        );
    }
}

#[cfg(test)]
mod no_body_post_tests {
    use super::*;
    use ut_core::config::Config;
    use ut_core::types::HttpMethod;
    use ut_core::url::ParsedUrl;

    fn build(method: HttpMethod) -> HttpRequest {
        let url = ParsedUrl::parse("http://example.com/upload").unwrap();
        let config = Config::default();
        build_request(
            &url,
            &config,
            &[],
            Some(method),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
    }

    #[test]
    fn per_request_referer_overrides_config() {
        // 审查 §4.3-M5：递归爬取的父页面 Referer（per-request 参数）
        // 优先于 --referer 配置值；仅配置时用配置；都无时不发送。
        let url = ParsedUrl::parse("http://example.com/sub/page").unwrap();
        let mut config = Config::default();
        config.http.referer = Some("http://config.example/".to_string());
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            Some("http://parent.example/"),
            false,
        );
        assert_eq!(req.get_header("Referer"), Some("http://parent.example/"));
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(req.get_header("Referer"), Some("http://config.example/"));
        let config = Config::default();
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(req.get_header("Referer"), None);
    }

    #[test]
    fn post_without_body_sends_content_length_zero() {
        // 架构 H-2：--method=POST 不带 --post-data 时必须发送
        // Content-Length: 0（wget http.c:2010-2015），否则部分服务器
        // 挂起等待请求体。
        let req = build(HttpMethod::Post);
        assert_eq!(req.get_header("Content-Length"), Some("0"));
    }

    #[test]
    fn put_and_patch_without_body_also_zero() {
        for m in [HttpMethod::Put, HttpMethod::Patch] {
            let req = build(m);
            assert_eq!(req.get_header("Content-Length"), Some("0"), "{:?}", m);
        }
    }

    #[test]
    fn get_without_body_has_no_content_length() {
        let req = build(HttpMethod::Get);
        assert_eq!(req.get_header("Content-Length"), None);
    }
}
