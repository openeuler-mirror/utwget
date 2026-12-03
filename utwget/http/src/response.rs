//! HTTP response parsing and representation.
//!
//! This module provides types for representing HTTP responses and their headers,
//! along with functions for parsing response data from the network.

use crate::headers;

/// Represents a complete HTTP response.
///
/// Contains the status line (version, status code, reason phrase),
/// headers, and optionally the body.
///
/// # Example
///
/// ```ignore
/// use ut_http::response::HttpResponse;
///
/// let resp = HttpResponse::new(
///     "HTTP/1.1".to_string(),
///     200,
///     "OK".to_string()
/// );
/// assert!(resp.is_success());
/// ```
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// The HTTP version string (e.g., "HTTP/1.1").
    pub version: String,
    /// The HTTP status code (e.g., 200, 404).
    pub status_code: u16,
    /// The reason phrase (e.g., "OK", "Not Found").
    pub reason: String,
    /// The response headers.
    pub headers: HeaderMap,
    /// The response body, if loaded.
    pub body: Option<Vec<u8>>,
}

impl HttpResponse {
    /// Creates a new HTTP response with the given status line components.
    ///
    /// # Arguments
    ///
    /// * `version` - The HTTP version string.
    /// * `status_code` - The numeric status code.
    /// * `reason` - The reason phrase.
    ///
    /// # Returns
    ///
    /// A new `HttpResponse` with empty headers and no body.
    pub fn new(version: String, status_code: u16, reason: String) -> Self {
        HttpResponse {
            version,
            status_code,
            reason,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    /// Returns whether the response is informational (1xx).
    ///
    /// # Returns
    ///
    /// `true` if the status code is in the 100-199 range.
    pub fn is_informational(&self) -> bool {
        (100..200).contains(&self.status_code)
    }

    /// Returns whether the response indicates success (2xx).
    ///
    /// # Returns
    ///
    /// `true` if the status code is in the 200-299 range.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }

    /// Returns whether the response is a redirect (3xx).
    ///
    /// # Returns
    ///
    /// `true` if the status code is one wget follows (300/301/302/303/
    /// 307/308, http.c:103-107,3847).
    ///
    /// 架构 H-4：此前覆盖整个 3xx——异常服务器在 304/305/306 中携带
    /// Location 时会被当作重定向跟随（304 的缓存语义、305 的代理语义
    /// 被无视）。
    pub fn is_redirect(&self) -> bool {
        matches!(
            self.status_code,
            300 | 301 | 302 | 303 | 307 | 308
        )
    }

    /// Returns whether the response is a client error (4xx).
    ///
    /// # Returns
    ///
    /// `true` if the status code is in the 400-499 range.
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status_code)
    }

    /// Returns whether the response is a server error (5xx).
    ///
    /// # Returns
    ///
    /// `true` if the status code is in the 500-599 range.
    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.status_code)
    }

    /// Returns whether the response is "Not Modified" (304).
    ///
    /// This indicates a successful conditional request where the
    /// cached content is still valid.
    ///
    /// # Returns
    ///
    /// `true` if the status code is 304.
    pub fn not_modified(&self) -> bool {
        self.status_code == 304
    }

    /// Returns whether the response is "Partial Content" (206).
    ///
    /// A 206 response confirms the server honored our Range request.
    ///
    /// # Returns
    ///
    /// `true` if the status code is 206.
    pub fn is_partial_content(&self) -> bool {
        self.status_code == 206
    }

    /// Returns the start offset of a 206 response from Content-Range.
    ///
    /// Parses `Content-Range: bytes <start>-<end>/<total>` and returns
    /// `<start>`. Returns `None` if the header is missing or malformed.
    ///
    /// # Returns
    ///
    /// The start byte offset, or `None` if not present or invalid.
    pub fn content_range_start(&self) -> Option<u64> {
        let value = self.headers.get(headers::CONTENT_RANGE)?;
        // Format: bytes <start>-<end>/<total> (e.g. "bytes 10-25/100")
        let value = value.trim();
        let after_unit = value
            .strip_prefix("bytes")
            .or_else(|| value.strip_prefix("Bytes"))
            .or_else(|| value.strip_prefix("BYTES"))?
            .trim_start();
        let (range, _total) = after_unit.split_once('/')?;
        let (start, _end) = range.split_once('-')?;
        start.trim().parse::<u64>().ok()
    }

    /// Returns the Location header value for redirects.
    ///
    /// # Returns
    ///
    /// The redirect URL, or `None` if not present.
    pub fn location(&self) -> Option<&str> {
        self.headers.get(headers::LOCATION)
    }

    /// Returns the Content-Length header value.
    ///
    /// # Returns
    ///
    /// The content length in bytes, or `None` if not present or invalid.
    pub fn content_length(&self) -> Option<u64> {
        self.headers.content_length()
    }

    /// Returns whether the response uses chunked transfer encoding.
    ///
    /// # Returns
    ///
    /// `true` if the Transfer-Encoding header includes "chunked".
    pub fn is_chunked(&self) -> bool {
        self.headers.is_chunked()
    }

    /// Returns whether the connection should be kept alive.
    ///
    /// For HTTP/1.1, connections are keep-alive by default unless
    /// the Connection header specifies "close".
    ///
    /// # Returns
    ///
    /// `true` if the connection should be kept alive.
    pub fn keep_alive(&self) -> bool {
        let conn = self.headers.get(headers::CONNECTION);
        match conn {
            // RFC 7230 §6.1: "close" is a comma-separated list of connection
            // options. If any token is "close" (case-insensitive), the
            // connection must NOT be reused. E.g. "keep-alive, close" → close.
            Some(v) => {
                !v.split(',')
                    .map(|t| t.trim().eq_ignore_ascii_case("close"))
                    .any(|x| x)
            }
            None => self.version == "HTTP/1.1",
        }
    }
}

/// A case-insensitive map for HTTP headers.
///
/// Headers are stored in order and can be looked up case-insensitively.
/// Multiple values for the same header name are preserved.
#[derive(Debug, Clone)]
pub struct HeaderMap(Vec<(String, String)>);

impl HeaderMap {
    /// Creates an empty header map.
    ///
    /// # Returns
    ///
    /// A new `HeaderMap` with no headers.
    pub fn new() -> Self {
        HeaderMap(Vec::new())
    }

    /// Creates an empty header map with pre-allocated capacity.
    ///
    /// # Arguments
    ///
    /// * `capacity` - The number of headers to pre-allocate space for.
    ///
    /// # Returns
    ///
    /// A new `HeaderMap` with the given capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        HeaderMap(Vec::with_capacity(capacity))
    }

    /// Adds a header to the map.
    ///
    /// Unlike a standard map, this allows duplicate header names.
    ///
    /// # Arguments
    ///
    /// * `key` - The header name.
    /// * `value` - The header value.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.0.push((key.into(), value.into()));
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
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// Gets all values for a header name (case-insensitive).
    ///
    /// # Arguments
    ///
    /// * `key` - The header name to look up.
    ///
    /// # Returns
    ///
    /// A vector of all matching header values.
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns a mutable reference to the last inserted header pair.
    ///
    /// Used by obs-fold continuation handling: RFC 9110 §5.2 folds a
    /// multi-line field value onto the preceding header line, so the
    /// parser appends continuation bytes to the most recent header.
    pub(crate) fn last_mut(&mut self) -> Option<&mut (String, String)> {
        self.0.last_mut()
    }

    /// Checks if a header exists (case-insensitive).
    ///
    /// # Arguments
    ///
    /// * `key` - The header name to check.
    ///
    /// # Returns
    ///
    /// `true` if the header exists.
    pub fn contains(&self, key: &str) -> bool {
        self.0.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
    }

    /// Removes all headers with the given name (case-insensitive).
    ///
    /// # Arguments
    ///
    /// * `key` - The header name to remove.
    pub fn remove(&mut self, key: &str) {
        self.0.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
    }

    /// Returns whether the Transfer-Encoding header includes "chunked".
    ///
    /// 协议审查 H5：TE 可能拆成多个头字段（`Transfer-Encoding: gzip` +
    /// `Transfer-Encoding: chunked`），`get` 只取第一个会漏判 chunked，
    /// keep-alive 下帧边界失步。必须检查所有 TE 头的所有令牌。
    ///
    /// # Returns
    ///
    /// `true` if chunked encoding is specified.
    pub fn is_chunked(&self) -> bool {
        self.get_all(headers::TRANSFER_ENCODING)
            .iter()
            .any(|v| v.split(',').any(|s| s.trim().eq_ignore_ascii_case("chunked")))
    }

    /// Returns whether the Content-Encoding header includes "gzip".
    ///
    /// # Returns
    ///
    /// `true` if gzip encoding is specified.
    pub fn is_gzip(&self) -> bool {
        self.get(headers::CONTENT_ENCODING)
            .map(|v| {
                v.split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("gzip") || s.trim().eq_ignore_ascii_case("x-gzip"))
            })
            .unwrap_or(false)
    }

    /// Returns whether the Content-Encoding header includes "deflate".
    ///
    /// # Returns
    ///
    /// `true` if deflate encoding is specified.
    pub fn is_deflate(&self) -> bool {
        self.get(headers::CONTENT_ENCODING)
            .map(|v| v.split(',').any(|s| s.trim().eq_ignore_ascii_case("deflate")))
            .unwrap_or(false)
    }

    /// Returns the Content-Length header value as a number.
    ///
    /// # Returns
    ///
    /// The content length in bytes, or `None` if missing or invalid.
    pub fn content_length(&self) -> Option<u64> {
        self.get(headers::CONTENT_LENGTH).and_then(|v| v.parse::<u64>().ok())
    }

    /// Returns the Content-Type header value.
    ///
    /// # Returns
    ///
    /// The content type, or `None` if not present.
    pub fn content_type(&self) -> Option<&str> {
        self.get(headers::CONTENT_TYPE)
    }

    /// Returns the Last-Modified header value.
    ///
    /// # Returns
    ///
    /// The last modified date string, or `None` if not present.
    pub fn last_modified(&self) -> Option<&str> {
        self.get(headers::LAST_MODIFIED)
    }

    /// Returns the ETag header value.
    ///
    /// # Returns
    ///
    /// The entity tag, or `None` if not present.
    pub fn etag(&self) -> Option<&str> {
        self.get(headers::ETAG)
    }

    /// Returns the Server header value.
    ///
    /// # Returns
    ///
    /// The server identification string, or `None` if not present.
    pub fn server(&self) -> Option<&str> {
        self.get(headers::SERVER)
    }

    /// Returns whether the server accepts byte range requests.
    ///
    /// # Returns
    ///
    /// `true` if the Accept-Ranges header is "bytes".
    pub fn accept_ranges(&self) -> bool {
        self.get(headers::ACCEPT_RANGES)
            .map(|v| v.eq_ignore_ascii_case("bytes"))
            .unwrap_or(false)
    }

    /// Returns the Location header value.
    ///
    /// # Returns
    ///
    /// The redirect location URL, or `None` if not present.
    pub fn location(&self) -> Option<&str> {
        self.get(headers::LOCATION)
    }

    /// Returns the Content-Disposition header value.
    ///
    /// # Returns
    ///
    /// The content disposition string, or `None` if not present.
    pub fn content_disposition(&self) -> Option<&str> {
        self.get(headers::CONTENT_DISPOSITION)
    }

    /// Returns the Retry-After header value as seconds.
    ///
    /// # Returns
    ///
    /// The retry delay in seconds, or `None` if missing or invalid.
    pub fn retry_after(&self) -> Option<u64> {
        self.get(headers::RETRY_AFTER).and_then(|v| v.parse::<u64>().ok())
    }

    /// Returns all Set-Cookie header values.
    ///
    /// # Returns
    ///
    /// A vector of all cookie strings.
    pub fn set_cookies(&self) -> Vec<&str> {
        self.get_all(headers::SET_COOKIE)
    }

    /// Returns all WWW-Authenticate header values.
    ///
    /// # Returns
    ///
    /// A vector of all authentication challenge strings.
    pub fn www_authenticate(&self) -> Vec<&str> {
        self.get_all(headers::WWW_AUTHENTICATE)
    }

    /// Returns all Proxy-Authenticate header values.
    ///
    /// # Returns
    ///
    /// A vector of all proxy authentication challenge strings.
    pub fn proxy_authenticate(&self) -> Vec<&str> {
        self.get_all(headers::PROXY_AUTHENTICATE)
    }

    /// Returns the Content-Encoding header value.
    ///
    /// # Returns
    ///
    /// The content encoding string, or `None` if not present.
    pub fn content_encoding(&self) -> Option<&str> {
        self.get(headers::CONTENT_ENCODING)
    }

    /// Returns an iterator over all headers.
    ///
    /// # Returns
    ///
    /// An iterator yielding `(key, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = &(String, String)> {
        self.0.iter()
    }

    /// Consumes the map and returns the underlying vector.
    ///
    /// # Returns
    ///
    /// The vector of header pairs.
    pub fn into_inner(self) -> Vec<(String, String)> {
        self.0
    }
}

impl Default for HeaderMap {
    /// Creates an empty header map.
    fn default() -> Self {
        Self::new()
    }
}

impl From<Vec<(String, String)>> for HeaderMap {
    /// Creates a header map from a vector of header pairs.
    fn from(v: Vec<(String, String)>) -> Self {
        HeaderMap(v)
    }
}

/// Parses an HTTP response from raw bytes.
///
/// The input should contain the status line and all headers,
/// terminated by a blank line. Any body data after the headers
/// is ignored.
///
/// # Arguments
///
/// * `data` - The raw response bytes.
///
/// # Returns
///
/// The parsed `HttpResponse`, or `None` if parsing fails.
///
/// # Example
///
/// ```
/// use ut_http::response::parse_response_head;
///
/// let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
/// let resp = parse_response_head(raw).unwrap();
/// assert_eq!(resp.status_code, 200);
/// ```
pub fn parse_response_head(data: &[u8]) -> Option<HttpResponse> {
    let mut lines = data.split(|b| *b == b'\n');
    let status_line = std::str::from_utf8(lines.next()?).ok()?;

    let (version, status_code, reason) = headers::parse_status_line(status_line)?;
    // 架构 SS-7：reason phrase 是服务器可控字符串，会流入 --debug、
    // --server-response、错误消息与进度条等多个终端输出点（对比
    // curl CVE-2017-7407）。在解析层统一过滤 C0/C1 控制字符（含
    // ESC/CSI 序列），下游无需各自设防。
    let reason: String = reason.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();

    let mut resp = HttpResponse::new(version, status_code, reason);

    for line in lines {
        // Header names are always ASCII per RFC 7230; values may contain
        // arbitrary bytes. Decode each line leniently so non-UTF-8 values
        // (e.g. Latin-1 filenames) do not fail the whole response parse.
        // Strip trailing \r if present (CRLF line endings); for LF-only
        // responses there is no \r to strip, so don't unconditionally trim
        // the last byte (which would corrupt the header value).
        let line_bytes = line.strip_suffix(b"\r").unwrap_or(line);
        let line = String::from_utf8_lossy(line_bytes);
        if line.is_empty() {
            break;
        }
        // 协议审查 H4：obs-fold 续行处理（RFC 9110 §5.2）。以 SP/HTAB
        // 开头的行是上一头字段值的折行。此前无冒号续行被 parse_header_line
        // 静默丢弃（折起的 Content-Disposition / Set-Cookie 丢数据），
        // 含冒号续行被误解析为独立头。现按 RFC 语义把折行展开为 SP 追加
        // 到上一头的值上；首头即折行（无上一头可挂）时按非法输入丢弃。
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, prev_value)) = resp.headers.last_mut() {
                let continuation = line.trim();
                if !continuation.is_empty() {
                    prev_value.push(' ');
                    prev_value.push_str(continuation);
                }
            }
            continue;
        }
        if let Some((key, value)) = headers::parse_header_line(&line) {
            resp.headers.insert(key, value);
        }
    }

    // 协议审查 H5：RFC 9112 §6.3 要求多个 Content-Length 字段值完全
    // 一致，否则存在请求走私/帧错位风险。与 wget 一致仍取首个值解析，
    // 但值冲突时必须告警——静默失步是 keep-alive 复用下最危险的故障。
    {
        let lengths: Vec<&str> = resp.headers.get_all(headers::CONTENT_LENGTH);
        let distinct: std::collections::HashSet<&str> = lengths.iter().map(|v| v.trim()).collect();
        if distinct.len() > 1 {
            log::warn!(
                "server sent conflicting Content-Length headers ({:?}); using the first",
                lengths
            );
        }
    }

    Some(resp)
}

/// Finds the start of the HTTP response body, i.e. the exclusive end of the
/// header section.
///
/// The header section is terminated by a blank line. The standard terminator
/// is `\r\n\r\n`, but non-compliant servers/proxies may use bare-LF endings,
/// which GNU wget also tolerates. The following terminator forms are handled:
///
/// - `\r\n\r\n` (standard, 4 bytes)
/// - `\n\r\n`   (LF-terminated header line + CRLF blank line, 3 bytes)
/// - `\n\n`     (bare LF only; also covers the `\r\n\n` mixed form, 2 bytes)
///
/// If multiple terminator forms are present, the earliest match wins so that
/// a body containing a later terminator-like sequence cannot misalign the
/// header boundary.
///
/// # Arguments
///
/// * `data` - The raw response bytes.
///
/// # Returns
///
/// The byte offset at which the body begins (one past the last byte of the
/// header terminator), or `None` if the header block is not yet complete.
///
/// # Example
///
/// ```
/// use ut_http::response::find_header_end;
///
/// let data = b"HTTP/1.1 200 OK\r\n\r\nbody";
/// assert_eq!(find_header_end(data), Some(19));
/// ```
pub fn find_header_end(data: &[u8]) -> Option<usize> {
    // Earliest completion offset of each accepted terminator form.
    let mut earliest: Option<usize> = None;

    // Standard terminator: \r\n\r\n → body starts 4 bytes later.
    for (i, w) in data.windows(4).enumerate() {
        if w == b"\r\n\r\n" {
            earliest = Some(i + 4);
            break;
        }
    }
    // Mixed form: header line ends with \n, blank line is \r\n (\n\r\n)
    // → body starts 3 bytes later.
    for (i, w) in data.windows(3).enumerate() {
        if w == b"\n\r\n" {
            let end = i + 3;
            if earliest.map_or(true, |cur| end < cur) {
                earliest = Some(end);
            }
            break;
        }
    }
    // Bare-LF fallback: \n\n (also covers the \r\n\n mixed form)
    // → body starts 2 bytes later.
    for (i, w) in data.windows(2).enumerate() {
        if w == b"\n\n" {
            let end = i + 2;
            if earliest.map_or(true, |cur| end < cur) {
                earliest = Some(end);
            }
            break;
        }
    }
    earliest
}


#[cfg(test)]
mod obs_fold_tests {
    use super::*;

    /// 协议审查 H4：obs-fold 续行此前被丢弃（无冒号）或误解析为新头
    /// （含冒号），折起的 Content-Disposition / Set-Cookie 丢数据。
    #[test]
    fn folded_header_value_is_unfolded_onto_previous_header() {
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Disposition: attachment;\r\n",
            "   filename=\"report.pdf\"\r\n",
            "Content-Length: 0\r\n\r\n",
        );
        let resp = parse_response_head(raw.as_bytes()).unwrap();
        assert_eq!(
            resp.headers.get("Content-Disposition").unwrap(),
            "attachment; filename=\"report.pdf\""
        );
    }

    #[test]
    fn folded_colon_continuation_is_not_parsed_as_new_header() {
        // 含冒号的续行（"note: see below"）此前会变成独立头。
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "X-Summary: totals;\r\n",
            "\tnote: see below\r\n",
            "X-Other: v\r\n\r\n",
        );
        let resp = parse_response_head(raw.as_bytes()).unwrap();
        assert_eq!(
            resp.headers.get("X-Summary").unwrap(),
            "totals; note: see below"
        );
        assert!(resp.headers.get("note").is_none());
        assert_eq!(resp.headers.get("X-Other").unwrap(), "v");
    }

    #[test]
    fn leading_fold_without_previous_header_is_dropped() {
        let raw = b"HTTP/1.1 200 OK\r\n stale: orphan\r\nX-A: 1\r\n\r\n";
        let resp = parse_response_head(raw).unwrap();
        assert!(resp.headers.get("stale").is_none());
        assert_eq!(resp.headers.get("X-A").unwrap(), "1");
    }
}

#[cfg(test)]
mod transfer_encoding_framing_tests {
    use super::*;

    /// 协议审查 H5：TE 拆成多个头字段时必须识别 chunked——只看第一个
    /// TE 头会漏判，keep-alive 帧边界失步。
    #[test]
    fn chunked_in_second_te_header_is_detected() {
        let raw = b"HTTP/1.1 200 OK\r\n\
                    Transfer-Encoding: gzip\r\n\
                    Transfer-Encoding: chunked\r\n\r\n";
        let resp = parse_response_head(raw).unwrap();
        assert!(resp.is_chunked());
    }

    #[test]
    fn chunked_token_in_comma_list_is_detected() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        let resp = parse_response_head(raw).unwrap();
        assert!(resp.is_chunked());
    }

    #[test]
    fn non_chunked_transfer_encoding_is_not_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: deflate\r\n\r\n";
        let resp = parse_response_head(raw).unwrap();
        assert!(!resp.is_chunked());
    }

    /// 协议审查 H5：冲突的 Content-Length 仍按 wget 取首个值，但不静默。
    #[test]
    fn duplicate_content_length_first_value_wins() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 999\r\n\r\nhello";
        let resp = parse_response_head(raw).unwrap();
        assert_eq!(resp.content_length(), Some(5));
    }
}

#[cfg(test)]
mod redirect_set_tests {
    use super::*;

    #[test]
    fn is_redirect_matches_wget_set() {
        // 架构 H-4：wget 仅跟随 300/301/302/303/307/308（http.c:103-107）
        for code in [300, 301, 302, 303, 307, 308] {
            let r = HttpResponse::new("HTTP/1.1".into(), code, "x".into());
            assert!(r.is_redirect(), "{} should be redirect", code);
        }
        // 304/305/306 不再被当作重定向
        for code in [304u16, 305, 306, 399] {
            let r = HttpResponse::new("HTTP/1.1".into(), code, "x".into());
            assert!(!r.is_redirect(), "{} must NOT be redirect", code);
        }
    }

    #[test]
    fn not_modified_only_304() {
        let r = HttpResponse::new("HTTP/1.1".into(), 304, "x".into());
        assert!(r.not_modified());
        let r = HttpResponse::new("HTTP/1.1".into(), 200, "x".into());
        assert!(!r.not_modified());
    }
}
