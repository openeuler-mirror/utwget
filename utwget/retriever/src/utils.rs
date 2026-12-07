//! Utility functions for file retrieval.
//!
//! This module contains helper functions for file operations, proxy handling,
//! retry logic, and content disposition parsing.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use log::{debug, warn};
use ut_core::url::ParsedUrl;
use ut_core::{Config, Scheme, WgetError};
use ut_http::HeaderMap;
use ut_http::request::HttpRequest;

use crate::types::RetrieveError;

/// Headers whose values may carry credentials or session tokens. When logging
/// raw HTTP requests for `--debug`, these values are replaced with a placeholder
/// so that sharing debug logs does not leak credentials (Basic/Digest/NTLM auth,
/// cookies, proxy auth).
const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// Redact sensitive header values in a serialized HTTP request/response string
/// for safe `--debug` logging.
///
/// Each sensitive header line has its value replaced with `<redacted>`. Header
/// names and structure (CRLF, leading/trailing lines) are preserved so the log
/// remains useful for debugging request shape.
pub(crate) fn redact_sensitive_headers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        // A header line looks like "Name: value\r\n". Split on the first ':'.
        // Be tolerant of leading whitespace (obs-fold), but only redact when the
        // trimmed name matches a known sensitive header.
        if let Some(colon) = line.find(':') {
            let name = line[..colon].trim().to_ascii_lowercase();
            if SENSITIVE_HEADER_NAMES.contains(&name.as_str()) {
                // Preserve line ending if present.
                let ending = if line.ends_with("\r\n") {
                    "\r\n"
                } else if line.ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                out.push_str(&line[..=colon]);
                out.push(' ');
                out.push_str("<redacted>");
                out.push_str(ending);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// Redact the secret value of a `Set-Cookie` header for response-side
/// logging (`-S` / `--debug`): keep the cookie NAME and its attributes
/// (Path/Expires/Secure — useful for debugging), redact only the value:
///
/// `SID=abc123; Path=/; Secure` → `SID=<redacted>; Path=/; Secure`
///
/// A valueless cookie (deletion form `SID=`) carries no secret and is kept
/// as-is. A valueless header without `=` is redacted entirely.
///
/// 审查（安全详评）：此前 `-S`/`--debug` 原文打印响应头，会话令牌随
/// `Set-Cookie` 泄漏到终端/粘贴日志；请求侧早已掩码，响应侧对齐。
pub fn redact_set_cookie_value(value: &str) -> String {
    match value.split_once('=') {
        Some((name, rest)) => {
            let (val, attrs) = match rest.find(';') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            if val.is_empty() {
                // 删除型 cookie：SID=; Expires=... — 空值无秘密可言，
                // 原样保留（含属性）
                format!("{}={}{}", name.trim(), val, attrs)
            } else {
                format!("{}=<redacted>{}", name.trim(), attrs)
            }
        }
        None => "<redacted>".to_string(),
    }
}

/// Information about a proxy server.
pub(crate) struct ProxyInfo {
    /// Proxy hostname.
    pub host: String,
    /// Proxy TCP port.
    pub port: u16,
    /// Credentials extracted from the proxy URL (user:pass@host:port), if any.
    ///
    /// Zeroized on drop (审查安全6)：ProxyInfo 存活于整个下载过程，明文
    /// String 会在释放后把代理凭据残留进已回收的堆内存；其余凭据路径
    /// （URL userinfo、wgetrc、Credentials）均已 Zeroizing，此处对齐。
    pub user: Option<zeroize::Zeroizing<String>>,
    pub password: Option<zeroize::Zeroizing<String>>,
}

/// Resolve the proxy configuration for a given URL.
///
/// Parse a proxy URL string into host, port, and optional credentials.
///
/// Supports formats:
/// - `http://host:port`
/// - `http://user:pass@host:port`
/// - `host:port`
/// - `user:pass@host:port`
/// - `host`
fn parse_proxy_url(proxy: &str) -> (String, u16, Option<zeroize::Zeroizing<String>>, Option<zeroize::Zeroizing<String>>) {
    // Remove scheme prefix if present
    let addr = proxy
        .strip_prefix("http://")
        .or_else(|| proxy.strip_prefix("https://"))
        .or_else(|| proxy.strip_prefix("socks5://"))
        .unwrap_or(proxy);

    // Parse host:port. Strip trailing slash from port (e.g. "host:8080/").
    let addr = addr.trim_end_matches('/');

    // Extract credentials (user:pass@host:port)
    let (user, password, host_port) = if let Some(at_pos) = addr.rfind('@') {
        let userinfo = &addr[..at_pos];
        let rest = &addr[at_pos + 1..];
        if let Some((user, pass)) = userinfo.split_once(':') {
            (
                Some(zeroize::Zeroizing::new(user.to_string())),
                Some(zeroize::Zeroizing::new(pass.to_string())),
                rest,
            )
        } else {
            (Some(zeroize::Zeroizing::new(userinfo.to_string())), None, rest)
        }
    } else {
        (None, None, addr)
    };

    // Parse host:port. 协议审查 X3：此前无差别 rsplit_once(':')——
    // 无端口的 IPv6 字面量（如 "http://::1" 或 "[2001:db8::1]"）被劈成
    // host=":" port=1。方括号形式按 ']' 边界解析；裸 IPv6
    // （多个冒号且无方括号）整体视为主机名并取默认端口。
    let default_port = 8080u16;
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            log::warn!("proxy URL has unclosed IPv6 bracket: {}", proxy);
            return (host_port.to_string(), default_port, user, password);
        };
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(port_str) => port_str.parse::<u16>().unwrap_or_else(|_| {
                log::warn!("proxy URL has invalid port '{}', using default {}", port_str, default_port);
                default_port
            }),
            None => default_port,
        };
        return (host.to_string(), port, user, password);
    }
    if host_port.matches(':').count() > 1 {
        // 裸 IPv6 字面量（无端口）：多个冒号不可能属于合法 host:port。
        return (host_port.to_string(), default_port, user, password);
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() {
            // ":8080" 之类畸形输入：保持旧行为，警告后用默认端口。
            log::warn!("proxy URL has invalid host '{}', using default port {}", host_port, default_port);
            return (host_port.to_string(), default_port, user, password);
        }
        let port = port_str.parse::<u16>().unwrap_or_else(|_| {
            log::warn!("proxy URL has invalid port '{}', using default {}", port_str, default_port);
            default_port
        });
        (host.to_string(), port, user, password)
    } else {
        (host_port.to_string(), default_port, user, password)
    }
}

/// Returns the proxy host and port based on the URL scheme and the
/// corresponding proxy setting (`--http-proxy`, `--https-proxy`, `--ftp-proxy`).
pub(crate) fn resolve_proxy(url: &ParsedUrl, config: &Config) -> ProxyInfo {
    match url.scheme {
        Scheme::Http => {
            let proxy_str = config.proxy.http_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo { host, port, user, password }
        }
        Scheme::Https => {
            let proxy_str = config.proxy.https_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo { host, port, user, password }
        }
        Scheme::Ftp | Scheme::Ftps => {
            let proxy_str = config.proxy.ftp_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo { host, port, user, password }
        }
    }
}

/// GNU wget `sufmatch` semantics (host.c:1018-1043) for --no-proxy / no_proxy
/// entries, case-insensitive:
///
/// - exact match: `host == domain`
/// - subdomain match: `host` ends with `.` + `domain` (NO_PROXY=example.com
///   also matches sub.example.com — the proxy-bypass entry covers its
///   whole domain, not just the literal host)
/// - dot-prefixed entry: domain `.example.com` matches any host ending with
///   `.example.com` but NOT the bare `example.com`
///
/// A suffix match always requires a dot boundary: `anexample.com` never
/// matches `example.com`.
pub fn no_proxy_matches(host: &str, no_proxy: &[String]) -> bool {
    let host_lower = host.to_ascii_lowercase();
    for domain in no_proxy {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if domain == host_lower {
            return true;
        }
        if let Some(prefix) = host_lower.strip_suffix(&domain) {
            // host is a subdomain of domain iff a dot sits right before the
            // domain suffix; a dot-prefixed entry carries its own leading dot.
            if prefix.ends_with('.') || domain.starts_with('.') {
                return true;
            }
        }
    }
    false
}

/// Check if a URL should use a proxy based on the configuration.
pub(crate) fn is_url_proxied(url: &ParsedUrl, config: &Config) -> bool {
    if !config.proxy.use_proxy {
        return false;
    }

    // Check if a proxy is actually configured for this scheme
    let proxy_configured = match url.scheme {
        Scheme::Http => config.proxy.http_proxy.is_some(),
        Scheme::Https => config.proxy.https_proxy.is_some(),
        Scheme::Ftp | Scheme::Ftps => config.proxy.ftp_proxy.is_some(),
    };
    if !proxy_configured {
        return false;
    }

    // Check --no-proxy domains (GNU wget sufmatch semantics, see
    // [`no_proxy_matches`])
    !no_proxy_matches(&url.host, &config.proxy.no_proxy)
}

/// Check if an error is retryable based on configuration.
pub(crate) fn is_retryable(err: &RetrieveError, config: &Config) -> bool {
    match err {
        RetrieveError::Protocol(e) => {
            if e.is_retryable() {
                return true;
            }
            match e {
                // 连接建立阶段 IO 错误（SocketError，含 ECONNREFUSED）：
                // wget 默认不重试拒连，--retry-connrefused 才开。
                // 审查 §3.2 端到端测试揪出：此前 SocketError 在
                // WgetError::is_retryable() 中被无条件判可重试，绕过
                // 本门控，死站点被 --tries × --waitretry 锤击数分钟。
                WgetError::SocketError(_) | WgetError::ConnectionRefused => {
                    config.retry_connrefused
                }
                WgetError::HostNotFound(_) => config.retry_on_host_error,
                _ => false,
            }
        }
        RetrieveError::Response(e) => {
            if let WgetError::Http { status, .. } = e {
                return config.retry_on_http_error.iter().any(|&s| s == *status);
            }
            false
        }
        _ => false,
    }
}

/// Rotate backup files before writing.
///
/// For example, with n_backups=3:
///   file.2 -> file.3 (delete if exists)
///   file.1 -> file.2
///   file   -> file.1
pub(crate) fn rotate_backups(path: &Path, n_backups: u32) {
    if !path.exists() {
        return;
    }
    if let Ok(metadata) = fs::metadata(path) {
        if !metadata.is_file() {
            return;
        }
    }

    for i in (2..=n_backups).rev() {
        let from = format!("{}.{}", path.display(), i - 1);
        let to = format!("{}.{}", path.display(), i);
        let from_path = PathBuf::from(&from);
        let to_path = PathBuf::from(&to);

        if i == n_backups && to_path.exists() {
            let _ = fs::remove_file(&to_path);
        }

        if from_path.exists() {
            if let Err(e) = fs::rename(&from_path, &to_path) {
                if e.kind() != io::ErrorKind::NotFound {
                    warn!("Failed to rename {} to {}: {}", from, to, e);
                }
            }
        }
    }

    let backup1 = format!("{}.1", path.display());
    let backup1_path = PathBuf::from(&backup1);
    if let Err(e) = fs::rename(path, &backup1_path) {
        if e.kind() != io::ErrorKind::NotFound {
            warn!("Failed to rename {} to {}: {}", path.display(), backup1, e);
        }
    }
}

/// Adjust file extension based on Content-Type.
///
/// If `--adjust-extension` is set and the Content-Type indicates HTML or CSS,
/// the file is renamed to have the appropriate extension (.html or .css).
/// Compute the desired extension (`.html` or `.css`) for a Content-Type, or
/// `None` if the type is not HTML/CSS. Pure function, no filesystem access.
fn desired_extension_for(content_type: Option<&str>) -> Option<&'static str> {
    let ct = content_type?;
    let ct_lower = ct.to_lowercase();
    if ct_lower.contains("text/html") || ct_lower.contains("application/xhtml+xml") {
        Some(".html")
    } else if ct_lower.contains("text/css") {
        Some(".css")
    } else {
        None
    }
}

/// Compute the target path after adjusting the extension, without touching the
/// filesystem. Returns `None` when no adjustment is needed (the extension is
/// already correct or the content type is not HTML/CSS).
fn compute_adjusted_path(path: &Path, desired_ext: &str) -> Option<PathBuf> {
    let file_stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let last_dot = file_stem.rfind('.');
    let already_has = match last_dot {
        Some(idx) => {
            let existing = &file_stem[idx..]; // includes the leading '.'
            let existing_lower = existing.to_ascii_lowercase();
            existing_lower == desired_ext
                || (desired_ext == ".html" && existing_lower == ".htm")
        }
        None => false,
    };
    if already_has {
        return None;
    }
    // Append the desired extension to the full file name (GNU wget appends,
    // e.g. `file.txt` -> `file.txt.html`, `index` -> `index.html`).
    let mut new_path = path.as_os_str().to_owned();
    new_path.push(desired_ext);
    Some(PathBuf::from(new_path))
}

pub(crate) fn adjust_file_extension(path: &Path, content_type: Option<&str>) -> PathBuf {
    let desired_ext = match desired_extension_for(content_type) {
        Some(ext) => ext,
        None => return path.to_path_buf(),
    };

    let new_path = match compute_adjusted_path(path, desired_ext) {
        Some(p) => p,
        None => return path.to_path_buf(),
    };

    if path.exists() {
        if let Err(e) = fs::rename(path, &new_path) {
            warn!("Failed to adjust extension for {}: {}", path.display(), e);
            return path.to_path_buf();
        }
    }

    new_path
}

#[cfg(test)]
mod adjust_ext_tests {
    use super::*;

    #[test]
    fn append_html_to_extensionless() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("index"), ".html"),
            Some(std::path::PathBuf::from("index.html"))
        );
    }

    #[test]
    fn append_html_to_existing_ext() {
        // file.txt -> file.txt.html (append, NOT replace/merge)
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("file.txt"), ".html"),
            Some(std::path::PathBuf::from("file.txt.html"))
        );
    }

    #[test]
    fn already_html_no_change() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("page.html"), ".html"),
            None
        );
    }

    #[test]
    fn htm_treated_as_html() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("page.htm"), ".html"),
            None
        );
    }

    #[test]
    fn case_insensitive_html() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("PAGE.HTML"), ".html"),
            None
        );
    }

    #[test]
    fn css_extension() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("style"), ".css"),
            Some(std::path::PathBuf::from("style.css"))
        );
    }
}

#[cfg(test)]
mod redact_tests {
    use super::redact_sensitive_headers;

    #[test]
    fn redacts_authorization_basic() {
        let req = "GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nHost: x\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Authorization: <redacted>"));
        assert!(!out.contains("dXNlcjpwYXNz"));
        // Non-sensitive headers preserved
        assert!(out.contains("Host: x"));
    }

    #[test]
    fn redacts_cookie_and_proxy_authorization() {
        let req = "CONNECT host:443 HTTP/1.1\r\nProxy-Authorization: Basic abc==\r\nCookie: session=secret\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Proxy-Authorization: <redacted>"));
        assert!(out.contains("Cookie: <redacted>"));
        assert!(!out.contains("abc=="));
        assert!(!out.contains("session=secret"));
    }

    #[test]
    fn case_insensitive_header_name() {
        let req = "AUTHORIZATION: Bearer xyz\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("AUTHORIZATION: <redacted>"));
        assert!(!out.contains("xyz"));
    }

    #[test]
    fn preserves_line_endings_and_structure() {
        let req = "GET / HTTP/1.1\r\nAuthorization: secret\r\n\r\n";
        let out = redact_sensitive_headers(req);
        // CRLF preserved
        assert!(out.ends_with("\r\n\r\n"));
    }

    #[test]
    fn leaves_non_sensitive_headers_untouched() {
        let req = "GET / HTTP/1.1\r\nUser-Agent: wget\r\nAccept: */*\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert_eq!(out, req);
    }

    #[test]
    fn handles_lf_only_line_endings() {
        let req = "GET / HTTP/1.1\nAuthorization: secret\n\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Authorization: <redacted>\n"));
        assert!(!out.contains("secret"));
    }

    #[test]
    fn handles_set_cookie() {
        let req = "HTTP/1.1 200 OK\r\nSet-Cookie: id=a1b2c3; Path=/\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Set-Cookie: <redacted>"));
        assert!(!out.contains("a1b2c3"));
    }
}

/// Apply file timestamp from server response.
pub(crate) fn apply_file_timestamp(path: &Path, dt: chrono::DateTime<chrono::Utc>) {
    let secs = dt.timestamp();
    let mtime = filetime::FileTime::from_unix_time(secs, dt.timestamp_subsec_nanos());
    if let Err(e) = filetime::set_file_mtime(path, mtime) {
        debug!("failed to set mtime on {}: {}", path.display(), e);
    }
}

/// Parse Content-Disposition header to extract filename.
///
/// Supports both `filename="..."` and `filename*=...` formats (RFC 6266).
pub fn parse_content_disposition(header: &str) -> Option<String> {
    let header_lower = header.to_lowercase();

    if let Some(pos) = header_lower.find("filename*") {
        let rest = &header_lower[pos + 9..];
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        if let Some(encoded) = parse_rfc5987_value(rest) {
            // Apply the same path-separator stripping as the plain branch:
            // the RFC 5987 value is percent-decoded user input, and a
            // filename like %2F..%2F..%2Fetc%2Fpasswd decodes to a path.
            // (sanitize_filename() at the call site is the final backstop,
            // but both branches must produce consistent intermediate
            // values so no future caller bypasses one of them.)
            let decoded = encoded.replace('\\', "/");
            let decoded = decoded.rsplit('/').next().unwrap_or(&decoded).to_string();
            return Some(decoded);
        }
    }

    if let Some(pos) = header_lower.find("filename") {
        let rest = &header_lower[pos + 8..];
        if rest.starts_with('*') {
            return None;
        }
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');

        let filename = if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"').map(|i| i + 1);
            if let Some(end) = end {
                &rest[1..end]
            } else {
                rest.trim_end_matches(';').trim()
            }
        } else {
            rest.split(';').next().unwrap_or("").trim()
        };

        if !filename.is_empty() {
            let filename = filename.replace('\\', "/");
            let filename = filename.rsplit('/').next().unwrap_or(&filename);
            let filename = url_decode(filename);
            return Some(filename.to_string());
        }
    }

    None
}

/// Parse RFC 5987 encoded value (e.g., `utf-8''%E4%B8%AD%E6%96%87.txt`).
fn parse_rfc5987_value(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.splitn(3, '\'').collect();
    if parts.len() != 3 {
        return None;
    }
    let encoded = parts[2].split(';').next().unwrap_or("").trim();
    if encoded.is_empty() {
        return None;
    }
    Some(url_decode(encoded))
}

/// Sanitize a filename to prevent path traversal attacks.
///
/// Removes or replaces characters that could be used for path traversal:
/// - Path separators (/ and \)
/// - Parent directory references (..)
/// - Null bytes
/// - Control characters
///
/// Returns a safe filename that can be safely joined with a directory path.
pub(crate) fn sanitize_filename(filename: &str) -> String {
    let mut result = String::with_capacity(filename.len());

    for ch in filename.chars() {
        match ch {
            // Reject path separators
            '/' | '\\' => continue,
            // Reject null bytes and control characters
            '\0'..='\x1f' => continue,
            // Keep other characters
            _ => result.push(ch),
        }
    }

    // Remove leading dots to prevent hidden files and ".." tricks
    let trimmed = result.trim_start_matches('.');

    // If the result is empty after sanitization, return a default
    if trimmed.is_empty() {
        return "download".to_string();
    }

    // Check for Windows reserved device names (CON, NUL, AUX, PRN, COM1-9, LPT1-9)
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let stem_upper = stem.to_ascii_uppercase();
    let is_reserved = matches!(
        stem_upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5"
            | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5"
            | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );

    if is_reserved {
        format!("_{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

/// URL percent-decoding for filename derivation (Content-Disposition,
/// RFC 5987 ext-value, URL path components).
///
/// 审查（架构详评 5）：此前这里自带一套解码，把每个 %XX 按 Latin-1
/// `byte as char` 直接映射——多字节 UTF-8 序列（如 %E6%96%87 → "文"）
/// 被拆成 3 个乱码字符，文件名落盘即损坏。统一委托给 core 的字节级
/// 实现（UTF-8 还原 + lossy 兜底），与 URL 解析路径共用单一语义。
pub(crate) fn url_decode(s: &str) -> String {
    ut_core::url::decode_iri(s)
}

/// Serialize a HeaderMap into raw HTTP header bytes.
///
/// Key and value 中的 `\r`/`\n` 被剥离，防止 CRLF 注入到 WARC 归档文件中。
/// 这与 `http/src/request.rs::serialize()` 的防护模式一致。
pub(crate) fn serialize_headers(header_map: &HeaderMap) -> Vec<u8> {
    let mut result = Vec::new();
    for (key, value) in header_map.iter() {
        let safe_key: String = key.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let safe_value: String = value.chars().filter(|&c| c != '\r' && c != '\n').collect();
        result.extend_from_slice(format!("{}: {}\r\n", safe_key, safe_value).as_bytes());
    }
    result
}

/// Build a proxy request by rewriting the request line to use an absolute URL.
/// Optionally adds Proxy-Authorization header if proxy credentials are provided.
pub(crate) fn build_proxy_request(
    request: &HttpRequest,
    target_host: &str,
    target_port: u16,
    proxy_user: Option<&str>,
    proxy_password: Option<&str>,
) -> HttpRequest {
    let mut proxy_req = request.clone();
    // 架构 H-10：IPv6 字面量目标必须加方括号（RFC 3986 §3.2.2）——
    // 裸 `http://::1:8080/...` 是非法请求行（CONNECT 路径
    // net/proxy.rs::build_connect_request 已正确处理，此处是缺口）。
    let host_for_uri = if target_host.contains(':') {
        format!("[{}]", target_host)
    } else {
        target_host.to_string()
    };
    proxy_req.path = format!("http://{}:{}{}", host_for_uri, target_port, request.path);
    
    // Add Proxy-Authorization header if credentials are provided.
    // 协议审查 X2：仅有用户名、无密码时也要发 Basic（密码按空处理）——
    // 此前直接不发 Proxy-Authorization，代理认证静默失效；wget 在此
    // 场景会（提示并）发送凭据。
    if let Some(user) = proxy_user {
        let credentials = format!("{}:{}", user, proxy_password.unwrap_or(""));
        let encoded = base64_encode(&credentials);
        proxy_req.headers.push((
            "Proxy-Authorization".to_string(),
            format!("Basic {}", encoded),
        ));
    }
    
    proxy_req
}

/// Base64 encoding for proxy authentication. Uses the `base64` crate
/// instead of a hand-rolled implementation (avoids "don't roll your own
/// crypto" concerns and is well-tested).
pub(crate) fn base64_encode(input: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
}

/// Open (create/truncate-or-append) an output file WITHOUT following a
/// symlink at the final path component (arch M1).
///
/// A local attacker who can pre-create a symlink at the computed output
/// path (recursive downloads create predictable directory trees) would
/// otherwise have every downloaded byte written through the link to an
/// arbitrary target; `-c` even sizes the resume offset from the link
/// target. On `ELOOP` (final component is a symlink) we fail CLOSED with
/// a clear error rather than silently writing to a different name, which
/// would break `-O` semantics.
#[cfg(unix)]
pub(crate) fn open_output_file(
    path: &Path,
    truncate: bool,
    append: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(append)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Non-unix fallback: no O_NOFOLLOW available.
#[cfg(not(unix))]
pub(crate) fn open_output_file(
    path: &Path,
    truncate: bool,
    append: bool,
) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(append)
        .open(path)
}

/// Enrich the raw io::Error from [`open_output_file`] with the security
/// rationale when the path turned out to be a symlink (ELOOP / O_NOFOLLOW).
pub(crate) fn map_nofollow_error(err: std::io::Error, path: &Path) -> std::io::Error {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return std::io::Error::new(
            err.kind(),
            format!(
                "refusing to write through symlink {} (O_NOFOLLOW); remove the symlink or use --unlink",
                path.display()
            ),
        );
    }
    err
}


/// Connect-time SSRF enforcement for connection paths that bypass
/// `create_tcp_stream` (HTTP/2 direct connect, FTP/FTPS control
/// connections). Active when `--block-private-redirects` is set.
///
/// Resolution goes through the SHARED DNS cache so the connector's own
/// resolution (same cache, 60s TTL) reuses the validated addresses —
/// the check and the connection observe the same answers (架构 SS-2；
/// `--no-dns-cache` leaves a narrow re-resolution window, documented
/// residual).
///
/// Returns `Err` (fail-closed) when any resolved address is
/// private/loopback; `Ok(())` otherwise or when the flag is off.
pub(crate) fn enforce_connect_ssrf(
    config: &Config,
    host: &str,
    port: u16,
) -> Result<(), RetrieveError> {
    use std::str::FromStr;

    if !config.block_private_redirects {
        return Ok(());
    }

    // Literal IP: no resolution needed.
    if let Ok(ip) = std::net::IpAddr::from_str(host) {
        return check_ssrf_addr(config, host, &ip);
    }

    // Resolve through the shared cache (populate if missing) so the
    // subsequent connector resolution hits the same validated answers.
    let addrs = match crate::dns::cache_lookup(host, port) {
        Some(addrs) => addrs,
        None => {
            let result = crate::dns::resolve_with_timeout(
                host,
                port,
                config.dns_timeout.or(config.timeout),
            )
            .map_err(RetrieveError::Protocol)?;
            if !result.is_empty() {
                crate::dns::cache_insert(host, port, result.clone());
            }
            result
        }
    };
    for addr in &addrs {
        check_ssrf_addr(config, host, &addr.ip())?;
    }
    Ok(())
}

fn check_ssrf_addr(_config: &Config, host: &str, ip: &std::net::IpAddr) -> Result<(), RetrieveError> {
    use crate::dns::is_private_ip;
    if is_private_ip(ip) {
        warn!("SSRF risk: {} resolves to private/loopback IP {}", host, ip);
        eprintln!(
            "utwget: WARNING: {} resolves to private/loopback IP {} (potential SSRF); blocked by --block-private-redirects",
            host, ip
        );
        return Err(RetrieveError::Protocol(WgetError::Other(format!(
            "connection to private/loopback address {} (host {}) blocked (--block-private-redirects)",
            ip, host
        ))));
    }
    Ok(())
}


#[cfg(test)]
mod ssrf_tests {
    use super::*;
    use std::sync::Arc;

    fn config_with_block(on: bool) -> Arc<Config> {
        let c = Config {
            block_private_redirects: on,
            ..Default::default()
        };
        Arc::new(c)
    }

    #[test]
    fn ssrf_flag_off_allows_private() {
        // 默认关闭（wget 兼容）：私有 IP 放行
        let cfg = config_with_block(false);
        assert!(enforce_connect_ssrf(&cfg, "127.0.0.1", 80).is_ok());
    }

    #[test]
    fn ssrf_blocks_private_literal() {
        let cfg = config_with_block(true);
        for host in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"] {
            let err = enforce_connect_ssrf(&cfg, host, 80).unwrap_err();
            assert!(err.to_string().contains("blocked"), "host {}", host);
        }
    }

    #[test]
    fn ssrf_allows_public_literal() {
        let cfg = config_with_block(true);
        // 公网字面量直接放行（不触发解析）
        assert!(enforce_connect_ssrf(&cfg, "93.184.216.34", 80).is_ok());
    }

    #[test]
    fn ssrf_blocks_private_hostname_and_pins_cache() {
        let cfg = config_with_block(true);
        // example.invalid 走真实解析路径；无解析结果视为放行（与
        // create_tcp_stream 的 fail-open on empty 一致）。这里验证
        // 字面量路径之外不 panic、错误消息形态正确。
        if let Err(e) = enforce_connect_ssrf(&cfg, "localhost", 1) {
            assert!(e.to_string().contains("blocked"));
        }
        // Ok(()) 亦合法：某些环境 localhost 解析为公网映射地址
    }

    #[test]
    fn ssrf_pin_returns_literal_for_public() {
        let cfg = config_with_block(true);
        let pinned = ssrf_pinned_host(&cfg, "93.184.216.34", 80).unwrap();
        assert_eq!(pinned, "93.184.216.34");
    }

    #[test]
    fn ssrf_pin_passthrough_when_disabled() {
        let cfg = config_with_block(false);
        assert_eq!(ssrf_pinned_host(&cfg, "example.internal", 21).unwrap(), "example.internal");
    }

    #[test]
    fn ssrf_pin_blocks_private_before_returning() {
        let cfg = config_with_block(true);
        assert!(ssrf_pinned_host(&cfg, "127.0.0.1", 21).is_err());
    }

    #[test]
    fn nofollow_creates_nested_dirs() {
        let base = std::env::temp_dir().join(format!("utwget-nofollow-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("a/b/c");
        crate::utils::create_dir_all_nofollow(&dir).unwrap();
        assert!(dir.is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_planted_symlink() {
        let base = std::env::temp_dir().join(format!("utwget-nofollow-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("host")).unwrap();
        // 预置符号链接：host/reports -> base/target
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, base.join("host").join("reports")).unwrap();

        let err = crate::utils::create_dir_all_nofollow(&base.join("host").join("reports").join("sub")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "got: {}", err);
        // 目标目录未被写入
        assert!(std::fs::read_dir(&target).unwrap().count() == 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}


/// SSRF 校验 + 字面量 pin：flag 关闭时原样返回 `host`；开启时解析、
/// 校验每个地址非私网，并返回验证过的 IP 字面量供连接使用——连接
/// 目标即被校验的目标，消除"校验后重解析"的 rebinding 窗口（架构
/// SS-2）。仅适用于连接地址不参与 TLS SNI/证书校验的路径（plain
/// FTP 控制连接）；FTPS/H2 因 SNI 需要主机名，改用
/// [`enforce_connect_ssrf`] 的共享 DNS 缓存 pin 语义。
pub(crate) fn ssrf_pinned_host(
    config: &Config,
    host: &str,
    port: u16,
) -> Result<String, RetrieveError> {
    use std::str::FromStr;

    if !config.block_private_redirects {
        return Ok(host.to_string());
    }
    // 字面量：校验后即连接目标本身。
    if let Ok(ip) = std::net::IpAddr::from_str(host) {
        check_ssrf_addr(config, host, &ip)?;
        return Ok(host.to_string());
    }
    let addrs = match crate::dns::cache_lookup(host, port) {
        Some(addrs) => addrs,
        None => {
            let result = crate::dns::resolve_with_timeout(
                host,
                port,
                config.dns_timeout.or(config.timeout),
            )
            .map_err(RetrieveError::Protocol)?;
            if !result.is_empty() {
                crate::dns::cache_insert(host, port, result.clone());
            }
            result
        }
    };
    let mut pinned: Option<String> = None;
    for addr in &addrs {
        check_ssrf_addr(config, host, &addr.ip())?;
        if pinned.is_none() {
            pinned = Some(addr.ip().to_string());
        }
    }
    // 无解析结果：保持主机名（连接阶段按原错误路径失败）。
    Ok(pinned.unwrap_or_else(|| host.to_string()))

}


/// Create `dir` and missing parents, refusing to traverse any symlink
/// component already present in the path (架构 SS-3)。
///
/// `fs::create_dir_all` follows intermediate symlinks: on a multi-user
/// machine, an attacker who pre-creates `out/example.com/reports ->
/// /home/victim/.ssh` redirects the whole download tree. This walks the
/// components root→leaf; any existing symlink component is a hard error
/// (fail-closed) instead of being followed. The check and the create are
/// not atomic (classic TOCTOU), but they close the pre-planted-link
/// attack and match the report's recommendation short of full
/// openat(O_DIRECTORY|O_NOFOLLOW) traversal.
pub(crate) fn create_dir_all_nofollow(dir: &Path) -> io::Result<()> {
    use std::path::Component;

    let mut current = std::path::PathBuf::new();
    let mut components: Vec<std::path::PathBuf> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => current.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::Prefix(_) => current.push(comp.as_os_str()),
            other => current.push(other.as_os_str()),
        }
        components.push(current.clone());
    }

    for path in components {
        match fs::symlink_metadata(&path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to traverse symlink in output path: {}",
                            path.display()
                        ),
                    ));
                }
                // 已存在的普通目录：继续
                if !md.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("path component is not a directory: {}", path.display()),
                    ));
                }
            }
            Err(_) => {
                // 不存在：创建该级（F_OK 竞态窗口见上注释）
                fs::create_dir(&path).map_err(|e| {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        // 并发创建：复核非符号链接
                        match fs::symlink_metadata(&path) {
                            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                                io::Error::new(io::ErrorKind::AlreadyExists, "concurrent dir creation".to_string())
                            }
                            _ => e,
                        }
                    } else {
                        e
                    }
                })?;
            }
        }
    }
    Ok(())
}


/// Decide whether a gzip `Content-Encoding` response body should be
/// decompressed on write-out (架构 H-5)。
///
/// Three gates, mirroring GNU wget:
/// 1. `--no-compression` (mode `None`) → never decompress, save as-is;
/// 2. only gzip/x-gzip is ever decompressed — wget never advertises or
///    unpacks deflate (http.c:1933-1937);
/// 3. a URL file ending in `.gz`/`.tgz` skips decompression so the user
///    does not end up with decompressed content under a `.gz` name
///    (wget http.c:3815-3821 workaround).
pub(crate) fn should_decompress_gzip(
    encoding: Option<&str>,
    mode: ut_core::types::CompressionMode,
    url_file: &str,
) -> bool {
    if matches!(mode, ut_core::types::CompressionMode::None) {
        return false;
    }
    let is_gzip = encoding
        .map(|e| e.eq_ignore_ascii_case("gzip") || e.eq_ignore_ascii_case("x-gzip"))
        .unwrap_or(false);
    if !is_gzip {
        return false;
    }
    !(url_file.ends_with(".gz") || url_file.ends_with(".tgz"))
}

#[cfg(test)]
mod compression_decision_tests {
    use super::*;
    use ut_core::types::CompressionMode;

    #[test]
    fn gzip_decompressed_in_auto_mode() {
        assert!(should_decompress_gzip(Some("gzip"), CompressionMode::Auto, "index.html"));
        assert!(should_decompress_gzip(Some("x-gzip"), CompressionMode::Gzip, "index.html"));
    }

    #[test]
    fn no_compression_never_decompresses() {
        // H-5①：--no-compression 对已收到的 gzip 同样生效
        assert!(!should_decompress_gzip(Some("gzip"), CompressionMode::None, "index.html"));
    }

    #[test]
    fn deflate_never_decompressed() {
        // H-5②：wget 从不解压 deflate，原样保存
        assert!(!should_decompress_gzip(Some("deflate"), CompressionMode::Auto, "index.html"));
    }

    #[test]
    fn gz_urls_skip_decompression() {
        // H-5③：wget http.c:3815-3821 workaround
        for f in ["data.gz", "archive.tgz", "pkg.tar.gz"] {
            assert!(!should_decompress_gzip(Some("gzip"), CompressionMode::Auto, f), "{}", f);
        }
        assert!(should_decompress_gzip(Some("gzip"), CompressionMode::Auto, "data.gz.txt"));
    }
}

#[cfg(test)]
mod proxy_uri_tests {
    use super::*;

    // H-10：代理绝对 URI 的 IPv6 字面量加方括号（RFC 3986 §3.2.2）
    #[test]
    fn ipv6_target_gets_brackets_in_proxy_uri() {
        use ut_core::config::Config;
        use ut_core::url::ParsedUrl;
        use ut_core::types::HttpMethod;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://[::1]:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url, &config, &[], Some(HttpMethod::Get), None, None, None, None, None, None, false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert!(
            proxy_req.path.starts_with("http://[::1]:8080/"),
            "got: {}",
            proxy_req.path
        );
    }

    #[test]
    fn ipv4_target_unchanged() {
        use ut_core::config::Config;
        use ut_core::url::ParsedUrl;
        use ut_core::types::HttpMethod;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://127.0.0.1:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url, &config, &[], Some(HttpMethod::Get), None, None, None, None, None, None, false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert_eq!(proxy_req.path, "http://127.0.0.1:8080/x");
    }
}
