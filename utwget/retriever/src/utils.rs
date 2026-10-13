//! Utility functions for file retrieval.
//!
//! This module contains helper functions for file operations, proxy handling,
//! retry logic, and content disposition parsing.

use ut_http::HeaderMap;

// 审查 §3.6：utils.rs 原 ~1150 行混杂 15+ 互不相关职责（脱敏/代理/
// 重试/文件系统/SSRF/编码），按域拆为四个子模块；根模块保留脱敏与
// 无所属的编码/压缩决策助手，并 re-export 各域符号使 `crate::utils::*`
// 调用路径全部保持稳定。

// 子模块 pub：`ut_retriever::utils::fs_ops::*` 等既有路径保持可用
// （既有测试经此路径访问）；根模块同时 re-export 保持 `crate::utils::*`
// 短路径稳定。
pub mod fs_ops;
pub mod proxy;
pub mod retry;
pub mod ssrf;

pub use fs_ops::parse_content_disposition;
pub(crate) use fs_ops::*;
pub use proxy::no_proxy_matches;
pub(crate) use proxy::*;
pub(crate) use retry::*;
pub(crate) use ssrf::*;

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
#[doc(hidden)]
pub fn redact_sensitive_headers(text: &str) -> String {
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

/// Base64 encoding for proxy authentication. Uses the `base64` crate
/// instead of a hand-rolled implementation (avoids "don't roll your own
/// crypto" concerns and is well-tested).
pub(crate) fn base64_encode(input: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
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
#[doc(hidden)]
pub fn should_decompress_gzip(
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
        assert!(should_decompress_gzip(
            Some("gzip"),
            CompressionMode::Auto,
            "index.html"
        ));
        assert!(should_decompress_gzip(
            Some("x-gzip"),
            CompressionMode::Gzip,
            "index.html"
        ));
    }

    #[test]
    fn no_compression_never_decompresses() {
        // H-5①：--no-compression 对已收到的 gzip 同样生效
        assert!(!should_decompress_gzip(
            Some("gzip"),
            CompressionMode::None,
            "index.html"
        ));
    }

    #[test]
    fn deflate_never_decompressed() {
        // H-5②：wget 从不解压 deflate，原样保存
        assert!(!should_decompress_gzip(
            Some("deflate"),
            CompressionMode::Auto,
            "index.html"
        ));
    }

    #[test]
    fn gz_urls_skip_decompression() {
        // H-5③：wget http.c:3815-3821 workaround
        for f in ["data.gz", "archive.tgz", "pkg.tar.gz"] {
            assert!(
                !should_decompress_gzip(Some("gzip"), CompressionMode::Auto, f),
                "{}",
                f
            );
        }
        assert!(should_decompress_gzip(
            Some("gzip"),
            CompressionMode::Auto,
            "data.gz.txt"
        ));
    }
}
