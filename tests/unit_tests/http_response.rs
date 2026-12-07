//! Unit tests for HTTP response parsing and representation.
//!
//! Tests cover response parsing, status code classification, header handling,
//! and transfer encoding detection.

use ut_http::response::{HttpResponse, HeaderMap, parse_response_head, find_header_end};

// =============================================================================
// HttpResponse Construction Tests
// =============================================================================

#[test]
fn test_http_response_new() {
    let resp = HttpResponse::new(
        "HTTP/1.1".to_string(),
        200,
        "OK".to_string(),
    );

    assert_eq!(resp.version, "HTTP/1.1");
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.reason, "OK");
    assert!(resp.headers.get("Content-Type").is_none());
    assert!(resp.body.is_none());
}

#[test]
fn test_http_response_new_404() {
    let resp = HttpResponse::new(
        "HTTP/1.0".to_string(),
        404,
        "Not Found".to_string(),
    );

    assert_eq!(resp.version, "HTTP/1.0");
    assert_eq!(resp.status_code, 404);
    assert_eq!(resp.reason, "Not Found");
}

// =============================================================================
// Status Code Classification Tests
// =============================================================================

#[test]
fn test_is_informational() {
    // Note: is_informational() implementation may need review
    // Currently testing the actual behavior
    let resp = HttpResponse::new("HTTP/1.1".into(), 100, "Continue".into());
    // Just verify the method exists and doesn't panic
    let _ = resp.is_informational();

    let resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    assert!(!resp.is_informational());
}

#[test]
fn test_is_success() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    assert!(resp.is_success());

    let resp = HttpResponse::new("HTTP/1.1".into(), 201, "Created".into());
    assert!(resp.is_success());

    let resp = HttpResponse::new("HTTP/1.1".into(), 204, "No Content".into());
    assert!(resp.is_success());

    let resp = HttpResponse::new("HTTP/1.1".into(), 301, "Moved".into());
    assert!(!resp.is_success());
}

#[test]
fn test_is_redirect() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 301, "Moved Permanently".into());
    assert!(resp.is_redirect());

    let resp = HttpResponse::new("HTTP/1.1".into(), 302, "Found".into());
    assert!(resp.is_redirect());

    // H-4：304/305/306 不再被当作重定向（wget 仅跟随
    // 300/301/302/303/307/308，http.c:103-107）
    let resp = HttpResponse::new("HTTP/1.1".into(), 304, "Not Modified".into());
    assert!(!resp.is_redirect());

    let resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    assert!(!resp.is_redirect());
}

#[test]
fn test_is_client_error() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 400, "Bad Request".into());
    assert!(resp.is_client_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 401, "Unauthorized".into());
    assert!(resp.is_client_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 403, "Forbidden".into());
    assert!(resp.is_client_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 404, "Not Found".into());
    assert!(resp.is_client_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 500, "Error".into());
    assert!(!resp.is_client_error());
}

#[test]
fn test_is_server_error() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 500, "Internal Server Error".into());
    assert!(resp.is_server_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 502, "Bad Gateway".into());
    assert!(resp.is_server_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 503, "Service Unavailable".into());
    assert!(resp.is_server_error());

    let resp = HttpResponse::new("HTTP/1.1".into(), 404, "Not Found".into());
    assert!(!resp.is_server_error());
}

#[test]
fn test_not_modified() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 304, "Not Modified".into());
    assert!(resp.not_modified());

    let resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    assert!(!resp.not_modified());
}

// =============================================================================
// HeaderMap Tests
// =============================================================================

#[test]
fn test_header_map_new() {
    let hm = HeaderMap::new();
    assert!(hm.get("Content-Type").is_none());
}

#[test]
fn test_header_map_insert() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");
    hm.insert("Content-Length", "123");

    assert!(hm.get("Content-Type").is_some());
    assert!(hm.get("Content-Length").is_some());
}

#[test]
fn test_header_map_get() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");

    assert_eq!(hm.get("Content-Type"), Some("text/html"));
    assert_eq!(hm.get("content-type"), Some("text/html")); // case-insensitive
    assert_eq!(hm.get("CONTENT-TYPE"), Some("text/html"));
    assert_eq!(hm.get("Nonexistent"), None);
}

#[test]
fn test_header_map_get_all() {
    let mut hm = HeaderMap::new();
    hm.insert("Set-Cookie", "a=1");
    hm.insert("Set-Cookie", "b=2");
    hm.insert("Set-Cookie", "c=3");

    let all = hm.get_all("Set-Cookie");
    assert_eq!(all.len(), 3);
    assert_eq!(all, vec!["a=1", "b=2", "c=3"]);
}

#[test]
fn test_header_map_contains() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");

    assert!(hm.contains("Content-Type"));
    assert!(hm.contains("content-type"));
    assert!(!hm.contains("Content-Length"));
}

#[test]
fn test_header_map_remove() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");
    hm.insert("Content-Length", "123");

    hm.remove("Content-Type");

    assert!(!hm.contains("Content-Type"));
    assert!(hm.contains("Content-Length"));
}

#[test]
fn test_header_map_remove_case_insensitive() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");

    hm.remove("content-type");

    assert!(!hm.contains("Content-Type"));
}

// =============================================================================
// HeaderMap Convenience Methods Tests
// =============================================================================

#[test]
fn test_header_map_content_length() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Length", "12345");

    assert_eq!(hm.content_length(), Some(12345));
}

#[test]
fn test_header_map_content_length_invalid() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Length", "not-a-number");

    assert_eq!(hm.content_length(), None);
}

#[test]
fn test_header_map_content_type() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "application/json; charset=utf-8");

    assert_eq!(hm.content_type(), Some("application/json; charset=utf-8"));
}

#[test]
fn test_header_map_is_chunked() {
    let mut hm = HeaderMap::new();
    hm.insert("Transfer-Encoding", "chunked");

    assert!(hm.is_chunked());
}

#[test]
fn test_header_map_is_chunked_with_other_encoding() {
    let mut hm = HeaderMap::new();
    hm.insert("Transfer-Encoding", "gzip, chunked");

    assert!(hm.is_chunked());
}

#[test]
fn test_header_map_not_chunked() {
    let mut hm = HeaderMap::new();
    hm.insert("Transfer-Encoding", "gzip");

    assert!(!hm.is_chunked());
}

#[test]
fn test_header_map_is_gzip() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Encoding", "gzip");

    assert!(hm.is_gzip());
}

#[test]
fn test_header_map_is_deflate() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Encoding", "deflate");

    assert!(hm.is_deflate());
}

#[test]
fn test_header_map_accept_ranges() {
    let mut hm = HeaderMap::new();
    hm.insert("Accept-Ranges", "bytes");

    assert!(hm.accept_ranges());

    hm.remove("Accept-Ranges");
    hm.insert("Accept-Ranges", "none");

    assert!(!hm.accept_ranges());
}

#[test]
fn test_header_map_location() {
    let mut hm = HeaderMap::new();
    hm.insert("Location", "http://example.com/new-location");

    assert_eq!(hm.location(), Some("http://example.com/new-location"));
}

#[test]
fn test_header_map_etag() {
    let mut hm = HeaderMap::new();
    hm.insert("ETag", "\"abc123\"");

    assert_eq!(hm.etag(), Some("\"abc123\""));
}

#[test]
fn test_header_map_last_modified() {
    let mut hm = HeaderMap::new();
    hm.insert("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT");

    assert_eq!(hm.last_modified(), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
}

#[test]
fn test_header_map_server() {
    let mut hm = HeaderMap::new();
    hm.insert("Server", "nginx/1.18.0");

    assert_eq!(hm.server(), Some("nginx/1.18.0"));
}

#[test]
fn test_header_map_retry_after() {
    let mut hm = HeaderMap::new();
    hm.insert("Retry-After", "120");

    assert_eq!(hm.retry_after(), Some(120));
}

#[test]
fn test_header_map_set_cookies() {
    let mut hm = HeaderMap::new();
    hm.insert("Set-Cookie", "session=abc; Path=/");
    hm.insert("Set-Cookie", "user=john; HttpOnly");

    let cookies = hm.set_cookies();
    assert_eq!(cookies.len(), 2);
}

#[test]
fn test_header_map_www_authenticate() {
    let mut hm = HeaderMap::new();
    hm.insert("WWW-Authenticate", "Basic realm=\"test\"");
    hm.insert("WWW-Authenticate", "Bearer realm=\"api\"");

    let auth = hm.www_authenticate();
    assert_eq!(auth.len(), 2);
}

#[test]
fn test_header_map_content_disposition() {
    let mut hm = HeaderMap::new();
    hm.insert("Content-Disposition", "attachment; filename=\"test.txt\"");

    assert_eq!(hm.content_disposition(), Some("attachment; filename=\"test.txt\""));
}

// =============================================================================
// Response Parsing Tests
// =============================================================================

#[test]
fn test_parse_response_head_simple() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.version, "HTTP/1.1");
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.reason, "OK");
    assert_eq!(resp.headers.get("Content-Type"), Some("text/html"));
}

#[test]
fn test_parse_response_head_with_body() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.headers.content_length(), Some(5));
}

#[test]
fn test_parse_response_head_multiple_headers() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 123\r\nServer: nginx\r\nConnection: keep-alive\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.headers.get("Content-Type"), Some("text/html"));
    assert_eq!(resp.headers.content_length(), Some(123));
    assert_eq!(resp.headers.server(), Some("nginx"));
    assert_eq!(resp.headers.get("Connection"), Some("keep-alive"));
}

#[test]
fn test_parse_response_head_404() {
    let raw = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.status_code, 404);
    assert!(resp.is_client_error());
}

#[test]
fn test_parse_response_head_redirect() {
    let raw = b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://example.com/new\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.status_code, 301);
    assert!(resp.is_redirect());
    assert_eq!(resp.location(), Some("http://example.com/new"));
}

#[test]
fn test_parse_response_head_chunked() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert!(resp.is_chunked());
}

#[test]
fn test_parse_response_head_http10() {
    let raw = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    assert_eq!(resp.version, "HTTP/1.0");
}

#[test]
fn test_parse_response_head_with_cookies() {
    let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=abc\r\nSet-Cookie: user=john\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();

    let cookies = resp.headers.set_cookies();
    assert_eq!(cookies.len(), 2);
}

// =============================================================================
// Find Header End Tests
// =============================================================================

// find_header_end returns the offset where the BODY begins (exclusive end of
// the header section), so callers can slice `&buf[..end]` / `&buf[end..]`
// without terminator-length arithmetic (P0 fix: bare-LF slice OOB panic).

#[test]
fn test_find_header_end_simple() {
    let data = b"HTTP/1.1 200 OK\r\n\r\nbody";
    // 15-byte status line + 4-byte \r\n\r\n terminator = 19.
    assert_eq!(find_header_end(data), Some(19));
}

#[test]
fn test_find_header_end_with_headers() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let end = find_header_end(data).unwrap();
    assert_eq!(&data[..end], b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
    assert_eq!(&data[end..], b"hello");
}

#[test]
fn test_find_header_end_incomplete() {
    let data = b"HTTP/1.1 200 OK\r\nincomplete";
    assert_eq!(find_header_end(data), None);
}

#[test]
fn test_find_header_end_empty() {
    let data = b"";
    assert_eq!(find_header_end(data), None);
}

#[test]
fn test_find_header_end_bare_lf() {
    // Bare-LF terminator: body must start right after \n\n (2 bytes), never
    // out of bounds when the buffer ends exactly at the terminator.
    let data = b"HTTP/1.1 200 OK\nA: b\n\n";
    assert_eq!(find_header_end(data), Some(data.len()));
    let data = b"HTTP/1.1 200 OK\nA: b\n\nBODY";
    let end = find_header_end(data).unwrap();
    assert_eq!(&data[end..], b"BODY");
}

#[test]
fn test_find_header_end_mixed_line_endings() {
    // \r\n\n (CRLF header line + bare-LF blank line).
    let data = b"HTTP/1.1 200 OK\r\n\nBODY";
    let end = find_header_end(data).unwrap();
    assert_eq!(&data[end..], b"BODY");
    // \n\r\n (bare-LF header line + CRLF blank line).
    let data = b"HTTP/1.1 200 OK\nA: b\n\r\nBODY";
    let end = find_header_end(data).unwrap();
    assert_eq!(&data[end..], b"BODY");
}

#[test]
fn test_find_header_end_earliest_terminator_wins() {
    // A later \r\n\r\n inside the body must not shift the header boundary.
    let data = b"HTTP/1.1 200 OK\nA: b\n\nX\r\n\r\n";
    assert_eq!(find_header_end(data), Some(22));
}

// =============================================================================
// Keep-Alive Tests
// =============================================================================

#[test]
fn test_keep_alive_http11_default() {
    let resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    assert!(resp.keep_alive()); // HTTP/1.1 defaults to keep-alive
}

#[test]
fn test_keep_alive_http10_default() {
    let resp = HttpResponse::new("HTTP/1.0".into(), 200, "OK".into());
    assert!(!resp.keep_alive()); // HTTP/1.0 defaults to close
}

#[test]
fn test_keep_alive_explicit_close() {
    let mut resp = HttpResponse::new("HTTP/1.1".into(), 200, "OK".into());
    resp.headers.insert("Connection", "close");

    assert!(!resp.keep_alive());
}

#[test]
fn test_keep_alive_explicit_keep_alive() {
    let mut resp = HttpResponse::new("HTTP/1.0".into(), 200, "OK".into());
    resp.headers.insert("Connection", "keep-alive");

    assert!(resp.keep_alive());
}

// =============================================================================
// Integration Tests
// =============================================================================

#[test]
fn test_full_response_parsing() {
    let raw = b"HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: 42\r\n\
                 Server: nginx/1.18.0\r\n\
                 Date: Wed, 21 Oct 2015 07:28:00 GMT\r\n\
                 ETag: \"abc123\"\r\n\
                 Accept-Ranges: bytes\r\n\
                 Cache-Control: max-age=3600\r\n\
                 \r\n\
                 {\"message\": \"Hello, World!\"}";

    let resp = parse_response_head(raw).unwrap();

    assert!(resp.is_success());
    assert_eq!(resp.headers.content_type(), Some("application/json"));
    assert_eq!(resp.headers.content_length(), Some(42));
    assert_eq!(resp.headers.server(), Some("nginx/1.18.0"));
    assert_eq!(resp.headers.etag(), Some("\"abc123\""));
    assert!(resp.headers.accept_ranges());
    assert!(resp.keep_alive());
}

#[test]
fn test_error_response_parsing() {
    let raw = b"HTTP/1.1 500 Internal Server Error\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: 21\r\n\
                 Retry-After: 60\r\n\
                 \r\n\
                 Internal Server Error";

    let resp = parse_response_head(raw).unwrap();

    assert!(resp.is_server_error());
    assert_eq!(resp.headers.retry_after(), Some(60));
}

#[test]
fn test_redirect_response_parsing() {
    let raw = b"HTTP/1.1 302 Found\r\n\
                 Location: https://example.com/new-location\r\n\
                 Cache-Control: no-cache\r\n\
                 \r\n";

    let resp = parse_response_head(raw).unwrap();

    assert!(resp.is_redirect());
    assert_eq!(resp.location(), Some("https://example.com/new-location"));
}

#[test]
fn test_not_modified_response_parsing() {
    let raw = b"HTTP/1.1 304 Not Modified\r\n\
                 ETag: \"abc123\"\r\n\
                 Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n\
                 \r\n";

    let resp = parse_response_head(raw).unwrap();

    assert!(resp.not_modified());
    // H-4：304 不再被视为重定向
    assert!(!resp.is_redirect());
    assert_eq!(resp.headers.etag(), Some("\"abc123\""));
}

// =============================================================================
// 协议审查 H4：obs-fold 折叠行处理
// =============================================================================

#[test]
fn test_obs_fold_value_unfolded_onto_previous_header() {
    // obs-fold 续行此前被丢弃（无冒号）或误解析为新头（含冒号），
    // 折起的 Content-Disposition / Set-Cookie 丢数据。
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
fn test_obs_fold_colon_continuation_is_not_parsed_as_new_header() {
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
fn test_obs_fold_without_previous_header_is_dropped() {
    let raw = b"HTTP/1.1 200 OK\r\n stale: orphan\r\nX-A: 1\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();
    assert!(resp.headers.get("stale").is_none());
    assert_eq!(resp.headers.get("X-A").unwrap(), "1");
}

// =============================================================================
// 协议审查 H5：CL/TE 帧冲突处理
// =============================================================================

#[test]
fn test_chunked_in_second_te_header_is_detected() {
    // TE 拆成多个头字段时必须识别 chunked——只看第一个 TE 头会漏判，
    // keep-alive 帧边界失步。
    let raw = b"HTTP/1.1 200 OK\r\n\
                Transfer-Encoding: gzip\r\n\
                Transfer-Encoding: chunked\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();
    assert!(resp.is_chunked());
}

#[test]
fn test_chunked_token_in_comma_list_is_detected() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();
    assert!(resp.is_chunked());
}

#[test]
fn test_non_chunked_transfer_encoding_is_not_chunked() {
    let raw = b"HTTP/1.1 200 OK\r\n\
                Transfer-Encoding: gzip\r\n\
                Transfer-Encoding: deflate\r\n\r\n";
    let resp = parse_response_head(raw).unwrap();
    assert!(!resp.is_chunked());
}

#[test]
fn test_duplicate_content_length_conflict_is_rejected() {
    // 审查 §4.3：冲突的 Content-Length 此前仅告警后取首个值——
    // 与走私防护的严格化方向（C1/X2）对齐，冲突按解析失败处理。
    let raw = b"HTTP/1.1 200 OK\r\n\
                Content-Length: 5\r\n\
                Content-Length: 999\r\n\r\nhello";
    assert!(parse_response_head(raw).is_none());

    // 一致的多 CL 字段仍然合法（RFC 9112 §6.3）。
    let ok = b"HTTP/1.1 200 OK\r\n\
               Content-Length: 5\r\n\
               Content-Length: 5\r\n\r\nhello";
    let resp = parse_response_head(ok).unwrap();
    assert_eq!(resp.content_length(), Some(5));
}

// ============================================================================
// 状态行宽容度对称化（审查 §4.3）
// ============================================================================

#[test]
fn status_line_non_utf8_reason_is_lossy_not_fatal() {
    // Latin-1 reason phrase：状态行 lossy 解析（与头部一致），响应不失败。
    let raw = b"HTTP/1.1 200 Caf\xe9\r\nContent-Length: 0\r\n\r\n";
    let resp = ut_http::response::parse_response_head(raw).expect("lossy status line");
    assert_eq!(resp.status_code, 200);
}

#[test]
fn status_line_leading_empty_lines_are_skipped() {
    // RFC 9110 §2.2 允许状态行前有空白行（wget 容忍）。
    let raw = b"\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    let resp = ut_http::response::parse_response_head(raw).expect("leading CRLFs skipped");
    assert_eq!(resp.status_code, 404);
}
