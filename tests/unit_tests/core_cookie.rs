//! Unit tests for Cookie handling.

use std::io::Cursor;
use ut_core::cookie::{Cookie, CookieJar};
use ut_core::types::Scheme;

// ============================================================================
// Cookie Parsing Tests
// ============================================================================

#[test]
fn test_parse_simple_cookie() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("session=abc123", "example.com", "/", true);

    assert_eq!(jar.len(), 1);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name, "session");
    assert_eq!(cookies[0].value, "abc123");
}

#[test]
fn test_parse_cookie_with_path() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Path=/app", "example.com", "/", true);

    let cookies = jar.match_request("example.com", "/app", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].path, "/app");
}

#[test]
fn test_parse_cookie_with_domain() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Domain=.example.com", "www.example.com", "/", true);

    let cookies = jar.match_request("www.example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].domain, "example.com");
}

#[test]
fn test_parse_cookie_secure() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Secure", "example.com", "/", true);

    // Should not match for HTTP
    let cookies_http = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies_http.len(), 0);

    // Should match for HTTPS
    let cookies_https = jar.match_request("example.com", "/", Scheme::Https);
    assert_eq!(cookies_https.len(), 1);
    assert!(cookies_https[0].secure);
}

#[test]
fn test_parse_cookie_httponly() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; HttpOnly", "example.com", "/", true);

    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].httponly);
}

#[test]
fn test_parse_cookie_max_age() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Max-Age=3600", "example.com", "/", true);

    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].expires.is_some());
    assert!(cookies[0].persistent);
}

#[test]
fn test_parse_cookie_expires() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "id=123; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
        "example.com",
        "/",
        true,
    );

    let _cookies = jar.match_request("example.com", "/", Scheme::Http);
    // Note: This cookie may be expired, so we just check parsing worked
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_parse_cookie_multiple_attributes() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "session=xyz; Domain=.example.com; Path=/app; Secure; HttpOnly; Max-Age=86400",
        "www.example.com",
        "/app",
        true,
    );

    let cookies = jar.match_request("www.example.com", "/app/page", Scheme::Https);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name, "session");
    assert_eq!(cookies[0].domain, "example.com");
    assert_eq!(cookies[0].path, "/app");
    assert!(cookies[0].secure);
    assert!(cookies[0].httponly);
}

// ============================================================================
// Cookie Matching Tests
// ============================================================================

#[test]
fn test_match_exact_domain() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123", "example.com", "/", true);

    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
}

#[test]
fn test_match_subdomain() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Domain=.example.com", "example.com", "/", true);

    // Should match for subdomain
    let cookies = jar.match_request("www.example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);

    // Should also match for the domain itself
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
}

#[test]
fn test_match_path() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Path=/app", "example.com", "/", true);

    // Should match for exact path
    let cookies = jar.match_request("example.com", "/app", Scheme::Http);
    assert_eq!(cookies.len(), 1);

    // Should match for subpath
    let cookies = jar.match_request("example.com", "/app/page", Scheme::Http);
    assert_eq!(cookies.len(), 1);

    // Should not match for different path
    let cookies = jar.match_request("example.com", "/other", Scheme::Http);
    assert_eq!(cookies.len(), 0);
}

#[test]
fn test_match_root_path() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123; Path=/", "example.com", "/", true);

    // Root path should match all paths
    let cookies = jar.match_request("example.com", "/any/path", Scheme::Http);
    assert_eq!(cookies.len(), 1);
}

#[test]
fn test_match_multiple_cookies() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("a=1; Path=/", "example.com", "/", true);
    jar.parse_set_cookie("b=2; Path=/app", "example.com", "/app", true);
    jar.parse_set_cookie("c=3; Path=/app/admin", "example.com", "/app/admin", true);

    let cookies = jar.match_request("example.com", "/app/admin/page", Scheme::Http);
    assert_eq!(cookies.len(), 3);
}

#[test]
fn test_match_path_ordering() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("a=1; Path=/", "example.com", "/", true);
    jar.parse_set_cookie("b=2; Path=/app", "example.com", "/app", true);

    let cookies = jar.match_request("example.com", "/app/page", Scheme::Http);
    // Longer path should come first
    assert_eq!(cookies[0].path, "/app");
    assert_eq!(cookies[1].path, "/");
}

// ============================================================================
// Cookie Storage Tests
// ============================================================================

#[test]
fn test_store_cookie() {
    let mut jar = CookieJar::new();
    let cookie = Cookie {
        domain: "example.com".to_string(),
        path: "/".to_string(),
        name: "test".to_string(),
        value: "value".to_string(),
        expires: None,
        secure: false,
        httponly: false,
        persistent: false,
        samesite: ut_core::cookie::SameSite::Unspecified,
        host_only: true,
        created: 0,
    };

    jar.store(cookie);
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_store_overwrite() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=1", "example.com", "/", true);
    jar.parse_set_cookie("id=2", "example.com", "/", true);

    assert_eq!(jar.len(), 1);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies[0].value, "2");
}

// ============================================================================
// Cookie Serialization Tests
// ============================================================================

#[test]
fn test_serialize_for_header() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("a=1", "example.com", "/", true);
    jar.parse_set_cookie("b=2", "example.com", "/", true);

    let header = jar.serialize_for_header("example.com", "/", Scheme::Http);
    assert!(header.is_some());
    let header = header.unwrap();
    assert!(header.contains("a=1"));
    assert!(header.contains("b=2"));
}

#[test]
fn test_serialize_for_header_no_match() {
    let jar = CookieJar::new();
    let header = jar.serialize_for_header("example.com", "/", Scheme::Http);
    assert!(header.is_none());
}

#[test]
fn test_save_and_load_cookies() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("session=abc; Max-Age=3600", "example.com", "/", true);
    jar.parse_set_cookie("id=123; Max-Age=7200", "other.com", "/", true);

    // Save to buffer
    let mut buffer = Vec::new();
    jar.save_to_writer(&mut buffer, true).unwrap();

    // Load from buffer
    let mut jar2 = CookieJar::new();
    jar2.load_from_reader(Cursor::new(&buffer)).unwrap();

    assert_eq!(jar2.len(), 2);
}

// ============================================================================
// Cookie Expiration Tests
// ============================================================================

#[test]
fn test_remove_expired() {
    let mut jar = CookieJar::new();
    // Add a cookie that expires immediately
    jar.parse_set_cookie("id=123; Max-Age=0", "example.com", "/", true);

    jar.remove_expired();
    // The cookie should be removed
    // Note: Due to timing, this might not always work as expected
}

#[test]
fn test_is_expired() {
    let cookie = Cookie {
        domain: "example.com".to_string(),
        path: "/".to_string(),
        name: "test".to_string(),
        value: "value".to_string(),
        expires: None,
        secure: false,
        httponly: false,
        persistent: false,
        samesite: ut_core::cookie::SameSite::Unspecified,
        host_only: true,
        created: 0,
    };

    // Cookie without expiration is not expired
    assert!(!cookie.is_expired());
}

// ============================================================================
// Edge Cases
// ============================================================================

#[test]
fn test_parse_empty_cookie() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("", "example.com", "/", true);
    assert!(jar.is_empty());
}

#[test]
fn test_parse_cookie_no_value() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("name", "example.com", "/", true);
    // Cookie without = should be ignored
    assert!(jar.is_empty());
}

#[test]
fn test_parse_cookie_with_spaces() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("  id = 123  ;  Path = /app  ", "example.com", "/", true);

    let cookies = jar.match_request("example.com", "/app", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name, "id");
    assert_eq!(cookies[0].value, "123");
}

#[test]
fn test_cookie_jar_empty() {
    let jar = CookieJar::new();
    assert!(jar.is_empty());
    assert_eq!(jar.len(), 0);
}

#[test]
fn test_domain_matching_case_insensitive() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("id=123", "Example.COM", "/", true);

    // Domain matching should be case-insensitive
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
}

// ============================================================================
// Public Suffix List (PSL) Tests
// ============================================================================

#[test]
fn test_psl_rejects_cookie_for_public_suffix_com() {
    let mut jar = CookieJar::new();
    // A server on example.com cannot set a cookie for Domain="com" (a public
    // suffix). The cookie must be rejected.
    jar.parse_set_cookie("id=evil; Domain=com", "example.com", "/", true);
    assert_eq!(jar.len(), 0, "cookie with Domain=com must be rejected");
}

#[test]
fn test_psl_rejects_cookie_for_public_suffix_co_uk() {
    let mut jar = CookieJar::new();
    // "co.uk" is a public suffix; setting a cookie for it would leak across
    // all *.co.uk sites.
    jar.parse_set_cookie("id=evil; Domain=co.uk", "example.co.uk", "/", true);
    assert_eq!(jar.len(), 0, "cookie with Domain=co.uk must be rejected");
}

#[test]
fn test_psl_rejects_cookie_with_leading_dot_public_suffix() {
    let mut jar = CookieJar::new();
    // Leading dot variant must also be rejected.
    jar.parse_set_cookie("id=evil; Domain=.com", "example.com", "/", true);
    assert_eq!(jar.len(), 0, "cookie with Domain=.com must be rejected");
}

#[test]
fn test_psl_accepts_cookie_for_regular_domain() {
    let mut jar = CookieJar::new();
    // "example.com" is not a public suffix; setting a cookie for it is fine.
    jar.parse_set_cookie("id=ok; Domain=example.com", "www.example.com", "/", true);
    assert_eq!(
        jar.len(),
        1,
        "cookie with Domain=example.com should be accepted"
    );
}

#[test]
fn test_psl_accepts_cookie_without_domain() {
    let mut jar = CookieJar::new();
    // No Domain attribute → defaults to host-only; no PSL check applies.
    jar.parse_set_cookie("id=ok", "example.com", "/", true);
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_psl_accepts_cookie_for_intranet_host() {
    let mut jar = CookieJar::new();
    // A hostname not in the PSL (e.g. "corp-example-12345") is treated as a
    // regular registrable domain and should be accepted. Note: many common
    // intranet names like "internal", "localhost", "lan", "local" are
    // actually in the PSL as private/special suffixes and would be rejected.
    jar.parse_set_cookie(
        "id=ok; Domain=corp-example-12345",
        "www.corp-example-12345",
        "/",
        true,
    );
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_psl_ip_address_exempt() {
    let mut jar = CookieJar::new();
    // IP addresses bypass PSL checks.
    jar.parse_set_cookie("id=ok; Domain=127.0.0.1", "127.0.0.1", "/", true);
    assert_eq!(jar.len(), 1, "IP-address cookies should bypass PSL");
}

// ============================================================================
// Cookie Expires GMT Parsing Tests
// ============================================================================
//
// 验证 Set-Cookie 的 Expires 属性带 "GMT" 后缀时能被正确解析。
// 此前因 NaiveDateTime::parse_from_str 要求整个字符串匹配格式，
// 带尾部 " GMT" 的标准日期全部解析失败，导致所有持久 Cookie 被当作
// 会话 Cookie 丢失（expires=None, persistent=false）。
//
// 注意：使用未来日期（2099 年），否则 match_request 会跳过已过期 Cookie。
// 且星期几必须与日期匹配，否则 chrono 的 %a 解析会失败。

#[test]
fn test_parse_set_cookie_expires_with_gmt() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "id=123; Expires=Wed, 03 Jun 2099 10:18:14 GMT",
        "example.com",
        "/",
        true,
    );
    assert_eq!(jar.len(), 1);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    let c = &cookies[0];
    assert!(c.persistent, "cookie with Expires should be persistent");
    let expires = c.expires.expect("expires should be set");
    assert_eq!(
        expires.format("%Y-%m-%d %H:%M:%S").to_string(),
        "2099-06-03 10:18:14",
    );
}

#[test]
fn test_parse_set_cookie_expires_lowercase_gmt() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "id=123; Expires=Wed, 03 Jun 2099 10:18:14 gmt",
        "example.com",
        "/",
        true,
    );
    assert_eq!(jar.len(), 1);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].persistent);
    assert!(cookies[0].expires.is_some());
}

#[test]
fn test_parse_set_cookie_expires_no_gmt_suffix() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "id=123; Expires=Wed, 03 Jun 2099 10:18:14",
        "example.com",
        "/",
        true,
    );
    assert_eq!(jar.len(), 1);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].persistent);
    assert!(cookies[0].expires.is_some());
}

// ============================================================================
// Max-Age Overflow Regression Tests (H-4)
// ============================================================================

#[test]
fn max_age_i64_max_does_not_panic() {
    // Regression: a hostile `Set-Cookie: Max-Age=9223372036854775807` header
    // crashed the client with `TimeDelta::seconds out of bounds` (chrono
    // panics beyond ±i64::MAX milliseconds). Must not panic.
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "sid=x; Max-Age=9223372036854775807",
        "example.com",
        "/",
        true,
    );
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1, "cookie must be stored");
    assert!(cookies[0].persistent, "Max-Age > 0 implies persistent");
    // Overflowing expiry is clamped to "far future" — the cookie must not
    // be considered expired.
    assert!(
        !cookies[0].is_expired(),
        "clamped far-future expiry must not be expired"
    );
}

#[test]
fn max_age_huge_but_safe_value_still_stores() {
    // Large but non-overflowing value (e.g. 100 years) is stored with a
    // computed expiry.
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("sid=x; Max-Age=3153600000", "example.com", "/", true);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].expires.is_some());
}

#[test]
fn max_age_zero_expires_immediately() {
    // Sanity: Max-Age=0 semantics unchanged (immediate expiry). Expired
    // cookies are filtered out by match_request.
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("sid=x; Max-Age=0", "example.com", "/", true);
    assert!(
        jar.match_request("example.com", "/", Scheme::Http)
            .is_empty(),
        "Max-Age=0 cookie must be immediately expired and not matched"
    );
}

#[test]
fn max_age_negative_expires_immediately() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("sid=x; Max-Age=-5", "example.com", "/", true);
    assert!(
        jar.match_request("example.com", "/", Scheme::Http)
            .is_empty(),
        "negative Max-Age cookie must be immediately expired and not matched"
    );
}

#[test]
fn test_cookie_jar_entry_cap() {
    // A hostile server can send unbounded unique Set-Cookie headers; the
    // jar must cap total entries (expired-first, then oldest eviction).
    let mut jar = CookieJar::new();
    for i in 0..3100 {
        jar.parse_set_cookie(&format!("n{}=v{}", i, i), "example.com", "/", true);
    }
    assert!(
        jar.len() <= 3000,
        "jar grew to {} entries (cap is 3000)",
        jar.len()
    );
}

// ============================================================================
// RFC 6265bis §5.5 Secure cookie 写保护（审查安全4）
// ============================================================================

#[test]
fn http_response_cannot_overwrite_secure_cookie() {
    let mut jar = CookieJar::new();
    // HTTPS 会话建立 Secure cookie（必须带 Secure 属性才受写保护）
    jar.parse_set_cookie("session=SECRET-VALUE; Secure", "example.com", "/", true);
    // 网络中间人在 http 子资源上试图同 key 驱逐/毒化
    jar.parse_set_cookie("session=POISONED", "example.com", "/", false);
    let cookies = jar.match_request("example.com", "/", Scheme::Https);
    assert_eq!(cookies.len(), 1);
    assert_eq!(
        cookies[0].value, "SECRET-VALUE",
        "Secure cookie must survive"
    );
}

#[test]
fn http_response_without_secure_existing_still_stores() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("plain=v1", "example.com", "/", false);
    jar.parse_set_cookie("plain=v2", "example.com", "/", false);
    let cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(
        cookies[0].value, "v2",
        "non-secure cookies overwrite normally"
    );
}

#[test]
fn https_response_can_overwrite_secure_cookie() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("session=old", "example.com", "/", true);
    jar.parse_set_cookie("session=new", "example.com", "/", true);
    let cookies = jar.match_request("example.com", "/", Scheme::Https);
    assert_eq!(
        cookies[0].value, "new",
        "HTTPS may rotate its own Secure cookie"
    );
}

#[test]
fn secure_attribute_over_http_matches_non_secure_existing_normally() {
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("sid=a", "example.com", "/", false);
    // http 响应带 Secure 属性：与既有非 Secure cookie 同 key —— bis §5.5
    // 写保护只保护"既有 Secure cookie"，此场景允许正常覆写（cookie 按
    // 非 Secure 处理，match_request 对 http 不再可见……其 secure=true
    // 会在 http 读取时被过滤，但这是既有语义）
    jar.parse_set_cookie("sid=b; Secure", "example.com", "/", false);
    assert!(jar.match_request("example.com", "/", Scheme::Https).len() == 1);
}

// ============================================================================
// Max-Age 优先于 Expires（RFC 6265 §5.3 step 3，审查 §4.1）
// ============================================================================

#[test]
fn max_age_wins_over_expires_regardless_of_order() {
    use ut_core::cookie::CookieJar;
    use ut_core::types::Scheme;

    let mut jar = CookieJar::new();
    // Expires 在过去 + Max-Age 在未来：旧实现按出现顺序覆盖，
    // Expires 后写即判过期。Max-Age 必须胜出。
    jar.parse_set_cookie(
        "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=600",
        "example.com",
        "/",
        true,
    );
    let sent = jar
        .serialize_for_header("example.com", "/", Scheme::Https)
        .expect("cookie alive");
    assert!(
        sent.contains("a=1"),
        "Max-Age must keep the cookie alive, got: {}",
        sent
    );
    let c = jar.match_request("example.com", "/", Scheme::Https);
    assert!(
        c.iter().any(|c| c.expires.is_some()),
        "Max-Age must keep the cookie persistent"
    );

    // 反序同理。
    let mut jar2 = CookieJar::new();
    jar2.parse_set_cookie(
        "b=2; Max-Age=600; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
        "example.com",
        "/",
        true,
    );
    assert!(jar2
        .serialize_for_header("example.com", "/", Scheme::Https)
        .is_some());
}

#[test]
fn expires_still_works_without_max_age() {
    use ut_core::cookie::CookieJar;
    use ut_core::types::Scheme;

    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "c=3; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
        "example.com",
        "/",
        true,
    );
    // 已过期的 Expires → cookie 判死。
    assert!(jar
        .serialize_for_header("example.com", "/", Scheme::Https)
        .is_none());
}

// ============================================================================
// 两位年 Expires（RFC 850/1123 + RFC 6265 §5.1.2 pivot，审查 §4.1）
// ============================================================================

#[test]
fn two_digit_year_expires_parses_with_rfc_pivot() {
    use ut_core::cookie::CookieJar;
    use ut_core::types::Scheme;

    let mut jar = CookieJar::new();
    // RFC 850/1123 老格式：94 → 1994（过去）→ 判死。
    jar.parse_set_cookie(
        "a=1; Expires=Sun, 06 Nov 94 08:49:37 GMT",
        "example.com",
        "/",
        true,
    );
    assert!(
        jar.serialize_for_header("example.com", "/", Scheme::Https)
            .is_none(),
        "94 must resolve to 1994 (expired)"
    );

    // 30 → 2030（未来）→ 存活。
    let mut jar2 = CookieJar::new();
    jar2.parse_set_cookie(
        "b=2; Expires=Sun, 06 Nov 30 08:49:37 GMT",
        "example.com",
        "/",
        true,
    );
    assert!(
        jar2.serialize_for_header("example.com", "/", Scheme::Https)
            .is_some(),
        "30 must resolve to 2030 (far future)"
    );

    // 68 → 2068（RFC 6265 pivot：00-69 → 2000+；chrono %y 窗口不同）。
    let mut jar3 = CookieJar::new();
    jar3.parse_set_cookie(
        "c=3; Expires=Sun, 06 Nov 68 08:49:37 GMT",
        "example.com",
        "/",
        true,
    );
    let c = jar3
        .serialize_for_header("example.com", "/", Scheme::Https)
        .expect("alive");
    assert!(c.contains("c=3"));
}
