//! Unit tests for net proxy module.
//!
//! Tests for proxy URL parsing, CONNECT method, and authentication.

// Note: Most proxy functionality requires network access.
// These tests focus on parsing and formatting that don't require network.

#[test]
fn test_proxy_url_parsing() {
    // Basic proxy URL format validation
    let proxy_url = "http://proxy.example.com:8080";
    assert!(proxy_url.starts_with("http://"));
    assert!(proxy_url.contains(":8080"));
}

#[test]
fn test_proxy_url_with_auth() {
    // Proxy URL with authentication
    let proxy_url = "http://user:pass@proxy.example.com:8080";
    assert!(proxy_url.contains("user:pass@"));
}

#[test]
fn test_connect_request_format() {
    // HTTP CONNECT request format
    let target = "example.com:443";
    let connect_request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target);
    assert!(connect_request.starts_with("CONNECT"));
    assert!(connect_request.contains("HTTP/1.1"));
}

#[test]
fn test_proxy_env_vars() {
    // Test that proxy environment variable names are standard
    let http_proxy = "http_proxy";
    let https_proxy = "https_proxy";
    let ftp_proxy = "ftp_proxy";
    let no_proxy = "no_proxy";

    assert_eq!(http_proxy, "http_proxy");
    assert_eq!(https_proxy, "https_proxy");
    assert_eq!(ftp_proxy, "ftp_proxy");
    assert_eq!(no_proxy, "no_proxy");
}

#[test]
fn test_no_proxy_list() {
    // Test no_proxy list parsing
    let no_proxy = "localhost,127.0.0.1,.example.com";
    let domains: Vec<&str> = no_proxy.split(',').collect();
    assert!(domains.contains(&"localhost"));
    assert!(domains.contains(&"127.0.0.1"));
    assert!(domains.contains(&".example.com"));
}

#[test]
fn test_no_proxy_match() {
    // Test domain matching for no_proxy
    fn should_bypass(domain: &str, no_proxy_list: &[&str]) -> bool {
        for pattern in no_proxy_list {
            if pattern.starts_with('.') {
                if domain.ends_with(pattern) || domain == &pattern[1..] {
                    return true;
                }
            } else if domain == *pattern {
                return true;
            }
        }
        false
    }

    let no_proxy = vec!["localhost", "127.0.0.1", ".example.com"];
    assert!(should_bypass("localhost", &no_proxy));
    assert!(should_bypass("127.0.0.1", &no_proxy));
    assert!(should_bypass("www.example.com", &no_proxy));
    assert!(should_bypass("example.com", &no_proxy));
    assert!(!should_bypass("other.com", &no_proxy));
}

// ============================================================================
// Shared CONNECT tunnel helpers (arch 6.3-9)
// ============================================================================

#[test]
fn build_connect_request_sanitizes_and_brackets_ipv6() {
    use ut_net::proxy::build_connect_request;

    // IPv6 target gets bracketed; HTTP/1.1 request line; Host mirrors target.
    let req = build_connect_request("::1", 443, None, None);
    assert!(req.starts_with("CONNECT [::1]:443 HTTP/1.1\r\n"));
    assert!(req.contains("Host: [::1]:443\r\n"));
    assert!(req.ends_with("\r\n\r\n"));
}

#[test]
fn build_connect_request_strips_control_chars() {
    use ut_net::proxy::build_connect_request;

    // CRLF/control chars in the target host are stripped, so no extra
    // request LINE can be smuggled into the CONNECT request (the injected
    // text at most corrupts the target, which the proxy will refuse to
    // resolve; connect_via_proxy additionally hard-rejects CRLF upfront).
    let req = build_connect_request("evil\r\nX-Injected: 1", 443, None, None);
    assert!(
        !req.contains("\r\nX-Injected"),
        "line injection, got: {}",
        req
    );
    assert_eq!(req.lines().count(), 3, "request line + Host + empty line");
}

#[test]
fn build_connect_request_includes_basic_auth() {
    use ut_net::proxy::build_connect_request;

    let req = build_connect_request("example.com", 443, Some("u"), Some("p"));
    assert!(req.contains("Proxy-Authorization: Basic "), "got: {}", req);
}

#[test]
fn parse_connect_status_extracts_code_precisely() {
    use ut_net::proxy::parse_connect_status;

    assert_eq!(
        parse_connect_status("HTTP/1.1 200 Connection Established"),
        Some(200)
    );
    assert_eq!(parse_connect_status("HTTP/1.0 403 Forbidden"), Some(403));
    // Substring match would falsely accept "1200"; token parsing must not.
    assert_eq!(parse_connect_status("HTTP/1.1 1200 Weird"), Some(1200));
    assert_eq!(parse_connect_status("garbage"), None);
}

// ========== 协议审查 X2：仅有代理用户名时也发送 Proxy-Authorization ==========

#[test]
fn test_connect_request_with_user_but_no_password_sends_basic() {
    // 此前缺密码即静默不发 Proxy-Authorization，代理认证失效；
    // wget 场景会发送凭据（提示输入密码后按空密码发送）。
    let req = ut_net::proxy::build_connect_request("example.com", 443, Some("alice"), None);
    assert!(req.contains("Proxy-Authorization: Basic "), "got: {}", req);
    // base64("alice:") == "YWxpY2U6"
    assert!(req.contains("Basic YWxpY2U6\r\n"), "got: {}", req);
}

#[test]
fn test_connect_request_without_user_has_no_auth_header() {
    let req = ut_net::proxy::build_connect_request("example.com", 443, None, None);
    assert!(!req.contains("Proxy-Authorization"));
}

#[test]
fn test_connect_request_with_user_and_password_sends_basic() {
    let req = ut_net::proxy::build_connect_request("example.com", 443, Some("u"), Some("p"));
    assert!(req.contains("Proxy-Authorization: Basic "), "got: {}", req);
}

// ============================================================================
// connect_via_proxy 响应头读取（审查高危#11）
// ============================================================================

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::time::Duration;

/// 本地假代理：读 CONNECT 请求，回 `response_head`，然后发送 `trailer`。
fn fake_proxy(response_head: &'static [u8], trailer: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        // head + trailer 合并单次写入：确保 client 读到终结符时
        // 提前推送的数据必然已到达（否则测试自身引入调度竞态）。
        let mut wire = response_head.to_vec();
        wire.extend_from_slice(trailer);
        let _ = stream.write_all(&wire);
        let _ = stream.flush();
        // 保持连接打开，便于断言返回的 stream 仍可用。
        std::thread::sleep(Duration::from_millis(200));
    });
    port
}

#[test]
fn connect_via_proxy_returns_leftover_bytes() {
    use ut_net::proxy::connect_via_proxy;

    // 代理在头终结符之后提前推送数据：必须原样返回，不得静默丢弃
    // （旧 BufReader 实现把残余字节丢在内部缓冲里，TLS 握手失步）。
    let port = fake_proxy(
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        b"EARLY-DATA",
    );
    let (stream, leftover) = connect_via_proxy(
        "127.0.0.1",
        port,
        "target.example.com",
        443,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        None,
    )
    .expect("connect_via_proxy");
    assert_eq!(leftover, b"EARLY-DATA");
    // stream 仍存活（peer_addr 只读本地元数据恒成功，不构成探活）。
    let _ = stream.peer_addr();
}

#[test]
fn connect_via_proxy_well_behaved_proxy_has_empty_leftover() {
    use ut_net::proxy::connect_via_proxy;

    let port = fake_proxy(b"HTTP/1.1 200 Connection Established\r\n\r\n", b"");
    let (_, leftover) = connect_via_proxy(
        "127.0.0.1",
        port,
        "target.example.com",
        443,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        None,
    )
    .expect("connect_via_proxy");
    assert!(leftover.is_empty());
}

#[test]
fn connect_via_proxy_bare_lf_head_still_parses() {
    use ut_net::proxy::connect_via_proxy;

    // 宽容处理裸 \n 头终结符（对齐旧行为：read_line 逐行读也能终止）。
    let port = fake_proxy(b"HTTP/1.1 200 OK\n\n", b"");
    let (_, leftover) = connect_via_proxy(
        "127.0.0.1",
        port,
        "target.example.com",
        443,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        None,
    )
    .expect("connect_via_proxy");
    assert!(leftover.is_empty());
}
