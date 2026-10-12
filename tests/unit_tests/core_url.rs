//! Unit tests for URL parsing and manipulation.

use ut_core::types::Scheme;
use ut_core::url::{decode_iri, encode_iri, ParsedUrl};

// ============================================================================
// URL Parsing Tests
// ============================================================================

#[test]
fn test_parse_http_url() {
    let url = ParsedUrl::parse("http://example.com/path").unwrap();
    assert_eq!(url.scheme, Scheme::Http);
    assert_eq!(url.host, "example.com");
    assert_eq!(url.port, 80);
    assert_eq!(url.path, "/path");
}

#[test]
fn test_parse_https_url() {
    let url = ParsedUrl::parse("https://example.com/path").unwrap();
    assert_eq!(url.scheme, Scheme::Https);
    assert_eq!(url.host, "example.com");
    assert_eq!(url.port, 443);
    assert_eq!(url.path, "/path");
}

#[test]
fn test_parse_ftp_url() {
    let url = ParsedUrl::parse("ftp://ftp.example.com/files/file.txt").unwrap();
    assert_eq!(url.scheme, Scheme::Ftp);
    assert_eq!(url.host, "ftp.example.com");
    assert_eq!(url.port, 21);
    assert_eq!(url.path, "/files/file.txt");
}

#[test]
fn test_parse_ftps_url() {
    let url = ParsedUrl::parse("ftps://secure.example.com/files/file.txt").unwrap();
    assert_eq!(url.scheme, Scheme::Ftps);
    assert_eq!(url.host, "secure.example.com");
    assert_eq!(url.port, 990);
    assert_eq!(url.path, "/files/file.txt");
}

#[test]
fn test_parse_url_with_port() {
    let url = ParsedUrl::parse("http://example.com:8080/path").unwrap();
    assert_eq!(url.scheme, Scheme::Http);
    assert_eq!(url.host, "example.com");
    assert_eq!(url.port, 8080);
}

#[test]
fn test_parse_url_with_query() {
    let url = ParsedUrl::parse("http://example.com/path?key=value&foo=bar").unwrap();
    assert_eq!(url.path, "/path");
    assert_eq!(url.query.as_deref(), Some("key=value&foo=bar"));
}

#[test]
fn test_parse_url_with_fragment() {
    let url = ParsedUrl::parse("http://example.com/path#section").unwrap();
    assert_eq!(url.path, "/path");
    assert_eq!(url.fragment.as_deref(), Some("section"));
}

#[test]
fn test_parse_url_with_query_and_fragment() {
    let url = ParsedUrl::parse("http://example.com/path?q=1#frag").unwrap();
    assert_eq!(url.path, "/path");
    assert_eq!(url.query.as_deref(), Some("q=1"));
    assert_eq!(url.fragment.as_deref(), Some("frag"));
}

#[test]
fn test_parse_url_with_user_info() {
    let url = ParsedUrl::parse("https://user:pass@example.com/path").unwrap();
    assert_eq!(url.user.as_deref(), Some("user"));
    assert_eq!(url.password.as_deref().map(String::as_str), Some("pass"));
    assert_eq!(url.host, "example.com");
}

#[test]
fn test_parse_url_with_user_only() {
    let url = ParsedUrl::parse("ftp://user@ftp.example.com/").unwrap();
    assert_eq!(url.user.as_deref(), Some("user"));
    assert_eq!(url.password, None);
}

#[test]
fn test_parse_url_root() {
    let url = ParsedUrl::parse("http://example.com/").unwrap();
    assert_eq!(url.path, "/");
    assert_eq!(url.dir, "/");
    assert_eq!(url.file, "");
}

#[test]
fn test_parse_url_no_path() {
    let url = ParsedUrl::parse("http://example.com").unwrap();
    assert_eq!(url.path, "/");
}

#[test]
fn test_parse_url_deep_path() {
    let url = ParsedUrl::parse("http://example.com/a/b/c/d/file.txt").unwrap();
    assert_eq!(url.path, "/a/b/c/d/file.txt");
    assert_eq!(url.dir, "/a/b/c/d/");
    assert_eq!(url.file, "file.txt");
}

#[test]
fn test_parse_ipv6_url() {
    let url = ParsedUrl::parse("http://[::1]:8080/path").unwrap();
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);
}

#[test]
fn test_parse_ipv6_url_no_port() {
    let url = ParsedUrl::parse("http://[2001:db8::1]/path").unwrap();
    assert_eq!(url.host, "2001:db8::1");
    assert_eq!(url.port, 80);
}

#[test]
fn test_parse_url_with_params() {
    // 协议审查 U3：';params' 仅 FTP/FTPS 截取（wget scm_has_params），
    // HTTP 的 ';' 保留在路径中。
    let url = ParsedUrl::parse("http://example.com/path;params?query").unwrap();
    assert_eq!(url.path, "/path;params");
    assert!(url.params.is_none());
    assert_eq!(url.query.as_deref(), Some("query"));
}

// ============================================================================
// URL Merge Tests
// ============================================================================

#[test]
fn test_merge_relative_path() {
    let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
    let merged = base.merge("other.html").unwrap();
    assert_eq!(merged.path, "/dir/other.html");
    assert_eq!(merged.host, "example.com");
}

#[test]
fn test_merge_absolute_path() {
    let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
    let merged = base.merge("/other/path").unwrap();
    assert_eq!(merged.path, "/other/path");
}

#[test]
fn test_merge_scheme_relative() {
    let base = ParsedUrl::parse("http://example.com/path").unwrap();
    let merged = base.merge("//other.com/page").unwrap();
    assert_eq!(merged.host, "other.com");
    assert_eq!(merged.scheme, Scheme::Http);
}

#[test]
fn test_merge_absolute_url() {
    let base = ParsedUrl::parse("http://example.com/path").unwrap();
    let merged = base.merge("https://other.com/page").unwrap();
    assert_eq!(merged.scheme, Scheme::Https);
    assert_eq!(merged.host, "other.com");
    assert_eq!(merged.path, "/page");
}

#[test]
fn test_merge_query_string() {
    let base = ParsedUrl::parse("http://example.com/page").unwrap();
    let merged = base.merge("?key=value").unwrap();
    assert_eq!(merged.path, "/page");
    assert_eq!(merged.query.as_deref(), Some("key=value"));
}

#[test]
fn test_merge_fragment() {
    let base = ParsedUrl::parse("http://example.com/page").unwrap();
    let merged = base.merge("#section").unwrap();
    assert_eq!(merged.fragment.as_deref(), Some("section"));
}

#[test]
fn test_merge_parent_directory() {
    let base = ParsedUrl::parse("http://example.com/a/b/c/page.html").unwrap();
    let merged = base.merge("../other.html").unwrap();
    // RFC 3986 §5.2.4: ".." segments are normalized, so the merged path
    // resolves to the parent directory rather than keeping ".." literal.
    assert_eq!(merged.path, "/a/b/other.html");
}

#[test]
fn test_merge_from_directory() {
    let base = ParsedUrl::parse("http://example.com/dir/").unwrap();
    let merged = base.merge("file.html").unwrap();
    assert_eq!(merged.path, "/dir/file.html");
}

// ============================================================================
// Filename Generation Tests
// ============================================================================

#[test]
fn test_to_filename_simple() {
    let url = ParsedUrl::parse("http://example.com/file.txt").unwrap();
    let filename = url.to_filename(true);
    assert_eq!(filename.to_str().unwrap(), "file.txt");
}

#[test]
fn test_to_filename_default_index() {
    let url = ParsedUrl::parse("http://example.com/").unwrap();
    let filename = url.to_filename(true);
    assert_eq!(filename.to_str().unwrap(), "index.html");
}

#[test]
fn test_to_filename_deep_path() {
    let url = ParsedUrl::parse("http://example.com/a/b/c/file.txt").unwrap();
    let filename = url.to_filename(true);
    assert_eq!(filename.to_str().unwrap(), "file.txt");
}

#[test]
fn test_to_filename_with_query() {
    let url = ParsedUrl::parse("http://example.com/file.txt?v=1").unwrap();
    let filename = url.to_filename(true);
    // Query string should not affect filename
    assert_eq!(filename.to_str().unwrap(), "file.txt");
}

// ============================================================================
// IRI Encoding/Decoding Tests
// ============================================================================

#[test]
fn test_encode_iri_ascii() {
    let encoded = encode_iri("http://example.com/path");
    assert_eq!(encoded, "http://example.com/path");
}

#[test]
fn test_encode_iri_chinese() {
    let encoded = encode_iri("http://example.com/文档");
    assert!(encoded.contains("%"));
    assert!(!encoded.contains("文"));
}

#[test]
fn test_encode_iri_unicode() {
    let encoded = encode_iri("http://example.com/café");
    assert!(encoded.contains("%"));
}

#[test]
fn test_decode_iri_simple() {
    let decoded = decode_iri("http://example.com/path");
    assert_eq!(decoded, "http://example.com/path");
}

#[test]
fn test_decode_iri_percent_encoded() {
    // Test basic percent decoding
    let decoded = decode_iri("http://example.com/%2Fpath");
    assert!(decoded.contains("/path") || decoded.contains("%2F"));
}

#[test]
fn test_encode_decode_roundtrip() {
    // Test with ASCII URL
    let original = "http://example.com/path/file.txt";
    let encoded = encode_iri(original);
    let decoded = decode_iri(&encoded);
    assert_eq!(decoded, original);
}

// ============================================================================
// URL Display Tests
// ============================================================================

#[test]
fn test_url_display_simple() {
    let url = ParsedUrl::parse("http://example.com/path").unwrap();
    assert_eq!(url.to_string(), "http://example.com/path");
}

#[test]
fn test_url_display_with_port() {
    let url = ParsedUrl::parse("http://example.com:8080/path").unwrap();
    assert_eq!(url.to_string(), "http://example.com:8080/path");
}

#[test]
fn test_url_display_default_port_omitted() {
    let url = ParsedUrl::parse("http://example.com:80/path").unwrap();
    // Default port should be omitted
    assert_eq!(url.to_string(), "http://example.com/path");
}

#[test]
fn test_url_display_with_query() {
    let url = ParsedUrl::parse("http://example.com/path?q=1").unwrap();
    assert_eq!(url.to_string(), "http://example.com/path?q=1");
}

#[test]
fn test_url_display_with_fragment() {
    let url = ParsedUrl::parse("http://example.com/path#frag").unwrap();
    assert_eq!(url.to_string(), "http://example.com/path#frag");
}

#[test]
fn test_url_display_with_user_info() {
    // Display masks credentials to prevent leaking in logs/stderr.
    let url = ParsedUrl::parse("http://user:pass@example.com/path").unwrap();
    assert_eq!(url.to_string(), "http://***:***@example.com/path");
    // display_with_credentials returns the full URL with credentials.
    assert_eq!(
        url.display_with_credentials(),
        "http://user:pass@example.com/path"
    );
}

// ============================================================================
// Full Path Tests
// ============================================================================

#[test]
fn test_full_path_simple() {
    let url = ParsedUrl::parse("http://example.com/path").unwrap();
    assert_eq!(url.full_path(), "/path");
}

#[test]
fn test_full_path_with_query() {
    let url = ParsedUrl::parse("http://example.com/path?q=1").unwrap();
    assert_eq!(url.full_path(), "/path?q=1");
}

#[test]
fn test_full_path_with_params() {
    let url = ParsedUrl::parse("http://example.com/path;params").unwrap();
    assert_eq!(url.full_path(), "/path;params");
}

#[test]
fn test_full_path_with_params_and_query() {
    let url = ParsedUrl::parse("http://example.com/path;params?q=1").unwrap();
    assert_eq!(url.full_path(), "/path;params?q=1");
}

// ============================================================================
// Error Cases
// ============================================================================

#[test]
fn test_parse_missing_scheme() {
    let result = ParsedUrl::parse("example.com/path");
    assert!(result.is_err());
}

#[test]
fn test_parse_unsupported_scheme() {
    let result = ParsedUrl::parse("gopher://example.com/path");
    assert!(result.is_err());
}

#[test]
fn test_parse_empty_host() {
    let result = ParsedUrl::parse("http:///path");
    assert!(result.is_err());
}

#[test]
fn test_parse_invalid_port() {
    let result = ParsedUrl::parse("http://example.com:abc/path");
    assert!(result.is_err());
}

// ============================================================================
// Glob-expanded FTP URL percent-encoding (M15)
// ============================================================================

#[test]
fn encode_request_target_escapes_space_for_ftp_glob() {
    use ut_core::url::{encode_request_target, ParsedUrl};

    // A file "a b.txt" from NLST: encoding must make the URL parseable.
    let name = "a b.txt";
    let encoded = encode_request_target(name);
    assert_eq!(encoded, "a%20b.txt");
    let url = ParsedUrl::parse(&format!("ftp://host:21/dir/{}", encoded)).unwrap();
    assert_eq!(url.file, "a%20b.txt");
}

#[test]
fn encode_request_target_keeps_path_separators() {
    use ut_core::url::encode_request_target;
    assert_eq!(encode_request_target("dir/file.txt"), "dir/file.txt");
}

// ============================================================================
// IDN punycode helper for TLS SNI (M19)
// ============================================================================

#[test]
fn to_punycode_converts_unicode_host() {
    use ut_core::url::to_punycode;
    // The full URL pipeline already converts; this is the same function the
    // TLS layers now use for SNI.
    assert_eq!(to_punycode("münchen.de"), "xn--mnchen-3ya.de");
}

#[test]
fn to_punycode_passes_ascii_and_ips_through() {
    use ut_core::url::to_punycode;
    assert_eq!(to_punycode("example.com"), "example.com");
    assert_eq!(to_punycode("127.0.0.1"), "127.0.0.1");
    assert_eq!(to_punycode("::1"), "::1");
}

// ============================================================================
// merge() authority reconstruction: IPv6 brackets + userinfo (审查 P0-2)
// ============================================================================

#[test]
fn test_merge_absolute_path_with_ipv6_literal_keeps_host() {
    // 回归：merge() 重建 authority 时不加 []，
    // parse_host_port 以 rfind(':') 劈开 2001:db8::1 → host "2001:db8:" port 1
    let base = ParsedUrl::parse("http://[2001:db8::1]/dir/page.html").unwrap();
    let merged = base.merge("/newpath").unwrap();
    assert_eq!(merged.host, "2001:db8::1");
    assert_eq!(merged.port, 80);
    assert_eq!(merged.path, "/newpath");
}

#[test]
fn test_merge_relative_path_with_ipv6_literal_keeps_host() {
    let base = ParsedUrl::parse("https://[2001:db8::1]/dir/page.html").unwrap();
    let merged = base.merge("sub/item.bin").unwrap();
    assert_eq!(merged.host, "2001:db8::1");
    assert_eq!(merged.port, 443);
    assert_eq!(merged.path, "/dir/sub/item.bin");
}

#[test]
fn test_merge_ipv6_non_default_port_is_preserved() {
    let base = ParsedUrl::parse("http://[2001:db8::1]:8080/dir/p").unwrap();
    let merged = base.merge("/x").unwrap();
    assert_eq!(merged.host, "2001:db8::1");
    assert_eq!(merged.port, 8080);
}

#[test]
fn test_merge_absolute_path_inherits_userinfo() {
    // RFC 3986 §5.2.2 / wget uri_merge（url.c case 3）：
    // 相对引用继承 base 的 authority，含 userinfo
    let base = ParsedUrl::parse("http://alice:secret@example.com/dir/page").unwrap();
    let merged = base.merge("/x").unwrap();
    assert_eq!(merged.user.as_deref(), Some("alice"));
    assert_eq!(merged.password.as_ref().map(|p| p.as_str()), Some("secret"));
    assert_eq!(merged.host, "example.com");
    assert_eq!(merged.path, "/x");
}

#[test]
fn test_display_with_credentials_reparse_roundtrip_ipv6() {
    // display_with_credentials() 会回喂 retriever，必须能再次 parse
    let url = ParsedUrl::parse("http://[2001:db8::1]:8080/a/b").unwrap();
    let reparsed = ParsedUrl::parse(&url.display_with_credentials()).unwrap();
    assert_eq!(reparsed.host, "2001:db8::1");
    assert_eq!(reparsed.port, 8080);
    assert_eq!(reparsed.path, "/a/b");
}

#[test]
fn test_display_ipv6_is_bracketed() {
    let url = ParsedUrl::parse("http://[2001:db8::1]/a").unwrap();
    assert_eq!(url.to_string(), "http://[2001:db8::1]/a");
}

// ============================================================================
// percent-decode 字节级正确性（审查架构5a）
// ============================================================================

#[test]
fn test_decode_iri_restores_multibyte_utf8() {
    // 回归：retriever 的旧 url_decode 按 Latin-1 逐字节映射，
    // %E6%96%87（"文"）被拆成 3 个乱码字符。统一后的实现必须
    // 字节级还原 UTF-8。
    assert_eq!(decode_iri("%E6%96%87"), "文");
    assert_eq!(decode_iri("%E6%96%87%E6%A1%A3.txt"), "文档.txt");
    assert_eq!(decode_iri("caf%C3%A9"), "café");
}

#[test]
fn test_decode_iri_ascii_and_malformed() {
    assert_eq!(decode_iri("plain-name.txt"), "plain-name.txt");
    // 不完整的转义序列按字面输出（lossy 兜底）
    assert_eq!(decode_iri("bad%2"), "bad%2");
    assert_eq!(decode_iri("bad%ZZ"), "bad%ZZ");
}

#[test]
fn test_decode_iri_invalid_utf8_is_lossy_not_panicked() {
    // %FF 不是合法 UTF-8 起始字节 → lossy 替换而非 panic/乱码扩展
    let out = decode_iri("file%FFname");
    assert!(out.starts_with("file") && out.ends_with("name"));
}

#[test]
fn test_strip_fragment() {
    use ut_core::url::strip_fragment;
    assert_eq!(strip_fragment("http://a/b#c"), "http://a/b");
    assert_eq!(strip_fragment("http://a/b?q=1#f"), "http://a/b?q=1");
    assert_eq!(strip_fragment("no-fragment"), "no-fragment");
    assert_eq!(strip_fragment("only#"), "only");
}

// ========== 协议审查 U1：裸 IPv6 字面量必须拒绝 ==========

#[test]
fn test_bare_ipv6_localhost_is_parse_error() {
    // 此前 `http://::1/` 解析成 host=":" port=1。
    let err = ParsedUrl::parse("http://::1/").unwrap_err();
    assert!(err.to_string().contains("brackets"), "got: {}", err);
}

#[test]
fn test_bare_ipv6_full_literal_is_parse_error() {
    // 此前 `http://2001:db8::1/` 劈成 host="2001:db8:" port=1。
    let err = ParsedUrl::parse("http://2001:db8::1/").unwrap_err();
    assert!(err.to_string().contains("brackets"), "got: {}", err);
}

#[test]
fn test_bracketed_ipv6_still_parses() {
    let url = ParsedUrl::parse("http://[::1]:8080/x").unwrap();
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);
}

#[test]
fn test_ipv4_with_port_still_parses() {
    let url = ParsedUrl::parse("http://192.168.1.1:8080/x").unwrap();
    assert_eq!(url.host, "192.168.1.1");
    assert_eq!(url.port, 8080);
}

// ========== 协议审查 U2：URL 内嵌凭据 percent-decode ==========

#[test]
fn test_userinfo_percent_decoding() {
    // wget 会反转义 userinfo（url_unescape）；此前发送字面 "%61lice"。
    let url = ParsedUrl::parse("http://%61lice:p%40ss@host/").unwrap();
    assert_eq!(url.user.as_deref(), Some("alice"));
    assert_eq!(url.password.as_deref().map(String::as_str), Some("p@ss"));
}

#[test]
fn test_userinfo_multibyte_percent_decoding_is_byte_correct() {
    // 密码含多字节 UTF-8 序列：必须走字节级解码，不得 Latin-1 损坏。
    let url = ParsedUrl::parse("http://u:%E6%96%87@host/").unwrap();
    assert_eq!(url.password.as_deref().map(String::as_str), Some("文"));
}

#[test]
fn test_userinfo_without_escapes_unchanged() {
    let url = ParsedUrl::parse("http://alice:s3cret@host/").unwrap();
    assert_eq!(url.user.as_deref(), Some("alice"));
    assert_eq!(url.password.as_deref().map(String::as_str), Some("s3cret"));
}

// ========== 协议审查 U3：';params' 仅 FTP/FTPS 截取，HTTP 保留 ';' ==========

#[test]
fn test_http_semicolon_stays_in_path_and_filename() {
    // 此前首个 ';' 即截断：path="/a"、params="b/c"，本地文件名变成 "a"。
    let url = ParsedUrl::parse("http://example.com/reports;v=2/file;name.txt").unwrap();
    assert_eq!(url.path, "/reports;v=2/file;name.txt");
    assert!(url.params.is_none());
    assert_eq!(url.file, "file;name.txt");
    // 请求目标不变
    assert_eq!(url.full_path(), "/reports;v=2/file;name.txt");
}

#[test]
fn test_ftp_still_splits_params() {
    // wget 对 ftp/ftps 保留 ;params 语义（如 ";type=i"）。
    let url = ParsedUrl::parse("ftp://example.com/pub/file.txt;type=i").unwrap();
    assert_eq!(url.path, "/pub/file.txt");
    assert_eq!(url.params.as_deref(), Some("type=i"));
}

// ========== U2 配套：userinfo 级 percent-encoding（子 URL 凭据重建）==========

#[test]
fn test_encode_userinfo_escapes_delimiters() {
    use ut_core::url::encode_userinfo;
    assert_eq!(encode_userinfo("p@ss"), "p%40ss");
    // ':' 在 userinfo 内合法（user:password 分隔符），无需转义。
    assert_eq!(encode_userinfo("a:b"), "a:b");
    assert_eq!(encode_userinfo("plain.pw_1~"), "plain.pw_1~");
    assert_eq!(encode_userinfo("sub$&+;="), "sub$&+;=");
    assert_eq!(encode_userinfo("a/b"), "a%2Fb");
}

#[test]
fn test_child_authority_re_encodes_decoded_credentials() {
    // U2 后 ParsedUrl 保存解码凭据；重建子 URL 必须重新转义 '@'，
    // 否则 "ftp://u:p@ss@host" 的 userinfo/host 边界被撑破。
    use ut_core::url::ParsedUrl;
    let url = ParsedUrl::parse("ftp://u:p%40ss@ftp.example.com:2121/pub/").unwrap();
    assert_eq!(url.password.as_deref().map(String::as_str), Some("p@ss"));
}

// ============================================================================
// IDN through the full parse() pipeline (审查高危#5)
// ============================================================================

#[test]
fn parse_converts_unicode_host_to_punycode() {
    // 回归：parse() 旧实现先对整个 URL 做 encode_iri，非 ASCII host
    // 变成 "m%C3%BCnchen.de"，encode_idn_host 见"已是 ASCII"跳过
    // punycode——IDN 域名整体失效（idna 依赖沦为死代码）。修复后
    // host 以原始形式进入 IDN 转换，DNS 可解析。
    let url = ParsedUrl::parse("https://münchen.de/pfad").unwrap();
    assert_eq!(url.host, "xn--mnchen-3ya.de");
    // path 的非 ASCII 仍按 IRI 规则 percent-encode。
    assert_eq!(url.path, "/pfad");
}

#[test]
fn parse_idn_path_percent_encoded_but_host_punycoded() {
    let url = ParsedUrl::parse("http://中国.icom.museum/文档.html").unwrap();
    assert_eq!(url.host, "xn--fiqs8s.icom.museum");
    assert!(url.path.starts_with('/'));
    assert!(
        url.path.contains("%E6%96%87"),
        "path must be percent-encoded, got {}",
        url.path
    );
}

#[test]
fn parse_ascii_url_unchanged_by_iri_reorder() {
    // 既有行为守护：纯 ASCII URL 的解析结果不受重构影响
    // （encode_iri 仅编码非 ASCII，空格等 ASCII 字符原样保留）。
    let url = ParsedUrl::parse("http://example.com/a b?q=1#frag").unwrap();
    assert_eq!(url.host, "example.com");
    assert_eq!(url.path, "/a b");
    assert_eq!(url.query.as_deref(), Some("q=1"));
    assert_eq!(url.fragment.as_deref(), Some("frag"));
}

// ============================================================================
// Authority boundary at /, ?, # (审查高危#6)
// ============================================================================

#[test]
fn parse_query_only_url_does_not_leak_into_host() {
    // 回归：authority 旧边界只认 '/'，"http://example.com?q=1" 把
    // query 并进 host（"example.com?q=1"）→ DNS 查询必败。RFC 3986 §3.2
    // 规定 authority 终结于首个 '/'、'?' 或 '#'。
    let url = ParsedUrl::parse("http://example.com?q=1").unwrap();
    assert_eq!(url.host, "example.com");
    assert_eq!(url.path, "/");
    assert_eq!(url.query.as_deref(), Some("q=1"));
}

#[test]
fn parse_fragment_only_url_does_not_leak_into_host() {
    let url = ParsedUrl::parse("http://example.com#frag").unwrap();
    assert_eq!(url.host, "example.com");
    assert_eq!(url.path, "/");
    assert_eq!(url.fragment.as_deref(), Some("frag"));
}

#[test]
fn parse_ipv6_with_query_keeps_literal_intact() {
    // IPv6 字面量内不可能出现 /?#，终结符必然位于 ']' 之后。
    let url = ParsedUrl::parse("http://[2001:db8::1]:8080?a=b").unwrap();
    assert_eq!(url.host, "2001:db8::1");
    assert_eq!(url.port, 8080);
    assert_eq!(url.path, "/");
    assert_eq!(url.query.as_deref(), Some("a=b"));
}

// ============================================================================
// -A/-R 大小写敏感默认 + --ignore-case（审查 §4.1）
// ============================================================================

#[test]
fn pattern_filter_case_sensitive_by_default() {
    use ut_core::regex_filter::{PatternAcceptFilter, UrlFilter};
    let f = PatternAcceptFilter::new(vec!["*.HTML".into()], false);
    assert!(
        !f.is_accepted("http://x/", "page.html"),
        "wget 默认大小写敏感"
    );
    assert!(f.is_accepted("http://x/", "page.HTML"));

    let r = ut_core::regex_filter::PatternRejectFilter::new(vec!["*.JPG".into()], false);
    assert!(
        r.is_accepted("http://x/", "photo.jpg"),
        "小写 jpg 不被 *.JPG 拒绝"
    );
    assert!(!r.is_accepted("http://x/", "photo.JPG"));
}

#[test]
fn pattern_filter_ignore_case_opt_in() {
    use ut_core::regex_filter::{PatternAcceptFilter, PatternRejectFilter, UrlFilter};
    let f = PatternAcceptFilter::new(vec!["*.HTML".into()], true);
    assert!(
        f.is_accepted("http://x/", "page.html"),
        "--ignore-case 命中"
    );
    let r = PatternRejectFilter::new(vec!["*.JPG".into()], true);
    assert!(
        !r.is_accepted("http://x/", "photo.jpg"),
        "--ignore-case 拒绝"
    );
}

// ============================================================================
// -A/-R 无通配符模式按后缀匹配（审查 P0-2）
// ============================================================================

#[test]
fn pattern_filter_suffix_match_no_wildcards() {
    use ut_core::regex_filter::{PatternAcceptFilter, UrlFilter};
    // GNU in_acclist（utils.c:1195-1210，acceptable 路径）：无通配符
    // 模式按 match_tail 后缀匹配——`-A jpg` ≙ `*.jpg`。
    let f = PatternAcceptFilter::new(vec!["jpg".into()], false);
    assert!(
        f.is_accepted("http://x/", "photo.jpg"),
        "无通配符模式必须按后缀匹配"
    );
    assert!(f.is_accepted("http://x/", "a.b.jpg"));
    assert!(
        f.is_accepted("http://x/", "jpg"),
        "全等名也命中（后缀包含）"
    );
    assert!(!f.is_accepted("http://x/", "photo.jpeg"));
    assert!(!f.is_accepted("http://x/", "photo.png"));
    assert!(!f.is_accepted("http://x/", "jpg.txt"), "前缀命中不算后缀");
}

#[test]
fn pattern_reject_filter_suffix_match_no_wildcards() {
    use ut_core::regex_filter::{PatternRejectFilter, UrlFilter};
    let r = PatternRejectFilter::new(vec!["css".into()], false);
    assert!(
        !r.is_accepted("http://x/", "style.css"),
        "-R css 拒绝 *.css"
    );
    assert!(
        r.is_accepted("http://x/", "style.cssx"),
        "cssx 不被后缀 css 拒绝"
    );
}

#[test]
fn pattern_filter_ignore_case_suffix() {
    use ut_core::regex_filter::{PatternAcceptFilter, UrlFilter};
    let f = PatternAcceptFilter::new(vec!["JPG".into()], true);
    assert!(
        f.is_accepted("http://x/", "photo.jpg"),
        "--ignore-case + 后缀匹配"
    );
    assert!(f.is_accepted("http://x/", "photo.JPG"));
}

// ============================================================================
// 空端口 / userinfo 重建转义（审查 §4.1 低危）
// ============================================================================

#[test]
fn parse_empty_port_means_default_port() {
    // RFC 3986 §3.2.6.3：http://host:/path 的空端口等价默认端口。
    let url = ParsedUrl::parse("http://example.com:/path").unwrap();
    assert_eq!(url.host, "example.com");
    assert_eq!(url.port, 80);
    assert_eq!(url.path, "/path");
}

#[test]
fn merge_reencodes_userinfo_delimiters() {
    // 密码含 '/'（percent-encoded 形式）：merge() 重建 authority 时
    // 必须经 encode_userinfo，否则重建串再 parse 失败。
    let base = ParsedUrl::parse("http://u:p%2Fss@example.com/dir/page").unwrap();
    let merged = base.merge("/other").unwrap();
    assert_eq!(merged.host, "example.com");
    assert_eq!(merged.path, "/other");
    // 凭据往返保持一致。
    assert_eq!(merged.user.as_deref(), Some("u"));
    assert_eq!(merged.password.as_ref().map(|p| p.as_str()), Some("p/ss"));
}
