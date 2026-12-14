// 基础下载集成测试 - 不依赖外部服务器，只测试内部模块逻辑

use std::io::Cursor;

// ========== CLI 入口点测试 ==========

#[test]
fn test_cli_args_version_flag() {
    use clap::Parser;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "--version"]);
    assert!(args.is_ok());
    let args = args.unwrap();
    assert!(args.version);
}

#[test]
fn test_cli_args_help_flag() {
    use clap::Parser;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "--help"]);
    assert!(args.is_ok());
    let args = args.unwrap();
    assert!(args.help);
}

#[test]
fn test_cli_args_help_short() {
    use clap::Parser;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "-h"]);
    assert!(args.is_ok());
    let args = args.unwrap();
    assert!(args.help);
}

#[test]
fn test_cli_args_quiet_verbose_conflict() {
    use clap::Parser;
    use utwget_cli::args::Args;
    let result = Args::try_parse_from(["utwget", "-q", "-v"]);
    assert!(result.is_err());
}

#[test]
fn test_cli_args_recursive_defaults() {
    use clap::Parser;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "-r", "http://example.com/"]).unwrap();
    assert!(args.recursive);
    assert_eq!(args.level, None);
    let args = Args::try_parse_from(["utwget", "-r", "-l", "3", "http://example.com/"]).unwrap();
    assert_eq!(args.level, Some(3));
}

#[test]
fn test_cli_build_config_default() {
    use clap::Parser;
    use utwget_cli::app::build_config;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "http://example.com/"]).unwrap();
    let config = build_config(&args);
    assert!(!config.quiet);
    assert_eq!(config.tries, 20);
    assert_eq!(config.max_redirect, 20);
    assert!(!config.recursive.enabled);
}

#[test]
fn test_cli_build_config_quiet() {
    use clap::Parser;
    use utwget_cli::app::build_config;
    use utwget_cli::args::Args;
    let args = Args::try_parse_from(["utwget", "-q", "http://example.com/"]).unwrap();
    let config = build_config(&args);
    assert!(config.quiet);
    assert_eq!(config.verbose, 0);
}

// ========== ParsedUrl 测试 ==========

#[test]
fn test_parsed_url_http_default_port() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://example.com/path").unwrap();
    assert_eq!(url.scheme.as_str(), "http");
    assert_eq!(url.host, "example.com");
    assert_eq!(url.port, 80);
    assert_eq!(url.path, "/path");
}

#[test]
fn test_parsed_url_https_with_port() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("https://host:8443/a/b").unwrap();
    assert_eq!(url.scheme.as_str(), "https");
    assert_eq!(url.port, 8443);
    assert_eq!(url.path, "/a/b");
}

#[test]
fn test_parsed_url_ftp() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("ftp://ftp.example.com/pub/file.txt").unwrap();
    assert_eq!(url.scheme.as_str(), "ftp");
    assert_eq!(url.port, 21);
}

#[test]
fn test_parsed_url_with_credentials() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("https://user:pass@example.com/secret").unwrap();
    assert_eq!(url.user.as_deref(), Some("user"));
    assert_eq!(url.password.as_ref().map(|p| p.as_str()), Some("pass"));
}

#[test]
fn test_parsed_url_with_query_and_fragment() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://host/page?key=val#section").unwrap();
    assert_eq!(url.query.as_deref(), Some("key=val"));
    assert_eq!(url.fragment.as_deref(), Some("section"));
}

#[test]
fn test_parsed_url_display_omits_default_port() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://example.com:80/path").unwrap();
    let display = url.to_string();
    assert!(!display.contains(":80"));
}

#[test]
fn test_parsed_url_display_includes_nondefault_port() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://example.com:8080/path").unwrap();
    let display = url.to_string();
    assert!(display.contains(":8080"));
}

#[test]
fn test_parsed_url_merge_relative() {
    use ut_core::ParsedUrl;
    let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
    let merged = base.merge("sub.html").unwrap();
    assert_eq!(merged.path, "/dir/sub.html");
    assert_eq!(merged.host, "example.com");
}

#[test]
fn test_parsed_url_merge_absolute_path() {
    use ut_core::ParsedUrl;
    let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
    let merged = base.merge("/other").unwrap();
    assert_eq!(merged.path, "/other");
}

#[test]
fn test_parsed_url_to_filename_no_host() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://example.com/dir/file.html").unwrap();
    let path = url.to_filename(true);
    assert_eq!(path.to_string_lossy(), "file.html");
}

#[test]
fn test_parsed_url_to_filename_with_host() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://example.com/dir/file.html").unwrap();
    let path = url.to_filename(false);
    assert_eq!(path.to_string_lossy(), "file.html");
}

#[test]
fn test_parsed_url_parse_error_no_scheme() {
    use ut_core::ParsedUrl;
    let result = ParsedUrl::parse("example.com/path");
    assert!(result.is_err());
}

#[test]
fn test_parsed_url_ipv6() {
    use ut_core::ParsedUrl;
    let url = ParsedUrl::parse("http://[::1]:8080/path").unwrap();
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);
}

// ========== Config 默认值测试 ==========

#[test]
fn test_config_default_values() {
    use ut_core::Config;
    let config = Config::default();
    assert_eq!(config.tries, 20);
    assert!(!config.quiet);
    assert!(!config.background);
    assert!(!config.recursive.enabled);
    assert!(!config.noclobber);
    assert!(!config.continue_download);
    assert!(!config.timestamping);
    assert_eq!(config.max_redirect, 20);
    assert!(config.cookie.enabled);
    assert!(config.proxy.use_proxy);
    assert!(!config.http.https_only);
    assert!(config.ftp.passive);
}

#[test]
fn test_config_http_defaults() {
    use ut_core::Config;
    let config = Config::default();
    assert!(config.http.keep_alive);
    assert_eq!(config.http.default_page, "index.html");
    assert!(config.http.method.is_none());
    assert!(config.http.post_data.is_none());
}

// ========== CookieJar 测试 ==========

#[test]
fn test_cookie_jar_parse_set_cookie_basic() {
    use ut_core::CookieJar;
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "session=abc123; Path=/; Domain=example.com",
        "example.com",
        "/page",
        true,
    );
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_cookie_jar_match_request() {
    use ut_core::{CookieJar, Scheme};
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "lang=zh; Path=/; Domain=example.com",
        "example.com",
        "/",
        true,
    );
    let cookies = jar.match_request("example.com", "/index.html", Scheme::Http);
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name, "lang");
}

#[test]
fn test_cookie_jar_secure_only_matches_https() {
    use ut_core::{CookieJar, Scheme};
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("token=secret; Secure; Path=/", "example.com", "/", true);
    let http_cookies = jar.match_request("example.com", "/", Scheme::Http);
    assert_eq!(http_cookies.len(), 0);
    let https_cookies = jar.match_request("example.com", "/", Scheme::Https);
    assert_eq!(https_cookies.len(), 1);
}

#[test]
fn test_cookie_jar_serialize_for_header() {
    use ut_core::{CookieJar, Scheme};
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("a=1; Path=/", "example.com", "/", true);
    jar.parse_set_cookie("b=2; Path=/", "example.com", "/", true);
    let header = jar.serialize_for_header("example.com", "/", Scheme::Http);
    assert!(header.is_some());
    let val = header.unwrap();
    assert!(val.contains("a=1"));
    assert!(val.contains("b=2"));
}

#[test]
fn test_cookie_jar_path_match() {
    use ut_core::{CookieJar, Scheme};
    let mut jar = CookieJar::new();
    jar.parse_set_cookie("sid=xyz; Path=/admin", "example.com", "/admin", true);
    let cookies = jar.match_request("example.com", "/admin/dashboard", Scheme::Http);
    assert_eq!(cookies.len(), 1);
}

#[test]
fn test_cookie_jar_load_from_netscape_format() {
    use ut_core::CookieJar;
    let data =
        "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tFALSE\t9999999999\tname\tvalue\n";
    let mut jar = CookieJar::new();
    jar.load_from_reader(data.as_bytes()).unwrap();
    assert_eq!(jar.len(), 1);
}

#[test]
fn test_cookie_jar_save_to_writer() {
    use ut_core::CookieJar;
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "name=value; Domain=example.com; Path=/; Expires=Wed, 09 Jun 2100 00:00:00 GMT",
        "example.com",
        "/",
        true,
    );
    let mut output = Vec::new();
    jar.save_to_writer(&mut output, false).unwrap();
    let text = String::from_utf8(output).unwrap();
    // "# HTTP Cookie File" — NOT the curl-style "# Netscape HTTP Cookie File".
    assert!(text.contains("# HTTP Cookie File"));
    assert!(text.contains("name"));
}

#[test]
fn test_cookie_jar_remove_expired() {
    use ut_core::CookieJar;
    let mut jar = CookieJar::new();
    jar.parse_set_cookie(
        "old=1; Max-Age=0; Domain=example.com",
        "example.com",
        "/",
        true,
    );
    jar.remove_expired();
    assert_eq!(jar.len(), 0);
}

// ========== RobotParser 测试 ==========

#[test]
fn test_robot_parser_basic() {
    use ut_core::RobotParser;
    let content = r#"
User-agent: *
Disallow: /private/
Allow: /private/public/
"#;
    let mut parser = RobotParser::new("utwget");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/page"),
        Some(true)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/private/secret"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/private/public/ok"),
        Some(false)
    );
}

#[test]
fn test_robot_parser_specific_agent() {
    use ut_core::RobotParser;
    let content = r#"
User-agent: *
Disallow: /

User-agent: Googlebot
Disallow: /
Allow: /search/
"#;
    let mut parser = RobotParser::new("Googlebot");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/search/results?q=test"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/other"),
        Some(false)
    );
}

#[test]
fn test_robot_parser_crawl_delay() {
    use ut_core::RobotParser;
    let content = r#"
User-agent: utwget
Crawl-delay: 5
"#;
    let mut parser = RobotParser::new("utwget");
    parser.load("example.com", content);
    assert_eq!(parser.crawl_delay("example.com"), Some(5.0));
}

#[test]
fn test_robot_parser_sitemap() {
    use ut_core::RobotParser;
    let content = r#"
User-agent: *
Sitemap: https://example.com/sitemap.xml
"#;
    let mut parser = RobotParser::new("utwget");
    parser.load("example.com", content);
    let sitemaps = parser.sitemaps("example.com");
    assert_eq!(sitemaps.len(), 1);
    assert_eq!(sitemaps[0], "https://example.com/sitemap.xml");
}

#[test]
fn test_robot_parser_empty_disallow_allows_all() {
    use ut_core::RobotParser;
    let content = "User-agent: *\nDisallow:\n";
    let mut parser = RobotParser::new("utwget");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/anything"),
        Some(true)
    );
}

// ========== UrlFilter 测试 ==========

#[test]
fn test_composite_filter_all_must_pass() {
    use ut_core::regex_filter::{CompositeFilter, PatternAcceptFilter, UrlFilter};
    let mut composite = CompositeFilter::new();
    composite.add(PatternAcceptFilter::new(vec!["*.html".into()], false));
    composite.add(PatternAcceptFilter::new(vec!["*".into()], false));
    assert!(composite.is_accepted("", "page.html"));
    assert!(!composite.is_accepted("", "image.png"));
}

#[test]
fn test_domain_filter_includes_subdomains() {
    use ut_core::regex_filter::{DomainFilter, UrlFilter};
    let filter = DomainFilter::new(vec!["example.com".into()], vec![]);
    assert!(filter.is_accepted("http://sub.example.com/page", ""));
    assert!(!filter.is_accepted("http://other.org/page", ""));
}

#[test]
fn test_domain_filter_exclude() {
    use ut_core::regex_filter::{DomainFilter, UrlFilter};
    let filter = DomainFilter::new(vec!["example.com".into()], vec!["bad.example.com".into()]);
    assert!(filter.is_accepted("http://example.com/", ""));
    assert!(!filter.is_accepted("http://bad.example.com/", ""));
    assert!(filter.is_accepted("http://good.example.com/", ""));
}

// ========== HstsStore 测试 ==========

#[test]
fn test_hsts_store_basic() {
    use ut_core::HstsStore;
    let mut store = HstsStore::new();
    store.add("example.com", 443, true, 31536000);
    assert_eq!(store.len(), 1);
    assert!(store.lookup("example.com", 443).is_some());
}

#[test]
fn test_hsts_should_upgrade_http_to_https() {
    use ut_core::{HstsStore, Scheme};
    let mut store = HstsStore::new();
    store.add("secure.example.com", 443, true, 31536000);
    let upgraded = store.should_upgrade("secure.example.com", 443, Scheme::Http);
    assert_eq!(upgraded, Scheme::Https);
}

#[test]
fn test_hsts_should_not_upgrade_if_not_in_store() {
    use ut_core::{HstsStore, Scheme};
    let store = HstsStore::new();
    let scheme = store.should_upgrade("unknown.com", 443, Scheme::Http);
    assert_eq!(scheme, Scheme::Http);
}

#[test]
fn test_hsts_max_age_zero_removes() {
    use ut_core::HstsStore;
    let mut store = HstsStore::new();
    store.add("example.com", 443, true, 31536000);
    assert_eq!(store.len(), 1);
    store.add("example.com", 443, true, 0);
    assert_eq!(store.len(), 0);
}

#[test]
fn test_hsts_include_subdomains() {
    use ut_core::HstsStore;
    let mut store = HstsStore::new();
    store.add("example.com", 443, true, 31536000);
    assert!(store.lookup("sub.example.com", 443).is_some());
}

#[test]
fn test_hsts_save_and_load() {
    use std::path::PathBuf;
    use ut_core::HstsStore;
    let path = PathBuf::from("/tmp/wget_test_hsts.json");
    let mut store = HstsStore::new();
    store.add("example.com", 443, true, 31536000);
    store.save_to_file(&path).unwrap();
    let mut loaded = HstsStore::new();
    loaded.load_from_file(&path).unwrap();
    assert!(loaded.lookup("example.com", 443).is_some());
    let _ = std::fs::remove_file(&path);
}

// ========== NetrcDb 测试 ==========

#[test]
fn test_netrc_lookup_specific_host() {
    use ut_core::NetrcDb;
    let mut db = NetrcDb::new();
    db.load_from_str(
        r#"
machine ftp.example.com
login myuser
password mypass
"#,
    );
    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
    assert_eq!(creds.password_str(), "mypass");
}

#[test]
fn test_netrc_default_fallback() {
    use ut_core::NetrcDb;
    let mut db = NetrcDb::new();
    db.load_from_str(
        r#"
default
login anonymous
password user@example.com
"#,
    );
    let creds = db.lookup("unknown.host").unwrap();
    assert_eq!(creds.username, "anonymous");
}

#[test]
fn test_netrc_empty_db() {
    use ut_core::NetrcDb;
    let db = NetrcDb::new();
    assert!(db.is_empty());
    assert!(db.lookup("any.host").is_none());
}

#[test]
fn test_netrc_multiple_machines() {
    use ut_core::NetrcDb;
    let mut db = NetrcDb::new();
    db.load_from_str(
        r#"
machine host1.com
login user1
password pass1
machine host2.com
login user2
password pass2
"#,
    );
    let c1 = db.lookup("host1.com").unwrap();
    assert_eq!(c1.username, "user1");
    let c2 = db.lookup("host2.com").unwrap();
    assert_eq!(c2.username, "user2");
}

// ========== utils 测试 ==========

#[test]
fn test_safe_filename_basic() {
    use ut_core::utils::safe_filename;
    assert_eq!(safe_filename("file.txt"), "file.txt");
    assert_eq!(safe_filename("path/to/file"), "path_to_file");
}

#[test]
fn test_safe_filename_control_chars() {
    use ut_core::utils::safe_filename;
    let result = safe_filename("file\x01name.txt");
    assert!(!result.contains("\x01"));
}

#[test]
fn test_parse_size_string_basic() {
    use ut_core::utils::parse_size_string;
    assert_eq!(parse_size_string("1024"), Some(1024));
    assert_eq!(parse_size_string("1K"), Some(1024));
    assert_eq!(parse_size_string("1M"), Some(1024 * 1024));
    assert_eq!(parse_size_string("1G"), Some(1024 * 1024 * 1024));
    assert_eq!(parse_size_string("1T"), Some(1024 * 1024 * 1024 * 1024));
}

#[test]
fn test_parse_size_string_float() {
    use ut_core::utils::parse_size_string;
    assert_eq!(parse_size_string("1.5K"), Some(1536));
    assert_eq!(parse_size_string("2.5M"), Some(2621440));
}

#[test]
fn test_parse_size_string_edge_cases() {
    use ut_core::utils::parse_size_string;
    assert_eq!(parse_size_string(""), None);
    assert_eq!(parse_size_string("0"), Some(0));
    assert_eq!(parse_size_string("  512  "), Some(512));
}

#[test]
fn test_format_timestamp() {
    use ut_core::utils::format_timestamp;
    assert_eq!(format_timestamp(0), "1970-01-01 00:00:00");
}

// ========== HtmlExtractor 测试 ==========

#[test]
fn test_html_extractor_simple_links() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, HtmlExtractor};
    let html = r#"<html><body>
<a href="http://example.com/page1">Link1</a>
<img src="/images/logo.png">
<script src="app.js"></script>
</body></html>"#;
    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(html.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert!(results.len() >= 3);
    assert!(results.iter().any(|p| p.url == "http://example.com/page1"));
    assert!(results
        .iter()
        .any(|p| p.url == "/images/logo.png" && p.inline));
}

#[test]
fn test_html_extractor_skip_javascript_data() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, HtmlExtractor};
    let html = r#"<html><body>
<a href="javascript:void(0)">JS</a>
<a href="data:text/html,test">Data</a>
<a href="http://example.com/real">Real</a>
</body></html>"#;
    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(html.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].url, "http://example.com/real");
}

#[test]
fn test_html_extractor_meta_refresh() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, HtmlExtractor};
    let html = r#"<html><head>
<meta http-equiv="refresh" content="5;url=http://example.com/redirect">
</head></html>"#;
    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(html.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert!(results.iter().any(|p| matches!(
        p.link_type,
        ut_html::url_position::LinkType::RefreshRedirect
    )));
}

#[test]
fn test_html_extractor_ignore_tags() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, HtmlExtractor};
    let html = r#"<html><body>
<a href="http://example.com/a">Link</a>
<img src="http://example.com/img.png">
</body></html>"#;
    let opts = ExtractOptions {
        ignore_tags: vec!["a".to_string()],
        ..Default::default()
    };
    let extractor = HtmlExtractor;
    let mut cursor = Cursor::new(html.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert!(results
        .iter()
        .any(|p| p.attr_name.as_deref() == Some("src")));
    assert!(!results
        .iter()
        .any(|p| p.attr_name.as_deref() == Some("href")));
}

#[test]
fn test_html_extractor_content_kind() {
    use ut_html::{ContentExtractor, HtmlExtractor};
    let extractor = HtmlExtractor;
    assert!(matches!(
        extractor.content_kind(),
        ut_html::types::ContentKind::Html
    ));
}

// ========== CssExtractor 测试 ==========

#[test]
fn test_css_extractor_url_tokens() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, CssExtractor};
    let css = r#"
body { background: url(http://example.com/bg.png); }
.logo { content: url('/images/logo.svg'); }
"#;
    let extractor = CssExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(css.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert!(results.iter().any(|p| p.url == "http://example.com/bg.png"));
    assert!(results.iter().any(|p| p.url == "/images/logo.svg"));
}

#[test]
fn test_css_extractor_import() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, CssExtractor};
    let css = r#"
@import url("http://example.com/styles/reset.css");
body { background: url(/bg.png); }
"#;
    let extractor = CssExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(css.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    let imports: Vec<_> = results
        .iter()
        .filter(|p| matches!(p.link_type, ut_html::url_position::LinkType::CssImport))
        .collect();
    assert_eq!(imports.len(), 1);
}

#[test]
fn test_css_extractor_skip_data_urls() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, CssExtractor};
    let css = r#"
.icon { background: url(data:image/png;base64,ABC); }
.link { background: url(http://example.com/img.png); }
"#;
    let extractor = CssExtractor;
    let opts = ExtractOptions::default();
    let mut cursor = Cursor::new(css.as_bytes());
    let results = extractor
        .extract_urls(&mut cursor, "http://example.com/", &opts)
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].url, "http://example.com/img.png");
}

#[test]
fn test_css_extractor_content_kind() {
    use ut_html::{ContentExtractor, CssExtractor};
    let extractor = CssExtractor;
    assert!(matches!(
        extractor.content_kind(),
        ut_html::types::ContentKind::Css
    ));
}

// ========== ContentExtractor trait 接口一致性 ==========

#[test]
fn test_extractors_implement_content_extractor() {
    use ut_html::ExtractOptions;
    use ut_html::{ContentExtractor, CssExtractor, HtmlExtractor};
    let html = b"<html><body><a href='/'>home</a></body></html>";
    let opts = ExtractOptions::default();
    let mut html_cursor = Cursor::new(html.as_slice());
    let _ = HtmlExtractor
        .extract_urls(&mut html_cursor, "", &opts)
        .unwrap();
    let mut css_cursor = Cursor::new(b"body { background: url(/bg.png); }".as_slice());
    let _ = CssExtractor
        .extract_urls(&mut css_cursor, "", &opts)
        .unwrap();
}

// ========== HttpRequest 序列化测试 ==========

#[test]
fn test_http_request_serialize_get() {
    use ut_core::types::HttpMethod;
    use ut_http::HttpRequest;
    let mut req = HttpRequest::new(HttpMethod::Get, "/path".into());
    req.header("Host", "example.com");
    req.header("Accept", "*/*");
    let bytes = req.serialize().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("GET /path HTTP/1.1\r\n"));
    assert!(text.contains("Host: example.com\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn test_http_request_serialize_post_with_body() {
    use ut_core::types::HttpMethod;
    use ut_http::HttpRequest;
    let mut req = HttpRequest::new(HttpMethod::Post, "/api".into());
    req.header("Content-Type", "application/json");
    req.body = Some(b"{}".to_vec());
    req.header("Content-Length", "2");
    let bytes = req.serialize().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("POST /api HTTP/1.1\r\n"));
    assert!(text.ends_with("\r\n\r\n{}"));
}

#[test]
fn test_http_request_header_case_insensitive() {
    use ut_core::types::HttpMethod;
    use ut_http::HttpRequest;
    let mut req = HttpRequest::new(HttpMethod::Get, "/".into());
    req.header("X-Custom", "value");
    assert_eq!(req.get_header("x-custom"), Some("value"));
    req.remove_header("X-Custom");
    assert_eq!(req.get_header("x-custom"), None);
}

// ========== HttpResponse 解析测试 ==========

#[test]
fn test_http_response_parse_head() {
    use ut_http::response::parse_response_head;
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
    let resp = parse_response_head(raw).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.headers.get("Content-Type"), Some("text/html"));
    assert_eq!(resp.headers.content_length(), Some(5));
}

#[test]
fn test_http_response_classification() {
    use ut_http::HttpResponse;
    assert!(HttpResponse::new("HTTP/1.1".into(), 200, "OK".into()).is_success());
    assert!(HttpResponse::new("HTTP/1.1".into(), 301, "Moved".into()).is_redirect());
    assert!(HttpResponse::new("HTTP/1.1".into(), 404, "Not Found".into()).is_client_error());
    assert!(HttpResponse::new("HTTP/1.1".into(), 500, "Error".into()).is_server_error());
    assert!(HttpResponse::new("HTTP/1.1".into(), 304, "Not Modified".into()).not_modified());
}

// ========== HeaderMap 测试 ==========

#[test]
fn test_header_map_basic_operations() {
    use ut_http::HeaderMap;
    let mut hm = HeaderMap::new();
    hm.insert("Content-Type", "text/html");
    hm.insert("Content-Length", "42");
    assert_eq!(hm.get("content-type"), Some("text/html"));
    assert!(hm.contains("CONTENT-LENGTH"));
    assert_eq!(hm.content_length(), Some(42));
    hm.remove("Content-Length");
    assert_eq!(hm.content_length(), None);
}

#[test]
fn test_header_map_set_cookies_multiple() {
    use ut_http::HeaderMap;
    let mut hm = HeaderMap::new();
    hm.insert("Set-Cookie", "a=1");
    hm.insert("Set-Cookie", "b=2");
    let all = hm.set_cookies();
    assert_eq!(all.len(), 2);
}

#[test]
fn test_header_map_is_chunked() {
    use ut_http::HeaderMap;
    let mut hm = HeaderMap::new();
    hm.insert("Transfer-Encoding", "chunked");
    assert!(hm.is_chunked());
}

// ========== BasicAuthenticator 测试 ==========

#[test]
fn test_basic_auth_encode() {
    use ut_core::types::Credentials;
    use ut_http::auth::basic::BasicAuthenticator;
    use ut_http::auth::{AuthChallenge, AuthScheme, Authenticator};
    let mut auth = BasicAuthenticator;
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("alice", "secret");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    let header = result.unwrap();
    assert!(header.starts_with("Basic "));
}

#[test]
fn test_basic_auth_supports_preemptive() {
    use ut_http::auth::basic::BasicAuthenticator;
    use ut_http::auth::Authenticator;
    let auth = BasicAuthenticator;
    assert!(auth.supports_preemptive());
}

// ========== DigestAuthenticator 测试 ==========

#[test]
fn test_digest_auth_md5_known_vector() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::{AuthChallenge, AuthScheme, Authenticator};
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("testrealm@host.com".into()),
        nonce: Some("dcd98b7102dd2f0e8b11d0f600bfb0c093".into()),
        opaque: Some("5ccc069c403ebaf9f0171e9517a40e".into()),
        qop: Some("auth".into()),
        algorithm: Some("MD5".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("Mufasa", "Circle Of Life");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/dir/index.html", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    assert!(header.starts_with("Digest "));
    assert!(header.contains("username=\"Mufasa\""));
    assert!(header.contains("response=\""));
}

#[test]
fn test_digest_auth_sha256() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::{AuthChallenge, AuthScheme, Authenticator};
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("test".into()),
        nonce: Some("nonce123".into()),
        opaque: None,
        qop: Some("auth".into()),
        algorithm: Some("SHA-256".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("user", "pass");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
}

#[test]
fn test_digest_auth_missing_nonce_error() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::{AuthChallenge, AuthScheme, Authenticator};
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("u", "p");
    let result = auth.authenticate(&challenge, &creds, "GET", "/", None);
    assert!(result.is_err());
}

#[test]
fn test_digest_nonce_count_increments() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::{AuthChallenge, AuthScheme, Authenticator};
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("r".into()),
        nonce: Some("n".into()),
        opaque: None,
        qop: Some("auth".into()),
        algorithm: Some("MD5".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("u", "p");
    auth.authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    auth.authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
}

// ========== ChunkedReader 测试 ==========

#[test]
fn test_chunked_reader_single_chunk() {
    use std::io::Cursor;
    use ut_http::chunked::ChunkedReader;
    let data = b"5\r\nhello\r\n0\r\n\r\n";
    let mut cursor = Cursor::new(&data[..]);
    let mut reader = ChunkedReader::new(&mut cursor);
    let chunk = reader.read_next_chunk().unwrap();
    assert_eq!(chunk, Some(b"hello".to_vec()));
    assert_eq!(reader.read_next_chunk().unwrap(), None);
}

#[test]
fn test_chunked_reader_multiple_chunks() {
    use std::io::Cursor;
    use ut_http::chunked::ChunkedReader;
    let data = b"3\r\nhel\r\n4\r\nlo w\r\n5\r\norld!\r\n0\r\n\r\n";
    let mut cursor = Cursor::new(&data[..]);
    let mut reader = ChunkedReader::new(&mut cursor);
    let mut result = Vec::new();
    while let Some(chunk) = reader.read_next_chunk().unwrap() {
        result.extend_from_slice(&chunk);
    }
    assert_eq!(String::from_utf8(result).unwrap(), "hello world!");
}

#[test]
fn test_chunked_reader_empty_body() {
    use std::io::Cursor;
    use ut_http::chunked::ChunkedReader;
    let data = b"0\r\n\r\n";
    let mut cursor = Cursor::new(&data[..]);
    let mut reader = ChunkedReader::new(&mut cursor);
    assert_eq!(reader.read_next_chunk().unwrap(), None);
}

#[test]
fn test_chunked_reader_read_to_end() {
    use std::io::Cursor;
    use ut_http::chunked::ChunkedReader;
    let data = b"3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n";
    let mut cursor = Cursor::new(&data[..]);
    let mut reader = ChunkedReader::new(&mut cursor);
    let mut output = Vec::new();
    let total = reader.read_to_end(&mut output).unwrap();
    assert_eq!(total, 6);
    assert_eq!(output, b"foobar");
}

// ========== Decompressor (gzip) 测试 ==========

#[test]
fn test_decompressor_gzip_roundtrip() {
    use flate2::{read::GzDecoder, write::GzEncoder, Compression};
    use std::io::{Cursor, Read, Write};
    let original = b"hello world, this is a gzip compression test";
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(original).unwrap();
    let compressed = encoder.finish().unwrap();
    let cursor = Cursor::new(compressed);
    let mut decomp = GzDecoder::new(cursor);
    let mut output = Vec::new();
    decomp.read_to_end(&mut output).unwrap();
    assert_eq!(output, original);
}

#[test]
fn test_decompressor_identity() {
    use std::io::{Cursor, Read};
    let data = b"hello world";
    let mut cursor = Cursor::new(&data[..]);
    let mut output = Vec::new();
    cursor.read_to_end(&mut output).unwrap();
    assert_eq!(output, data);
}

// `test_decompressor_unsupported_encoding` 已随 content_encoding_value 一并
// 移除：该“取首个识别令牌”的辅助函数是死代码且语义危险
// （`gzip, gzip` 会单次解码导致文件损坏）。生产解码门控是
// retriever::utils::should_decompress_gzip——Content-Encoding 按整值精确
// 匹配 gzip/x-gzip，`gzip, gzip`、`gzip, br` 等多令牌值一律原样保存。

// ========== FtpResponse 解析测试 ==========

#[test]
fn test_ftp_listing_parse_unix() {
    use ut_ftp::listing::parse_unix_listing;
    let raw = r#"
drwxr-xr-x  2 owner group       4096 Jan 15 10:30 docs
-rw-r--r--  1 owner group     123456 Jan 15 10:31 file.txt
lrwxrwxrwx  1 owner group          0 Jan 15 10:32 link.html -> index.html
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].name, "docs");
    assert!(entries[0].is_dir);
    assert_eq!(entries[1].name, "file.txt");
    assert!(!entries[1].is_dir);
    assert_eq!(entries[1].size, Some(123456));
    assert_eq!(entries[2].name, "link.html");
    assert!(entries[2].is_symlink);
    assert_eq!(entries[2].linkto.as_deref(), Some("index.html"));
}

#[test]
fn test_ftp_listing_parse_windows() {
    use ut_ftp::listing::parse_windows_listing;
    let raw = r#"
01-15-2025  10:30AM       <DIR>          docs
01-15-2025  10:31AM           123456   file.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 2);
    let dir_entry = &entries[0];
    assert!(dir_entry.is_dir);
    let file_entry = &entries[1];
    assert!(!file_entry.is_dir);
}

#[test]
fn test_ftp_listing_auto_detect() {
    use ut_ftp::listing::parse_listing;
    let raw = "-rw-r--r--  1 owner group 100 Jan 01 00:00 test.txt\n";
    let entries = parse_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "test.txt");
}

#[test]
fn test_ftp_listing_empty() {
    use ut_ftp::listing::parse_listing;
    let entries = parse_listing("");
    assert!(entries.is_empty());
}

// ========== WarcWriterImpl 测试 ==========

#[test]
fn test_warc_writer_create_and_close() {
    use ut_warc::WarcWriterImpl;

    let dir = std::env::temp_dir().join("wget_test_warc");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join("test.warc");
    {
        let writer = WarcWriterImpl::new(path.clone(), false, false, None, false).unwrap();
        assert!(!writer.uuid().expect("uuid").is_empty());
        assert!(!writer.timestamp().is_empty());
    }
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("WARC/1.0"));
    assert!(content.contains("warcinfo"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_warc_writer_write_resource() {
    use ut_warc::WarcWriterImpl;

    let dir = std::env::temp_dir().join("wget_test_warc_res");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join("resource.warc");
    {
        let mut writer = WarcWriterImpl::new(path.clone(), false, false, None, false).unwrap();
        let now = chrono::Utc::now();
        writer
            .write_resource(
                "http://example.com/index.html",
                "text/html",
                b"<html></html>",
                now,
            )
            .unwrap();
    }
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("WARC-Target-URI: http://example.com/index.html"));
    assert!(content.contains("resource"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ========== SHA1 digest 测试 ==========

#[test]
fn test_warc_sha1_known_vector() {
    use ut_warc::digest::compute_sha1;
    let hash = compute_sha1(b"");
    assert_eq!(hash, "sha1:3i42h3s6nnfq2msvx7xzkyayscx5qbyj"); // base32(sha1("")) per GNU wget
}

#[test]
fn test_warc_sha1_nonempty() {
    use ut_warc::digest::compute_sha1;
    let hash = compute_sha1(b"abc");
    assert!(hash.starts_with("sha1:"));
    // base32 of a 20-byte SHA1 = 32 chars + "sha1:" prefix
    assert_eq!(hash.len(), 37);
}

// ========== WARC 格式序列化测试 ==========

#[test]
fn test_warc_header_serialize() {
    use ut_warc::format::{WarcHeader, WarcRecordType};
    let header = WarcHeader {
        ip_address: None,
        warcinfo_id: None,
        warc_filename: None,
        record_type: WarcRecordType::Response,
        record_id: "<urn:uuid:test-id>".into(),
        date: "2025-01-01T00:00:00Z".into(),
        content_length: 100,
        concurrent_to: Vec::new(),
        content_type: "application/http;msgtype=response".into(),
        target_uri: "http://example.com/".into(),
        gzip_compressed: false,
        truncated: None,
        refers_to: None,
        profile: None,
        wagon: None,
        payload_digest: None,
        block_digest: None,
    };
    let bytes = header.serialize();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("WARC/1.0\r\n"));
    assert!(text.contains("WARC-Type: response\r\n"));
    assert!(text.contains("WARC-Target-URI: http://example.com/\r\n"));
    assert!(text.contains("Content-Length: 100\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn test_warc_record_type_display() {
    use ut_warc::format::WarcRecordType;
    assert_eq!(format!("{}", WarcRecordType::Warcinfo), "warcinfo");
    assert_eq!(format!("{}", WarcRecordType::Response), "response");
    assert_eq!(format!("{}", WarcRecordType::Resource), "resource");
    assert_eq!(format!("{}", WarcRecordType::Request), "request");
    assert_eq!(format!("{}", WarcRecordType::Metadata), "metadata");
}

// ========== CDX 索引行格式测试 ==========

#[test]
fn test_warc_cdx_entries() {
    use ut_warc::WarcWriterImpl;

    let dir = std::env::temp_dir().join("wget_test_warc_cdx");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join("test_cdx.warc");
    {
        let mut writer = WarcWriterImpl::new(path.clone(), false, false, None, true).unwrap();
        let now = chrono::Utc::now();
        writer
            .write_response(
                "http://example.com/index.html",
                "HTTP/1.1",
                200,
                b"",
                b"<html></html>",
                "text/html",
                now,
                None,
            )
            .unwrap();
    }
    let cdx_path = dir.join("test_cdx.warc.cdx");
    assert!(cdx_path.exists());
    let cdx_content = std::fs::read_to_string(&cdx_path).unwrap();
    let lines: Vec<&str> = cdx_content.lines().collect();
    assert!(!lines.is_empty());
    // First line is the CDX header, second line is the response record entry
    assert_eq!(lines[0], " CDX a b a m s k r M V g u");
    let resource_line = lines
        .iter()
        .find(|l| l.starts_with("http://"))
        .expect("should have response entry");
    let fields: Vec<&str> = resource_line.split(' ').collect();
    assert_eq!(fields.len(), 11);
    assert_eq!(fields[0], "http://example.com/index.html");
    assert_eq!(fields[4], "200");
    let _ = std::fs::remove_dir_all(&dir);
}

// ========== MetalinkParser 测试 ==========

#[test]
fn test_metalink_parser_basic() {
    use ut_metalink::MetalinkParser;
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metalink version="3.0">
  <file name="package.zip">
    <size>1234567</size>
    <hash type="sha256">abc123</hash>
    <resources>
      <url type="http" preference="1">http://mirror1.example.com/package.zip</url>
      <url type="ftp">ftp://mirror2.example.com/package.zip</url>
    </resources>
  </file>
</metalink>"#;
    let mut cursor = std::io::Cursor::new(xml.as_bytes());
    let files = MetalinkParser::parse(&mut cursor).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "package.zip");
    assert_eq!(files[0].size, Some(1234567));
    assert_eq!(files[0].resources.len(), 2);
    assert_eq!(
        files[0].resources[0].url,
        "http://mirror1.example.com/package.zip"
    );
}

#[test]
fn test_metalink_parser_multiple_files() {
    use ut_metalink::MetalinkParser;
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0" xmlns="http://www.metalinker.org/">
  <file name="a.bin"><size>100</size><resources><url>http://host/a.bin</url></resources></file>
  <file name="b.bin"><size>200</size><resources><url>http://host/b.bin</url></resources></file>
</metalink>"#;
    let mut cursor = std::io::Cursor::new(xml.as_bytes());
    let files = MetalinkParser::parse(&mut cursor).unwrap();
    assert_eq!(files.len(), 2);
}

#[test]
fn test_metalink_parser_empty_error() {
    use ut_metalink::MetalinkParser;
    let xml = r#"<?xml version="1.0"?><metalink></metalink>"#;
    let mut cursor = std::io::Cursor::new(xml.as_bytes());
    let result = MetalinkParser::parse(&mut cursor);
    assert!(result.is_err());
}

// ========== retrieve 辅助函数测试 ==========

#[test]
fn test_parse_http_date_various_formats() {
    use ut_retriever::types::parse_http_date;
    assert!(parse_http_date("Tue, 15 Nov 1994 08:12:31 GMT").is_some());
    assert!(parse_http_date("2025-01-01T00:00:00Z").is_some());
    assert!(parse_http_date("2025-01-01 00:00:00").is_some());
    assert!(parse_http_date("invalid").is_none());
}

#[test]
fn test_parse_content_disposition_filename() {
    use ut_retriever::utils::parse_content_disposition;
    assert_eq!(
        parse_content_disposition("attachment; filename=\"report.pdf\""),
        Some("report.pdf".to_string())
    );
    assert_eq!(
        parse_content_disposition("attachment; filename=file.txt"),
        Some("file.txt".to_string())
    );
}

#[test]
fn test_parse_content_disposition_preserves_case() {
    use ut_retriever::utils::parse_content_disposition;
    // The parameter name is matched case-insensitively, but the value must be
    // returned verbatim (previously the whole header was lowercased).
    assert_eq!(
        parse_content_disposition("attachment; filename=\"Report-Q3.PDF\""),
        Some("Report-Q3.PDF".to_string())
    );
    assert_eq!(
        parse_content_disposition("ATTACHMENT; FILENAME=\"MixedCase.TXT\""),
        Some("MixedCase.TXT".to_string())
    );
    assert_eq!(
        parse_content_disposition("attachment; filename*=UTF-8''Camel%20Case.txt"),
        Some("Camel Case.txt".to_string())
    );
}

#[test]
fn test_content_type_checks() {
    use ut_retriever::types::{content_type_is_css, content_type_is_html, content_type_is_xml};
    assert!(content_type_is_html(Some("text/html")));
    assert!(content_type_is_html(Some("text/html; charset=utf-8")));
    assert!(!content_type_is_html(Some("application/json")));
    assert!(content_type_is_css(Some("text/css")));
    assert!(content_type_is_xml(Some("application/xhtml+xml")));
    assert!(content_type_is_xml(Some("application/xml")));
}

#[test]
fn test_determine_document_flags() {
    use ut_retriever::types::{determine_document_flags, DocumentFlags};
    let flags = determine_document_flags(Some("text/html"), 200);
    assert!(flags.contains(DocumentFlags::TEXT_HTML));
    assert!(flags.contains(DocumentFlags::RETRIEVAL_OK));
    let flags = determine_document_flags(Some("text/css"), 200);
    assert!(flags.contains(DocumentFlags::TEXT_CSS));
    let flags = determine_document_flags(Some("text/html"), 404);
    assert!(!flags.contains(DocumentFlags::RETRIEVAL_OK));
}

// ========== AuthChallenge 解析测试 ==========

#[test]
fn test_parse_www_authenticate_basic() {
    use ut_http::auth::{AuthChallenge, AuthScheme};
    let challenges = AuthChallenge::from_www_authenticate(r#"Basic realm="WallyWorld""#);
    assert_eq!(challenges.len(), 1);
    assert!(matches!(challenges[0].scheme, AuthScheme::Basic));
    assert_eq!(challenges[0].realm.as_deref(), Some("WallyWorld"));
}

#[test]
fn test_parse_www_authenticate_digest() {
    use ut_http::auth::{AuthChallenge, AuthScheme};
    let header = r#"Digest realm="testrealm@host.com", nonce="abc123", qop="auth", algorithm=MD5"#;
    let challenges = AuthChallenge::from_www_authenticate(header);
    assert_eq!(challenges.len(), 1);
    assert!(matches!(challenges[0].scheme, AuthScheme::Digest));
}

#[test]
fn test_parse_www_authenticate_multiple() {
    use ut_http::auth::AuthChallenge;
    let challenges =
        AuthChallenge::from_www_authenticate(r#"Basic realm="foo", Digest realm="bar", nonce="x""#);
    assert_eq!(challenges.len(), 2);
}
