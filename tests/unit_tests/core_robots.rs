//! Unit tests for robots.txt parsing.

use ut_core::robots::RobotParser;

// ============================================================================
// Basic Parsing Tests
// ============================================================================

#[test]
fn test_robots_new() {
    let parser = RobotParser::new("wget");
    // Parser should be created without error
    let _ = parser;
}

#[test]
fn test_parse_empty() {
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", "");

    // Empty robots.txt should allow everything
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/any/path"),
        Some(true)
    );
}

#[test]
fn test_parse_allow_all() {
    let content = "User-agent: *\nDisallow:";
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/path"),
        Some(true)
    );
}

#[test]
fn test_parse_disallow_all() {
    let content = "User-agent: *\nDisallow: /";
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/path"),
        Some(false)
    );
}

#[test]
fn test_parse_disallow_specific_path() {
    let content = r#"
User-agent: *
Disallow: /admin/
Disallow: /private/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Public paths should be allowed
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/public/file"),
        Some(true)
    );

    // Disallowed paths should be blocked
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/secret"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/private/data"),
        Some(false)
    );
}

// ============================================================================
// User-Agent Matching Tests
// ============================================================================

#[test]
fn test_user_agent_wildcard() {
    let content = r#"
User-agent: *
Disallow: /global/
"#;
    let mut parser = RobotParser::new("mybot");
    parser.load("example.com", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/global/file"),
        Some(false)
    );
}

#[test]
fn test_user_agent_specific() {
    let content = r#"
User-agent: googlebot
Disallow: /search/

User-agent: *
Disallow: /admin/
"#;
    let mut parser = RobotParser::new("googlebot");
    parser.load("example.com", content);

    // googlebot-specific rule should apply
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/search/"),
        Some(false)
    );
    // Admin is not in googlebot's rules, so allowed
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/"),
        Some(true)
    );
}

#[test]
fn test_user_agent_case_insensitive() {
    let content = r#"
User-agent: GoogleBot
Disallow: /search/
"#;
    let mut parser = RobotParser::new("googlebot");
    parser.load("example.com", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/search/"),
        Some(false)
    );
}

#[test]
fn test_user_agent_not_matching() {
    let content = r#"
User-agent: googlebot
Disallow: /
"#;
    let mut parser = RobotParser::new("mybot");
    parser.load("example.com", content);

    // Rules for googlebot should not apply to mybot
    // Since there's no matching user-agent, everything is allowed
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/path"),
        Some(true)
    );
}

// ============================================================================
// Allow Directive Tests
// ============================================================================

#[test]
fn test_allow_override_disallow() {
    let content = r#"
User-agent: *
Disallow: /tmp/
Allow: /tmp/public/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // 架构 B1：wget 首匹配语义（res.c:461-476）——文件顺序第一条
    // 匹配的规则生效。/tmp/secret 与 /tmp/public/file 的第一条匹配
    // 都是 Disallow: /tmp/ → 两者皆禁。
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/tmp/secret"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/tmp/public/file"),
        Some(false)
    );
}

#[test]
fn test_allow_specific() {
    let content = r#"
User-agent: *
Disallow: /
Allow: /public/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // 架构 B1：首匹配——Disallow: / 在 Allow: /public/ 之前，
    // /public/file 的第一条匹配是 Disallow: / → 禁。
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/private/file"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/public/file"),
        Some(false)
    );
}

// ============================================================================
// Path Matching Tests
// ============================================================================

#[test]
fn test_path_exact_match() {
    let content = r#"
User-agent: *
Disallow: /admin
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Exact match
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin"),
        Some(false)
    );
    // Prefix match (path starts with /admin)
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/page"),
        Some(false)
    );
}

#[test]
fn test_path_with_trailing_slash() {
    let content = r#"
User-agent: *
Disallow: /admin/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // /admin without trailing slash is allowed
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin"),
        Some(true)
    );
    // /admin/ and subpaths are disallowed
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/page"),
        Some(false)
    );
}

#[test]
fn test_path_with_query() {
    let content = r#"
User-agent: *
Disallow: /search
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Query string should not affect matching
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/search?q=test"),
        Some(false)
    );
}

#[test]
fn test_path_wildcard() {
    let content = r#"
User-agent: *
Disallow: *
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // 架构 B4：wget 不支持 '*' 通配符——"Disallow: *" 是字面量路径
    // "*"，对实际 URL 永不匹配（res.c）。此前按 Google 语义视为
    // 匹配一切，与 wget 相反。
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/any/path"),
        Some(true)
    );
}

// ============================================================================
// Crawl Delay Tests
// ============================================================================

#[test]
fn test_crawl_delay() {
    let content = r#"
User-agent: *
Crawl-delay: 5
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    assert_eq!(parser.crawl_delay("example.com"), Some(5.0));
}

#[test]
fn test_crawl_delay_specific_agent() {
    let content = r#"
User-agent: googlebot
Crawl-delay: 10

User-agent: *
Crawl-delay: 5
"#;
    let mut parser = RobotParser::new("googlebot");
    parser.load("example.com", content);

    assert_eq!(parser.crawl_delay("example.com"), Some(10.0));
}

#[test]
fn test_crawl_delay_not_set() {
    let content = "User-agent: *\nDisallow:";
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    assert_eq!(parser.crawl_delay("example.com"), None);
}

// ============================================================================
// Sitemap Tests
// ============================================================================

#[test]
fn test_sitemap() {
    let content = r#"
User-agent: *
Sitemap: https://example.com/sitemap.xml
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    let sitemaps = parser.sitemaps("example.com");
    assert_eq!(sitemaps.len(), 1);
    assert_eq!(sitemaps[0], "https://example.com/sitemap.xml");
}

#[test]
fn test_multiple_sitemaps() {
    let content = r#"
User-agent: *
Sitemap: https://example.com/sitemap1.xml
Sitemap: https://example.com/sitemap2.xml
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    let sitemaps = parser.sitemaps("example.com");
    assert_eq!(sitemaps.len(), 2);
}

#[test]
fn test_sitemap_no_duplicates() {
    let content = r#"
User-agent: *
Sitemap: https://example.com/sitemap.xml

User-agent: googlebot
Sitemap: https://example.com/sitemap.xml
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    let sitemaps = parser.sitemaps("example.com");
    assert_eq!(sitemaps.len(), 1);
}

// ============================================================================
// Multiple Hosts Tests
// ============================================================================

#[test]
fn test_multiple_hosts() {
    let content1 = "User-agent: *\nDisallow: /private/";
    let content2 = "User-agent: *\nDisallow: /secret/";

    let mut parser = RobotParser::new("wget");
    parser.load("host1.com", content1);
    parser.load("host2.com", content2);

    assert_eq!(
        parser.is_allowed("host1.com", "http://host1.com/private/file"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("host1.com", "http://host1.com/secret/file"),
        Some(true)
    );

    assert_eq!(
        parser.is_allowed("host2.com", "http://host2.com/secret/file"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("host2.com", "http://host2.com/private/file"),
        Some(true)
    );
}

#[test]
fn test_host_case_insensitive() {
    let content = "User-agent: *\nDisallow: /private/";
    let mut parser = RobotParser::new("wget");
    parser.load("Example.COM", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/private/file"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("EXAMPLE.COM", "http://example.com/private/file"),
        Some(false)
    );
}

// ============================================================================
// Comments Tests
// ============================================================================

#[test]
fn test_comments() {
    let content = r#"
# This is a comment
User-agent: *
# Another comment
Disallow: /admin/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/file"),
        Some(false)
    );
}

// ============================================================================
// Edge Cases
// ============================================================================

#[test]
fn test_unknown_host() {
    let parser = RobotParser::new("wget");
    // Unknown host should return None
    assert_eq!(
        parser.is_allowed("unknown.com", "http://unknown.com/path"),
        None
    );
}

#[test]
fn test_empty_disallow() {
    let content = r#"
User-agent: *
Disallow:
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Empty disallow means allow everything
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/any/path"),
        Some(true)
    );
}

#[test]
fn test_no_user_agent() {
    let content = "Disallow: /admin/";
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Without explicit User-agent, a default "*" group is created
    // The behavior depends on implementation
    let _ = parser.is_allowed("example.com", "http://example.com/admin/");
}

#[test]
fn test_set_user_agent() {
    let content = r#"
User-agent: googlebot
Disallow: /search/

User-agent: *
Disallow: /admin/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Initially using wget, should match wildcard
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/"),
        Some(false)
    );

    // Change user agent
    parser.set_user_agent("googlebot");
    // Now should match googlebot rules
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/"),
        Some(true)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/search/"),
        Some(false)
    );
}

#[test]
fn test_first_match_wins() {
    let content = r#"
User-agent: *
Disallow: /a/
Disallow: /a/b/
Allow: /a/b/c/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // 架构 B1：wget 首匹配（res.c:461-476），不是最长匹配——三条
    // 规则的第一条 Disallow: /a/ 对所有 /a/ 下路径都生效。
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/a/x"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/a/b/x"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/a/b/c/x"),
        Some(false)
    );
    // /a/ 之外不受影响
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/b/x"),
        Some(true)
    );
}

#[test]
fn test_url_with_fragment() {
    let content = r#"
User-agent: *
Disallow: /admin/
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);

    // Fragment should not affect path matching
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/admin/page#section"),
        Some(false)
    );
}

// B2：UA 组匹配对齐 res.c:109-124——"wget" 组恒生效（此前按完整 UA
// 等值比较而失效，导致按 wget 编写的 robots 被无视而过度抓取）
#[test]
fn test_wget_user_agent_group_is_honored() {
    let content = r#"
User-agent: *
Disallow: /all/

User-agent: wget
Disallow: /wget-only/
"#;
    // 完整 UA 字符串（含版本后缀）也应命中 "wget" 组
    let mut parser = RobotParser::new("Wget/1.21.4");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/wget-only/x"),
        Some(false),
        "User-agent: wget group must be honored for UA Wget/1.21.4"
    );
    // wget 组未提及的路径不受影响（"*" 组不生效——wget 语义：
    // 具名组命中后 "*" 组被忽略）
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/all/x"),
        Some(true)
    );
}

#[test]
fn test_token_match_for_named_robots() {
    let content = r#"
User-agent: *
Disallow: /all/

User-agent: Googlebot
Disallow: /google-only/
"#;
    let mut parser = RobotParser::new("Googlebot/2.1");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/google-only/x"),
        Some(false),
        "named group matches by UA token"
    );
}

// B3：纯字节前缀（res.c matches()）——Disallow: /docu 挡 /document
#[test]
fn test_prefix_is_pure_byte_prefix() {
    let content = r#"
User-agent: *
Disallow: /docu
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/document"),
        Some(false)
    );
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/docu?x=1"),
        Some(false)
    );
}

// B5：%2F 不解码（res.c DECODE_MAYBE）——Disallow: /a%2Fb 不作为
// 跨层前缀 /a/b 匹配
#[test]
fn test_percent2f_not_decoded() {
    let content = r#"
User-agent: *
Disallow: /a%2Fb
"#;
    let mut parser = RobotParser::new("wget");
    parser.load("example.com", content);
    // /a/b 与字面量 /a%2Fb 前缀不同 → 放行
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/a/b/c"),
        Some(true)
    );
    // 路径中字面出现 %2F 的 URL 匹配
    assert_eq!(
        parser.is_allowed("example.com", "http://example.com/a%2Fb/c"),
        Some(false)
    );
}
