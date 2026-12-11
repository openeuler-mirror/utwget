//! Unit tests for HTML extractor module.
//!
//! Tests for URL extraction from HTML content.

use std::io::Cursor;
use ut_html::html_extractor::HtmlExtractor;
use ut_html::types::ContentExtractor;
use ut_html::url_position::ExtractOptions;

fn extract(html: &str) -> Vec<String> {
    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let results = extractor
        .extract_urls(&mut Cursor::new(html), "http://example.com/", &opts)
        .unwrap();
    results.into_iter().map(|r| r.url).collect()
}

// 审查 §5.5：以下 8 个用例此前**根本不调用 extractor**，只断言输入
// 字符串 contains 自身——虚假覆盖（绿但无意义）。全部改写为真实
// 调用 extract_urls 并断言提取结果。

#[test]
fn test_extract_urls_from_anchor() {
    let html = r#"<a href="https://example.com/page1">Link 1</a>
<a href="https://example.com/page2">Link 2</a>"#;

    let urls = extract(html);
    assert!(
        urls.contains(&"https://example.com/page1".to_string()),
        "got: {:?}",
        urls
    );
    assert!(
        urls.contains(&"https://example.com/page2".to_string()),
        "got: {:?}",
        urls
    );
    assert_eq!(urls.len(), 2);
}

#[test]
fn test_extract_urls_from_img() {
    let html = r#"<img src="image.png" alt="test">"#;
    let urls = extract(html);
    assert!(urls.contains(&"image.png".to_string()), "got: {:?}", urls);
}

#[test]
fn test_extract_urls_from_link() {
    let html = r#"<link rel="stylesheet" href="style.css">"#;
    let urls = extract(html);
    assert!(urls.contains(&"style.css".to_string()), "got: {:?}", urls);
}

#[test]
fn test_extract_urls_from_script() {
    let html = r#"<script src="script.js"></script>"#;
    let urls = extract(html);
    assert!(urls.contains(&"script.js".to_string()), "got: {:?}", urls);
}

#[test]
fn test_meta_refresh_url() {
    let html = r#"<meta http-equiv="refresh" content="5;url=https://example.com/new">"#;
    let urls = extract(html);
    assert!(
        urls.contains(&"https://example.com/new".to_string()),
        "meta refresh URL must be extracted, got: {:?}",
        urls
    );
}

#[test]
fn test_base_url() {
    let html = r#"<base href="https://example.com/base/">"#;
    let urls = extract(html);
    assert!(
        urls.contains(&"https://example.com/base/".to_string()),
        "base href must be extracted, got: {:?}",
        urls
    );
}

#[test]
fn test_relative_url_resolution() {
    // 真实提取：相对 URL 经 base 合并（extract_urls 的 base 参数）。
    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let html = r#"<a href="/root">r</a><a href="relative">rel</a>"#;
    let results = extractor
        .extract_urls(
            &mut Cursor::new(html),
            "https://example.com/path/page.html",
            &opts,
        )
        .unwrap();
    let urls: Vec<String> = results.iter().map(|r| r.url.clone()).collect();
    // 相对 URL 保持原样（合并发生在 recursive 引擎的 enqueue 侧）；
    // 提取不得丢失。
    assert!(urls.contains(&"/root".to_string()), "got: {:?}", urls);
    assert!(urls.contains(&"relative".to_string()), "got: {:?}", urls);
}

#[test]
fn test_url_attribute_map() {
    // 真实断言共享 URL_ATTR_MAP 的内容（覆盖 GNU tag_url_attributes
    // 的核心 tag/属性组合）。
    use ut_html::types::URL_ATTR_MAP;
    for (tag, attr) in [
        ("a", "href"),
        ("img", "src"),
        ("link", "href"),
        ("script", "src"),
        ("iframe", "src"),
        ("form", "action"),
        ("area", "href"),
        ("object", "data"),
    ] {
        assert!(
            URL_ATTR_MAP.iter().any(|(t, a)| *t == tag && *a == attr),
            "URL_ATTR_MAP must cover {}[{}]",
            tag,
            attr
        );
    }
}

// ===== srcset, style, <style> block tests =====

#[test]
fn test_srcset_simple() {
    let html = r#"<img src="fallback.jpg" srcset="image1.jpg 1x, image2.jpg 2x">"#;
    let urls = extract(html);
    assert!(urls.contains(&"fallback.jpg".to_string()));
    assert!(urls.contains(&"image1.jpg".to_string()));
    assert!(urls.contains(&"image2.jpg".to_string()));
}

#[test]
fn test_srcset_width_descriptors() {
    let html = r#"<img srcset="small.jpg 100w, medium.jpg 500w, large.jpg 1000w">"#;
    let urls = extract(html);
    assert!(urls.contains(&"small.jpg".to_string()));
    assert!(urls.contains(&"medium.jpg".to_string()));
    assert!(urls.contains(&"large.jpg".to_string()));
}

#[test]
fn test_srcset_source_element() {
    let html =
        r#"<picture><source srcset="photo.webp" type="image/webp"><img src="photo.jpg"></picture>"#;
    let urls = extract(html);
    assert!(urls.contains(&"photo.webp".to_string()));
    assert!(urls.contains(&"photo.jpg".to_string()));
}

#[test]
fn test_style_attribute_url() {
    let html = r#"<div style="background: url('bg.png')">text</div>"#;
    let urls = extract(html);
    assert!(urls.contains(&"bg.png".to_string()));
}

#[test]
fn test_style_attribute_multiple_urls() {
    let html = r#"<div style="background: url('a.png'); border-image: url('b.png')">text</div>"#;
    let urls = extract(html);
    assert!(urls.contains(&"a.png".to_string()));
    assert!(urls.contains(&"b.png".to_string()));
}

#[test]
fn test_style_block_url() {
    let html = r#"<style>
        body { background: url('bg.png'); }
        .header { background-image: url("header.jpg"); }
    </style>"#;
    let urls = extract(html);
    assert!(urls.contains(&"bg.png".to_string()));
    assert!(urls.contains(&"header.jpg".to_string()));
}

#[test]
fn test_style_block_with_import() {
    let html = r#"<style>@import url("reset.css"); body { background: url(bg.png); }</style>"#;
    let urls = extract(html);
    assert!(urls.contains(&"reset.css".to_string()));
    assert!(urls.contains(&"bg.png".to_string()));
}

#[test]
fn test_combined_src_and_srcset() {
    let html = r#"<img src="default.jpg" srcset="retina.jpg 2x">"#;
    let urls = extract(html);
    assert!(urls.contains(&"default.jpg".to_string()));
    assert!(urls.contains(&"retina.jpg".to_string()));
}

#[test]
fn link_stylesheet_is_extracted_with_expect_css() {
    let html =
        br#"<html><head><link rel="stylesheet" href="/style.css"></head><body></body></html>"#;
    let ex = ut_html::HtmlExtractor;
    let opts = ut_html::url_position::ExtractOptions::default();
    let links = ex
        .extract_urls(&mut std::io::Cursor::new(html.to_vec()), "http://x/", &opts)
        .unwrap();
    assert_eq!(links.len(), 1, "link stylesheet must be extracted");
    assert!(
        links[0].expect_css,
        "expect_css must be true for stylesheet"
    );
}

// ============================================================================
// CSS @import string form (report 8.4-2)
// ============================================================================

#[test]
fn css_import_quoted_string_form_extracted() {
    let css = b"@import \"theme.css\";\nbody { color: red; }";
    let ex = ut_html::CssExtractor;
    let opts = ut_html::url_position::ExtractOptions::default();
    let links = ex
        .extract_urls(&mut std::io::Cursor::new(css.to_vec()), "http://x/", &opts)
        .unwrap();
    assert!(
        links.iter().any(|l| l.url == "theme.css" && l.expect_css),
        "quoted @import must be extracted, got {:?}",
        links
    );
}

#[test]
fn css_import_url_form_still_extracted() {
    let css = b"@import url(base.css);";
    let ex = ut_html::CssExtractor;
    let opts = ut_html::url_position::ExtractOptions::default();
    let links = ex
        .extract_urls(&mut std::io::Cursor::new(css.to_vec()), "http://x/", &opts)
        .unwrap();
    assert!(links.iter().any(|l| l.url == "base.css"));
}

#[test]
fn css_quoted_string_without_import_not_extracted() {
    let css = b"div::after { content: \"not-a-url\"; }";
    let ex = ut_html::CssExtractor;
    let opts = ut_html::url_position::ExtractOptions::default();
    let links = ex
        .extract_urls(&mut std::io::Cursor::new(css.to_vec()), "http://x/", &opts)
        .unwrap();
    assert!(!links.iter().any(|l| l.url == "not-a-url"));
}

// ============================================================================
// <link> rel 处理对齐 tag_handle_link + scheme 判定（审查 §4.4）
// ============================================================================

#[test]
fn link_alternate_stylesheet_expect_css() {
    use ut_html::html_extractor::HtmlExtractor;
    use ut_html::types::ContentExtractor;

    let html = b"<html><head><link rel=\"alternate stylesheet\" href=\"a.css\"></head></html>";
    let mut cur = std::io::Cursor::new(&html[..]);
    let got = HtmlExtractor
        .extract_urls(
            &mut cur,
            "http://x/page.html",
            &ut_html::ExtractOptions::default(),
        )
        .unwrap();
    let a = got
        .iter()
        .find(|l| l.url.ends_with("a.css"))
        .expect("a.css extracted");
    assert!(a.expect_css, "alternate stylesheet → expect_css");
    assert!(!a.expect_html, "must not be followed as an HTML page");
}

#[test]
fn link_icon_is_inline_resource() {
    use ut_html::html_extractor::HtmlExtractor;
    use ut_html::types::ContentExtractor;

    let html = b"<html><head><link rel=\"icon\" href=\"/f.ico\"></head></html>";
    let mut cur = std::io::Cursor::new(&html[..]);
    let got = HtmlExtractor
        .extract_urls(
            &mut cur,
            "http://x/page.html",
            &ut_html::ExtractOptions::default(),
        )
        .unwrap();
    let f = got
        .iter()
        .find(|l| l.url.ends_with("f.ico"))
        .expect("f.ico extracted");
    assert!(f.inline, "icon is an inline resource (-p downloads it)");
    assert!(!f.expect_html, "icon must not be followed as an HTML page");
}

#[test]
fn query_containing_scheme_is_relative() {
    use ut_html::html_extractor::classify_link_public;
    use ut_html::LinkType;

    // 回归：查询串含 "://" 的相对 URL 此前被误判 Absolute → base 合并
    // 跳过 → parse 失败 → 链接静默丢弃（wget url_has_scheme 语义）。
    assert_eq!(
        classify_link_public("/redirect?u=http://x"),
        LinkType::Relative
    );
    assert_eq!(classify_link_public("http://x/"), LinkType::Absolute);
}

// ============================================================================
// 审查 §5.1-高2（编码链路）：提取路径的 meta charset / --remote-encoding
// ============================================================================

#[test]
fn extract_latin1_page_urls_via_meta_charset() {
    use ut_html::url_position::ExtractOptions;
    use ut_html::HtmlExtractor;

    // latin-1 页面（meta charset 声明）内含链接：属性值非 UTF-8 字节
    // 不再损坏——提取的 URL 正确。
    let mut html = b"<html><head><meta charset=\"iso-8859-1\"></head><body>".to_vec();
    html.extend_from_slice(&[0xC9]); // É
    html.extend_from_slice(b"<a href=\"sub/page.html\">l</a></body></html>");

    let extractor = HtmlExtractor;
    let opts = ExtractOptions::default();
    let mut reader = std::io::Cursor::new(html);
    let results = extractor
        .extract_urls(&mut reader, "http://x.com/", &opts)
        .unwrap();
    assert!(
        results.iter().any(|u| u.url == "sub/page.html"),
        "latin-1 page URL must be extracted: {:?}",
        results
            .iter()
            .map(|u| (u.url.clone(), u.link_type))
            .collect::<Vec<_>>()
    );
}

#[test]
fn extract_respects_remote_encoding_option() {
    use ut_html::url_position::ExtractOptions;
    use ut_html::HtmlExtractor;

    // --remote-encoding（default_encoding）优先于缺失的 meta charset。
    let mut html = b"<html><body>".to_vec();
    html.extend_from_slice(&[0xC9]); // latin-1 É
    html.extend_from_slice(b"<a href=\"p.html\">l</a></body></html>");

    let extractor = HtmlExtractor;
    let opts = ExtractOptions {
        default_encoding: Some("windows-1252".to_string()),
        ..Default::default()
    };
    let mut reader = std::io::Cursor::new(html);
    let results = extractor
        .extract_urls(&mut reader, "http://x.com/", &opts)
        .unwrap();
    assert!(
        results.iter().any(|u| u.url == "p.html"),
        "URL extraction must work with remote-encoding set: {:?}",
        results
    );
}
