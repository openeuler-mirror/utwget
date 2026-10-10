//! HTML URL extractor for finding links and embedded resources.
//!
//! This module provides functionality to parse HTML documents and extract
//! URLs from various elements including links, images, scripts, and meta tags.

use std::io::{BufReader, Read};
use std::sync::{Arc, Mutex};

use lol_html::element;
use lol_html::text;
use lol_html::{HtmlRewriter, MemorySettings, Settings};

use crate::converter::ConvertError;
use crate::css_extractor::extract_css_urls_from_str;
use crate::types::{ContentExtractor, ContentKind};
use crate::url_position::{ExtractOptions, LinkType, UrlPosition};

/// HTML elements that represent inline resources.
///
/// These elements embed resources directly in the page rather than
/// linking to separate documents.
const INLINE_TAGS: &[&str] = &[
    "img", "script", "link", "embed", "object", "source", "video",
    // wget ATTR_INLINE tags (html-url.c:141-169): applet code, bgsound src,
    // body background, fig/layer/overlay src, input src, table/td/th
    // background, audio/video src+poster, frames.
    "applet", "bgsound", "body", "fig", "frame", "iframe", "input", "layer", "overlay", "table",
    "td", "th", "audio",
];

use crate::types::URL_ATTR_MAP;

/// CSS selector for all elements with URL attributes.
///
/// This selector matches all elements that have URL-containing attributes
/// and should be processed during URL extraction.
/// Also matches elements with `srcset` or `style` attributes, and
/// `<style>` blocks for CSS URL extraction.
const SELECTOR: &str = concat![
    "a[href], area[href], link[href], img[src], script[src], ",
    "iframe[src], frame[src], embed[src], embed[href], object[data], ",
    "source[src], track[src], video[src], video[poster], ",
    "audio[src], audio[poster], bgsound[src], fig[src], ",
    "form[action], input[src], layer[src], overlay[src], ",
    "table[background], td[background], th[background], ",
    "applet[code], applet[codebase], img[lowsrc], img[href], ",
    "body[background], meta[content], base[href], ",
    "img[srcset], source[srcset], [style]",
];

/// Parses a `srcset` attribute value and extracts individual URLs.
///
/// The srcset format is a comma-separated list of URL-descriptor pairs:
///   `srcset="url1 1x, url2 2x"` or `srcset="url1 100w, url2 200w"`
///
/// Each URL is separated from its descriptor by whitespace, and entries
/// are separated by commas. URLs themselves should not contain commas
/// (per the HTML spec).
///
/// # Arguments
///
/// * `srcset` - The srcset attribute value.
///
/// # Returns
///
/// A vector of extracted URL strings.
pub(crate) fn parse_srcset_urls(srcset: &str) -> Vec<String> {
    // 审查 §5.1-中2：GNU html-url.c:708-763 的 srcset 语义——URL token
    // 含逗号（`srcset="a,b.jpg 2x"` 是一个 URL），仅**尾随逗号**表示
    // 无描述符；描述符为逗号终止、括号转义一层。此前简单 split(',')
    // 把含逗号的 URL 错拆成两个。
    let mut urls = Vec::new();
    let bytes = srcset.as_bytes();
    let mut offset = 0usize;
    while offset < srcset.len() {
        // 跳过空白与逗号（GNU strspn " \f\n\r\t,"）。
        let url_start = offset
            + srcset[offset..]
                .find(|c: char| !matches!(c, ' ' | '\x0c' | '\n' | '\r' | '\t' | ','))
                .unwrap_or(srcset.len() - offset);
        if url_start >= srcset.len() {
            break;
        }
        // URL = 任意非空白字符（含逗号），尾随逗号移除。
        let raw_end = url_start
            + srcset[url_start..]
                .find([' ', '\x0c', '\n', '\r', '\t'])
                .unwrap_or(srcset.len() - url_start);
        let mut url_end = raw_end;
        let mut has_descriptor = true;
        while url_end > url_start && bytes[url_end - 1] == b',' {
            has_descriptor = false;
            url_end -= 1;
        }
        if url_end > url_start {
            let url = &srcset[url_start..url_end];
            if !url.is_empty() && !url.starts_with("data:") && !url.starts_with('#') {
                urls.push(url.to_string());
            }
        }
        // 描述符：逗号终止、括号转义一层（GNU 同法）。
        if has_descriptor {
            let mut in_paren = false;
            let mut i = raw_end;
            while i < srcset.len() {
                match bytes[i] {
                    b'(' => in_paren = true,
                    b')' if in_paren => in_paren = false,
                    b',' if !in_paren => break,
                    _ => {}
                }
                i += 1;
            }
            offset = i;
        } else {
            offset = url_end;
        }
    }
    urls
}

/// Checks if a tag represents an inline resource.
///
/// Inline resources are embedded directly in the page (images, scripts, etc.)
/// rather than linking to separate documents.
///
/// # Arguments
///
/// * `tag` - The HTML tag name (lowercase).
///
/// # Returns
///
/// `true` if the tag represents an inline resource, `false` otherwise.
fn is_inline_tag(tag: &str) -> bool {
    INLINE_TAGS.contains(&tag)
}

/// Returns every URL-containing attribute for the given tag.
///
/// wget's tag_url_attributes table (html-url.c:141-169) lists multiple
/// attributes per tag (img: src/lowsrc/href; video/audio: src/poster;
/// embed: href/src). All of them are harvested.
fn url_attrs_for_tag(tag: &str) -> Vec<&'static str> {
    URL_ATTR_MAP
        .iter()
        .filter(|(t, _)| *t == tag)
        .map(|(_, a)| *a)
        .collect()
}

/// Classifies a URL as absolute or relative.
///
/// # Arguments
///
/// * `url` - The URL to classify.
///
/// # Returns
///
/// - `LinkType::Absolute` if the URL contains a scheme or starts with `//`
///   (scheme-relative).
/// - `LinkType::Relative` otherwise — including path-absolute URLs starting
///   with `/` (e.g. `/style.css`). RFC 3986 §5: a path-absolute reference
///   has no scheme and must be resolved against the base URL. Classifying
///   it as Absolute made the recursive engine push `/style.css` straight
///   into `ParsedUrl::parse`, which fails without a scheme — silently
///   dropping every site-root-relative stylesheet/link (report 8.4-1's
///   root cause).
/// Test/public accessor for [`classify_link`]（§4.4 回归测试用）。
#[doc(hidden)]
pub fn classify_link_public(url: &str) -> LinkType {
    classify_link(url)
}

/// GNU html-url.c 的 MHT_TRIM_VALUES 等价（审查 §5.1-低）：URL 属性
/// 值首尾空白裁剪 + **内嵌换行压掉**（`<img src="foo.\nhtml">` 的
/// 生成器缺陷换行；IE/Mozilla 同样忽略）——此前只做首尾 trim，
/// 含内嵌换行的"URL"解析失败被静默丢弃。
pub(crate) fn trim_attr_value(v: &str) -> String {
    v.chars()
        .filter(|&c| c != '\n' && c != '\r')
        .collect::<String>()
        .trim()
        .to_string()
}

fn classify_link(url: &str) -> LinkType {
    // 审查 §4.4/§3.4-M11：scheme 判定不能用 contains("://")——相对 URL
    // 的查询串含 "://"（如 redirect?u=http://x）被误判为 Absolute，
    // base 合并被跳过后 ParsedUrl::parse 失败 → 链接被静默丢弃。
    // 对齐 wget html-url.c url_has_scheme：前缀匹配 RFC 3986 §3.1
    // scheme 语法。
    if url_has_scheme(url) || url.starts_with("//") {
        LinkType::Absolute
    } else {
        LinkType::Relative
    }
}

/// wget html-url.c url_has_scheme：URL 以 `scheme:` 开头即绝对
///（scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )）。
pub fn url_has_scheme(url: &str) -> bool {
    match url.split_once(':') {
        Some((scheme, _)) => {
            !scheme.is_empty()
                && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        None => false,
    }
}

/// Parses a URL from a meta refresh content attribute.
///
/// Extracts the URL from content like `"5;url=http://example.com/"`.
///
/// # Arguments
///
/// * `content` - The content attribute value from a meta refresh element.
///
/// # Returns
///
/// `Some(url)` if a valid URL was found, `None` otherwise.
fn parse_meta_refresh_url(content: &str) -> Option<String> {
    let content = content.trim();
    let lower = content.to_ascii_lowercase();

    let url_idx = lower.find("url=")?;

    let url = if url_idx + 4 < lower.len()
        && (lower.as_bytes()[url_idx + 4] == b'\'' || lower.as_bytes()[url_idx + 4] == b'"')
    {
        let quote = content.as_bytes()[url_idx + 4];
        let end = content[url_idx + 5..].find(quote as char);
        match end {
            Some(e) => &content[url_idx + 5..url_idx + 5 + e],
            None => &content[url_idx + 5..],
        }
    } else {
        let rest = &content[url_idx + 4..];
        let end = rest.find(|c: char| c == ';' || c.is_whitespace());
        match end {
            Some(e) => &rest[..e],
            None => rest,
        }
    };

    let url = url.trim();
    if url.is_empty() {
        None
    } else {
        Some(url.to_string())
    }
}

/// HTML content extractor for URL extraction.
///
/// Parses HTML documents and extracts URLs from:
/// - Anchor tags (`<a href="...">`)
/// - Image tags (`<img src="...">`)
/// - Script tags (`<script src="...">`)
/// - Link tags (`<link href="...">`)
/// - Iframe/frame tags
/// - Meta refresh redirects
/// - Base elements
///
/// # Example
///
/// ```ignore
/// use html::html_extractor::HtmlExtractor;
/// use html::types::ContentExtractor;
///
/// let extractor = HtmlExtractor;
/// let html = r#"<html><body><a href="page.html">Link</a></body></html>"#;
/// let urls = extractor.extract_urls(&mut html.as_bytes(), "http://example.com/", &ExtractOptions::default())?;
/// ```
pub struct HtmlExtractor;

impl ContentExtractor for HtmlExtractor {
    /// Extracts URLs from HTML content.
    ///
    /// Parses the HTML document and finds all URL-containing elements,
    /// returning information about each URL found.
    ///
    /// # Arguments
    ///
    /// * `reader` - A reader providing the HTML content.
    /// * `_base_url` - Base URL for resolving relative URLs (currently unused).
    /// * `opts` - Options controlling which tags to follow or ignore.
    ///
    /// # Returns
    ///
    /// A vector of `UrlPosition` objects for each URL found, or a
    /// `ConvertError` if parsing fails.
    ///
    /// # Processing Details
    ///
    /// - Skips `javascript:` and `data:` URLs
    /// - Handles meta robots `nofollow` directives
    /// - Extracts meta refresh redirect URLs
    /// - Identifies inline vs. navigational links
    /// - Detects CSS stylesheets from link tags
    fn extract_urls(
        &self,
        reader: &mut dyn Read,
        _base_url: &str,
        opts: &ExtractOptions,
    ) -> Result<Vec<UrlPosition>, ConvertError> {
        let results: Arc<Mutex<Vec<UrlPosition>>> = Arc::new(Mutex::new(Vec::new()));
        let nofollow_flag: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));

        let ignore_tags: Vec<String> = opts.ignore_tags.clone();
        let follow_tags: Vec<String> = opts.follow_tags.clone();

        let results_clone = results.clone();
        let results_clone2 = results.clone();
        let nofollow_clone = nofollow_flag.clone();
        let nofollow_clone2 = nofollow_flag.clone();

        // 审查 §5.1-高2（编码链路）：首块预扫描 meta charset（浏览器
        // first-1024-bytes 嗅探同法）——检测需先于 rewriter 构造
        // （Settings.encoding 固定于构造时，无 set_encoding API）；
        // ExtractOptions 的 default_encoding（--remote-encoding）作为
        // 默认，检测到的 meta charset 优先。此前原始字节以 utf-8 默认
        // 喂给 HtmlRewriter，非 UTF-8 页面（latin-1/GBK）的属性值解码
        // 损坏（URL 提取产出乱码）。
        let mut buf_reader = BufReader::new(reader);
        let mut first_chunk: Vec<u8> = Vec::new();
        {
            let mut tmp = [0u8; 8192];
            let n = buf_reader.read(&mut tmp).map_err(ConvertError::Io)?;
            first_chunk.extend_from_slice(&tmp[..n]);
        }
        let encoding_label = opts
            .default_encoding
            .clone()
            .or_else(|| crate::converter::detect_charset_from_meta(&first_chunk))
            .unwrap_or_else(|| "utf-8".to_string());
        let html_encoding = match encoding_rs::Encoding::for_label(encoding_label.as_bytes()) {
            Some(enc) => lol_html::AsciiCompatibleEncoding::new(enc)
                .unwrap_or_else(lol_html::AsciiCompatibleEncoding::utf_8),
            None => lol_html::AsciiCompatibleEncoding::utf_8(),
        };

        let mut rewriter = HtmlRewriter::new(
            Settings {
                encoding: html_encoding,
                element_content_handlers: vec![
                    element!(SELECTOR, move |el| {
                        let tag = el.tag_name().to_lowercase();
                        let tag_str = tag.as_str();

                        if ignore_tags.iter().any(|t| t.eq_ignore_ascii_case(tag_str)) {
                            return Ok(());
                        }

                        // Extract URLs from inline style attribute for ALL elements,
                        // regardless of follow_tags filter (matches GNU wget behavior
                        // where check_style_attr is called for every tag).
                        if let Some(style) = el.get_attribute("style") {
                            for url in extract_css_urls_from_str(&style) {
                                let link_type = classify_link(&url);
                                results_clone
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(UrlPosition {
                                        url,
                                        link_type,
                                        inline: true,
                                        attr_name: Some("style".to_string()),
                                        expect_html: false,
                                        expect_css: false,
                                        meta_disallow_follow: *nofollow_clone
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()),
                                        convert_only: false,
                                    });
                            }
                        }

                        if !follow_tags.iter().any(|t| t.eq_ignore_ascii_case(tag_str)) {
                            return Ok(());
                        }

                        if tag_str == "meta" {
                            if let Some(name) = el.get_attribute("name") {
                                if name.eq_ignore_ascii_case("robots") {
                                    if let Some(content) = el.get_attribute("content") {
                                        // 审查 §5.1-低：GNU html-url.c:648-660
                                        // 认 content="none" 且按逗号/空白
                                        // **分词**匹配 nofollow——此前
                                        // contains 误伤 "nofollowish" 类
                                        // 词且漏掉 "none"。
                                        let lc = content.to_ascii_lowercase();
                                        if lc.eq_ignore_ascii_case("none")
                                            || lc
                                                .split(|c: char| c == ',' || c.is_whitespace())
                                                .any(|tok| tok.eq_ignore_ascii_case("nofollow"))
                                        {
                                            *nofollow_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner()) = true;
                                        }
                                    }
                                }
                            }

                            if let Some(equiv) = el.get_attribute("http-equiv") {
                                if equiv.eq_ignore_ascii_case("refresh") {
                                    if let Some(content) = el.get_attribute("content") {
                                        if let Some(refresh_url) = parse_meta_refresh_url(&content)
                                        {
                                            results_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push(UrlPosition {
                                                    url: refresh_url,
                                                    link_type: LinkType::RefreshRedirect,
                                                    inline: false,
                                                    attr_name: Some("content".to_string()),
                                                    expect_html: true,
                                                    expect_css: false,
                                                    meta_disallow_follow: *nofollow_clone
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner()),
                                                    convert_only: false,
                                                });
                                        }
                                    }
                                }
                            }

                            return Ok(());
                        }

                        if tag_str == "base" {
                            if let Some(href) = el.get_attribute("href") {
                                if !href.trim().is_empty() {
                                    results_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(UrlPosition {
                                            url: href.trim().to_string(),
                                            link_type: LinkType::BaseHref,
                                            inline: false,
                                            attr_name: Some("href".to_string()),
                                            expect_html: false,
                                            expect_css: false,
                                            meta_disallow_follow: false,
                                            convert_only: false,
                                        });
                                }
                            }
                            return Ok(());
                        }

                        // Harvest EVERY URL attribute of the tag (wget
                        // tag_url_attributes, html-url.c:141-169): img has
                        // src/lowsrc/href, video/audio have src/poster,
                        // embed has href/src, form has action, table/td/th
                        // have background, etc. The previous single-attr map
                        // silently dropped the rest.
                        for attr_name in url_attrs_for_tag(tag_str) {
                            if let Some(url) = el.get_attribute(attr_name) {
                                // MHT_TRIM_VALUES（审查 §5.1-低）：裁剪 +
                                // 压掉内嵌换行。
                                let url = trim_attr_value(&url);
                                if url.is_empty()
                                    || url.starts_with('#')
                                    || url.starts_with("javascript:")
                                    || url.starts_with("data:")
                                {
                                    // Continue to check srcset/style below
                                } else {
                                    let link_type = classify_link(&url);
                                    // 架构 H-tag3：wget html-url.c
                                    // tag_handle_link 对 <link>：stylesheet →
                                    // link_expect_css=1，否则 link_expect_html=1
                                    //（rel=next/RSS 等 <link> 指向的 HTML 页
                                    // 此前不再被递归跟随）。icon 等非样式
                                    // 表的 <link> 同样按可含 HTML 处理。
                                    // 审查 §4.4（对照 html-url.c
                                    // tag_handle_link，C 源 543-578）：
                                    // (a) rel="alternate stylesheet" 也是
                                    //     样式表（此前 eq 精确匹配漏掉）；
                                    // (b) rel=icon/shortcut icon/manifest
                                    //     是 inline 资源（-p 需下载），
                                    //     此前被标 expect_html 当页面跟随。
                                    let link_rel = if tag_str == "link" {
                                        el.get_attribute("rel").map(|r| r.to_ascii_lowercase())
                                    } else {
                                        None
                                    };
                                    let link_is_stylesheet = link_rel
                                        .as_deref()
                                        .map(|r| {
                                            r.split_whitespace().any(|tok| {
                                                tok == "stylesheet" || tok == "alternate"
                                            }) && r.contains("stylesheet")
                                        })
                                        .unwrap_or(false);
                                    let link_is_inline_resource = link_rel
                                        .as_deref()
                                        .map(|r| {
                                            r.split_whitespace()
                                                .any(|tok| tok == "icon" || tok == "manifest")
                                                || r.contains("shortcut icon")
                                        })
                                        .unwrap_or(false);
                                    // 审查 §5.1-低：rel="alternate" 的 feed
                                    // 类型（application/rss+xml 等）——GNU
                                    // tag_handle_link（html-url.c:564-566）
                                    // 不标 expect_html；此前一律
                                    // expect_html → RSS 链接被当 HTML 页面
                                    // 递归跟随（依赖 Content-Type 兜底）。
                                    let link_is_feed = tag_str == "link"
                                        && el
                                            .get_attribute("type")
                                            .map(|t| {
                                                let t = t.to_ascii_lowercase();
                                                t.contains("rss+xml")
                                                    || t.contains("atom+xml")
                                                    || t.contains("feed+json")
                                            })
                                            .unwrap_or(false);
                                    let expect_html = matches!(
                                        tag_str,
                                        "a" | "area"
                                            | "iframe"
                                            | "frame"
                                            | "embed"
                                            | "layer"
                                            | "overlay"
                                    ) || (tag_str == "link"
                                        && !link_is_stylesheet
                                        && !link_is_inline_resource
                                        && !link_is_feed);
                                    let inline = is_inline_tag(tag_str) || link_is_inline_resource;
                                    // 架构 H-tag2：wget html-url.c tag_handle_form 对
                                    // form[action] 置 ignore_when_downloading=1——
                                    // 只转换不下载。
                                    let convert_only = tag_str == "form" && attr_name == "action";
                                    let expect_css = link_is_stylesheet;

                                    results_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(UrlPosition {
                                            url,
                                            link_type,
                                            inline,
                                            attr_name: Some(attr_name.to_string()),
                                            expect_html,
                                            expect_css,
                                            meta_disallow_follow: *nofollow_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner()),
                                            convert_only,
                                        });
                                }
                            }
                        }

                        // Extract URLs from srcset attribute (img, source)
                        if matches!(tag_str, "img" | "source") {
                            if let Some(srcset) = el.get_attribute("srcset") {
                                for url in parse_srcset_urls(&srcset) {
                                    let link_type = classify_link(&url);
                                    results_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(UrlPosition {
                                            url,
                                            link_type,
                                            inline: true,
                                            attr_name: Some("srcset".to_string()),
                                            expect_html: false,
                                            expect_css: false,
                                            meta_disallow_follow: *nofollow_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner()),
                                            convert_only: false,
                                        });
                                }
                            }
                        }

                        Ok(())
                    }),
                    // Extract URLs from <style> block text content
                    text!("style", move |t| {
                        let css = t.as_str();
                        for url in extract_css_urls_from_str(css) {
                            let link_type = classify_link(&url);
                            results_clone2
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(UrlPosition {
                                    url,
                                    link_type,
                                    inline: true,
                                    attr_name: None,
                                    expect_html: false,
                                    expect_css: true,
                                    meta_disallow_follow: *nofollow_clone2
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner()),
                                    convert_only: false,
                                });
                        }
                        Ok(())
                    }),
                ],
                memory_settings: MemorySettings::default(),
                ..Default::default()
            },
            |_output: &[u8]| {},
        );

        rewriter
            .write(&first_chunk)
            .map_err(|e| ConvertError::Rewrite(e.to_string()))?;
        let mut chunk = [0u8; 8192];
        loop {
            let n = buf_reader.read(&mut chunk).map_err(ConvertError::Io)?;
            if n == 0 {
                break;
            }
            rewriter
                .write(&chunk[..n])
                .map_err(|e| ConvertError::Rewrite(e.to_string()))?;
        }
        rewriter
            .end()
            .map_err(|e| ConvertError::Rewrite(e.to_string()))?;

        let mut final_results = match Arc::try_unwrap(results) {
            Ok(mutex) => mutex.into_inner().unwrap_or_else(|e| e.into_inner()),
            Err(arc) => arc.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        };

        let nofollow = match Arc::try_unwrap(nofollow_flag) {
            Ok(mutex) => mutex.into_inner().unwrap_or(false),
            Err(arc) => *arc.lock().unwrap_or_else(|e| e.into_inner()),
        };

        if nofollow {
            for pos in &mut final_results {
                pos.meta_disallow_follow = true;
            }
        }

        Ok(final_results)
    }

    /// Returns the content kind handled by this extractor.
    ///
    /// # Returns
    ///
    /// Always returns `ContentKind::Html`.
    fn content_kind(&self) -> ContentKind {
        ContentKind::Html
    }

    /// Indicates whether the full content must be loaded.
    ///
    /// HTML extraction can process content incrementally using a streaming parser.
    ///
    /// # Returns
    ///
    /// Always returns `false`.
    fn requires_full_load(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod extractor_tests {
    // Inline coverage for the recursive-download driver (arch 4.4: the
    // html crate previously had zero inline tests) and for the multi-
    // attribute harvest added with the wget tag_url_attributes alignment.
    use super::HtmlExtractor;
    use crate::types::ContentExtractor;
    use crate::url_position::{ExtractOptions, LinkType};
    use std::io::Cursor;

    fn extract(html: &str) -> Vec<crate::url_position::UrlPosition> {
        let opts = ExtractOptions::default();
        let base = "http://example.com/dir/page.html";
        HtmlExtractor
            .extract_urls(&mut Cursor::new(html.as_bytes()), base, &opts)
            .expect("extraction failed")
    }

    #[test]
    fn harvests_every_url_attribute_of_a_tag() {
        // img has src/lowsrc/href in wget's tag_url_attributes — all three
        // must be collected (previously only src).
        let links = extract(r#"<img src="a.png" lowsrc="b.png" href="c.png">"#);
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        assert!(urls.contains(&"a.png"), "missing src: {:?}", urls);
        assert!(urls.contains(&"b.png"), "missing lowsrc: {:?}", urls);
        assert!(urls.contains(&"c.png"), "missing href: {:?}", urls);
    }

    #[test]
    fn form_action_and_input_src_are_harvested() {
        let links = extract(r#"<form action="/submit"><input type="image" src="btn.png"></form>"#);
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        assert!(urls.contains(&"/submit"), "missing form action: {:?}", urls);
        assert!(urls.contains(&"btn.png"), "missing input src: {:?}", urls);
    }

    #[test]
    fn table_background_and_video_poster_and_src() {
        let links = extract(
            r#"<table background="tbl.png"><td background="td.png"></td><video src="v.mp4" poster="p.jpg"></video><audio src="a.mp3"></audio></table>"#,
        );
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        for expect in ["tbl.png", "td.png", "v.mp4", "p.jpg", "a.mp3"] {
            assert!(urls.contains(&expect), "missing {}: {:?}", expect, urls);
        }
    }

    #[test]
    fn javascript_data_and_fragment_are_skipped() {
        let links = extract(
            r##"<a href="javascript:void(0)">j</a><img src="data:image/png;base64,AAA"><a href="#top">f</a>"##,
        );
        assert!(links.is_empty(), "unexpected links: {:?}", links);
    }

    #[test]
    fn relative_links_are_classified_relative() {
        let links = extract(r#"<a href="next.html">n</a>"#);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].link_type, LinkType::Relative);
    }

    #[test]
    fn meta_robots_nofollow_flags_descendants() {
        let links = extract(r#"<meta name="robots" content="nofollow"><a href="x.html">x</a>"#);
        assert_eq!(links.len(), 1);
        assert!(links[0].meta_disallow_follow);
    }

    #[test]
    fn base_is_emitted_as_basehref() {
        let links = extract(r#"<base href="http://cdn.example.com/"><a href="x.png">x</a>"#);
        let base = links.iter().find(|l| l.link_type == LinkType::BaseHref);
        assert!(base.is_some(), "base href not emitted: {:?}", links);
    }
}
