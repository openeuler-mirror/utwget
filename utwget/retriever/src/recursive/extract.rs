//! 递归下载的链接提取（审查 4.2a 拆分）。
//!
//! 内容类型探测（spider 二段式判定）、文件版/内存版链接提取
//! （单一实现两入口）与 `<base href>` 生效判定。

use ut_core::url::ParsedUrl;
use ut_core::Config;
use ut_html::css_extractor::CssExtractor;
use ut_html::html_extractor::HtmlExtractor;
use ut_html::types::ContentExtractor;
use ut_html::url_position::{ExtractOptions, LinkType, UrlPosition};

use crate::types::{content_type_is_css, content_type_is_html};
use crate::url_queue::QueueEntry;

/// Detect content type from file extension.
///
/// Maps common file extensions to their MIME types. This is used when
/// the Content-Type header is not available (e.g., for local files
/// during recursive downloads).
///
/// # Arguments
///
/// * `path` - The file path to examine.
///
/// # Returns
///
/// A MIME type string based on the file extension, or
/// `application/octet-stream` for unknown extensions.
/// 按 URL 路径后缀判定 MIME（spider 内存体没有本地文件路径）。
pub(super) fn detect_content_type_from_name(url_path: &str) -> String {
    let name = url_path.split('?').next().unwrap_or(url_path);
    let ext = name.rsplit('.').next().map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html") | Some("htm") | Some("xhtml") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

pub(super) fn detect_content_type(path: &std::path::Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());

    match ext.as_deref() {
        Some("html") | Some("htm") | Some("xhtml") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        Some("js") | Some("mjs") => "application/javascript".to_string(),
        Some("json") => "application/json".to_string(),
        Some("xml") => "text/xml".to_string(),
        Some("txt") => "text/plain".to_string(),
        Some("pdf") => "application/pdf".to_string(),
        Some("png") => "image/png".to_string(),
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("svg") => "image/svg+xml".to_string(),
        Some("ico") => "image/x-icon".to_string(),
        Some("webp") => "image/webp".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

/// Append a rejected URL to `--reject-log` (parallel worker version of
/// `log_rejected_url`).

/// Extract links from a downloaded file — the SINGLE implementation used
/// by both the sequential and the parallel recursive paths (审查 §3.2:
/// the previous method/free-fn pair had drifted).
pub(super) fn extract_links_from_file(
    local_path: &std::path::Path,
    base_url: &str,
    entry: &QueueEntry,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    config: &Config,
) -> Option<Vec<UrlPosition>> {
    if !local_path.exists() {
        return None;
    }

    let mut file = std::fs::File::open(local_path).ok()?;
    let parsed_url = ParsedUrl::parse(base_url).ok()?;

    let base = parsed_url.display();
    let opts = ExtractOptions {
        // 审查 §5.1-高2：--remote-encoding 消费（此前死配置——全库
        // 无消费者；非 UTF-8 页面的 URL 提取损坏）。
        default_encoding: config.iri.remote_encoding.clone(),
        follow_tags: config.recursive.follow_tags.clone(),
        ignore_tags: config.recursive.ignore_tags.clone(),
        strict_comments: config.recursive.strict_comments,
        ..Default::default()
    };

    let content_type = detect_content_type(local_path);
    let results = if content_type_is_html(Some(&content_type)) || entry.expect_html {
        html_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else if content_type_is_css(Some(&content_type)) || entry.expect_css {
        css_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else {
        return None;
    };

    Some(results)
}

/// Extract links from an in-memory document（spider 模式：wget
/// --spider 取回文档到内存解析，不入盘）。与
/// [`extract_links_from_file`] 共享解析逻辑。
pub(super) fn extract_links_from_bytes(
    content: &[u8],
    base_url: &str,
    entry: &QueueEntry,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    config: &Config,
) -> Option<Vec<UrlPosition>> {
    let mut file = std::io::Cursor::new(content);
    let parsed_url = ParsedUrl::parse(base_url).ok()?;

    let base = parsed_url.display();
    let opts = ExtractOptions {
        // 审查 §5.1-高2：--remote-encoding 消费（此前死配置——全库
        // 无消费者；非 UTF-8 页面的 URL 提取损坏）。
        default_encoding: config.iri.remote_encoding.clone(),
        follow_tags: config.recursive.follow_tags.clone(),
        ignore_tags: config.recursive.ignore_tags.clone(),
        strict_comments: config.recursive.strict_comments,
        ..Default::default()
    };

    let content_type = detect_content_type_from_name(base_url);
    let results = if content_type_is_html(Some(&content_type)) || entry.expect_html {
        html_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else if content_type_is_css(Some(&content_type)) || entry.expect_css {
        css_extractor.extract_urls(&mut file, &base, &opts).ok()?
    } else {
        return None;
    };

    Some(results)
}

/// Compute the effective document base URL from extracted links.
///
/// When the page declares `<base href="...">`, relative links (including
/// relative meta-refresh targets) must resolve against it instead of the
/// document URL (GNU wget html-url.c `tag_handle_base`). The first `<base>`
/// wins, matching browser behavior. Returns `None` when the page has no
/// usable base or the base cannot be merged into an absolute URL.
pub(super) fn effective_base_url(links: &[UrlPosition], document_url: &str) -> Option<String> {
    let base_link = links.iter().find(|l| l.link_type == LinkType::BaseHref)?;
    let doc = ParsedUrl::parse(document_url).ok()?;
    doc.merge(&base_link.url).ok().map(|u| u.display())
}
