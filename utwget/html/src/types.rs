//! Content extractor types and traits for URL extraction.
//!
//! This module defines the common interface for content extractors that can
//! parse different content types (HTML, CSS, etc.) and extract embedded URLs.

use std::io::Read;

use crate::converter::ConvertError;
use crate::url_position::{ExtractOptions, UrlPosition};

/// Represents the kind of content being processed.
///
/// Different content types require different parsing strategies for URL extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    /// HTML document content.
    Html,
    /// CSS stylesheet content.
    Css,
    /// XML document content.
    Xml,
    /// Plain text content.
    Plaintext,
}

/// Trait for extracting URLs from different content types.
///
/// Implementations of this trait parse specific content formats (HTML, CSS, etc.)
/// and extract embedded URLs for recursive downloading.
///
/// # Thread Safety
///
/// All implementations must be `Send` to support concurrent processing.
pub trait ContentExtractor: Send {
    /// Extracts URLs from the given content.
    ///
    /// # Arguments
    ///
    /// * `reader` - A reader providing the content to parse.
    /// * `base_url` - The base URL for resolving relative URLs.
    /// * `opts` - Options controlling which URLs to extract.
    ///
    /// # Returns
    ///
    /// A vector of `UrlPosition` objects representing the extracted URLs,
    /// or a `ConvertError` if parsing fails.
    fn extract_urls(
        &self,
        reader: &mut dyn Read,
        base_url: &str,
        opts: &ExtractOptions,
    ) -> Result<Vec<UrlPosition>, ConvertError>;

    /// Returns the kind of content this extractor handles.
    ///
    /// # Returns
    ///
    /// The `ContentKind` this extractor is designed to process.
    fn content_kind(&self) -> ContentKind;

    /// Indicates whether the extractor requires the full content to be loaded.
    ///
    /// Some extractors (like CSS) need the entire content in memory,
    /// while others (like HTML) can process content incrementally.
    ///
    /// # Returns
    ///
    /// `true` if the full content must be loaded before extraction,
    /// `false` if incremental processing is supported.
    fn requires_full_load(&self) -> bool;
}

/// Mapping of HTML element names to their URL-containing attributes —
/// the SINGLE source of truth shared by the link extractor (download
/// side) and the link converter (`-k`, rewrite side). Previously the
/// converter kept a private, shrunken copy that had already drifted:
/// `video[src]`, `audio[src/poster]`, `img[lowsrc/href]`,
/// `table/td/th[background]`, `applet[code]` 等被提取并下载却不被
/// 转换——-k 后这些资源仍指向远程 URL，离线浏览损坏。
///
/// 可对应多个属性。`meta[content]` 与 `base[href]` 在提取侧有专门
/// 的条件逻辑；转换侧对它们跳过改写（见 converter 的 handler）。
pub const URL_ATTR_MAP: &[(&str, &str)] = &[
    ("a", "href"),
    ("applet", "code"),
    ("applet", "codebase"),
    ("area", "href"),
    ("audio", "src"),
    ("audio", "poster"),
    ("bgsound", "src"),
    ("body", "background"),
    ("embed", "href"),
    ("embed", "src"),
    ("fig", "src"),
    ("form", "action"),
    ("frame", "src"),
    ("iframe", "src"),
    ("img", "src"),
    ("img", "href"),
    ("img", "lowsrc"),
    ("input", "src"),
    ("layer", "src"),
    ("link", "href"),
    ("object", "data"),
    ("overlay", "src"),
    ("script", "src"),
    ("source", "src"),
    ("table", "background"),
    ("td", "background"),
    ("th", "background"),
    ("track", "src"),
    ("video", "src"),
    ("video", "poster"),
    ("meta", "content"),
    ("base", "href"),
];

/// CSS selector matching every element the extractor and the `-k` converter
/// must visit: every (tag, attribute) pair in [`URL_ATTR_MAP`] plus the
/// attributes that carry URLs conditionally or in embedded CSS
/// (`srcset` on `img`/`source`, and any `style` attribute).
///
/// Both the download-side extractor and the rewrite-side converter use this
/// single selector so a resource that is downloaded is also converted.
pub fn url_attr_selector() -> String {
    let mut pairs: Vec<String> = Vec::new();
    for (tag, attr) in URL_ATTR_MAP {
        let pair = format!("{}[{}]", tag, attr);
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    for extra in ["img[srcset]", "source[srcset]", "[style]"] {
        let extra = extra.to_string();
        if !pairs.contains(&extra) {
            pairs.push(extra);
        }
    }
    pairs.join(", ")
}
