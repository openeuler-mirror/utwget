//! URL position tracking for link extraction.
//!
//! This module defines types for tracking URLs found in content and their
//! characteristics, such as link type and whether they are inline resources.

/// Represents the type of link found in content.
///
/// Different link types require different handling during recursive downloading
/// and link conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Relative URL that needs to be resolved against a base URL.
    Relative,
    /// Absolute URL with a complete scheme and host.
    Absolute,
    /// CSS @import directive URL.
    CssImport,
    /// Meta refresh redirect URL.
    RefreshRedirect,
    /// Base element href attribute value.
    BaseHref,
}

/// Represents a URL found in content with its associated metadata.
///
/// This structure captures all relevant information about a URL discovered
/// during content parsing, including its type, location, and expected content.
#[derive(Debug, Clone)]
pub struct UrlPosition {
    /// The URL string as found in the content.
    pub url: String,
    /// The type of link (relative, absolute, CSS import, etc.).
    pub link_type: LinkType,
    /// Whether this is an inline resource (images, scripts, stylesheets).
    pub inline: bool,
    /// The HTML attribute name containing the URL, if applicable.
    pub attr_name: Option<String>,
    /// Whether the linked content is expected to be HTML.
    pub expect_html: bool,
    /// Whether the linked content is expected to be CSS.
    pub expect_css: bool,
    /// Whether a meta robots nofollow directive disallows following this link.
    pub meta_disallow_follow: bool,
    /// 架构 H-tag2：wget html-url.c tag_handle_form 对 form[action] 置
    /// ignore_when_downloading=1——只参与链接转换，不作为下载目标。
    pub convert_only: bool,
}

/// Returns the default list of tags to follow for URL extraction.
///
/// Includes all standard HTML elements that can contain URLs.
fn default_follow_tags() -> Vec<String> {
    // Mirrors wget's known_tags table (html-url.c:96-124) — every tag with
    // a URL attribute in URL_ATTR_MAP must appear here or it is filtered
    // out before harvesting.
    vec![
        "a".into(),
        "applet".into(),
        "area".into(),
        "audio".into(),
        "base".into(),
        "bgsound".into(),
        "body".into(),
        "embed".into(),
        "fig".into(),
        "form".into(),
        "frame".into(),
        "iframe".into(),
        "img".into(),
        "input".into(),
        "layer".into(),
        "link".into(),
        "meta".into(),
        "object".into(),
        "overlay".into(),
        "script".into(),
        "source".into(),
        "table".into(),
        "td".into(),
        "th".into(),
        "track".into(),
        "video".into(),
    ]
}

/// Options controlling URL extraction behavior.
///
/// These options determine which elements are processed during URL extraction
/// from HTML documents.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// 页面默认编码标签（审查 §5.1-高2：--remote-encoding 消费）。
    /// meta charset 检测优先于该默认；都未设置时 utf-8。
    pub default_encoding: Option<String>,
    /// Whether to follow URLs in `<base>` elements.
    pub follow_base: bool,
    /// Tags to ignore during extraction.
    ///
    /// URLs in these elements will not be extracted.
    pub ignore_tags: Vec<String>,
    /// Tags to follow during extraction.
    ///
    /// Only URLs in these elements will be extracted.
    /// If empty, all tags with URL attributes are processed.
    pub follow_tags: Vec<String>,
    /// Strict HTML comment parsing (`--strict-comments`, GNU wget
    /// MHT_STRICT_COMMENTS / html-parse.c:885-905). When false (wget's
    /// default), a `<!--` comment is terminated at the first `-->`.
    /// When true, SGML comment rules apply: a comment may embed
    /// `-- pair` delimiters and only `--!>` closes it. lol_html always
    /// uses the browser-lenient rules, so the strict mode is a documented
    /// divergence rather than implementable via this parser.
    pub strict_comments: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            default_encoding: None,
            follow_base: true,
            ignore_tags: Vec::new(),
            follow_tags: default_follow_tags(),
            strict_comments: false,
        }
    }
}
