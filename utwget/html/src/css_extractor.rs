//! CSS URL extractor for finding embedded resources in stylesheets.
//!
//! This module provides functionality to parse CSS files and extract
//! URLs from `url()` functions and `@import` rules.

use std::io::Read;

use cssparser::{ParseError, Parser, ParserInput, Token};

use crate::converter::ConvertError;
use crate::types::{ContentExtractor, ContentKind};
use crate::url_position::{ExtractOptions, LinkType, UrlPosition};

/// CSS content extractor for URL extraction.
///
/// Parses CSS stylesheets and extracts URLs from:
/// - `url()` function values (background, content, etc.)
/// - `@import` rules
///
/// # Example
///
/// ```ignore
/// use html::css_extractor::CssExtractor;
/// use html::types::ContentExtractor;
///
/// let extractor = CssExtractor;
/// let css = r#"
///     body { background: url(bg.png); }
///     @import url("reset.css");
/// "#;
/// let urls = extractor.extract_urls(&mut css.as_bytes(), "http://example.com/", &ExtractOptions::default())?;
/// ```
pub struct CssExtractor;

/// Checks if a URL should be skipped during extraction.
///
/// Skips URLs that are:
/// - Empty strings
/// - Data URLs (`data:`)
/// - Fragment identifiers (`#`)
/// - Blob URLs (`blob:`)
///
/// # Arguments
///
/// * `url` - The URL to check.
///
/// # Returns
///
/// `true` if the URL should be skipped, `false` otherwise.
fn is_skippable_url(url: &str) -> bool {
    url.is_empty() || url.starts_with("data:") || url.starts_with('#') || url.starts_with("blob:")
}

/// Attempts to parse a URL from a CSS `url()` function.
///
/// Handles both quoted and unquoted URL tokens within the function.
///
/// # Arguments
///
/// * `parser` - The CSS parser positioned inside a `url()` function.
///
/// # Returns
///
/// `Some(url)` if a valid URL token was found, `None` otherwise.
fn try_parse_url_token(parser: &mut Parser) -> Option<String> {
    let result: Result<Option<String>, ParseError<()>> = parser.parse_nested_block(|inner| {
        let token = inner.next()?;
        match token {
            Token::QuotedString(s) => Ok(Some(s.to_string())),
            Token::UnquotedUrl(s) => Ok(Some(s.to_string())),
            Token::Ident(s) => Ok(Some(s.to_string())),
            _ => Ok(None),
        }
    });
    result.ok().flatten()
}

/// Recursively extracts URLs from CSS content.
///
/// Walks through CSS tokens and extracts URLs from:
/// - Unquoted URL tokens (`url(path)`)
/// - Quoted URL function values (`url("path")`)
/// - Handles `@import` rules specially to mark imported stylesheets
///
/// # Arguments
///
/// 审查 §5.1-高1：检测 CSS 的 `@charset "X";` 声明（前 256 字节）。
///
/// # Arguments
///
/// * `parser` - The CSS parser to read tokens from.
/// * `results` - Vector to append extracted URL positions to.
/// * `at_import_found` - Flag indicating if the previous token was `@import`.
// 审查 P2-3.10：pub——CLI 的 -k CSS 转换（link_convert）复用同一
// 检测（单一真相源），此前私有且 CLI 侧非 UTF-8 CSS 直接失败。
pub fn detect_css_charset(raw: &[u8]) -> Option<String> {
    let head = &raw[..raw.len().min(256)];
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    if let Some(rest) = text.strip_prefix("@charset") {
        let rest = rest.trim_start();
        if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
            let value: String = stripped
                .chars()
                .take_while(|&c| c != '"' && c != '\'')
                .collect();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn extract_urls_recursive(
    parser: &mut Parser,
    results: &mut Vec<UrlPosition>,
    at_import_found: &mut bool,
) {
    while let Ok(token) = parser.next_including_whitespace_and_comments() {
        match token {
            Token::UnquotedUrl(ref url) => {
                let url = url.to_string();
                if !is_skippable_url(&url) {
                    results.push(UrlPosition {
                        url,
                        link_type: if *at_import_found {
                            *at_import_found = false;
                            LinkType::CssImport
                        } else {
                            LinkType::Relative
                        },
                        inline: true,
                        attr_name: None,
                        expect_html: false,
                        expect_css: true,
                        meta_disallow_follow: false,
                        convert_only: false,
                    });
                }
                *at_import_found = false;
            }
            Token::Function(ref name) if name.eq_ignore_ascii_case("url") => {
                let url = try_parse_url_token(parser);
                if let Some(url) = url {
                    if !is_skippable_url(&url) {
                        results.push(UrlPosition {
                            url,
                            link_type: if *at_import_found {
                                *at_import_found = false;
                                LinkType::CssImport
                            } else {
                                LinkType::Relative
                            },
                            inline: true,
                            attr_name: None,
                            expect_html: false,
                            expect_css: true,
                            meta_disallow_follow: false,
                            convert_only: false,
                        });
                    }
                }
                *at_import_found = false;
            }
            Token::AtKeyword(ref keyword) if keyword.eq_ignore_ascii_case("import") => {
                *at_import_found = true;
            }
            // `@import "file.css"` — the string form (CSS Syntax Level 3
            // §8.1). The previous code fell into `_ => {}` and only
            // extracted `@import url(...)` (report 8.4-2). A QuotedString
            // right after @import is the imported stylesheet; elsewhere
            // quoted strings are content and skipped.
            Token::QuotedString(ref s) if *at_import_found => {
                let url = s.to_string();
                if !is_skippable_url(&url) {
                    results.push(UrlPosition {
                        url,
                        link_type: LinkType::CssImport,
                        inline: true,
                        attr_name: None,
                        expect_html: false,
                        expect_css: true,
                        meta_disallow_follow: false,
                        convert_only: false,
                    });
                }
                *at_import_found = false;
            }
            Token::CurlyBracketBlock | Token::ParenthesisBlock | Token::SquareBracketBlock => {
                let _: Result<(), ParseError<()>> = parser.parse_nested_block(|inner| {
                    extract_urls_recursive(inner, results, at_import_found);
                    Ok(())
                });
                *at_import_found = false;
            }
            Token::Function(_) => {
                let _: Result<(), ParseError<()>> = parser.parse_nested_block(|inner| {
                    extract_urls_recursive(inner, results, at_import_found);
                    Ok(())
                });
                *at_import_found = false;
            }
            _ => {}
        }
    }
}

/// Extracts CSS `url()` references from a CSS string.
///
/// This is used by the HTML extractor to parse inline `style` attributes
/// and `<style>` block contents.
///
/// # Arguments
///
/// * `css` - The CSS text to parse.
///
/// # Returns
///
/// A vector of extracted URL strings.
pub fn extract_css_urls_from_str(css: &str) -> Vec<String> {
    let mut input = ParserInput::new(css);
    let mut parser = Parser::new(&mut input);
    let mut results = Vec::new();
    let mut at_import_found = false;
    extract_urls_recursive(&mut parser, &mut results, &mut at_import_found);
    results.into_iter().map(|r| r.url).collect()
}

impl ContentExtractor for CssExtractor {
    /// Extracts URLs from CSS content.
    ///
    /// Reads the entire CSS content and parses it to find all embedded URLs.
    ///
    /// # Arguments
    ///
    /// * `reader` - A reader providing the CSS content.
    /// * `_base_url` - Base URL (unused for CSS extraction).
    /// * `_opts` - Extraction options (unused for CSS extraction).
    ///
    /// # Returns
    ///
    /// A vector of `UrlPosition` objects for each URL found, or a
    /// `ConvertError` if reading fails.
    fn extract_urls(
        &self,
        reader: &mut dyn Read,
        _base_url: &str,
        _opts: &ExtractOptions,
    ) -> Result<Vec<UrlPosition>, ConvertError> {
        // 审查 §5.1-高1（字节保真）：read_to_string 对非 UTF-8 的 CSS
        // 直接报错——URL 全部丢失。改走字节 + @charset 检测：CSS 的
        // 编码声明是 `@charset "X";`（首个规则）；未声明且非 UTF-8 时
        // lossy 兜底（与 HTML converter 的 meta charset 检测同因）。
        let mut raw: Vec<u8> = Vec::new();
        reader.read_to_end(&mut raw).map_err(ConvertError::Io)?;
        let content = match std::str::from_utf8(&raw) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let label = detect_css_charset(&raw);
                match label.and_then(|l| encoding_rs::Encoding::for_label(l.as_bytes())) {
                    Some(enc) => enc.decode(&raw).0.into_owned(),
                    None => String::from_utf8_lossy(&raw).into_owned(),
                }
            }
        };

        let mut input = ParserInput::new(&content);
        let mut parser = Parser::new(&mut input);
        let mut results = Vec::new();
        let mut at_import_found = false;

        extract_urls_recursive(&mut parser, &mut results, &mut at_import_found);

        Ok(results)
    }

    /// Returns the content kind handled by this extractor.
    ///
    /// # Returns
    ///
    /// Always returns `ContentKind::Css`.
    fn content_kind(&self) -> ContentKind {
        ContentKind::Css
    }

    /// Indicates whether the full content must be loaded.
    ///
    /// CSS extraction requires the entire content to be loaded for parsing.
    ///
    /// # Returns
    ///
    /// Always returns `true`.
    fn requires_full_load(&self) -> bool {
        true
    }
}
