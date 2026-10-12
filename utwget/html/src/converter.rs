//! Link converter for transforming URLs in HTML documents.
//!
//! This module provides functionality to convert absolute URLs in HTML documents
//! to relative or local paths after recursive downloading, enabling offline
//! browsing of mirrored sites.

use std::sync::{Arc, Mutex};

use lol_html::{element, text};
use lol_html::{HtmlRewriter, MemorySettings, Settings};

/// Errors that can occur during link conversion.
///
/// These errors cover file operations, HTML rewriting, and backup operations.
#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    /// I/O error during file read/write operations.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Error during HTML rewriting process.
    #[error("HTML rewrite error: {0}")]
    Rewrite(String),

    /// Error acquiring a lock on shared state.
    #[error("lock error: {0}")]
    Lock(String),

    /// The specified file was not found.
    #[error("file not found: {path}")]
    FileNotFound {
        /// Path to the file that was not found.
        path: String,
    },

    /// Failed to create a backup of the original file.
    #[error("backup failed: {0}")]
    BackupFailed(String),
}

/// Options controlling link conversion behavior.
///
/// These options determine how URLs in HTML documents are transformed
/// during the link conversion process.
#[derive(Debug, Clone)]
pub struct ConvertOptions {
    /// Convert absolute URLs to relative paths.
    ///
    /// When true, absolute URLs pointing to downloaded resources are
    /// converted to relative paths for offline browsing.
    pub convert_to_relative: bool,

    /// Only convert the file portion of URLs, keeping the host intact.
    ///
    /// When true, only the path component of URLs is converted,
    /// preserving the original host and scheme.
    pub convert_file_only: bool,

    /// Remove `<base>` elements from the document.
    ///
    /// When true, `<base href="...">` elements are removed to prevent
    /// conflicts with converted relative paths.
    pub nullify_base: bool,

    /// Create backup files before conversion.
    ///
    /// When true, original files are backed up with a `.orig` extension
    /// before being modified.
    pub backup_converted: bool,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self {
            convert_to_relative: true,
            convert_file_only: false,
            nullify_base: true,
            backup_converted: false,
        }
    }
}

/// Statistics from a link conversion operation.
///
/// Tracks the number of URLs that were converted, skipped, or already relative.
#[derive(Debug, Clone, Default)]
pub struct ConvertStats {
    /// Number of URLs successfully converted.
    pub converted: usize,
    /// Number of URLs skipped (not found in mapping).
    pub skipped: usize,
    /// Number of URLs that were already relative.
    pub already_relative: usize,
}

/// HTML link converter for transforming URLs to local paths.
///
/// This struct provides functionality to convert URLs in HTML documents
/// to relative or local paths, enabling offline browsing of downloaded sites.
///
/// # Example
///
/// ```ignore
/// use html::converter::{LinkConverter, ConvertOptions};
///
/// let converter = LinkConverter::new();
/// let url_map = HashMap::new();
/// // url_map.insert("http://example.com/page.html", "example.com/page.html");
///
/// let stats = converter.convert_links("index.html", &url_map, &ConvertOptions::default())?;
/// println!("Converted {} links", stats.converted);
/// ```
pub struct LinkConverter;

/// CSS selector for all elements with URL attributes.
///
/// This selector matches all elements that have URL-containing attributes
/// and should be processed during link conversion.
/// CSS selector covering EVERY (tag, attribute) pair of the shared
/// `URL_ATTR_MAP`（审查 §3.4-A1：旧手写选择器是缩水副本，与提取侧
/// 漂移）。`meta[content]` 参与选择仅为命中后跳过（内容是条件 URL，
/// 不参与改写）；`base[href]` 参与选择用于 --convert-links-only 的
/// base 移除路径。
fn build_convert_selector() -> String {
    let mut pairs: Vec<String> = Vec::new();
    for (tag, attr) in crate::types::URL_ATTR_MAP {
        let pair = format!("{}[{}]", tag, attr);
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    pairs.join(", ")
}

/// 审查 §5.1-中2：单个 URL 的转换（relative 路径 / --convert-file-only
/// 的 basename 嫁接）；未命中映射返回 None。供属性循环与 srcset/
/// meta refresh/style 改写共用（此前 per-URL 逻辑内联在属性循环里，
/// srcset/meta/style 的转换无从复用）。
#[allow(clippy::too_many_arguments)]
fn convert_url_value(
    original_url: &str,
    base: Option<&ut_core::url::ParsedUrl>,
    url_to_local: &std::collections::HashMap<String, String>,
    convert_file_only: bool,
    current_dir: &std::path::Path,
) -> Option<String> {
    let original_url = original_url.trim();
    if original_url.is_empty()
        || original_url.starts_with('#')
        || original_url.starts_with("javascript:")
        || original_url.starts_with("data:")
        || original_url.starts_with("mailto:")
        || original_url.starts_with("tel:")
    {
        return None;
    }

    let fragment: Option<String> = original_url.split_once('#').map(|(_, f)| f.to_string());

    let resolved_url: Option<String> = if crate::html_extractor::url_has_scheme(original_url) {
        Some(original_url.to_string())
    } else if let Some(b) = base {
        b.merge(original_url).ok().map(|u| u.to_string())
    } else {
        None
    };

    let lookup_url = resolved_url
        .as_deref()
        .map(|u| u.split('#').next().unwrap_or(u).to_string());

    let local_path = url_to_local.get(lookup_url.as_deref()?)?;

    let target = std::path::Path::new(local_path);
    let mut rel = if convert_file_only {
        // --convert-file-only 的 basename 嫁接（架构 C1，对齐 wget
        // convert_basename convert.c:489-527）。
        let local_base = std::path::Path::new(local_path)
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| local_path.clone());
        let org_base = original_url.rsplit('/').next().unwrap_or(original_url);
        match original_url.rfind('/') {
            Some(pos) if org_base != local_base => {
                format!("{}{}", &original_url[..pos + 1], local_base)
            }
            _ if org_base == local_base => original_url.to_string(),
            _ => local_base,
        }
    } else {
        relative_path(current_dir, target)
    };
    if let Some(ref frag) = fragment {
        rel.push('#');
        rel.push_str(frag);
    }
    Some(rel)
}

/// 审查 P2-3.10：多模式逐位置替换（单次扫描 + **最长匹配优先**）——
/// URL 互为子串时（`a.png` vs `a.png.bak`）此前 `out.replace` 串行
/// 替换会误伤后者（先替换短的把长 URL 内部改写）。`pairs` 由调用方
/// 按 URL 长度降序排列。
fn replace_all_urls(text: &str, pairs: &[(String, String)]) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let mut matched = false;
        for (url, converted) in pairs {
            if rest.len() >= url.len() && rest[..url.len()] == *url {
                result.push_str(converted);
                rest = &rest[url.len()..];
                matched = true;
                break;
            }
        }
        if !matched {
            // UTF-8 安全推进一个字符。
            let ch_len = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            result.push_str(&rest[..ch_len]);
            rest = &rest[ch_len..];
        }
    }
    result
}

/// 审查 §5.1-中2：srcset 属性值的逐 URL 转换与重组。
fn convert_srcset_value(
    srcset: &str,
    base: Option<&ut_core::url::ParsedUrl>,
    url_to_local: &std::collections::HashMap<String, String>,
    convert_file_only: bool,
    current_dir: &std::path::Path,
) -> Option<String> {
    let urls = crate::html_extractor::parse_srcset_urls(srcset);
    if urls.is_empty() {
        return None;
    }
    let mut pairs: Vec<(String, String)> = urls
        .iter()
        .filter_map(|url| {
            convert_url_value(url, base, url_to_local, convert_file_only, current_dir)
                .map(|c| (url.clone(), c))
        })
        .collect();
    if pairs.is_empty() {
        return None;
    }
    // 最长匹配优先（replace_all_urls 的契约）。
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    Some(replace_all_urls(srcset, &pairs))
}

/// 审查 §5.1-中2：CSS 文本（style 属性值 / <style> 块）中 url() 引用
/// 的转换。cssparser token 级解析（与提取侧 css_extractor 同源语义）：
/// 裸/引号 url() 逐个转换。
fn convert_css_text(
    css: &str,
    base: Option<&ut_core::url::ParsedUrl>,
    url_to_local: &std::collections::HashMap<String, String>,
    convert_file_only: bool,
    current_dir: &std::path::Path,
) -> Option<String> {
    let urls = crate::css_extractor::extract_css_urls_from_str(css);
    if urls.is_empty() {
        return None;
    }
    let mut pairs: Vec<(String, String)> = urls
        .iter()
        .filter_map(|url| {
            // CSS 里的 url() 相对路径基于**CSS 文件**的目录解析——style
            // 属性/<style> 块在 HTML 文档内，基于文档自身目录
            // （current_dir）。
            convert_url_value(url, base, url_to_local, convert_file_only, current_dir)
                .map(|c| (url.clone(), c))
        })
        .collect();
    if pairs.is_empty() {
        return None;
    }
    // 最长匹配优先（replace_all_urls 的契约）。
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    Some(replace_all_urls(css, &pairs))
}

/// 审查 §5.1-中2：meta refresh content（"5; URL=..."）中 URL 的转换。
fn convert_meta_refresh_content(
    content: &str,
    base: Option<&ut_core::url::ParsedUrl>,
    url_to_local: &std::collections::HashMap<String, String>,
    convert_file_only: bool,
    current_dir: &std::path::Path,
) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url=")?;
    let url_part = content[idx + 4..].trim();
    let (url, quote): (&str, bool) = if url_part.starts_with('"') || url_part.starts_with('\'') {
        let q = url_part.as_bytes()[0] as char;
        let end = url_part[1..]
            .find(q)
            .map(|e| e + 1)
            .unwrap_or(url_part.len());
        (&url_part[1..end], true)
    } else {
        let end = url_part
            .find(|c: char| c == ';' || c.is_whitespace())
            .unwrap_or(url_part.len());
        (&url_part[..end], false)
    };
    let converted = convert_url_value(url, base, url_to_local, convert_file_only, current_dir)?;
    let tail = if quote {
        url_part[url.len()..]
            .trim_start_matches('"')
            .trim_start_matches('\'')
    } else {
        &url_part[url.len()..]
    };
    Some(format!(
        "{}{}{}{}",
        &content[..idx + 4],
        &content[idx + 4..idx + 4 + (content[idx + 4..].len() - url_part.len())],
        converted,
        tail
    ))
}

impl Default for LinkConverter {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkConverter {
    /// Creates a new link converter instance.
    ///
    /// # Returns
    ///
    /// A new `LinkConverter` instance.
    pub fn new() -> Self {
        Self
    }

    /// Converts URLs in an HTML file to local paths.
    ///
    /// This method reads an HTML file, finds all URL-containing attributes,
    /// and replaces URLs that exist in the mapping with their local paths.
    ///
    /// # Arguments
    ///
    /// * `file_path` - Path to the HTML file to convert.
    /// * `url_to_local` - Mapping from original URLs to local file paths.
    /// * `opts` - Options controlling conversion behavior.
    ///
    /// # Returns
    ///
    /// A `ConvertStats` struct containing conversion statistics, or a
    /// `ConvertError` if the operation fails.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The file does not exist (`FileNotFound`)
    /// - The file cannot be read or written (`Io`)
    /// - HTML parsing fails (`Rewrite`)
    /// - Backup creation fails (`BackupFailed`)
    ///
    /// # Example
    ///
    /// ```ignore
    /// let converter = LinkConverter::new();
    /// let mut url_map = HashMap::new();
    /// url_map.insert("http://example.com/style.css".to_string(), "example.com/style.css".to_string());
    ///
    /// let opts = ConvertOptions {
    ///     backup_converted: true,
    ///     ..Default::default()
    /// };
    ///
    /// let stats = converter.convert_links("index.html", &url_map, &opts)?;
    /// ```
    /// Converts URLs in an HTML file to local paths.
    ///
    /// This method reads an HTML file, finds all URL-containing attributes,
    /// resolves relative URLs against the document's base URL, looks them up
    /// in the mapping, and replaces matched URLs with relative paths computed
    /// from the current file's location to the target file.
    ///
    /// URLs that are not in the download mapping (i.e. not downloaded) are
    /// converted to absolute URLs so that links still work online, matching
    /// GNU wget's `CO_CONVERT_TO_COMPLETE` behavior (convert.c:353-373).
    ///
    /// # Arguments
    ///
    /// * `file_path` - Path to the HTML file to convert.
    /// * `url_to_local` - Mapping from normalized absolute URLs to local file paths.
    /// * `opts` - Options controlling conversion behavior.
    /// * `doc_url` - The absolute URL of the document being converted (used
    ///   to resolve relative links and to compute relative output paths).
    ///
    /// # Returns
    ///
    /// A `ConvertStats` struct containing conversion statistics, or a
    /// `ConvertError` if the operation fails.
    pub fn convert_links(
        &self,
        file_path: &str,
        url_to_local: &std::collections::HashMap<String, String>,
        opts: &ConvertOptions,
    ) -> Result<ConvertStats, ConvertError> {
        self.convert_links_with_base(file_path, url_to_local, opts, None)
    }

    /// Like `convert_links` but with an explicit base URL for resolving
    /// relative links in the document.
    pub fn convert_links_with_base(
        &self,
        file_path: &str,
        url_to_local: &std::collections::HashMap<String, String>,
        opts: &ConvertOptions,
        doc_url: Option<&str>,
    ) -> Result<ConvertStats, ConvertError> {
        let path = std::path::Path::new(file_path);
        if !path.exists() {
            return Err(ConvertError::FileNotFound {
                path: file_path.to_string(),
            });
        }

        // 审查 §4.4：read_to_string 对非 UTF-8 页面（latin-1/gbk）
        // 直接报错——-k 转换失败；wget 对任意字节流工作。
        //
        // 审查 §5.1-高1（字节保真）：原始字节直接喂给字节级
        // HtmlRewriter——此前的 String::from_utf8_lossy 与其上方注释
        // （"字节读入、字节写回，非 UTF-8 序列原样保留"）自相矛盾，
        // 非法字节被替换为 U+FFFD 后写出，latin-1/GBK 页面经转换后
        // 内容静默损坏。非 UTF-8 页面再经 meta charset 检测设置
        // Settings.encoding——lol_html 2.0 以该编码解码输入并重编码
        // 输出（ASCII 兼容编码无损往返）。
        let content_bytes = std::fs::read(path)?;
        let detected = detect_charset_from_meta(&content_bytes);

        if opts.backup_converted {
            // 架构 C4：wget 的备份是整名追加（a.tar.gz → a.tar.gz.orig，
            // convert.c write_backup_file）；with_extension 会把最后一段
            // 扩展名替换掉，产出 a.tar.orig。
            let backup_path = std::path::PathBuf::from(format!("{}.orig", path.display()));
            std::fs::copy(path, &backup_path).map_err(|e| {
                ConvertError::BackupFailed(format!(
                    "{} -> {}: {}",
                    path.display(),
                    backup_path.display(),
                    e
                ))
            })?;
        }

        // Parse the document URL for resolving relative links.
        let base_parsed = doc_url.and_then(|u| ut_core::url::ParsedUrl::parse(u).ok());

        // The directory containing the current file, used to compute relative
        // paths to target files.
        let current_dir = path.parent().unwrap_or(std::path::Path::new(""));

        let rewritten_content: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let rewrite_count: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

        let url_to_local_clone = url_to_local.clone();
        let rewritten_a = rewritten_content.clone();
        let count_a = rewrite_count.clone();
        let skip_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let skip_a = skip_count.clone();
        let nullify_base = opts.nullify_base;
        let convert_file_only = opts.convert_file_only;
        let base_for_resolve = base_parsed.clone();
        let current_dir_owned = current_dir.to_path_buf();
        // text! 闭包与 element! 闭包都是 move——共享捕获用 Arc 克隆
        // （与 rewritten_a/count_a 同法）。
        let base_t = base_for_resolve.clone();
        let map_t = url_to_local_clone.clone();
        let dir_t = current_dir_owned.clone();
        let convert_selector = build_convert_selector();

        let mut rewriter = HtmlRewriter::new(
            Settings {
                // 审查 §5.1-高1：meta charset 检测的编码（默认 utf-8）。
                encoding: match detected
                    .as_deref()
                    .map(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
                {
                    Some(Some(enc)) => lol_html::AsciiCompatibleEncoding::new(enc)
                        .unwrap_or_else(lol_html::AsciiCompatibleEncoding::utf_8),
                    _ => lol_html::AsciiCompatibleEncoding::utf_8(),
                },
                element_content_handlers: vec![
                    element!(convert_selector.as_str(), move |el| {
                        let tag = el.tag_name().to_lowercase();
                        let tag_str = tag.as_str();

                        if tag_str == "base" && nullify_base {
                            el.remove();
                            return Ok(());
                        }

                        // 审查 §3.4-A1：base 由 nullify 路径专门处理。
                        if tag_str == "base" {
                            return Ok(());
                        }
                        // 审查 §5.1-中2：meta refresh 目标转换——此前
                        // meta[content] 直接 return，-k 后跳转页离线仍指远程
                        // （GNU replace_attr_refresh_hack）。
                        if tag_str == "meta" {
                            if let (Some(equiv), Some(content_attr)) =
                                (el.get_attribute("http-equiv"), el.get_attribute("content"))
                            {
                                if equiv.eq_ignore_ascii_case("refresh") {
                                    if let Some(converted) = convert_meta_refresh_content(
                                        &content_attr,
                                        base_for_resolve.as_ref(),
                                        &url_to_local_clone,
                                        convert_file_only,
                                        &current_dir_owned,
                                    ) {
                                        let _ = el.set_attribute("content", &converted);
                                    }
                                }
                            }
                            return Ok(());
                        }

                        // 审查 §5.1-中2：srcset 多 URL 转换——img/source 的
                        // srcset 中的资源被下载却不被转换（URL_ATTR_MAP 无
                        // srcset 项），-k 后断链。
                        if matches!(tag_str, "img" | "source") {
                            if let Some(srcset) = el.get_attribute("srcset") {
                                if let Some(converted) = convert_srcset_value(
                                    &srcset,
                                    base_for_resolve.as_ref(),
                                    &url_to_local_clone,
                                    convert_file_only,
                                    &current_dir_owned,
                                ) {
                                    let _ = el.set_attribute("srcset", &converted);
                                }
                            }
                        }

                        // 审查 §5.1-中2：style 属性中的 CSS url 转换——
                        // 提取侧下载了 inline style 里的 url() 资源，
                        // 转换侧不改写则 -k 后断链。
                        if let Some(style_attr) = el.get_attribute("style") {
                            if let Some(converted) = convert_css_text(
                                &style_attr,
                                base_for_resolve.as_ref(),
                                &url_to_local_clone,
                                convert_file_only,
                                &current_dir_owned,
                            ) {
                                let _ = el.set_attribute("style", &converted);
                            }
                        }

                        // 遍历该 tag 的全部 URL 属性（旧 .find() 只取第一个，
                        // video[src]/audio[src/poster]/img[lowsrc/href] 等
                        // 被下载却不被转换）。重复属性由 get_attribute 的
                        // 首个命中兜底——HTML 中同名属性仅第一个生效。
                        for attr_name in crate::types::URL_ATTR_MAP
                            .iter()
                            .filter(|(t, _)| *t == tag_str)
                            .map(|(_, a)| *a)
                        {
                            if let Some(original_url) = el.get_attribute(attr_name) {
                                let original_url = original_url.trim().to_string();
                                if original_url.starts_with('#')
                                    || original_url.starts_with("javascript:")
                                    || original_url.starts_with("data:")
                                    || original_url.starts_with("mailto:")
                                    || original_url.starts_with("tel:")
                                {
                                    // 审查 P2-3.11：skip 分支此前用
                                    // `return Ok(())` 退出整个元素处理器
                                    // ——同 tag 其余 URL 属性（如
                                    // <video src="javascript:.."
                                    // poster="..."> 的 poster）不再转换。
                                    // §3.4-A1 的修复只覆盖了另一分支；
                                    // 此处应 continue 到下一属性。
                                    continue;
                                }

                                // Remember a fragment on the original URL so it
                                // can be re-attached to the rewritten link
                                // (report 8.4-4: fragments were lost, breaking
                                // same-page anchors after -k).
                                let fragment: Option<String> =
                                    original_url.split_once('#').map(|(_, f)| f.to_string());

                                // Resolve the attribute value to an absolute URL
                                // for lookup in url_to_local. If the value is
                                // already absolute, parse it directly; otherwise
                                // merge against the base URL.
                                let resolved_url: Option<String> =
                                    if crate::html_extractor::url_has_scheme(&original_url) {
                                        Some(original_url.clone())
                                    } else if let Some(ref base) = base_for_resolve {
                                        base.merge(&original_url).ok().map(|u| u.to_string())
                                    } else {
                                        None
                                    };

                                // Strip fragment for lookup (fragments don't change
                                // the resource, only the location within the page).
                                let lookup_url = resolved_url
                                    .as_deref()
                                    .map(|u| u.split('#').next().unwrap_or(u).to_string());

                                if let Some(ref lookup) = lookup_url {
                                    if let Some(local_path) = url_to_local_clone.get(lookup) {
                                        // Found in download map. With
                                        // --convert-file-only only the basename
                                        // is rewritten (GNU wget convert.c:331
                                        // CO_CONVERT_BASENAME_ONLY); otherwise a
                                        // relative path from the current file's
                                        // directory is computed (offline browsing
                                        // regardless of mirror directory depth).
                                        let target = std::path::Path::new(local_path);
                                        let mut rel = if convert_file_only {
                                            // 架构 C1：对齐 wget convert_basename
                                            //（convert.c:489-527）——提取本地文件
                                            // 的 basename，若与原链接 basename
                                            // 不同，则把它**嫁接回原 URL**（保留
                                            // 目录部分，仅替换最后一段）。此前
                                            // 直接用本地 basename 作为整个链接
                                            // 值，跨目录链接（/deep/dir/p.html）
                                            // 被改坏成裸文件名。
                                            let local_base = std::path::Path::new(local_path)
                                                .file_name()
                                                .map(|f| f.to_string_lossy().to_string())
                                                .unwrap_or_else(|| local_path.clone());
                                            match lookup.rfind('/') {
                                                Some(pos) => {
                                                    let org_base = &lookup[pos + 1..];
                                                    if org_base == local_base {
                                                        lookup.clone()
                                                    } else {
                                                        // &lookup[..pos+1] 已含末尾 '/'
                                                        format!(
                                                            "{}{}",
                                                            &lookup[..pos + 1],
                                                            local_base
                                                        )
                                                    }
                                                }
                                                None => local_base,
                                            }
                                        } else {
                                            relative_path(&current_dir_owned, target)
                                        };
                                        if let Some(ref frag) = fragment {
                                            // GNU wget convert.c re-attaches the
                                            // fragment to the local link.
                                            rel.push('#');
                                            rel.push_str(frag);
                                        }
                                        let _ = el.set_attribute(attr_name, &rel);
                                        *count_a.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                                        // continue to the NEXT attribute of this
                                        // tag (审查 §3.4-A1：旧 .find()+早退只处
                                        // 理首个属性)。
                                        continue;
                                    }
                                }

                                // 架构 C5：真实统计 skipped（此前
                                // skipped = map 大小 - converted，是凑数）。
                                skip_a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

                                // URL was not downloaded: convert relative URLs to
                                // absolute URLs so links still work online
                                // (CO_CONVERT_TO_COMPLETE, convert.c:353-373).
                                // Only do this if the URL is relative and we have
                                // a base URL to resolve against.
                                if !crate::html_extractor::url_has_scheme(&original_url)
                                    && !original_url.starts_with("//")
                                {
                                    if let Some(ref base) = base_for_resolve {
                                        if let Ok(absolute) = base.merge(&original_url) {
                                            let abs_str = absolute.to_string();
                                            let _ = el.set_attribute(attr_name, &abs_str);
                                        }
                                    }
                                }
                            }
                        }

                        Ok(())
                    }),
                    // 审查 §5.1-中2：<style> 块的 CSS url 转换——提取侧
                    // 下载了 <style> 块里的 url() 资源，转换侧不改写则
                    // -k 后断链。
                    text!("style", move |t| {
                        if let Some(converted) = convert_css_text(
                            t.as_str(),
                            base_t.as_ref(),
                            &map_t,
                            convert_file_only,
                            &dir_t,
                        ) {
                            use lol_html::html_content::ContentType;
                            t.replace(&converted, ContentType::Text);
                        }
                        Ok(())
                    }),
                ],
                memory_settings: MemorySettings::default(),
                ..Default::default()
            },
            {
                let out = rewritten_a.clone();
                move |chunk: &[u8]| {
                    out.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend_from_slice(chunk);
                }
            },
        );

        rewriter
            .write(&content_bytes)
            .map_err(|e| ConvertError::Rewrite(e.to_string()))?;
        rewriter
            .end()
            .map_err(|e| ConvertError::Rewrite(e.to_string()))?;

        let rewritten = match Arc::try_unwrap(rewritten_content) {
            Ok(mutex) => mutex.into_inner().unwrap_or_else(|e| e.into_inner()),
            Err(arc) => arc.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        };

        let count = match Arc::try_unwrap(rewrite_count) {
            Ok(mutex) => mutex.into_inner().unwrap_or(0),
            Err(arc) => *arc.lock().unwrap_or_else(|e| e.into_inner()),
        };

        // 字节写回：非 UTF-8 页面的 -k 转换不再因编码失败中断。
        std::fs::write(path, &rewritten)?;

        // 架构 C5：skipped 用回调内实测计数；total_urls 是映射大小，
        // 与页面实际出现的链接数无关，不能用来推算。
        Ok(ConvertStats {
            converted: count,
            skipped: skip_count.load(std::sync::atomic::Ordering::SeqCst),
            already_relative: 0,
        })
    }
}

/// 审查 §5.1-高1：扫描文档头部（前 2KB）检测 `<meta charset=X>` 或
/// `<meta http-equiv="content-type" content="...; charset=X">` 声明
/// 的编码标签。未声明返回 None（utf-8 默认）。
pub(crate) fn detect_charset_from_meta(bytes: &[u8]) -> Option<String> {
    let head = &bytes[..bytes.len().min(2048)];
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    // <meta charset="X"> / <meta charset=X>
    if let Some(pos) = text.find("charset=") {
        let rest = &text[pos + "charset=".len()..];
        let rest = rest.trim_start();
        let value: String =
            if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
                stripped
                    .chars()
                    .take_while(|&c| c != '"' && c != '\'')
                    .collect()
            } else {
                rest.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect()
            };
        if !value.is_empty() {
            return Some(value);
        }
    }
    // http-equiv=content-type 的 content 属性中的 charset=（上一分支
    // 的 find 已覆盖 content 内的 charset=；两形态合一）。
    None
}

/// Compute a relative path from `from_dir` to `to_path`.
///
/// This mirrors GNU wget's `construct_relative()` (convert.c:411-447):
/// given the directory containing the current HTML file and the target
/// file path (both relative to the download root), produce a relative
/// path like `../subdir/page.html` that works when browsing offline.
///
/// # Arguments
///
/// * `from_dir` - The directory of the source file (e.g. `example.com/sub`).
/// * `to_path` - The target file path (e.g. `example.com/other/page.html`).
///
/// # Returns
///
/// A relative path string (e.g. `../other/page.html`).
pub fn relative_path(from_dir: &std::path::Path, to_path: &std::path::Path) -> String {
    // Collect the path components of both the source directory and the
    // target file. We use `components()` which yields normalized components
    // (no `.` or `..` after resolution).
    let from_parts: Vec<_> = from_dir
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_owned()),
            _ => None,
        })
        .collect();

    // For the target, the last component is the filename; everything before
    // it is the directory.
    let to_components: Vec<_> = to_path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_owned()),
            _ => None,
        })
        .collect();

    if to_components.is_empty() {
        return to_path.to_string_lossy().to_string();
    }

    let to_dir = &to_components[..to_components.len() - 1];
    let to_file = &to_components[to_components.len() - 1];

    // Find the common prefix length.
    let common = from_parts
        .iter()
        .zip(to_dir.iter())
        .take_while(|(a, b)| a == b)
        .count();

    // Number of `..` needed = remaining dirs in source after common prefix.
    let up = from_parts.len().saturating_sub(common);

    // Build the relative path: `../` * up + remaining target dirs + filename.
    let mut result = std::path::PathBuf::new();
    for _ in 0..up {
        result.push("..");
    }
    for part in &to_dir[common..] {
        result.push(part);
    }
    result.push(to_file);

    result.to_string_lossy().to_string()
}

#[cfg(test)]
mod replace_all_urls_tests {
    use super::convert_srcset_value;

    /// 回归（审查 P2-3.10）：srcset 中 URL 互为子串（a.png vs
    /// a.png.bak）——此前 out.replace 串行替换把长 URL 内部改写
    /// （a.png 命中 a.png.bak 的前缀）；单次扫描 + 最长匹配优先后
    /// 各自独立转换。
    #[test]
    fn substring_urls_are_not_clobbered() {
        let mut map = std::collections::HashMap::new();
        map.insert("http://x.com/a.png".to_string(), "local/a.png".to_string());
        map.insert(
            "http://x.com/a.png.bak".to_string(),
            "local/a.png.bak".to_string(),
        );
        let srcset = "http://x.com/a.png 1x, http://x.com/a.png.bak 2x";
        let out = convert_srcset_value(srcset, None, &map, false, std::path::Path::new("."))
            .expect("both URLs must convert");
        assert!(
            out.contains("local/a.png.bak"),
            "the longer URL must stay intact, got: {}",
            out
        );
        assert!(
            out.contains("local/a.png ") || out.contains("local/a.png,"),
            "the shorter URL must convert too, got: {}",
            out
        );
        assert!(
            !out.contains("local/local/"),
            "no double replacement, got: {}",
            out
        );
    }
}
