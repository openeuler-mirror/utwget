//! -k 链接改写（审查 §3.3：从 app.rs 上帝模块拆出的第三种职责）。
//!
//! 递归抓取完成后的 CSS/HTML 链接本地化：绝对 URL → 本地相对路径、
//! 相对引用按 CSS 目录解析。App 的方法在此以子模块 `impl App` 形式
//! 实现（child module 可访问 App 私有字段，无需放宽可见性）。

use std::collections::HashMap;

use super::App;
use ut_html::converter::{ConvertOptions, LinkConverter};
use ut_retriever::RecursiveRetriever;

impl App {
    /// Iterates over every URL-to-local-path mapping collected during the
    /// recursive crawl and rewrites HTML links so they point to local files
    /// instead of remote URLs. If `--backup-converted` was requested, the
    /// original file is backed up before modification.
    ///
    /// # Arguments
    /// * `recursive_retriever` — The retriever that finished crawling, which
    ///   holds the download registry with all URL-to-path mappings.
    pub(crate) fn convert_downloaded_links(&self, recursive_retriever: &RecursiveRetriever) {
        let registry = recursive_retriever.retriever().download_registry();
        let url_to_local: HashMap<String, String> = registry.get_all_mappings();

        if url_to_local.is_empty() {
            if self.config.verbose >= 1 {
                eprintln!("{}", crate::i18n::translate("utwget.convert_no_files"));
            }
            return;
        }

        // Build a reverse map (local_path → url) so we can pass each
        // document's URL to the converter for relative-link resolution.
        let local_to_url: HashMap<&String, &String> =
            url_to_local.iter().map(|(u, p)| (p, u)).collect();

        let converter = LinkConverter::new();
        let opts = ConvertOptions {
            convert_to_relative: true,
            // --convert-file-only: convert only the basename portion of
            // the URL (GNU wget convert.c:142 CO_CONVERT_BASENAME_ONLY);
            // previously hardcoded false (report 9.1-4).
            convert_file_only: self.config.convert_file_only,
            nullify_base: true,
            backup_converted: self.config.backup_converted,
        };

        let mut converted_count = 0;
        let mut failed_count = 0;

        for local_path in url_to_local.values() {
            // Only process HTML and CSS files — skip binary files (images,
            // PDFs, archives, etc.) to avoid corruption. GNU wget only
            // converts files in downloaded_html_set and downloaded_css_set
            // (convert.c:197-198). Prefer the Content-Type recorded at
            // download time; fall back to extension guesses for sources
            // that carry no type (e.g. FTP).
            let path = std::path::Path::new(local_path);
            let ext_html = path
                .extension()
                .map(|e| {
                    let ext = e.to_string_lossy().to_ascii_lowercase();
                    ext == "html" || ext == "htm" || ext == "xhtml" || ext == "shtml"
                })
                .unwrap_or(false);
            let ext_css = path
                .extension()
                .map(|e| e.to_string_lossy().eq_ignore_ascii_case("css"))
                .unwrap_or(false);
            let is_html = ext_html || registry.is_html(path);
            let is_css = ext_css || registry.is_css(path);

            if !is_html && !is_css {
                continue;
            }

            if self.config.debug {
                eprintln!(
                    "{}",
                    crate::i18n::translate_with_args(
                        "utwget.convert_converting",
                        &[("path", local_path.clone())]
                    )
                );
            }

            if is_css {
                // CSS conversion: replace url() references with local paths.
                match Self::convert_css_links(local_path, &url_to_local, &opts) {
                    Ok(n) => {
                        converted_count += n;
                        if self.config.verbose >= 1 {
                            eprintln!(
                                "{}",
                                crate::i18n::translate_with_args(
                                    "utwget.convert_converted",
                                    &[("count", n.to_string()), ("path", local_path.clone()),]
                                )
                            );
                        }
                    }
                    Err(e) => {
                        failed_count += 1;
                        if self.config.verbose >= 1 || self.config.debug {
                            eprintln!(
                                "{}",
                                crate::i18n::translate_with_args(
                                    "utwget.convert_css_failed",
                                    &[("path", local_path.clone()), ("error", e.to_string()),]
                                )
                            );
                        }
                    }
                }
            } else {
                let doc_url = local_to_url.get(local_path).map(|s| s.as_str());
                match converter.convert_links_with_base(local_path, &url_to_local, &opts, doc_url) {
                    Ok(stats) => {
                        converted_count += stats.converted;
                        if self.config.verbose >= 1 {
                            eprintln!(
                                "{}",
                                crate::i18n::translate_with_args(
                                    "utwget.convert_converted",
                                    &[
                                        ("count", stats.converted.to_string()),
                                        ("path", local_path.clone()),
                                    ]
                                )
                            );
                        }
                    }
                    Err(e) => {
                        failed_count += 1;
                        if self.config.verbose >= 1 || self.config.debug {
                            eprintln!(
                                "{}",
                                crate::i18n::translate_with_args(
                                    "utwget.convert_failed",
                                    &[("path", local_path.clone()), ("error", e.to_string()),]
                                )
                            );
                        }
                    }
                }
            }
        }

        if self.config.verbose >= 1 {
            eprintln!(
                "{}",
                crate::i18n::translate_with_args(
                    "utwget.convert_complete",
                    &[
                        ("count", converted_count.to_string()),
                        ("files", failed_count.to_string()),
                    ]
                )
            );
        }
    }

    /// Convert CSS `url()` and `@import` references to local paths.
    ///
    /// Two passes:
    /// 1. Absolute URLs found in the download registry → rewritten to a
    ///    path RELATIVE to the CSS file's location (the previous version
    ///    spliced the registry's output-root path, producing links that
    ///    only worked when browsed from the output root).
    /// 2. Relative references (`url(bg.png)`, `@import "theme.css"`) are
    ///    resolved against the CSS file's local directory; when the
    ///    candidate file exists on disk it is rewritten to a relative
    ///    link. This converts relative `@import`s that were downloaded
    ///    but previously left broken.
    pub(crate) fn convert_css_links(
        file_path: &str,
        url_to_local: &HashMap<String, String>,
        opts: &ut_html::ConvertOptions,
    ) -> Result<usize, std::io::Error> {
        let path = std::path::Path::new(file_path);
        // 审查 P2-3.10：非 UTF-8 CSS（GBK/latin-1）此前 read_to_string
        // 直接失败（HTML 侧已做字节保真，CSS 侧漏掉）。对齐 HTML 侧：
        // @charset 检测 → 非UTF-8 编码解码为 UTF-8 处理、转换后以原
        // 编码重编码写回（字节往返）；无 @charset 且非 UTF-8 → 跳过
        // 转换保持原字节（宁可不转换也不损坏）。
        let content_bytes = std::fs::read(path)?;
        let css_encoding = ut_html::css_extractor::detect_css_charset(&content_bytes)
            .and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()));
        let (content, css_encoding) = match css_encoding {
            Some(enc) if enc != encoding_rs::UTF_8 => {
                let (text, _, _) = enc.decode(&content_bytes);
                (text.into_owned(), Some(enc))
            }
            _ => match String::from_utf8(content_bytes) {
                Ok(text) => (text, None),
                Err(e) => {
                    let bytes = e.into_bytes();
                    std::mem::drop(bytes);
                    log::warn!(
                        "CSS file {} is not UTF-8 and declares no @charset; skipping link conversion (content left untouched)",
                        file_path
                    );
                    return Ok(0);
                }
            },
        };

        if opts.backup_converted {
            let backup_ext = path
                .extension()
                .map(|e| format!("{}.orig", e.to_string_lossy()))
                .unwrap_or_else(|| "orig".to_string());
            let backup_path = path.with_extension(&backup_ext);
            let _ = std::fs::copy(path, &backup_path);
        }

        let css_dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let mut count = 0usize;
        let mut output = content.clone();

        // ---- Pass 1: registry-known absolute URLs ----
        for (remote_url, local_path) in url_to_local {
            // Skip URLs that are already local
            if remote_url.starts_with('#') || remote_url.starts_with("data:") {
                continue;
            }
            let repl_path = relative_to(&css_dir, std::path::Path::new(local_path));
            let replacement = format!("url(\"{}\")", repl_path);
            for q in ["\"", "'"] {
                // 审查 P2-3.10：Pass 1 的引号形式此前漏了闭合引号
                // （"url({}{})" 只拼开引号）——`url("URL")`/`url('URL')`
                // 从未被匹配转换（仅裸形式命中）；补齐闭合引号。
                let quoted = format!("url({}{}{})", q, remote_url, q);
                let quoted_repl = format!("url({}{}{})", q, repl_path, q);
                if output.contains(&quoted) {
                    output = output.replace(&quoted, &quoted_repl);
                    count += 1;
                }
            }
            let bare = format!("url({})", remote_url);
            if output.contains(&bare) {
                output = output.replace(&bare, &replacement);
                count += 1;
            }
            // @import "URL"; and @import 'URL'; forms.
            for q in ["\"", "'"] {
                let imp = format!("@import {}{}{}", q, remote_url, q);
                let imp_repl = format!("@import {}{}{}", q, repl_path, q);
                if output.contains(&imp) {
                    output = output.replace(&imp, &imp_repl);
                    count += 1;
                }
            }
        }

        // ---- Pass 2: relative references resolved against the CSS dir ----
        let mut result = String::with_capacity(output.len());
        let mut rest = output.as_str();
        while let Some(pos) = rest.find("url(").or_else(|| rest.find("@import")) {
            let (kind, token_len) = if rest[pos..].starts_with("url(") {
                ("url", 4)
            } else {
                ("import", 7)
            };
            result.push_str(&rest[..pos]);
            let after = &rest[pos + token_len..];
            if kind == "url" {
                match after.find(')') {
                    Some(close) => {
                        let inner = &after[..close];
                        match rewrite_relative_ref(inner, &css_dir) {
                            Some(new_inner) => {
                                result.push_str(&format!("url({})", new_inner));
                                count += 1;
                            }
                            // 审查 P2-3.10：None 分支此前只回填 inner——
                            // `url(` 前缀与 `)` 被丢弃（rewrite 相对引用
                            // 要求本地文件存在，不存在/不改写时整个
                            // url() 构造被破坏）。原样保留构造。
                            None => result.push_str(&format!("url({})", inner)),
                        }
                        rest = &after[close + 1..];
                    }
                    None => {
                        result.push_str(&after[..token_len]);
                        rest = after;
                    }
                }
            } else {
                // @import: quoted string form — url( forms were already
                // handled above on their next scan round. Keep the keyword.
                result.push_str(&rest[pos..pos + token_len]);
                let trimmed = after.trim_start();
                let lead_ws = after.len() - trimmed.len();
                result.push_str(&after[..lead_ws]);
                let after = trimmed;
                if (after.starts_with('"') || after.starts_with('\'')) && after.len() > 1 {
                    let q = after.as_bytes()[0] as char;
                    if let Some(end) = after[1..].find(q) {
                        let inner = &after[..end + 2];
                        match rewrite_relative_ref(inner, &css_dir) {
                            Some(new_inner) => {
                                result.push_str(&new_inner);
                                count += 1;
                            }
                            None => result.push_str(inner),
                        }
                        rest = &after[end + 2..];
                        continue;
                    }
                }
                result.push_str(after);
                rest = "";
            }
        }
        result.push_str(rest);
        output = result;

        if count > 0 {
            // 审查 P2-3.10：@charset 声明的非 UTF-8 编码 → 转换后以
            // 原编码重编码写回（字节往返保真）。
            match css_encoding {
                Some(enc) => {
                    let (bytes, _, _) = enc.encode(&output);
                    std::fs::write(path, &bytes)?;
                }
                None => std::fs::write(path, &output)?,
            }
        }

        Ok(count)
    }
}

/// Path of `to` relative to the directory `from`, using forward slashes.
///
/// Both paths are interpreted relative to the same root (the output
/// directory tree). Used by CSS link conversion so that converted links
/// work from any browse location, not just the output root.
fn relative_to(from: &std::path::Path, to: &std::path::Path) -> String {
    use std::path::Component;
    let from_c: Vec<Component> = from.components().collect();
    let to_c: Vec<Component> = to.components().collect();
    let mut common = 0;
    while common < from_c.len() && common < to_c.len() && from_c[common] == to_c[common] {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..from_c.len() {
        parts.push("..".to_string());
    }
    for c in &to_c[common..] {
        parts.push(c.as_os_str().to_string_lossy().to_string());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Rewrite a relative CSS reference (the inner text of `url(...)` or a
/// quoted `@import` operand) to a link relative to the CSS file location.
///
/// Returns `None` when the reference is not a rewritable relative path
/// (absolute URLs, data:, anchors, already-correct links) or when the
/// candidate file does not exist locally.
fn rewrite_relative_ref(inner: &str, css_dir: &std::path::Path) -> Option<String> {
    let mut t = inner.trim();
    // Preserve the original quoting style.
    let mut quote = "";
    if (t.starts_with('"') || t.starts_with('\'')) && t.len() > 1 {
        quote = &t[..1];
        t = &t[1..t.len() - 1];
    }
    let t = t.trim();
    if t.is_empty()
        || t.starts_with('#')
        || t.starts_with("data:")
        || t.starts_with("//")
        || t.contains("://")
    {
        return None;
    }
    // Strip query/fragment for the filesystem lookup.
    let file_part = t
        .split('?')
        .next()
        .unwrap_or(t)
        .split('#')
        .next()
        .unwrap_or(t);
    if file_part.is_empty() {
        return None;
    }
    let candidate = css_dir.join(file_part);
    if !candidate.is_file() {
        return None;
    }
    let rel = relative_to(css_dir, &candidate);
    let rewritten = format!("{}{}{}", quote, rel, quote);
    // Unchanged → not counted as a conversion.
    if rewritten == inner.trim() {
        return None;
    }
    Some(rewritten)
}

#[cfg(test)]
mod css_charset_tests {
    use super::App;
    use std::collections::HashMap;

    /// 回归（审查 P2-3.10）：GBK CSS（@charset "gbk"）此前
    /// read_to_string 直接失败；现按编码解码/重编码往返，URL 转换且
    /// 非 URL 内容字节保真。
    #[test]
    fn gbk_css_with_charset_converts_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "css_gbk_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("style.css");

        // GBK 编码：@charset 必须在最前（CSS 规范），注释含中文
        // "样式"（GBK 0xD1 0xF9 0xCA 0xBD）。
        let gbk = encoding_rs::GBK
            .encode("@charset \"gbk\";\n/* 样式 */\nbody { background: url(\"http://x.com/bg.png\"); }\n")
            .0
            .into_owned();
        std::fs::write(&path, &gbk).unwrap();

        let mut url_to_local = HashMap::new();
        // local_path 与 CSS 同目录（relative_to 的根一致）。
        url_to_local.insert(
            "http://x.com/bg.png".to_string(),
            dir.join("bg.png").to_string_lossy().into_owned(),
        );
        let opts = ut_html::ConvertOptions {
            convert_to_relative: true,
            convert_file_only: false,
            nullify_base: false,
            backup_converted: false,
        };
        let count = App::convert_css_links(path.to_str().unwrap(), &url_to_local, &opts)
            .expect("GBK CSS with @charset must convert");
        assert_eq!(count, 1, "the url() reference must be converted");

        let out_bytes = std::fs::read(&path).unwrap();
        // 以 GBK 解码回 Unicode 验证：URL 已转换、中文注释字节保真。
        let (text, _, had_errors) = encoding_rs::GBK.decode(&out_bytes);
        assert!(!had_errors, "roundtrip must be lossless");
        assert!(
            text.contains("url(\"bg.png\")"),
            "URL must be converted: {}",
            text
        );
        assert!(
            text.contains("/* 样式 */") || out_bytes.windows(2).any(|w| w == [0xD1, 0xF9]),
            "non-URL content must survive the roundtrip"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（审查 P2-3.10）：无 @charset 且非 UTF-8 → 跳过转换保持
    /// 原字节（宁可不转换也不损坏）。
    #[test]
    fn non_utf8_without_charset_is_left_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "css_raw_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("style.css");
        let raw: Vec<u8> = vec![0xFF, 0xFE, b'a', b'{', b'}', b'\n']; // 非法 UTF-8 前缀
        std::fs::write(&path, &raw).unwrap();

        let mut url_to_local = HashMap::new();
        url_to_local.insert("http://x.com/bg.png".to_string(), "bg.png".to_string());
        let opts = ut_html::ConvertOptions {
            convert_to_relative: true,
            convert_file_only: false,
            nullify_base: false,
            backup_converted: false,
        };
        let count = App::convert_css_links(path.to_str().unwrap(), &url_to_local, &opts)
            .expect("must not fail");
        assert_eq!(count, 0, "conversion must be skipped");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            raw,
            "content must stay byte-identical"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
