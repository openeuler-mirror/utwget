//! Download registry for tracking downloaded files and URL redirections.
//!
//! This module provides the `DownloadRegistry` struct which maintains mappings
//! between URLs and local file paths, as well as tracking HTTP redirections
//! to ensure proper link conversion during recursive downloads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Registry for tracking downloaded files and URL redirections.
///
/// The `DownloadRegistry` maintains three key mappings:
/// - Direct downloads: URL → local file path
/// - Redirections: source URL → target URL
/// - Combined mapping: URL → local file path (including redirected URLs)
///
/// This is essential for recursive downloads where links need to be converted
/// from absolute URLs to relative local paths.
///
/// # Example
///
/// ```
/// use ut_retriever::DownloadRegistry;
/// use std::path::PathBuf;
///
/// let mut registry = DownloadRegistry::new();
/// registry.register_download("http://example.com/file.html", &PathBuf::from("file.html"));
/// registry.register_redirection("http://example.com/old", "http://example.com/file.html");
///
/// assert!(registry.is_downloaded("http://example.com/file.html"));
/// assert!(registry.is_visited("http://example.com/old"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct DownloadRegistry {
    /// Direct downloads: normalized URL → local file path.
    downloads: HashMap<String, PathBuf>,
    /// Redirections: normalized source URL → normalized target URL.
    redirections: HashMap<String, String>,
    /// Reverse index of the redirections map: normalized target URL →
    /// sources redirecting (directly) into it. Lets `register_download`
    /// backfill `url_to_local` for redirect sources whose target is
    /// downloaded AFTER the redirect was registered (review bug#3 —
    /// `register_redirection` runs at redirect-follow time, when the
    /// target cannot have been downloaded yet, so its backfill branch
    /// never fired and `--convert-links` never rewrote links pointing
    /// at redirect sources).
    redirect_sources: HashMap<String, Vec<String>>,
    /// Combined mapping: normalized URL → local file path (including redirected URLs).
    url_to_local: HashMap<String, PathBuf>,
    /// Local paths of files whose Content-Type was text/html — the
    /// authoritative "convertible document" set for --convert-links,
    /// mirroring wget's downloaded_html_set (convert.c:197-198). Extension
    /// guesses miss pages saved as `index.php` or extensionless.
    html_files: std::collections::HashSet<PathBuf>,
    /// Local paths of files whose Content-Type was text/css
    /// (wget's downloaded_css_set).
    css_files: std::collections::HashSet<PathBuf>,
}

impl DownloadRegistry {
    /// Create a new empty download registry.
    ///
    /// # Returns
    ///
    /// A new `DownloadRegistry` instance with empty mappings.
    pub fn new() -> Self {
        DownloadRegistry {
            downloads: HashMap::new(),
            redirections: HashMap::new(),
            redirect_sources: HashMap::new(),
            url_to_local: HashMap::new(),
            html_files: std::collections::HashSet::new(),
            css_files: std::collections::HashSet::new(),
        }
    }

    /// Register a successful download mapping a URL to a local file path.
    ///
    /// The URL is normalized (fragment removed) before being stored.
    /// Both the `downloads` and `url_to_local` maps are updated.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL that was downloaded.
    /// * `local_file` - The local filesystem path where the file was saved.
    pub fn register_download(&mut self, url: &str, local_file: &Path) {
        let normalized = normalize_url(url);
        self.downloads
            .insert(normalized.clone(), local_file.to_path_buf());
        self.url_to_local
            .insert(normalized.clone(), local_file.to_path_buf());
        // Review bug#3: backfill url_to_local for every redirect source
        // whose chain terminates at this (newly) downloaded URL. wget
        // registers redirections after the target download completes
        // (retr.c:1131-1136), so its conversion map is always complete;
        // we register at redirect-follow time — before the target exists —
        // so the mapping must be completed here instead.
        self.backfill_redirections(&normalized, local_file);
    }

    /// Map every redirect source whose chain ends at `target` to
    /// `local_file`, propagating through multi-hop chains (a→b→c: when c
    /// downloads, both b and a map to c's local file).
    fn backfill_redirections(&mut self, target: &str, local_file: &Path) {
        let mut stack = vec![target.to_string()];
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        seen.insert(target.to_string());
        while let Some(current) = stack.pop() {
            let Some(sources) = self.redirect_sources.get(&current) else {
                continue;
            };
            for src in sources.clone() {
                self.url_to_local
                    .insert(src.clone(), local_file.to_path_buf());
                if seen.insert(src.clone()) {
                    // Other sources redirect into this source: propagate.
                    stack.push(src);
                }
            }
        }
    }

    /// Removes a download registration.
    ///
    /// 架构 C3：robots.txt 内部抓取的注册项撤销——防止 -k 转换指向
    /// 已删除的临时文件。
    pub fn remove_download(&mut self, url: &str) {
        let normalized = normalize_url(url);
        self.downloads.remove(&normalized);
        self.url_to_local.remove(&normalized);
        // 架构 C3 补全（审查 §4.6-M13）：robots.txt 经 retrieve() 注册
        // 后仅从 downloads 移除会残留①url_to_local 指向已删除的临时
        // 文件、②redirections 入向键使页面链接的 robots URL 永远被判
        // visited 不再抓取。三表同删 + 反向索引清理。
        self.redirect_sources.retain(|_, sources| {
            sources.retain(|s| s != &normalized);
            !sources.is_empty()
        });
        self.redirections.remove(&normalized);
    }

    /// Mark a local path as HTML (Content-Type text/html).
    pub fn mark_html(&mut self, local_file: &Path) {
        self.html_files.insert(local_file.to_path_buf());
    }

    /// Mark a local path as CSS (Content-Type text/css).
    pub fn mark_css(&mut self, local_file: &Path) {
        self.css_files.insert(local_file.to_path_buf());
    }

    /// Whether this local path was downloaded with an HTML Content-Type.
    pub fn is_html(&self, local_file: &Path) -> bool {
        self.html_files.contains(local_file)
    }

    /// Whether this local path was downloaded with a CSS Content-Type.
    pub fn is_css(&self, local_file: &Path) -> bool {
        self.css_files.contains(local_file)
    }

    /// Register a URL redirection from one URL to another.
    ///
    /// When a URL redirects to another URL that has already been downloaded,
    /// the source URL is mapped to the same local file as the target URL.
    /// This enables proper link conversion for redirected resources.
    ///
    /// # Arguments
    ///
    /// * `from` - The source URL that redirected.
    /// * `to` - The target URL of the redirection.
    pub fn register_redirection(&mut self, from: &str, to: &str) {
        let normalized_from = normalize_url(from);
        let normalized_to = normalize_url(to);
        if let Some(local) = self.downloads.get(&normalized_to).cloned() {
            self.url_to_local.insert(normalized_from.clone(), local);
        }
        self.redirections
            .insert(normalized_from.clone(), normalized_to.clone());
        self.redirect_sources
            .entry(normalized_to)
            .or_default()
            .push(normalized_from);
    }

    /// Get the local file path for a URL, if it has been downloaded.
    ///
    /// This checks the combined `url_to_local` map, which includes both
    /// direct downloads and redirected URLs.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to look up.
    ///
    /// # Returns
    ///
    /// `Some(&PathBuf)` if the URL has been downloaded, `None` otherwise.
    pub fn get_local(&self, url: &str) -> Option<&PathBuf> {
        self.url_to_local.get(&normalize_url(url))
    }

    /// Check if a URL has been directly downloaded.
    ///
    /// This only checks the `downloads` map, not redirections.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to check.
    ///
    /// # Returns
    ///
    /// `true` if the URL has been downloaded, `false` otherwise.
    pub fn is_downloaded(&self, url: &str) -> bool {
        self.downloads.contains_key(&normalize_url(url))
    }

    /// Check if a URL has been visited (downloaded or redirected).
    ///
    /// This checks both the `downloads` and `redirections` maps.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to check.
    ///
    /// # Returns
    ///
    /// `true` if the URL has been visited, `false` otherwise.
    pub fn is_visited(&self, url: &str) -> bool {
        let normalized = normalize_url(url);
        self.downloads.contains_key(&normalized) || self.redirections.contains_key(&normalized)
    }

    /// Get a reference to the URL-to-local-path mapping.
    ///
    /// This returns the combined map including both direct downloads
    /// and redirected URLs.
    ///
    /// # Returns
    ///
    /// A reference to the internal `HashMap<String, PathBuf>`.
    pub fn url_to_local_map(&self) -> &HashMap<String, PathBuf> {
        &self.url_to_local
    }

    /// Get all URL to local path mappings as owned HashMap with String values.
    ///
    /// This is useful for serialization or when owned data is needed.
    /// Path values are converted to strings using `to_string_lossy()`.
    ///
    /// # Returns
    ///
    /// A `HashMap<String, String>` containing all URL-to-path mappings.
    pub fn get_all_mappings(&self) -> HashMap<String, String> {
        self.url_to_local
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string_lossy().to_string()))
            .collect()
    }

    /// Resolve a URL through any registered redirections.
    ///
    /// Follows the chain of redirections until a non-redirecting URL is found.
    /// Detects and breaks cycles to prevent infinite loops.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to resolve.
    ///
    /// # Returns
    ///
    /// `Some(String)` containing the final target URL if the input URL
    /// redirects, `None` if the URL does not redirect.
    pub fn resolve_redirect(&self, url: &str) -> Option<String> {
        let mut current = normalize_url(url);
        let mut seen = std::collections::HashSet::new();
        while let Some(target) = self.redirections.get(&current) {
            if seen.contains(target) {
                break;
            }
            seen.insert(target.clone());
            current = target.clone();
        }
        if current == normalize_url(url) {
            None
        } else {
            Some(current)
        }
    }
}

/// Normalize a URL by removing the fragment identifier.
///
/// URLs that differ only in their fragment (e.g., `http://example.com/page#section1`
/// and `http://example.com/page#section2`) should be treated as the same resource
/// for download purposes.
///
/// # Arguments
///
/// * `url` - The URL to normalize.
///
/// # Returns
///
/// The URL with leading/trailing whitespace removed and the fragment identifier
/// (everything from `#` onwards) stripped.
fn normalize_url(url: &str) -> String {
    ut_core::url::strip_fragment(url.trim()).to_string()
}

#[cfg(test)]
mod redirect_backfill_tests {
    use super::DownloadRegistry;
    use std::path::PathBuf;

    /// 回归（审查高危#3）：register_redirection 在重定向跟随时刻调用，
    /// 此时目标必然尚未下载，其回填分支永不命中；目标随后下载时必须
    /// 反向补全 url_to_local，否则 --convert-links 无法改写指向重定向
    /// 源的链接（wget 在 retr.c:1131-1136 于目标下载完成后才注册重定向，
    /// 依赖注册时序；此处在下载注册时补齐）。
    #[test]
    fn download_after_redirect_maps_source_to_local() {
        let mut reg = DownloadRegistry::new();
        // 重定向先注册：此刻 target 尚未下载，旧代码 source 拿不到映射。
        reg.register_redirection("http://a/old", "http://a/new");
        assert!(reg.get_local("http://a/old").is_none());

        // 目标下载：source 必须立即获得同一本地文件。
        reg.register_download("http://a/new", &PathBuf::from("new.html"));
        assert_eq!(
            reg.get_local("http://a/old"),
            Some(&PathBuf::from("new.html"))
        );
        // 目标自身映射不受影响。
        assert_eq!(
            reg.get_local("http://a/new"),
            Some(&PathBuf::from("new.html"))
        );
    }

    #[test]
    fn multi_hop_chain_backfills_all_sources() {
        let mut reg = DownloadRegistry::new();
        reg.register_redirection("http://a/one", "http://a/two");
        reg.register_redirection("http://a/two", "http://a/three");
        reg.register_download("http://a/three", &PathBuf::from("three.html"));
        // 链条逐级传播：one → two → three 都应映射到 three.html。
        assert_eq!(
            reg.get_local("http://a/two"),
            Some(&PathBuf::from("three.html"))
        );
        assert_eq!(
            reg.get_local("http://a/one"),
            Some(&PathBuf::from("three.html"))
        );
    }

    #[test]
    fn redirect_to_already_downloaded_target_still_maps() {
        let mut reg = DownloadRegistry::new();
        reg.register_download("http://a/new", &PathBuf::from("new.html"));
        // 目标已下载后的重定向注册：原有回填分支（保留验证）。
        reg.register_redirection("http://a/old", "http://a/new");
        assert_eq!(
            reg.get_local("http://a/old"),
            Some(&PathBuf::from("new.html"))
        );
    }

    #[test]
    fn redirect_target_never_downloaded_yields_no_local_mapping() {
        let mut reg = DownloadRegistry::new();
        reg.register_redirection("http://a/old", "http://a/gone");
        assert!(reg.get_local("http://a/old").is_none());
        assert!(reg.is_visited("http://a/old"));
    }
}
