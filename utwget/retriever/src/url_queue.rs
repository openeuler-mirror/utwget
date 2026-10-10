//! URL queue for recursive downloads.
//!
//! This module provides a breadth-first queue for URLs to be downloaded
//! during recursive retrieval. It tracks visited URLs to prevent duplicates
//! and enforces maximum depth limits.
//!
//! There is deliberately NO queue-size cap (GNU wget parity — the previous
//! 10,000-entry hard cap silently dropped everything past the limit on
//! large sites). Memory note: each queued entry costs ~200-400 bytes and
//! the `blacklist` set grows unbounded regardless, so a hostile page with
//! millions of unique links can consume memory in both utwget and wget
//! alike; users who need a bound should use `--quota` (byte limit) or
//! `--level` (depth limit).

use std::collections::{HashSet, VecDeque};

/// Entry in the URL queue representing a URL to be downloaded.
#[derive(Debug, Clone)]
pub struct QueueEntry {
    /// The URL to download.
    pub url: String,
    /// The referer URL where this link was found.
    pub referer: Option<String>,
    /// Recursion depth (0 for starting URL).
    pub depth: u32,
    /// Whether the URL is expected to be HTML content.
    pub expect_html: bool,
    /// Whether the URL is expected to be CSS content.
    pub expect_css: bool,
    /// Number of redirects followed to reach this URL. Bounded by
    /// `--max-redirect`: without it a server returning an unbounded chain
    /// of distinct (non-repeating) redirect URLs makes the recursive crawl
    /// never terminate (arch 6.3-4). Defaults to 0 for seed entries.
    pub redirect_count: u32,
    /// Whether this entry is an inline page requisite (`-p`): images,
    /// stylesheets, scripts. GNU wget fetches requisites of leaf pages
    /// even beyond the depth limit (recur.c dash_p_leaf_HTML), so the
    /// queue allows these entries to overstep `max_depth` by exactly one
    /// level. Defaults to false.
    pub inline_requisite: bool,
    /// Whether this entry is a REDIRECT TARGET re-queued after a 3xx
    /// (审查 §3.2-M7). GNU wget follows redirects INSIDE retrieve_url
    /// (retr.c) and never re-applies the robots/acc-rej filters to the
    /// target; our queue-based model re-pop the target, so this flag
    /// exempts it from the pop-time robots/acc-rej checks (only
    /// is_visited and max-redirect still apply). Defaults to false.
    pub redirect_follow: bool,
}

impl QueueEntry {
    /// Create a seed/child entry with zero redirects followed.
    pub fn new(url: String, referer: Option<String>, depth: u32) -> Self {
        QueueEntry {
            url,
            referer,
            depth,
            expect_html: false,
            expect_css: false,
            redirect_count: 0,
            inline_requisite: false,
            redirect_follow: false,
        }
    }
}

/// Queue of URLs to be downloaded with deduplication and depth limiting.
///
/// The `UrlQueue` maintains a FIFO queue of URLs to download and a set
/// of already-visited URLs to prevent duplicate downloads. URLs are
/// normalized by removing fragment identifiers before comparison.
///
/// # Example
///
/// ```
/// use ut_retriever::url_queue::{UrlQueue, QueueEntry};
///
/// let mut queue = UrlQueue::new(Some(3));
/// // QueueEntry::new 填充默认字段；后续新增字段无需改动此示例
/// let mut entry = QueueEntry::new("http://example.com/".to_string(), None, 0);
/// entry.expect_html = true;
/// queue.push(entry);
///
/// while let Some(entry) = queue.pop() {
///     // Process entry
/// }
/// ```
#[derive(Debug)]
pub struct UrlQueue {
    /// FIFO queue of URLs waiting to be processed.
    queue: VecDeque<QueueEntry>,
    /// Set of normalized URLs that have been queued or processed.
    blacklist: HashSet<String>,
    /// Maximum recursion depth, if configured.
    max_depth: Option<u32>,
}

impl UrlQueue {
    /// Create a new URL queue with optional maximum depth.
    ///
    /// # Arguments
    ///
    /// * `max_depth` - Maximum recursion depth, or `None` for unlimited.
    ///
    /// # Returns
    ///
    /// A new `UrlQueue` instance.
    pub fn new(max_depth: Option<u32>) -> Self {
        UrlQueue {
            queue: VecDeque::new(),
            blacklist: HashSet::new(),
            max_depth,
        }
    }

    /// Add a URL entry to the queue.
    ///
    /// The URL is not added if:
    /// - It exceeds the maximum depth limit — except inline page
    ///   requisites (`-p`) exactly one level beyond, mirroring wget's
    ///   leaf-page requisite overstep (recur.c dash_p_leaf_HTML).
    /// - It has already been queued or processed (checked by normalized URL).
    ///
    /// # Arguments
    ///
    /// * `entry` - The queue entry to add.
    pub fn push(&mut self, entry: QueueEntry) {
        if let Some(md) = self.max_depth {
            // 审查 §4.6-M9：wget（recur.c:390-414）在 depth==reclevel+1
            // 的页面仍会**下载**其 inline 资源（frames 页 requisite），
            // depth==reclevel+2 才不下钻——即 -p 的第二个 pseudo-level。
            // 此前只放行 md+1，md+2 直接丢弃。inline 入队判定
            //（dash_p_leaf）已在递归循环限制下钻，队列侧放宽到 md+2。
            let requisite_overstep = entry.inline_requisite && entry.depth <= md.saturating_add(2);
            if entry.depth > md && !requisite_overstep {
                return;
            }
        }
        let normalized = normalize(&entry.url);
        if self.blacklist.contains(&normalized) {
            return;
        }
        self.blacklist.insert(normalized);
        self.queue.push_back(entry);
    }

    /// Remove and return the next URL entry from the queue.
    ///
    /// # Returns
    ///
    /// `Some(QueueEntry)` if the queue is non-empty, `None` otherwise.
    pub fn pop(&mut self) -> Option<QueueEntry> {
        self.queue.pop_front()
    }

    /// Check if a URL has been visited.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to check.
    ///
    /// # Returns
    ///
    /// `true` if the URL has been queued or processed, `false` otherwise.
    pub fn is_visited(&self, url: &str) -> bool {
        self.blacklist.contains(&normalize(url))
    }

    /// Mark a URL as visited without adding it to the queue.
    ///
    /// This is useful for URLs that should be excluded from processing
    /// but still counted as visited.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to mark as visited.
    pub fn mark_visited(&mut self, url: &str) {
        self.blacklist.insert(normalize(url));
    }

    /// Get the number of URLs waiting in the queue.
    ///
    /// # Returns
    ///
    /// The number of pending queue entries.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Check if the queue is empty.
    ///
    /// # Returns
    ///
    /// `true` if no URLs are waiting, `false` otherwise.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Clear the queue and visited set.
    ///
    /// Removes all pending entries and forgets all visited URLs.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.blacklist.clear();
    }

    /// Get the total number of URLs that have been visited.
    ///
    /// This includes both queued and processed URLs.
    ///
    /// # Returns
    ///
    /// The size of the visited set.
    pub fn visited_count(&self) -> usize {
        self.blacklist.len()
    }
}

/// Normalize a URL for deduplication.
///
/// Removes leading/trailing whitespace and the fragment identifier
/// (everything from `#` onwards). URLs that differ only in their
/// fragment are considered equivalent for download purposes.
///
/// # Arguments
///
/// * `url` - The URL to normalize.
///
/// # Returns
///
/// The normalized URL string.
fn normalize(url: &str) -> String {
    let url = url.trim();
    // Strip fragment, then an EMPTY query ("a?#/x" → "a?" → "a") —
    // wget canonicalizes empty queries away (url.c), so `a` and `a?`
    // dedup to one download. A trailing slash is kept distinct: `a` and
    // `a/` are different resources under HTTP semantics.
    let no_frag = ut_core::url::strip_fragment(url);
    let no_empty_query = match no_frag.strip_suffix('?') {
        Some(stripped) => stripped,
        None => no_frag,
    };
    // 架构 R6：host 大小写规范化——DNS 不区分大小写，页面同时出现
    // "Example.com/x" 与 "example.com/x" 时此前会重复下载（scheme 与
    // 路径保留原样：path 部分区分大小写）。
    if let Some(scheme_end) = no_empty_query.find("://") {
        let host_start = scheme_end + 3;
        let host_end = no_empty_query[host_start..]
            .find('/')
            .map(|i| host_start + i)
            .unwrap_or(no_empty_query.len());
        let host = &no_empty_query[host_start..host_end];
        // 跳过 user:pass@ 前缀，只规范化 host 段
        let host_only_start = host.rfind('@').map(|i| i + 1).unwrap_or(0);
        let (userinfo, host_only) = host.split_at(host_only_start);
        if let Some(port_pos) = host_only.rfind(':') {
            let (h, p) = host_only.split_at(port_pos);
            if p[1..].chars().all(|c| c.is_ascii_digit()) {
                // 审查 §4.6-L21：默认端口归一——http://x:80/ 与
                // http://x/ 是同一资源，此前分叉导致重复下载与
                // registry 键分叉（wget url.c 归一默认端口）。
                let default_port = match &no_empty_query[..scheme_end] {
                    "http" => Some(80),
                    "https" => Some(443),
                    _ => None,
                };
                if p[1..].parse::<u32>().ok() == default_port {
                    let sep = &no_empty_query[scheme_end..scheme_end + 3];
                    return format!(
                        "{}{}{}{}{}",
                        no_empty_query[..scheme_end].to_ascii_lowercase(),
                        sep,
                        userinfo,
                        h.to_ascii_lowercase(),
                        &no_empty_query[host_end..]
                    );
                }
                // 修复：有端口分支此前丢掉 `&no_empty_query[host_end..]`
                //（路径+query）——所有带端口号站点的 URL 被归一化成裸
                // host，递归爬取的种子下载后子链接全部被 is_visited
                // 误判拒绝（端到端测试 serial_recursive_unify_check
                // 揪出的预先存在 bug）。
                return format!(
                    "{}{}{}{}{}",
                    no_empty_query[..host_start].to_ascii_lowercase(),
                    userinfo,
                    h.to_ascii_lowercase(),
                    p,
                    &no_empty_query[host_end..]
                );
            }
        }
        return format!(
            "{}{}{}{}",
            no_empty_query[..host_start].to_ascii_lowercase(),
            userinfo,
            host_only.to_ascii_lowercase(),
            &no_empty_query[host_end..]
        );
    }
    no_empty_query.to_string()
}

#[cfg(test)]
mod normalize_tests {
    use super::*;

    /// 回归：有端口分支此前丢掉路径——带端口号站点的 URL 全部被归一
    /// 化成裸 host，递归爬取种子下载后子链接全部被 is_visited 误判
    /// 拒绝（端到端测试 serial_recursive_unify_check 揪出）。
    #[test]
    fn normalize_keeps_path_with_explicit_port() {
        assert_eq!(
            normalize("http://127.0.0.1:8080/index"),
            "http://127.0.0.1:8080/index"
        );
        assert_eq!(
            normalize("http://example.com:443/a/b?q=1"),
            "http://example.com:443/a/b?q=1"
        );
        // 无端口分支不受影响。
        assert_eq!(
            normalize("http://example.com/a/b"),
            "http://example.com/a/b"
        );
        // 归一化仍保留原有语义：host 小写、空 query 剥离、fragment 剥离。
        assert_eq!(
            normalize("HTTP://Example.COM:8080/x#frag"),
            "http://example.com:8080/x"
        );
        assert_eq!(
            normalize("http://example.com:8080/a?"),
            "http://example.com:8080/a"
        );
    }

    // R6：host 大小写规范化——同一页面中 "Example.com/x" 与
    // "example.com/x" 去重为一次下载
    #[test]
    fn host_case_is_normalized() {
        assert_eq!(
            normalize("HTTP://Example.COM/x"),
            normalize("http://example.com/x")
        );
    }

    #[test]
    fn path_case_is_preserved() {
        assert_ne!(normalize("http://x.com/A"), normalize("http://x.com/a"));
    }

    #[test]
    fn userinfo_and_port_survive_normalization() {
        assert_eq!(
            normalize("ftp://User:P%40ss@Example.com:2121/pub"),
            normalize("ftp://User:P%40ss@EXAMPLE.com:2121/pub")
        );
        // 非默认端口保留
        assert_ne!(normalize("http://x.com:8080/"), normalize("http://x.com/"));
    }
}
