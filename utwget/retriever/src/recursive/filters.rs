//! 递归下载的过滤器应用（审查 4.2a 拆分）。
//!
//! `is_subdir`（GNU subdir_p）与 `passes_acc_rej_rules`（-A/-R 规则
//! 的 GNU download_child rule 6 语义）。

use ut_core::url::ParsedUrl;
use ut_core::Config;

use super::has_html_suffix_p;

/// Check if `child_dir` is within the subtree of `start_dir`, matching GNU
/// wget's `subdir_p()` (src/utils.c). GNU wget stores directory paths *without*
/// a trailing slash, but Rust's `ParsedUrl::dir` keeps one, so trailing slashes
/// are trimmed before the byte-wise prefix comparison.
///
/// Returns `true` when `child_dir` equals `start_dir` or begins with
/// `start_dir` immediately followed by `/`. An empty `start_dir` (the site
/// root) matches every directory.
pub(super) fn is_subdir(start_dir: &str, child_dir: &str, ignore_case: bool) -> bool {
    let d1 = start_dir.trim_end_matches('/');
    let d2 = child_dir.trim_end_matches('/');
    if d1.is_empty() {
        return true;
    }
    let b1 = d1.as_bytes();
    let b2 = d2.as_bytes();
    let mut i = 0;
    if !ignore_case {
        while i < b1.len() && i < b2.len() && b1[i] == b2[i] {
            i += 1;
        }
    } else {
        while i < b1.len()
            && i < b2.len()
            && b1[i].to_ascii_lowercase() == b2[i].to_ascii_lowercase()
        {
            i += 1;
        }
    }
    i == b1.len() && (i == b2.len() || b2[i] == b'/')
}

/// Apply the -A/-R acc/rej rules the way GNU wget does (recur.c:695-720
/// download_child rule 6 + utils.c acceptable):
///
/// - glob patterns match the URL's **file (basename)** part, not the whole
///   URL (the previous code passed the full URL as the filename, so e.g.
///   `-A 'index*'` never matched);
/// - the rules are skipped entirely for directories (empty file part) and
///   for **non-leaf HTML** documents, which can lead to other files that do
///   need to be downloaded — a leaf is a child at the last allowed level;
///   `-p` always implies non-leaf because requisites may overstep the
///   depth limit;
/// - structural filters (domains, regexes, -I/-X) always apply.
pub(super) fn passes_acc_rej_rules(
    filter: &ut_core::regex_filter::CompositeFilter,
    url: &str,
    entry_depth: u32,
    config: &Config,
) -> bool {
    let file = ParsedUrl::parse(url).map(|p| p.file).unwrap_or_default();
    // Directories (no file name to match) are not subject to acc/rej.
    if file.is_empty() {
        return true;
    }
    let non_leaf_html = has_html_suffix_p(&file)
        && (config.recursive.max_level.is_none()
            // 审查 §3.2-M8：wget（recur.c:703-713）的 non-leaf 豁免按
            // 子深度为 child_depth ≤ reclevel-1，即 entry_depth <
            // max_level。旧实现写成 entry_depth+1 < max_level（等价
            // entry_depth ≤ max_level-2），在 depth==reclevel-1 这一层
            // 错误地施加了 -A/-R 过滤。
            || entry_depth < config.recursive.max_level.unwrap()
            || config.page_requisites);
    filter.is_accepted_html_exempt(url, &file, non_leaf_html)
}
