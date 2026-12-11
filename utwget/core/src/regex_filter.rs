//! URL filtering for recursive downloads.
//!
//! This module provides various URL filters for controlling which URLs
//! are followed during recursive downloads, including pattern matching,
//! domain restrictions, and scheme filtering.

use crate::url::ParsedUrl;
use regex::Regex;

/// Trait for URL filtering.
///
/// Implementations determine whether a URL should be accepted
/// during recursive downloads.
pub trait UrlFilter: Send + Sync {
    /// Checks if a URL should be accepted.
    ///
    /// # Arguments
    ///
    /// * `url` - The full URL to check.
    /// * `filename` - The filename portion of the URL.
    ///
    /// # Returns
    ///
    /// `true` if the URL should be accepted, `false` to reject it.
    fn is_accepted(&self, url: &str, filename: &str) -> bool;
}

/// A composite filter that combines multiple filters.
///
/// A URL is accepted only if all contained filters accept it.
///
/// Filters are tagged with a "leaf rule" flag: leaf rules (`-A`/`-R` glob
/// patterns) are the ones GNU wget exempts for non-leaf HTML documents and
/// directories (recur.c:695-720), while structural rules (domains,
/// regexes, include/exclude directories) always apply.
pub struct CompositeFilter {
    /// The filters to apply, with their leaf-rule tags.
    filters: Vec<(Box<dyn UrlFilter>, bool)>,
}

impl CompositeFilter {
    /// Creates a new empty composite filter.
    ///
    /// # Returns
    ///
    /// A new `CompositeFilter` with no filters.
    pub fn new() -> Self {
        CompositeFilter {
            filters: Vec::new(),
        }
    }

    /// Adds a filter to the composite.
    ///
    /// # Arguments
    ///
    /// * `filter` - The filter to add.
    pub fn add<F: UrlFilter + 'static>(&mut self, filter: F) {
        self.filters.push((Box::new(filter), false));
    }

    /// Adds a "leaf rule" filter to the composite.
    ///
    /// Leaf rules (`-A`/`-R` glob patterns) may be skipped for non-leaf
    /// HTML documents — see [`CompositeFilter::is_accepted_html_exempt`].
    ///
    /// # Arguments
    ///
    /// * `filter` - The filter to add.
    pub fn add_leaf_rule<F: UrlFilter + 'static>(&mut self, filter: F) {
        self.filters.push((Box::new(filter), true));
    }
}

impl CompositeFilter {
    /// Checks acceptance with GNU wget's non-leaf-HTML exemption.
    ///
    /// When `non_leaf_html` is `true`, leaf rules (`-A`/`-R` globs) are
    /// skipped while structural filters (domains, regexes, directories)
    /// still apply. Mirrors wget's download_child rule 6 (recur.c:695-720).
    ///
    /// # Arguments
    ///
    /// * `url` - The full URL to check.
    /// * `filename` - The filename portion of the URL.
    /// * `non_leaf_html` - Whether this URL is a non-leaf HTML document.
    pub fn is_accepted_html_exempt(&self, url: &str, filename: &str, non_leaf_html: bool) -> bool {
        self.filters
            .iter()
            .all(|(f, leaf)| (non_leaf_html && *leaf) || f.is_accepted(url, filename))
    }
}

impl UrlFilter for CompositeFilter {
    fn is_accepted(&self, url: &str, filename: &str) -> bool {
        self.filters
            .iter()
            .all(|(f, _)| f.is_accepted(url, filename))
    }
}

impl Default for CompositeFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// Accept filter using glob patterns.
///
/// URLs are accepted if their filename matches any of the patterns.
pub struct PatternAcceptFilter {
    /// Glob patterns to match.
    patterns: Vec<String>,
    /// Whether matching is case-insensitive (--ignore-case)。
    ignore_case: bool,
    /// Pre-lowercased patterns (only used when `ignore_case`).
    patterns_lc: Vec<String>,
}

impl PatternAcceptFilter {
    /// Creates a new pattern accept filter.
    ///
    /// # Arguments
    ///
    /// * `patterns` - Glob patterns to accept (e.g., "*.html").
    /// * `ignore_case` - Case-insensitive matching (--ignore-case)。
    ///   GNU wget 默认大小写**敏感**（审查 §4.1：此前硬编码不敏感，
    ///   默认行为与 wget 相反）。
    pub fn new(patterns: Vec<String>, ignore_case: bool) -> Self {
        // 预折小写避免每次匹配的重复分配（仅 ignore_case 路径使用）。
        let patterns_lc = if ignore_case {
            patterns.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            Vec::new()
        };
        PatternAcceptFilter {
            patterns,
            ignore_case,
            patterns_lc,
        }
    }
}

impl UrlFilter for PatternAcceptFilter {
    fn is_accepted(&self, _url: &str, filename: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        if self.ignore_case {
            let filename_lc = filename.to_ascii_lowercase();
            self.patterns_lc
                .iter()
                .any(|p| pattern_matches(p, &filename_lc))
        } else {
            self.patterns.iter().any(|p| pattern_matches(p, filename))
        }
    }
}

/// Reject filter using glob patterns.
///
/// URLs are rejected if their filename matches any of the patterns.
pub struct PatternRejectFilter {
    /// Glob patterns to reject.
    patterns: Vec<String>,
    /// Whether matching is case-insensitive (--ignore-case)。
    ignore_case: bool,
    /// Pre-lowercased patterns (only used when `ignore_case`).
    patterns_lc: Vec<String>,
}

impl PatternRejectFilter {
    /// Creates a new pattern reject filter.
    ///
    /// # Arguments
    ///
    /// * `patterns` - Glob patterns to reject (e.g., "*.jpg").
    /// * `ignore_case` - Case-insensitive matching (--ignore-case)。
    pub fn new(patterns: Vec<String>, ignore_case: bool) -> Self {
        let patterns_lc = if ignore_case {
            patterns.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            Vec::new()
        };
        PatternRejectFilter {
            patterns,
            ignore_case,
            patterns_lc,
        }
    }
}

impl UrlFilter for PatternRejectFilter {
    fn is_accepted(&self, _url: &str, filename: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        if self.ignore_case {
            let filename_lc = filename.to_ascii_lowercase();
            !self
                .patterns_lc
                .iter()
                .any(|p| pattern_matches(p, &filename_lc))
        } else {
            !self.patterns.iter().any(|p| pattern_matches(p, filename))
        }
    }
}

/// GNU in_acclist 的单模式匹配（utils.c:1186-1236，acceptable 路径
/// backward=true）：通配符模式按 fnmatch 匹配；**无通配符模式按后缀
/// match_tail 匹配**——`-A jpg` ≙ `*.jpg`（utils.c:1195-1210）。
/// 此前无通配符时是全等匹配，`utwget -r -A jpg` 失配所有文件。
/// `pattern` 与 `filename` 必须同大小写形式（ignore_case 路径两侧已
/// 预折小写，等价 GNU match_tail 的 fold_case）。
fn pattern_matches(pattern: &str, filename: &str) -> bool {
    if has_wildcards(pattern) {
        glob_match(filename, pattern)
    } else {
        filename.ends_with(pattern)
    }
}

/// Accept filter using regular expressions.
///
/// URLs are accepted if their filename matches the regex pattern.
pub struct RegexAcceptFilter {
    /// The compiled regex pattern.
    regex: Option<Regex>,
}

impl RegexAcceptFilter {
    /// Creates a new regex accept filter.
    ///
    /// # Arguments
    ///
    /// * `pattern` - The regex pattern to match.
    ///
    /// # Returns
    ///
    /// `Ok(RegexAcceptFilter)` if the pattern compiles, or a regex error.
    ///
    /// # Errors
    ///
    /// Returns an error if the regex pattern is invalid.
    pub fn new(pattern: &str) -> std::result::Result<Self, regex::Error> {
        Ok(RegexAcceptFilter {
            regex: Some(Regex::new(pattern)?),
        })
    }
}

impl UrlFilter for RegexAcceptFilter {
    // 审查 §4.3-M2：--accept-regex 匹配**完整 URL**（GNU accept_url
    // utils.c:1076-1084 对整个 URL 串做 regexec，与 -A glob 的
    // basename 匹配 acceptable() 不同）——此前只匹配 filename，
    // `--accept-regex '^https://.*\.css$'` 这类按 URL 结构写的
    // 正则全部失配。
    fn is_accepted(&self, url: &str, _filename: &str) -> bool {
        match &self.regex {
            Some(re) => re.is_match(url),
            None => true,
        }
    }
}

/// Reject filter using regular expressions.
///
/// URLs are rejected if the **full URL** matches the regex pattern
/// (GNU accept_url semantics, utils.c:1076-1084).
pub struct RegexRejectFilter {
    /// The compiled regex pattern.
    regex: Option<Regex>,
}

impl RegexRejectFilter {
    /// Creates a new regex reject filter.
    ///
    /// # Arguments
    ///
    /// * `pattern` - The regex pattern to match.
    ///
    /// # Returns
    ///
    /// `Ok(RegexRejectFilter)` if the pattern compiles, or a regex error.
    ///
    /// # Errors
    ///
    /// Returns an error if the regex pattern is invalid.
    pub fn new(pattern: &str) -> std::result::Result<Self, regex::Error> {
        Ok(RegexRejectFilter {
            regex: Some(Regex::new(pattern)?),
        })
    }
}

impl UrlFilter for RegexRejectFilter {
    // 审查 §4.3-M2：--reject-regex 匹配完整 URL（同 accept 一侧）。
    fn is_accepted(&self, url: &str, _filename: &str) -> bool {
        match &self.regex {
            Some(re) => !re.is_match(url),
            None => true,
        }
    }
}

/// Domain restriction filter.
///
/// URLs are accepted only if their host is in the allowed domains list
/// and not in the excluded domains list.
pub struct DomainFilter {
    /// Allowed domains.
    domains: Vec<String>,
    /// Excluded domains.
    exclude: Vec<String>,
}

impl DomainFilter {
    /// Creates a new domain filter.
    ///
    /// # Arguments
    ///
    /// * `domains` - Domains to allow (empty means all allowed).
    /// * `exclude` - Domains to exclude.
    pub fn new(domains: Vec<String>, exclude: Vec<String>) -> Self {
        DomainFilter { domains, exclude }
    }
}

impl UrlFilter for DomainFilter {
    fn is_accepted(&self, url: &str, _filename: &str) -> bool {
        let host = match url_to_host(url) {
            Some(h) => h,
            None => return true,
        };
        if self.domains.is_empty() {
            return true;
        }
        let host_lc = host.to_ascii_lowercase();
        let accepted = self.domains.iter().any(|d| {
            let d_lc = d.to_ascii_lowercase();
            host_lc == d_lc
                || host_lc.ends_with(&format!(".{}", d_lc))
                || d_lc.starts_with('.') && host_lc.ends_with(&d_lc)
        });
        if !accepted {
            return false;
        }
        !self.exclude.iter().any(|d| {
            let d_lc = d.to_ascii_lowercase();
            host_lc == d_lc
                || host_lc.ends_with(&format!(".{}", d_lc))
                || d_lc.starts_with('.') && host_lc.ends_with(&d_lc)
        })
    }
}

/// Match a directory pattern against a directory path, matching GNU wget's
/// `dir_matches_p` in utils.c:1108.
///
/// If the pattern has wildcards, uses glob matching with `FNM_PATHNAME`
/// semantics (i.e., `*` does not cross `/` boundaries).  Otherwise, uses
/// `subdir_p` prefix matching.
fn dir_matches(pattern: &str, dir: &str) -> bool {
    // Remove leading '/' from both pattern and dir (GNU wget does this).
    let p = pattern.strip_prefix('/').unwrap_or(pattern);
    let d = dir.strip_prefix('/').unwrap_or(dir);

    if has_wildcards(p) {
        // Glob match with FNM_PATHNAME: '*' does not cross '/'
        glob_match_pathname(d, p)
    } else {
        subdir_p(p, d)
    }
}

/// Check if `d2` is a subdirectory of `d1` (prefix match, matching GNU
/// wget's `subdir_p` in utils.c:1090).
///
/// Returns `true` if `d2` starts with `d1` and is either exactly `d1` or
/// continues with a `/` separator.
fn subdir_p(d1: &str, d2: &str) -> bool {
    if d1.is_empty() {
        return true;
    }
    let (mut i1, mut i2) = (0usize, 0usize);
    while i1 < d1.len() && i2 < d2.len() && d1.as_bytes()[i1] == d2.as_bytes()[i2] {
        i1 += 1;
        i2 += 1;
    }
    i1 == d1.len() && (i2 == d2.len() || d2.as_bytes().get(i2) == Some(&b'/'))
}

/// GNU has_wildcards_p（utils.c:1238-1241）：模式含 `* ? [ ]` 之一即
/// 视为通配符模式——-A/-R 模式与目录模式共用同一判据（审查 P0-2
/// 补齐 `]`：`dir[1]` 这类含 `]` 的目录模式此前走前缀匹配而非 glob）。
fn has_wildcards(p: &str) -> bool {
    p.contains('*') || p.contains('?') || p.contains('[') || p.contains(']')
}

/// Glob matching with FNM_PATHNAME semantics: `*` does not cross `/`,
/// `?` does not match `/`.  This mirrors `fnmatch(..., FNM_PATHNAME)`.
fn glob_match_pathname(text: &str, pattern: &str) -> bool {
    glob_match_pathname_bytes(text.as_bytes(), pattern.as_bytes(), 0, 0)
}

fn glob_match_pathname_bytes(t: &[u8], p: &[u8], ti: usize, pi: usize) -> bool {
    let mut ti = ti;
    let mut pi = pi;

    loop {
        if pi >= p.len() {
            return ti >= t.len();
        }
        match p[pi] {
            b'*' => {
                // Skip consecutive '*'
                let mut next_pi = pi + 1;
                while next_pi < p.len() && p[next_pi] == b'*' {
                    next_pi += 1;
                }
                if next_pi >= p.len() {
                    return true; // trailing '*' matches everything
                }
                // '*' does not cross '/' in FNM_PATHNAME mode
                let mut backtrack_ti = ti;
                loop {
                    if glob_match_pathname_bytes(t, p, backtrack_ti, next_pi) {
                        return true;
                    }
                    if backtrack_ti >= t.len() || t[backtrack_ti] == b'/' {
                        return false;
                    }
                    backtrack_ti += 1;
                }
            }
            b'?' => {
                // '?' matches any single char except '/' in FNM_PATHNAME
                if ti >= t.len() || t[ti] == b'/' {
                    return false;
                }
                ti += 1;
                pi += 1;
            }
            b'[' => {
                if ti >= t.len() || t[ti] == b'/' {
                    return false;
                }
                if let Some((matched, consumed)) = match_class(t[ti], p, pi) {
                    if !matched {
                        return false;
                    }
                    pi = consumed;
                    ti += 1;
                } else {
                    // Malformed class — treat '[' literally
                    if ti >= t.len() || t[ti] != b'[' {
                        return false;
                    }
                    ti += 1;
                    pi += 1;
                }
            }
            c => {
                if ti >= t.len() || t[ti] != c {
                    return false;
                }
                ti += 1;
                pi += 1;
            }
        }
    }
}

/// Include directory filter (--include-directories / -I).
///
/// A URL is accepted if its path matches (or is a subdirectory of) any
/// pattern in the include list.  If the list is empty, all directories
/// are accepted.

pub struct IncludeDirectoryFilter {
    /// Patterns to match (glob or prefix).
    patterns: Vec<String>,
}

impl IncludeDirectoryFilter {
    /// Creates a new include directory filter.
    pub fn new(patterns: Vec<String>) -> Self {
        IncludeDirectoryFilter { patterns }
    }
}

impl UrlFilter for IncludeDirectoryFilter {
    fn is_accepted(&self, url: &str, _filename: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let dir = url_to_path(url);
        self.patterns.iter().any(|p| dir_matches(p, &dir))
    }
}

/// Exclude directory filter (--exclude-directories / -X).
///
/// A URL is rejected if its path matches (or is a subdirectory of) any
/// pattern in the exclude list.  If the list is empty, all directories
/// are accepted.
pub struct ExcludeDirectoryFilter {
    /// Patterns to match (glob or prefix).
    patterns: Vec<String>,
}

impl ExcludeDirectoryFilter {
    /// Creates a new exclude directory filter.
    pub fn new(patterns: Vec<String>) -> Self {
        ExcludeDirectoryFilter { patterns }
    }
}

impl UrlFilter for ExcludeDirectoryFilter {
    fn is_accepted(&self, url: &str, _filename: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let dir = url_to_path(url);
        !self.patterns.iter().any(|p| dir_matches(p, &dir))
    }
}

/// Extracts the directory path from a URL string (everything except the
/// filename, the query, and the fragment).
fn url_to_path(url: &str) -> String {
    // Strip scheme://host
    let path = if let Some(pos) = url.find("://") {
        let after_scheme = &url[pos + 3..];
        // Find the first '/' after the host
        if let Some(slash) = after_scheme.find('/') {
            &after_scheme[slash..]
        } else {
            "/"
        }
    } else {
        url
    };
    // Strip query and fragment
    let path = path.split(['?', '#']).next().unwrap_or(path);
    // Remove trailing filename (last path component) to get the directory
    if let Some(pos) = path.rfind('/') {
        &path[..pos]
    } else {
        path
    }
    .to_string()
}

/// Extracts the host from a URL string.
///
/// # Arguments
///
/// * `url` - The URL string.
///
/// # Returns
///
/// `Some(host)` if parsing succeeds, `None` otherwise.
fn url_to_host(url: &str) -> Option<String> {
    ParsedUrl::parse(url).ok().map(|u| u.host)
}

/// Implements glob pattern matching (fnmatch-style) over UTF-8 bytes.
///
/// Supports:
/// - `*` matches any sequence of characters (including empty)
/// - `?` matches any single character
/// - `[...]` character classes, including ranges (`[a-z]`) and
///   negation (`[!abc]` / `[^abc]`). A literal `]` can be matched by
///   placing it first (`[]abc]`).
///
/// Since glob metacharacters are ASCII, operating on bytes is safe for
/// ASCII filenames containing non-ASCII characters.
///
/// # Arguments
///
/// * `text` - The text to match.
/// * `pattern` - The glob pattern.
///
/// # Returns
///
/// `true` if the text matches the pattern.
pub fn glob_match(text: &str, pattern: &str) -> bool {
    glob_match_bytes(text.as_bytes(), pattern.as_bytes())
}

/// Test whether a single text byte matches a `[...]` class beginning at
/// `class_start` (pointing at the `[`). On return, `consumed` is the index
/// just past the closing `]`, or `None` if the class is malformed (no `]`).
fn match_class(t: u8, pattern: &[u8], start: usize) -> Option<(bool, usize)> {
    let mut i = start + 1; // skip '['
    let mut negate = false;
    if i < pattern.len() && (pattern[i] == b'!' || pattern[i] == b'^') {
        negate = true;
        i += 1;
    }
    let mut matched = false;
    let class_start = i;
    while i < pattern.len() {
        if pattern[i] == b']' {
            // A ']' at the very start (after optional !/^) is literal.
            if i == class_start {
                matched |= t == b']';
                i += 1;
                continue;
            }
            break;
        }
        // Range: a-z
        if i + 2 < pattern.len() && pattern[i + 1] == b'-' && pattern[i + 2] != b']' {
            let lo = pattern[i];
            let hi = pattern[i + 2];
            matched |= t >= lo && t <= hi;
            i += 3;
        } else {
            matched |= pattern[i] == t;
            i += 1;
        }
    }
    if i >= pattern.len() {
        // No closing ']' — malformed class; treat literally as '['
        return None;
    }
    // i points at ']'; consumed index is i + 1
    Some((matched ^ negate, i + 1))
}

fn glob_match_bytes(t: &[u8], p: &[u8]) -> bool {
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_ti = usize::MAX;
    let mut star_pi = 0usize;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                b'?' => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                b'*' => {
                    star_ti = ti;
                    star_pi = pi;
                    pi += 1;
                    continue;
                }
                b'[' => {
                    if let Some((matched, consumed)) = match_class(t[ti], p, pi) {
                        if matched {
                            ti += 1;
                            pi = consumed;
                            continue;
                        }
                    } else {
                        // Malformed class: treat '[' literally.
                        if p[pi] == t[ti] {
                            ti += 1;
                            pi += 1;
                            continue;
                        }
                    }
                }
                c => {
                    if c == t[ti] {
                        ti += 1;
                        pi += 1;
                        continue;
                    }
                }
            }
        }
        // Mismatch: backtrack to last '*' if any.
        if star_pi < p.len() && p[star_pi] == b'*' {
            star_ti += 1;
            ti = star_ti;
            pi = star_pi + 1;
            continue;
        }
        return false;
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod glob_match_tests {
    use super::glob_match;

    #[test]
    fn literal_match() {
        assert!(glob_match("file.txt", "file.txt"));
        assert!(!glob_match("file.txt", "file.dat"));
    }

    #[test]
    fn star_matches_any() {
        assert!(glob_match("anything", "*"));
        assert!(glob_match("report.csv", "*.csv"));
        assert!(glob_match("report.csv", "report*"));
        assert!(!glob_match("report.csv", "*.txt"));
    }

    #[test]
    fn question_matches_single() {
        assert!(glob_match("a", "?"));
        assert!(glob_match("file1", "file?"));
        assert!(!glob_match("file12", "file?"));
    }

    #[test]
    fn char_class_matches() {
        assert!(glob_match("a", "[abc]"));
        assert!(!glob_match("d", "[abc]"));
        assert!(glob_match("x", "[!abc]"));
        assert!(!glob_match("a", "[!abc]"));
        assert!(glob_match("5", "[0-9]"));
        assert!(!glob_match("a", "[0-9]"));
    }

    #[test]
    fn combined_glob() {
        assert!(glob_match("img_001.png", "img_*.[pP][nN][gG]"));
        assert!(glob_match("data-2024.tar", "data-[0-9]*.tar"));
    }

    #[test]
    fn empty_pattern() {
        assert!(glob_match("", ""));
        assert!(!glob_match("a", ""));
        assert!(glob_match("", "*"));
    }
}

/// 审查 §4.3-M2：--accept-regex/--reject-regex 匹配完整 URL 回归。
#[cfg(test)]
mod regex_url_filter_tests {
    use super::{RegexAcceptFilter, RegexRejectFilter, UrlFilter};

    #[test]
    fn accept_regex_matches_full_url_not_basename() {
        // 按 URL 结构写的正则必须命中完整 URL（GNU accept_url）；
        // 旧实现只匹配 basename，`^https://` 前缀正则全部失配。
        let f = RegexAcceptFilter::new(r"^https://.*\.css$").unwrap();
        assert!(f.is_accepted("https://example.com/static/style.css", "style.css"));
        assert!(!f.is_accepted("http://example.com/static/style.css", "style.css"));
        assert!(!f.is_accepted("https://example.com/static/style.txt", "style.txt"));
    }

    #[test]
    fn reject_regex_matches_full_url_not_basename() {
        let f = RegexRejectFilter::new(r"\.pdf$").unwrap();
        assert!(!f.is_accepted("https://example.com/doc.pdf", "doc.pdf"));
        assert!(f.is_accepted("https://example.com/doc.html", "doc.html"));
        // basename 恰好同名但 URL 不同——URL 才是匹配对象。
        assert!(f.is_accepted("https://example.com/pdf-viewer.html", "doc.pdf"));
    }
}
