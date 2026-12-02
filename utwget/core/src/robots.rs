use crate::url::ParsedUrl;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A single rule from a robots.txt file, specifying whether a path is allowed or disallowed.
#[derive(Debug, Clone)]
pub struct RobotRule {
    /// The path pattern this rule applies to.
    pub path: String,
    /// Whether the path is allowed (`true`) or disallowed (`false`).
    pub allow: bool,
}

/// A group of rules in a robots.txt file that apply to one or more user agents.
#[derive(Debug, Clone)]
pub struct RobotGroup {
    /// The list of user agents this group applies to.
    pub user_agents: Vec<String>,
    /// The ordered list of allow/disallow rules.
    pub rules: Vec<RobotRule>,
    /// The crawl delay (in seconds) required by this group, if any.
    pub crawl_delay: Option<f64>,
}

/// The complete set of parsed directives from a robots.txt file.
#[derive(Debug, Clone)]
pub struct RobotSpecs {
    /// The groups (User-agent blocks) parsed from the file.
    pub groups: Vec<RobotGroup>,
    /// Global Sitemap directives (RFC 9309: Sitemap is not tied to any
    /// User-agent group).
    pub sitemaps: Vec<String>,
}

/// Cached robots.txt entry with fetch timestamp.
#[derive(Debug, Clone)]
struct CachedSpecs {
    specs: RobotSpecs,
    fetched_at: Instant,
}

/// Default TTL for cached robots.txt entries (1 hour).
const ROBOTS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Parses robots.txt content and caches the results per host.
///
/// Supports the following directives:
/// - `User-agent`
/// - `Disallow`
/// - `Allow`
/// - `Crawl-delay`
/// - `Sitemap`
#[derive(Debug, Clone, Default)]
pub struct RobotParser {
    /// Cache mapping hostnames (lowercased) to cached specs + fetch time.
    specs_cache: HashMap<String, CachedSpecs>,
    /// The user agent string used when matching agent-specific groups.
    user_agent: String,
}

impl RobotParser {
    /// Creates a new `RobotParser` with the given user agent string.
    pub fn new(user_agent: &str) -> Self {
        RobotParser {
            specs_cache: HashMap::new(),
            user_agent: user_agent.to_string(),
        }
    }

    /// Sets the user agent string used for matching agent-specific groups.
    pub fn set_user_agent(&mut self, agent: &str) {
        self.user_agent = agent.to_string();
    }

    /// Check if the cached robots.txt for `host` is stale (expired TTL).
    ///
    /// Returns `true` if the host has a cache entry that has exceeded the
    /// TTL, or `false` if the entry is fresh or doesn't exist. Callers can
    /// use this to decide whether to re-fetch robots.txt.
    pub fn is_stale(&self, host: &str) -> bool {
        let host_lc = host.to_ascii_lowercase();
        match self.specs_cache.get(&host_lc) {
            Some(c) => c.fetched_at.elapsed() > ROBOTS_CACHE_TTL,
            None => false,
        }
    }

    /// Invalidate the cached robots.txt entry for a host, forcing a re-fetch
    /// on the next `load`.
    pub fn invalidate(&mut self, host: &str) {
        self.specs_cache.remove(&host.to_ascii_lowercase());
    }

    /// Parses the raw text of a robots.txt file into a `RobotSpecs`.
    ///
    /// Lines starting with `#` are treated as comments and ignored. If no
    /// `User-agent` directives are found, a single catch-all group (`*`) with
    /// no rules is returned.
    ///
    /// # Arguments
    /// * `content` - The raw text content of a robots.txt file
    ///
    /// # Returns
    /// A `RobotSpecs` containing all parsed groups and their rules.
    pub fn parse(&mut self, content: &str) -> RobotSpecs {
        let mut groups: Vec<RobotGroup> = Vec::new();
        let mut current_group: Option<RobotGroup> = None;
        // Sitemap is a global directive, collected outside any group.
        let mut global_sitemaps: Vec<String> = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let (directive, value) = match line.split_once(':') {
                Some(pair) => (pair.0.trim(), pair.1.trim()),
                None => continue,
            };

            let directive_lc = directive.to_ascii_lowercase();

            match directive_lc.as_str() {
                "user-agent" => {
                    // Consecutive User-agent lines are merged into one group.
                    // A User-agent line after any rule directive (Disallow,
                    // Allow, etc.) starts a NEW group (RFC 9309).
                    if current_group.is_some()
                        && (!current_group.as_ref().unwrap().rules.is_empty()
                            || current_group.as_ref().unwrap().crawl_delay.is_some())
                    {
                        if let Some(g) = current_group.take() {
                            groups.push(g);
                        }
                    }
                    match &mut current_group {
                        Some(ref mut group) => {
                            group.user_agents.push(value.to_string());
                        }
                        None => {
                            current_group = Some(RobotGroup {
                                user_agents: vec![value.to_string()],
                                rules: Vec::new(),
                                crawl_delay: None,
                            });
                        }
                    }
                }
                "disallow" => {
                    if let Some(ref mut group) = current_group {
                        if value.is_empty() {
                            // Empty Disallow means "allow everything" per robots.txt spec
                            group.rules.push(RobotRule {
                                path: "/".to_string(),
                                allow: true,
                            });
                        } else {
                            group.rules.push(RobotRule {
                                path: value.to_string(),
                                allow: false,
                            });
                        }
                    }
                }
                "allow" => {
                    if let Some(ref mut group) = current_group {
                        group.rules.push(RobotRule {
                            path: value.to_string(),
                            allow: true,
                        });
                    }
                }
                "crawl-delay" => {
                    if let Some(ref mut group) = current_group {
                        if let Ok(delay) = value.parse::<f64>() {
                            group.crawl_delay = Some(delay);
                        }
                    }
                }
                "sitemap" => {
                    // Sitemap is a global directive (RFC 9309), not tied to
                    // any User-agent group. Collect it regardless of whether
                    // a group is currently open.
                    global_sitemaps.push(value.to_string());
                }
                _ => {}
            }
        }

        if let Some(group) = current_group {
            groups.push(group);
        }

        if groups.is_empty() {
            groups.push(RobotGroup {
                user_agents: vec!["*".to_string()],
                rules: Vec::new(),
                crawl_delay: None,
            });
        }

        RobotSpecs {
            groups,
            sitemaps: global_sitemaps,
        }
    }

    /// Parses the robots.txt content for the given host and caches the result.
    ///
    /// # Arguments
    /// * `host` - The hostname to associate the parsed rules with
    /// * `content` - The raw text content of the host's robots.txt file
    pub fn load(&mut self, host: &str, content: &str) {
        let specs = self.parse(content);
        self.specs_cache.insert(
            host.to_ascii_lowercase(),
            CachedSpecs {
                specs,
                fetched_at: Instant::now(),
            },
        );
    }

    /// Returns whether the given URL is allowed for the specified host according to
    /// the cached robots.txt rules.
    ///
    /// When more than one rule matches the path, the rule with the longest matching
    /// path takes precedence (most-specific-rule wins). If no cache entry exists for
    /// the host, `None` is returned. If no rules match, access is allowed (`Some(true)`).
    ///
    /// # Arguments
    /// * `host` - The hostname to look up
    /// * `url` - The URL whose path should be checked
    ///
    /// # Returns
    /// * `Some(true)` if the URL is allowed
    /// * `Some(false)` if the URL is disallowed
    /// * `None` if no cached rules exist for the host
    pub fn is_allowed(&self, host: &str, url: &str) -> Option<bool> {
        let host_lc = host.to_ascii_lowercase();
        let cached = self.specs_cache.get(&host_lc)?;
        // Return None if cache entry is stale (expired TTL).
        if cached.fetched_at.elapsed() > ROBOTS_CACHE_TTL {
            return None;
        }
        let specs = &cached.specs;

        let parsed = ParsedUrl::parse(url).ok()?;
        let path = &parsed.path;

        let mut best_group: Option<&RobotGroup> = None;
        let mut best_specificity: i32 = -1;

        for group in &specs.groups {
            for agent in &group.user_agents {
                // 架构 B2：UA 组匹配对齐 wget res.c:109-124——组 agent
                // 为 "*" 恒匹配；"wget" 组恒生效（utwget 是 wget 重实现，
                // robots 中常写的 User-agent: wget 规则是为它准备的，
                // 此前按完整 UA 字符串等值比较导致这些组失效而过度
                // 抓取）；其余按 token 匹配（UA 按 ' '/'/' 切分后与组
                // agent 忽略大小写比较，如 UA "Googlebot/1.0" 匹配
                // 组 "Googlebot"）。
                let ua_lc = self.user_agent.to_ascii_lowercase();
                let a_lc = agent.to_ascii_lowercase();
                let agent_match = a_lc == "*"
                    || a_lc == "wget"
                    || ua_lc
                        .split(|c| c == ' ' || c == '/')
                        .any(|t| t == a_lc);
                let specificity = if a_lc == "*" {
                    0
                } else if agent_match {
                    1
                } else {
                    -1
                };

                if agent_match && specificity > best_specificity {
                    best_group = Some(group);
                    best_specificity = specificity;
                }
            }
        }

        let group = match best_group {
            Some(g) => g,
            None => return Some(true),
        };

        // 架构 B1：GNU wget 的 res_match_path（res.c:461-476）按规则
        // 文件顺序取**第一个**匹配即生效——不是 Google 风格的最长匹配。
        // 对 "Allow: /tmp" + "Disallow: /tmp/x" 这类组合，两种策略对
        // /tmp/x 的结论相反。此处对齐 wget：首条匹配决定结果。
        for rule in &group.rules {
            if path_matches_rule(path, &rule.path) {
                return Some(rule.allow);
            }
        }

        // 无匹配规则：允许（res.c 默认 allow）。
        Some(true)
    }

    /// Returns the crawl delay for the specified host, if one is defined in the
    /// cached robots.txt content.
    ///
    /// The most specific user-agent match (exact match over wildcard) takes precedence.
    ///
    /// # Arguments
    /// * `host` - The hostname to look up
    ///
    /// # Returns
    /// The crawl delay in seconds, or `None` if not specified or not cached.
    pub fn crawl_delay(&self, host: &str) -> Option<f64> {
        let host_lc = host.to_ascii_lowercase();
        let cached = self.specs_cache.get(&host_lc)?;
        if cached.fetched_at.elapsed() > ROBOTS_CACHE_TTL {
            return None;
        }
        let specs = &cached.specs;

        let mut best_group: Option<&RobotGroup> = None;
        let mut best_specificity: i32 = -1;

        for group in &specs.groups {
            for agent in &group.user_agents {
                let specificity = if agent == "*" {
                    0
                } else if self.user_agent.eq_ignore_ascii_case(agent) {
                    1
                } else {
                    -1
                };
                if specificity > best_specificity {
                    best_group = Some(group);
                    best_specificity = specificity;
                }
            }
        }

        best_group.and_then(|g| g.crawl_delay)
    }

    /// Returns all sitemap URLs declared in the cached robots.txt content for the
    /// specified host, without duplicates.
    ///
    /// # Arguments
    /// * `host` - The hostname to look up
    ///
    /// # Returns
    /// A vector of sitemap URL strings (empty if none are declared or not cached).
    pub fn sitemaps(&self, host: &str) -> Vec<String> {
        let host_lc = host.to_ascii_lowercase();
        if let Some(cached) = self.specs_cache.get(&host_lc) {
            if cached.fetched_at.elapsed() <= ROBOTS_CACHE_TTL {
                let mut seen = std::collections::HashSet::new();
                return cached
                    .specs
                    .sitemaps
                    .iter()
                    // `s` is `&&String` (iter yields &String, filter passes &T);
                    // `s.clone()` would clone the reference, not the String
                    // (suspicious_double_ref_op). Use to_string() to obtain an
                    // owned String for the dedup set.
                    .filter(|s| seen.insert(s.to_string()))
                    .cloned()
                    .collect();
            }
        }
        Vec::new()
    }
}

/// Checks whether a URL path matches a robots.txt path pattern.
///
/// An empty pattern matches everything. The `*` in the pattern is treated
/// as a literal character (not a wildcard) per the robots.txt specification.
/// If the pattern ends with `/`, it matches any path that starts with that prefix.
/// The pattern matches if it is a pure byte-prefix of the path (wget
/// res.c matches(): `Disallow: /docu` blocks `/document`).
///
/// Both path and pattern are percent-decoded before comparison (RFC 4748).
fn path_matches_rule(path: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    let decoded_path = percent_decode(path);
    let decoded_pattern = percent_decode(pattern);
    let path = decoded_path.as_str();
    let pattern = decoded_pattern.as_str();
    if path == pattern {
        return true;
    }
    // 架构 B3：wget 的 res.c matches() 是**纯字节前缀**——
    // `Disallow: /docu` 匹配 /document。此前要求剩余部分为空/'/'/'?'
    // （Google 语义），导致该场景放行。
    path.starts_with(pattern)
}

/// Percent-decodes a URL path component.
///
/// Replaces `%XX` sequences with their corresponding characters.
/// Non-encoded characters are passed through unchanged.
fn percent_decode(s: &str) -> String {
    // 架构 B5：对齐 wget 的 DECODE_MAYBE（res.c:416-425）——`%2F`
    // 不解码为 '/'。robots 的路径前缀以 '/' 分层，若把 %2F 解开，
    // `Disallow: /a%2Fb` 会被误当作跨层前缀 /a/b 匹配。
    let mut result = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                if byte != b'/' {
                    result.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&result).to_string()
}

