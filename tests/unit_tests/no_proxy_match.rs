//! Unit tests for --no-proxy / no_proxy matching (GNU wget sufmatch
//! semantics, host.c:1018-1043).
//!
//! 审查 P0-4 回归：此前 NO_PROXY=example.com 不匹配 sub.example.com，
//! 企业旁路配置静默失效，本应直连的流量被错误送入代理。

use ut_retriever::no_proxy_matches;

fn list(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|s| s.to_string()).collect()
}

#[test]
fn exact_match() {
    assert!(no_proxy_matches("example.com", &list(&["example.com"])));
}

#[test]
fn bare_domain_covers_subdomains() {
    // wget sufmatch: host 是 domain 的子域（点边界）即匹配
    assert!(no_proxy_matches("sub.example.com", &list(&["example.com"])));
    assert!(no_proxy_matches("a.b.example.com", &list(&["example.com"])));
}

#[test]
fn suffix_requires_dot_boundary() {
    // "anexample.com" 不是 "example.com" 的子域——必须点边界
    assert!(!no_proxy_matches("anexample.com", &list(&["example.com"])));
    assert!(!no_proxy_matches(
        "badexample.com.org",
        &list(&["example.com"])
    ));
}

#[test]
fn dot_prefixed_entry_matches_subdomains_only() {
    // ".example.com" 匹配子域，但不匹配裸 "example.com"（对齐 wget）
    assert!(no_proxy_matches(
        "foo.example.com",
        &list(&[".example.com"])
    ));
    assert!(!no_proxy_matches("example.com", &list(&[".example.com"])));
}

#[test]
fn unrelated_domains_do_not_match() {
    assert!(!no_proxy_matches("other.org", &list(&["example.com"])));
    assert!(!no_proxy_matches("example.org", &list(&["example.com"])));
}

#[test]
fn matching_is_case_insensitive() {
    assert!(no_proxy_matches("SUB.Example.COM", &list(&["example.com"])));
    assert!(no_proxy_matches("sub.example.com", &list(&["EXAMPLE.COM"])));
}

#[test]
fn whitespace_around_entries_is_trimmed() {
    assert!(no_proxy_matches(
        "sub.example.com",
        &list(&[" example.com "])
    ));
}

#[test]
fn empty_entries_are_ignored() {
    // 空条目（如 "localhost,,example.com" 中的空段）不得匹配一切
    assert!(!no_proxy_matches("anything.net", &list(&[""])));
    assert!(!no_proxy_matches("anything.net", &list(&["", "  "])));
}

#[test]
fn multiple_entries_any_match() {
    let entries = list(&["localhost", "127.0.0.1", "example.com"]);
    assert!(no_proxy_matches("localhost", &entries));
    assert!(no_proxy_matches("127.0.0.1", &entries));
    assert!(no_proxy_matches("www.example.com", &entries));
    assert!(!no_proxy_matches("www.example.org", &entries));
}
