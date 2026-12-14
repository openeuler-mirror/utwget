//! regex_filter 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod glob_match_tests {
    use ut_core::regex_filter::glob_match;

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

#[cfg(test)]
mod regex_url_filter_tests {
    use ut_core::regex_filter::{RegexAcceptFilter, RegexRejectFilter, UrlFilter};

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
