//! regex_filter 的剩余 crate 内测试（审查 5 章收尾）。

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
