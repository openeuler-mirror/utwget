//! recursive 编排的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod no_parent_tests {
    use ut_retriever::recursive::filters::is_subdir;

    #[test]
    fn same_directory_is_allowed() {
        assert!(is_subdir("/a/b/", "/a/b/", false));
        assert!(is_subdir("/a/b", "/a/b", false));
    }

    #[test]
    fn child_subdirectory_is_allowed() {
        assert!(is_subdir("/a/b/", "/a/b/c/", false));
        assert!(is_subdir("/a/b/", "/a/b/c/d/", false));
    }

    #[test]
    fn parent_directory_is_rejected() {
        assert!(!is_subdir("/a/b/", "/a/", false));
        assert!(!is_subdir("/a/b/", "/", false));
    }

    #[test]
    fn sibling_directory_is_rejected() {
        assert!(!is_subdir("/a/b/", "/a/c/", false));
        assert!(!is_subdir("/a/b/", "/a/bc/", false));
    }

    #[test]
    fn root_start_matches_everything() {
        assert!(is_subdir("", "/anything/here/", false));
        assert!(is_subdir("/", "/a/b/c/", false));
    }

    #[test]
    fn ignore_case_comparison() {
        assert!(is_subdir("/A/B/", "/a/b/c/", true));
        assert!(!is_subdir("/A/B/", "/a/c/", true));
    }
}
