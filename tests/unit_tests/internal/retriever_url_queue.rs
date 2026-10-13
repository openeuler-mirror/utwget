//! retriever url_queue 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod normalize_tests {
    use ut_retriever::url_queue::*;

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
