//! url 的剩余 crate 内测试（审查 5 章收尾）。

#[cfg(test)]
mod request_target_tests {
    use ut_core::url::encode_request_target;

    #[test]
    fn normal_path_is_unchanged() {
        assert_eq!(encode_request_target("/path/to/file"), "/path/to/file");
        assert_eq!(
            encode_request_target("/path;params?q=1&a=b"),
            "/path;params?q=1&a=b"
        );
    }

    #[test]
    fn existing_percent_encoding_is_preserved() {
        assert_eq!(encode_request_target("/a%20b"), "/a%20b");
        assert_eq!(encode_request_target("/%0d%0a"), "/%0d%0a");
    }

    #[test]
    fn raw_space_is_encoded() {
        assert_eq!(encode_request_target("/a b"), "/a%20b");
    }

    #[test]
    fn raw_crlf_is_encoded() {
        assert_eq!(encode_request_target("/a\r\nb"), "/a%0D%0Ab");
    }

    #[test]
    fn control_chars_are_encoded() {
        assert_eq!(encode_request_target("/a\tb\x00c"), "/a%09b%00c");
    }
}

#[cfg(test)]
mod absolute_uri_tests {
    use ut_core::url::*;

    #[test]
    fn is_absolute_uri_rfc3986_scheme() {
        // H-9：合法 scheme
        for s in [
            "http://x/",
            "https://example.com/p",
            "FTP://y/",
            "my-app+v1.2://z",
        ] {
            assert!(is_absolute_uri(s), "{}", s);
        }
        // 相对引用：query/路径中含 "://" 子串不被误判
        for s in [
            "/path?a=b://c",
            "//host/path",
            "relative/path",
            "a/b?c=d",
            "?q=1",
            "#frag",
        ] {
            assert!(!is_absolute_uri(s), "{}", s);
        }
    }

    #[test]
    fn merge_with_colon_in_query_is_relative() {
        // H-9 回归：Location: /path?a=b://c 此前被误判为绝对 URI，
        // parse 失败导致整个下载报错
        let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
        let merged = base.merge("/path?a=b://c").unwrap();
        assert_eq!(merged.host, "example.com");
        assert!(merged.path.starts_with("/path"));
    }

    #[test]
    fn merge_with_absolute_uri_still_works() {
        let base = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
        let merged = base.merge("http://other.net/x").unwrap();
        assert_eq!(merged.host, "other.net");
    }
}
