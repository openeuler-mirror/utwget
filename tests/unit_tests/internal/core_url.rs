//! url 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

use ut_core::url::is_absolute_uri;
use ut_core::{encode_request_target, ParsedUrl};

#[cfg(test)]
mod request_target_tests {
    use super::*;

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
mod host_header_tests {
    use super::*;

    #[test]
    fn plain_host_default_port() {
        let url = ParsedUrl::parse("http://example.com/path").unwrap();
        assert_eq!(url.host_header(), "example.com");
    }

    #[test]
    fn bracketed_ipv6_preserved() {
        let url = ParsedUrl::parse("https://[2001:db8::1]/path").unwrap();
        assert_eq!(url.host_header(), "[2001:db8::1]");
    }
}

#[cfg(test)]
mod absolute_uri_tests {
    use super::is_absolute_uri;
    use ut_core::*;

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
        for s in ["/path?q=http://x", "//host/path", "path/to/file", ""] {
            assert!(!is_absolute_uri(s), "{}", s);
        }
    }
}
