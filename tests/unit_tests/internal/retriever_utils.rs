//! retriever utils 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod redact_tests {
    use ut_retriever::utils::redact_sensitive_headers;

    #[test]
    fn redacts_authorization_basic() {
        let req = "GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nHost: x\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Authorization: <redacted>"));
        assert!(!out.contains("dXNlcjpwYXNz"));
        // Non-sensitive headers preserved
        assert!(out.contains("Host: x"));
    }

    #[test]
    fn redacts_cookie_and_proxy_authorization() {
        let req = "CONNECT host:443 HTTP/1.1\r\nProxy-Authorization: Basic abc==\r\nCookie: session=secret\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Proxy-Authorization: <redacted>"));
        assert!(out.contains("Cookie: <redacted>"));
        assert!(!out.contains("abc=="));
        assert!(!out.contains("session=secret"));
    }

    #[test]
    fn case_insensitive_header_name() {
        let req = "AUTHORIZATION: Bearer xyz\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("AUTHORIZATION: <redacted>"));
        assert!(!out.contains("xyz"));
    }

    #[test]
    fn preserves_line_endings_and_structure() {
        let req = "GET / HTTP/1.1\r\nAuthorization: secret\r\n\r\n";
        let out = redact_sensitive_headers(req);
        // CRLF preserved
        assert!(out.ends_with("\r\n\r\n"));
    }

    #[test]
    fn leaves_non_sensitive_headers_untouched() {
        let req = "GET / HTTP/1.1\r\nUser-Agent: wget\r\nAccept: */*\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert_eq!(out, req);
    }

    #[test]
    fn handles_lf_only_line_endings() {
        let req = "GET / HTTP/1.1\nAuthorization: secret\n\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Authorization: <redacted>\n"));
        assert!(!out.contains("secret"));
    }

    #[test]
    fn handles_set_cookie() {
        let req = "HTTP/1.1 200 OK\r\nSet-Cookie: id=a1b2c3; Path=/\r\n\r\n";
        let out = redact_sensitive_headers(req);
        assert!(out.contains("Set-Cookie: <redacted>"));
        assert!(!out.contains("a1b2c3"));
    }
}

#[cfg(test)]
mod compression_decision_tests {
    use ut_core::types::CompressionMode;
    use ut_retriever::utils::*;

    #[test]
    fn gzip_decompressed_in_auto_mode() {
        assert!(should_decompress_gzip(
            Some("gzip"),
            CompressionMode::Auto,
            "index.html"
        ));
        assert!(should_decompress_gzip(
            Some("x-gzip"),
            CompressionMode::Gzip,
            "index.html"
        ));
    }

    #[test]
    fn no_compression_never_decompresses() {
        // H-5①：--no-compression 对已收到的 gzip 同样生效
        assert!(!should_decompress_gzip(
            Some("gzip"),
            CompressionMode::None,
            "index.html"
        ));
    }

    #[test]
    fn deflate_never_decompressed() {
        // H-5②：wget 从不解压 deflate，原样保存
        assert!(!should_decompress_gzip(
            Some("deflate"),
            CompressionMode::Auto,
            "index.html"
        ));
    }

    #[test]
    fn gz_urls_skip_decompression() {
        // H-5③：wget http.c:3815-3821 workaround
        for f in ["data.gz", "archive.tgz", "pkg.tar.gz"] {
            assert!(
                !should_decompress_gzip(Some("gzip"), CompressionMode::Auto, f),
                "{}",
                f
            );
        }
        assert!(should_decompress_gzip(
            Some("gzip"),
            CompressionMode::Auto,
            "data.gz.txt"
        ));
    }
}
