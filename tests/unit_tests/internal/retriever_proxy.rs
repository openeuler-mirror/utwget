//! proxy 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod proxy_uri_tests {
    use ut_retriever::utils::proxy::*;

    // 审查 P1-2.3：SOCKS 代理显式拒绝（不再静默按 HTTP CONNECT 处理）。
    #[test]
    fn socks_proxy_is_rejected() {
        use ut_core::config::Config;
        use ut_core::url::ParsedUrl;
        for proxy in [
            "socks5://127.0.0.1:1080",
            "socks5h://127.0.0.1:1080",
            "socks4://127.0.0.1:1080",
            "socks4a://127.0.0.1:1080",
        ] {
            let mut config = Config::default();
            config.proxy.use_proxy = true;
            config.proxy.https_proxy = Some(proxy.to_string());
            let url = ParsedUrl::parse("https://example.com/x").unwrap();
            let err = resolve_proxy(&url, &config)
                .expect_err("SOCKS proxy must be rejected with a clear error");
            assert!(
                err.to_string().contains("not supported"),
                "error must say not supported: {}",
                err
            );
        }
    }

    #[test]
    fn http_proxy_still_resolves() {
        use ut_core::config::Config;
        use ut_core::url::ParsedUrl;
        let mut config = Config::default();
        config.proxy.use_proxy = true;
        config.proxy.https_proxy = Some("http://127.0.0.1:8080".to_string());
        let url = ParsedUrl::parse("https://example.com/x").unwrap();
        let proxy = resolve_proxy(&url, &config).expect("HTTP proxy must still resolve");
        assert_eq!(proxy.host, "127.0.0.1");
        assert_eq!(proxy.port, 8080);
    }

    // H-10：代理绝对 URI 的 IPv6 字面量加方括号（RFC 3986 §3.2.2）
    #[test]
    fn ipv6_target_gets_brackets_in_proxy_uri() {
        use ut_core::config::Config;
        use ut_core::types::HttpMethod;
        use ut_core::url::ParsedUrl;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://[::1]:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert!(
            proxy_req.path.starts_with("http://[::1]:8080/"),
            "got: {}",
            proxy_req.path
        );
    }

    #[test]
    fn ipv4_target_unchanged() {
        use ut_core::config::Config;
        use ut_core::types::HttpMethod;
        use ut_core::url::ParsedUrl;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://127.0.0.1:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert_eq!(proxy_req.path, "http://127.0.0.1:8080/x");
    }
}
