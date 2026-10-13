//! http request 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

use ut_core::config::Config;
use ut_core::types::HttpMethod;
use ut_core::url::ParsedUrl;
use ut_http::request::build_request;
use ut_http::HttpRequest;

#[cfg(test)]
mod serialize_tests {
    use super::*;

    #[test]
    fn header_name_crlf_is_dropped_not_merged() {
        let mut req = HttpRequest::new(HttpMethod::Get, "/".to_string());
        // 审查 §4.3：含 CR/LF 的头此前被剥除后继续发送
        //（X-Injected\r\nHost: evil → X-InjectedHost）——注入被阻止
        // 但语义被静默损毁。现在整头拒绝（不发送）。
        req.header("X-Injected\r\nHost: evil", "value");
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("\r\nHost: evil"),
            "CRLF injected into header name"
        );
        assert!(
            !text.contains("X-InjectedHost"),
            "header with CRLF must be dropped entirely"
        );
    }

    #[test]
    fn empty_header_name_after_sanitization_is_skipped() {
        let mut req = HttpRequest::new(HttpMethod::Get, "/".to_string());
        req.header("\r\n", "value");
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains(": value\r\n"),
            "empty header name was emitted"
        );
    }

    #[test]
    fn request_target_space_is_encoded() {
        let req = HttpRequest::new(HttpMethod::Get, "/a b".to_string());
        let bytes = req.serialize().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.starts_with("GET /a%20b HTTP/"),
            "raw space in request target not encoded"
        );
    }
}

#[cfg(test)]
mod no_body_post_tests {
    use super::*;

    fn build(method: HttpMethod) -> HttpRequest {
        let url = ParsedUrl::parse("http://example.com/upload").unwrap();
        let config = Config::default();
        build_request(
            &url,
            &config,
            &[],
            Some(method),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
    }

    #[test]
    fn per_request_referer_overrides_config() {
        // 审查 §4.3-M5：递归爬取的父页面 Referer（per-request 参数）
        // 优先于 --referer 配置值；仅配置时用配置；都无时不发送。
        let url = ParsedUrl::parse("http://example.com/sub/page").unwrap();
        let mut config = Config::default();
        config.http.referer = Some("http://config.example/".to_string());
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
            Some("http://parent.example/"),
            false,
        );
        assert_eq!(req.get_header("Referer"), Some("http://parent.example/"));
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
        assert_eq!(req.get_header("Referer"), Some("http://config.example/"));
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
        assert_eq!(req.get_header("Referer"), None);
    }

    #[test]
    fn post_without_body_sends_content_length_zero() {
        // 架构 H-2：--method=POST 不带 --post-data 时必须发送
        // Content-Length: 0（wget http.c:2010-2015），否则部分服务器
        // 挂起等待请求体。
        let req = build(HttpMethod::Post);
        assert_eq!(req.get_header("Content-Length"), Some("0"));
    }

    #[test]
    fn put_and_patch_without_body_also_zero() {
        for m in [HttpMethod::Put, HttpMethod::Patch] {
            let req = build(m);
            assert_eq!(req.get_header("Content-Length"), Some("0"), "{:?}", m);
        }
    }

    #[test]
    fn get_without_body_has_no_content_length() {
        let req = build(HttpMethod::Get);
        assert_eq!(req.get_header("Content-Length"), None);
    }
}
