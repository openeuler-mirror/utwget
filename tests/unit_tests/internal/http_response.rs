//! http response 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod leading_crlf_tests {
    use ut_http::response::{find_header_end, parse_response_head};

    #[test]
    fn find_header_end_skips_leading_blank_lines() {
        // 服务器在状态行前预置 CRLF 空行（部分代理）：find_header_end
        // 与 parse_response_head 的宽容度必须一致——此前 find 不跳过
        // 前导空行，首个 \r\n\r\n 命中空行本身 → 纯空行片段无法
        // 解析 → MalformedResponse。
        let data = b"\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let body_start = find_header_end(data).expect("terminator found");
        assert_eq!(&data[body_start..], b"hello");
        let resp = parse_response_head(&data[..body_start]).expect("head parses");
        assert_eq!(resp.status_code, 200);
    }

    #[test]
    fn no_leading_blanks_unchanged() {
        let data = b"HTTP/1.1 200 OK\r\n\r\nbody";
        assert_eq!(find_header_end(data), Some(19));
        assert_eq!(&data[find_header_end(data).unwrap()..], b"body");
    }
}

#[cfg(test)]
mod redirect_set_tests {
    use ut_http::*;

    #[test]
    fn is_redirect_matches_wget_set() {
        // 架构 H-4：wget 仅跟随 300/301/302/303/307/308（http.c:103-107）
        for code in [300, 301, 302, 303, 307, 308] {
            let r = HttpResponse::new("HTTP/1.1".into(), code, "x".into());
            assert!(r.is_redirect(), "{} should be redirect", code);
        }
        // 304/305/306 不再被当作重定向
        for code in [304u16, 305, 306, 399] {
            let r = HttpResponse::new("HTTP/1.1".into(), code, "x".into());
            assert!(!r.is_redirect(), "{} must NOT be redirect", code);
        }
    }

    #[test]
    fn not_modified_only_304() {
        let r = HttpResponse::new("HTTP/1.1".into(), 304, "x".into());
        assert!(r.not_modified());
        let r = HttpResponse::new("HTTP/1.1".into(), 200, "x".into());
        assert!(!r.not_modified());
    }
}
