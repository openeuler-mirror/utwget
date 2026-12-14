//! http auth/mod 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod multi_header_tests {
    use ut_http::*;

    // H-8：多 WWW-Authenticate 头逐头解析——拼接会破坏 quoted-string
    // 内含逗号的 realm
    #[test]
    fn quoted_realm_with_comma_survives_per_header_parse() {
        let headers = vec![
            r#"Basic realm="a, b""#.to_string(),
            "Digest realm=d, nonce=xyz".to_string(),
        ];
        let challenges = AuthChallenge::from_www_authenticate_headers(&headers);
        let basic = challenges
            .iter()
            .find(|c| c.scheme == AuthScheme::Basic)
            .unwrap();
        assert_eq!(
            basic.realm.as_deref(),
            Some("a, b"),
            "quoted comma realm must survive"
        );
        let digest = challenges
            .iter()
            .find(|c| c.scheme == AuthScheme::Digest)
            .unwrap();
        assert_eq!(digest.realm.as_deref(), Some("d"));
    }

    #[test]
    fn ntlm_blob_plus_basic_survives_per_header_parse() {
        // NTLM Type2 挑战是裸 base64 块（无 quoted-string 保护），与
        // 后续头拼接后解析边界模糊；逐头解析则天然隔离。
        let headers = vec![
            "NTLM TlRMTVNTUAACAAAAAgAMADgAAAAGAvEE=".to_string(),
            "Basic realm=x".to_string(),
        ];
        let challenges = AuthChallenge::from_www_authenticate_headers(&headers);
        let basic = challenges
            .iter()
            .find(|c| c.scheme == AuthScheme::Basic)
            .expect("Basic challenge must survive the NTLM header");
        assert_eq!(basic.realm.as_deref(), Some("x"));
    }

    #[test]
    fn per_header_parse_matches_single_header_semantics() {
        // 良构输入下两种方式等价（quoted realm 已被解析器正确处理）
        let headers = vec![r#"Basic realm="a, b""#.to_string()];
        let per = AuthChallenge::from_www_authenticate_headers(&headers);
        let single = AuthChallenge::from_www_authenticate(&headers.join(", "));
        assert_eq!(per.len(), single.len());
        assert_eq!(per[0].realm, single[0].realm);
    }
}
