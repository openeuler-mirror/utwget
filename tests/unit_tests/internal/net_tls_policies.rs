//! net TLS 策略的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod cipher_parse_tests {
    // Inline coverage for --ciphers parsing (arch 4.4: net crate had zero
    // tests; rustls_impl's 1,395 lines were only exercised end-to-end).
    // parse_cipher_list 是 pub(super)，端到端行为由 tests/tls_config_check.rs 覆盖。
    use ut_net::tls::parse_cipher_list;

    #[test]
    fn empty_list_is_an_error() {
        assert!(parse_cipher_list("").is_err());
    }

    #[test]
    fn iana_names_resolve_to_suites() {
        let suites = parse_cipher_list("TLS_AES_128_GCM_SHA256").unwrap();
        assert_eq!(suites.len(), 1);
        let suites =
            parse_cipher_list("TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256").unwrap();
        assert_eq!(suites.len(), 2);
    }

    #[test]
    fn unknown_names_hard_fail_listing_the_offenders() {
        let err = parse_cipher_list("NOT_A_REAL_SUITE,TLS_AES_128_GCM_SHA256").unwrap_err();
        assert!(err.contains("NOT_A_REAL_SUITE"), "{err}");
        let err = parse_cipher_list("FOO,BAR").unwrap_err();
        assert!(err.contains("FOO") && err.contains("BAR"), "{err}");
    }

    #[test]
    fn whitespace_and_empty_items_are_tolerated() {
        let suites = parse_cipher_list(" TLS_AES_128_GCM_SHA256 , , ").unwrap();
        assert_eq!(suites.len(), 1);
    }
}
