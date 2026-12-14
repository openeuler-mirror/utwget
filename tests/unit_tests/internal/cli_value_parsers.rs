//! cli value_parsers 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod tests {
    use utwget_cli::value_parsers::*;

    #[test]
    fn secure_protocol_rejects_unsupported_versions() {
        assert!(matches!(
            parse_secure_protocol("AUTO"),
            Ok(ut_core::SecureProtocol::Auto)
        ));
        assert!(matches!(
            parse_secure_protocol("pfs"),
            Ok(ut_core::SecureProtocol::Pfs)
        ));
        assert!(parse_secure_protocol("tlsv1").is_err());
        assert!(parse_secure_protocol("sslv3").is_err());
        assert!(parse_secure_protocol("bogus").is_err());
    }

    #[test]
    fn address_family_single_source_semantics() {
        // GNU 语义：prefer-family 的 "IPv4" 是*优先*而非仅 IPv4。
        assert!(matches!(
            parse_address_family("IPv4"),
            Ok(ut_core::AddressFamily::PreferIpv4)
        ));
        assert!(matches!(
            parse_address_family("prefer-ipv6"),
            Ok(ut_core::AddressFamily::PreferIpv6)
        ));
        assert!(matches!(
            parse_address_family("none"),
            Ok(ut_core::AddressFamily::Unspecified)
        ));
        assert!(parse_address_family("bogus").is_err());
    }

    #[test]
    fn duration_suffixes() {
        assert_eq!(
            parse_duration_str("500ms").unwrap(),
            Some(std::time::Duration::from_millis(500))
        );
        assert_eq!(
            parse_duration_str("5m").unwrap(),
            Some(std::time::Duration::from_secs(300))
        );
        assert_eq!(
            parse_duration_str("1h").unwrap(),
            Some(std::time::Duration::from_secs(3600))
        );
        assert_eq!(
            parse_duration_str("30").unwrap(),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(parse_duration_str("0").unwrap(), None);
        assert!(parse_duration_str("-5").is_err());
        assert!(parse_duration_str("abc").is_err());
    }

    #[test]
    fn warc_maxsize_suffixes() {
        assert_eq!(parse_warc_maxsize("inf"), Some(0));
        assert_eq!(parse_warc_maxsize("100K"), Some(102400));
    }
}
