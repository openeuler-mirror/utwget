//! net TLS 实现的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod config_signature_tests {
    use ut_net::tls::*;

    fn base_config() -> TlsConfig {
        TlsConfig::from_core(&ut_core::Config::default().tls)
    }

    /// 回归（审查 §3.4-A3）：cert_type / private_key_type 决定证书与
    /// 私钥的解析格式（PEM vs DER），此前遗漏于缓存键——两个仅密钥
    /// 格式不同的 TlsConfig 命中同一条缓存，mTLS 静默错配。
    #[test]
    fn cert_and_key_format_changes_invalidate_cache_key() {
        let mut pem = base_config();
        pem.cert_file = Some(std::path::PathBuf::from("/tmp/cert"));
        pem.private_key = Some(std::path::PathBuf::from("/tmp/key"));

        let mut der = pem.clone();
        der.cert_type = ut_core::types::KeyFileType::Der;
        der.private_key_type = ut_core::types::KeyFileType::Der;

        assert_ne!(
            RustlsConnector::config_signature(&pem),
            RustlsConnector::config_signature(&der),
            "PEM 与 DER 格式必须产生不同的缓存键"
        );
    }

    #[test]
    fn identical_configs_share_cache_key() {
        let a = base_config();
        let b = base_config();
        assert_eq!(
            RustlsConnector::config_signature(&a),
            RustlsConnector::config_signature(&b)
        );
    }
}
