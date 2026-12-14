//!
//! 此前 --ciphers 中的未知算法名被静默跳过，全部未匹配时仅告警并
//! 优先级字符串交给 GnuTLS 解析，解析失败即硬失败）。

use ut_core::config::TlsConfig as CoreTlsConfig;
use ut_net::tls::{RustlsConnector, TlsConfig};

fn tls_with_ciphers(ciphers: Option<&str>) -> TlsConfig {
    let core = CoreTlsConfig {
        ciphers: ciphers.map(|s| s.to_string()),
        ..Default::default()
    };
    TlsConfig::from_core(&core)
}

#[test]
fn unknown_cipher_name_is_a_hard_error() {
    let err = RustlsConnector::build_config(&tls_with_ciphers(Some("NOT_A_REAL_SUITE")))
        .expect_err("unknown cipher must fail config build");
    assert!(
        matches!(err, ut_net::tls::TlsError::CipherError(ref m) if m.contains("NOT_A_REAL_SUITE")),
        "expected CipherError naming the offender, got {err:?}"
    );
}

#[test]
fn partially_unknown_cipher_list_is_a_hard_error() {
    // 旧行为：未知项跳过、有效项生效（静默缩减）。新行为：整体失败。
    let result = RustlsConnector::build_config(&tls_with_ciphers(Some(
        "BOGUS_SUITE,TLS_AES_128_GCM_SHA256",
    )));
    assert!(
        result.is_err(),
        "mixed valid/unknown list must fail, not shrink"
    );
}

#[test]
fn all_unknown_cipher_list_is_a_hard_error() {
    // 旧行为：告警后回落默认套件。新行为：失败。
    let result = RustlsConnector::build_config(&tls_with_ciphers(Some("BOGUS_A,BOGUS_B")));
    assert!(result.is_err(), "fallback to defaults must not happen");
}

#[test]
fn valid_cipher_list_still_builds() {
    let result = RustlsConnector::build_config(&tls_with_ciphers(Some(
        "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384",
    )));
    assert!(result.is_ok(), "valid list must build: {result:?}");
}

#[test]
fn no_ciphers_option_still_builds_with_defaults() {
    let result = RustlsConnector::build_config(&tls_with_ciphers(None));
    assert!(
        result.is_ok(),
        "default (no --ciphers) must build: {result:?}"
    );
}

// --pinnedpubkey 文件形式：PEM/DER 公钥或证书文件

const TEST_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC+pSfOgz2TgPnZMjCCPBaZXdf2
7JxmMfpWUKLjy6iwJp0hgWcgCUmMmbnTnkGVrzaPpVxanFjaaYYTRaO5fJqBofaP
ZgER2F7/DJ9XO71drNdOx/0qjM+piJCpUOlg61knAhZJi4i1KfCc3UI/sK3SAtlZ
mYK4wfVNK3LDOovOiQIDAQAB
-----END PUBLIC KEY-----
";

fn write_pin_file(name: &str, content: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("utwget-pin-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

fn tls_with_pin(pin: &str) -> TlsConfig {
    let core = CoreTlsConfig {
        pinned_pubkey: Some(pin.to_string()),
        ..Default::default()
    };
    TlsConfig::from_core(&core)
}

#[test]
fn pinnedpubkey_public_key_pem_file_is_accepted() {
    let path = write_pin_file("pin.pub", TEST_PUBLIC_KEY_PEM);
    let result =
        RustlsConnector::build_config(&tls_with_pin(&format!("file://{}", path.display())));
    assert!(
        result.is_ok(),
        "PEM public key file pin must build: {result:?}"
    );

    let result = RustlsConnector::build_config(&tls_with_pin(&path.display().to_string()));
    assert!(result.is_ok(), "bare-path pin must build: {result:?}");
}

#[test]
fn pinnedpubkey_certificate_pem_file_is_accepted() {
    // 复用 ftps e2e fixture 的自签证书（CERTIFICATE 块，SPKI 会被提取）
    let cert = tests_unit_support_cert();
    let path = write_pin_file("pin-cert.pem", &cert);
    let result = RustlsConnector::build_config(&tls_with_pin(&path.display().to_string()));
    assert!(result.is_ok(), "certificate PEM pin must build: {result:?}");
}

fn tests_unit_support_cert() -> String {
    // 与 tests/integration_tests/support/ftps_e2e_server.rs 的 CERT_PEM 相同
    // （此处内联以避免跨测试目标的模块耦合）
    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUBk5UAvsqUTzldpIFzJmHAxo8mH8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDkxMTAyMTIzNFoXDTI2MTAx
MTAyMTIzNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAu8uTiJfChSITEMTxpZkfK/WKC1qM+MOB+UfjXtykpqUv
34ve5dXYr76GNqFXE48QWnvolBXM2OotqA9VAN9T92duiwDTrXLwNYVdbdTzhjBH
q8i2BTINW/RfEf5CgY4K5WY/yQ1V/bdJSUKvkCPRp/JQmRuaCOi+bu5SZtD4c4ij
8mXRvlK8r+yPlEyFIxUBCDJE757TW4bza8IiioFQo98VONoiVV6LP8A+zHmL7FkY
5/7XN87QxgtpF3iexMGophq3Ufjc10oMon/SpPcFpHPAsn+m6OEFJ5mQ1N6g60Yx
E7dySH7mrEI8Iz/XBcaBbiTbYOb8+MB6QG0AduGwkwIDAQABo28wbTAdBgNVHQ4E
FgQUr5ZDqK0lq8pie86PrDr84a8AEwEwHwYDVR0jBBgwFoAUr5ZDqK0lq8pie86P
rDr84a8AEwEwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAEPq+6hBj6wbZ8qijKHviG3WP80NxVo5
bDj0NRozqGsggNgBSXqBcEht/t4nhfjrjYoD3FzdwJnt6ibdpVttPwHBWQYZB6Si
EdgYdBvuXa9TGsoF0whxGewZPDGGKCITRQ6lPm+3rfmtn41J3JL/Yz8g4+fEoUe6
1rKZeCMmL21iiX3MxpmvRZptRJlErlXhLGDwmF3C+EvpVsOHxoYLHcnzxYD3y4ph
iYcrcFKK2P2U7Owdz0Ify5MSlsxxGi22lF+9Bm2iqkClzf6qVmjCHZO4glRSsqw6
1OKaW1+TxLdwSKtKXHu7vlsFqofT93a/XPrHV4/r4pp/JbKA7B/GZ4M=
-----END CERTIFICATE-----";
    CERT_PEM.to_string()
}

#[test]
fn pinnedpubkey_missing_file_fails_closed() {
    let result = RustlsConnector::build_config(&tls_with_pin("/nonexistent/pin.pub"));
    assert!(result.is_err(), "unreadable pin file must fail closed");
}

#[test]
fn pinnedpubkey_file_without_public_key_fails_closed() {
    let path = write_pin_file("garbage.pub", "not a key");
    let result = RustlsConnector::build_config(&tls_with_pin(&path.display().to_string()));
    assert!(result.is_err(), "garbage pin file must fail closed");
}

#[test]
fn empty_custom_ca_directory_fails_closed() {
    // An explicitly supplied (but empty/broken) CA directory must not silently
    // fall back to the system trust store.
    let dir = std::env::temp_dir().join(format!("utwget-empty-ca-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let core = CoreTlsConfig {
        ca_directory: Some(dir.clone()),
        ..Default::default()
    };
    let err = RustlsConnector::build_config(&TlsConfig::from_core(&core))
        .expect_err("empty custom CA directory must fail closed");
    assert!(
        matches!(err, ut_net::tls::TlsError::CertError(_)),
        "expected CertError, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cached_config_reuses_identical_tls_settings() {
    use std::sync::Arc;
    let cfg = TlsConfig::from_core(&CoreTlsConfig::default());
    let a = RustlsConnector::cached_config(&cfg).expect("cache build");
    let b = RustlsConnector::cached_config(&cfg).expect("cache hit");
    assert!(
        Arc::ptr_eq(&a, &b),
        "identical TLS settings must reuse the cached ClientConfig"
    );
}
