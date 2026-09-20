//! 审查（安全详评）回归：TLS 配置错误必须硬失败，不得静默回落。
//!
//! 此前 --ciphers 中的未知算法名被静默跳过，全部未匹配时仅告警并
//! 回落默认套件——用户以为套件已被限制，实际没有（wget 把垃圾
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
    assert!(result.is_err(), "mixed valid/unknown list must fail, not shrink");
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
    assert!(result.is_ok(), "default (no --ciphers) must build: {result:?}");
}
