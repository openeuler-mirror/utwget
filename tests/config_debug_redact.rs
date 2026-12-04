//! 审查高危#9 回归：Config 的 Debug 输出不得包含明文密码。
//!
//! zeroize 1.8.1 的 `Zeroizing<String>` 是透明 `#[derive(Debug)]`——密码
//! 字段虽在 drop 时清零，但任何 `format!("{config:?}")`、日志或 panic
//! dump 都会把 `--http-password`/`--ftp-password`/`--proxy-password`
//! 明文打出来。修复后三个密码字段改用 `Secret` newtype（Debug 恒为
//! `"<redacted>"`）且 `#[serde(skip_serializing)]`。

use ut_core::types::Secret;
use ut_core::{Config, FtpConfig, HttpConfig, ProxyConfig};

#[test]
fn secret_debug_is_redacted() {
    let s = Secret::new("hunter2");
    let dbg = format!("{:?}", s);
    assert!(!dbg.contains("hunter2"), "Debug leaked password: {}", dbg);
    assert!(dbg.contains("<redacted>"));
    // 访问器不受影响。
    assert_eq!(s.as_str(), "hunter2");
}

#[test]
fn config_debug_redacts_all_password_fields() {
    let mut config = Config::default();
    config.http.password = Some(Secret::new("http-secret"));
    config.ftp.password = Some(Secret::new("ftp-secret"));
    config.proxy.proxy_password = Some(Secret::new("proxy-secret"));

    let dbg = format!("{config:?}");
    assert!(!dbg.contains("http-secret"), "Debug leaked HTTP password");
    assert!(!dbg.contains("ftp-secret"), "Debug leaked FTP password");
    assert!(!dbg.contains("proxy-secret"), "Debug leaked proxy password");
    assert!(dbg.contains("<redacted>"));
}

#[test]
fn config_serialize_skips_password_fields() {
    let mut config = Config::default();
    config.http.password = Some(Secret::new("http-secret"));
    config.ftp.password = Some(Secret::new("ftp-secret"));
    config.proxy.proxy_password = Some(Secret::new("proxy-secret"));

    let json = serde_json::to_string(&config).expect("serialize config");
    assert!(!json.contains("http-secret"));
    assert!(!json.contains("ftp-secret"));
    assert!(!json.contains("proxy-secret"));
    // 反序列化（密码缺省为 None）照常工作。
    let round: Config = serde_json::from_str(&json).expect("deserialize config");
    assert!(round.http.password.is_none());
}

#[test]
fn subconfigs_default_with_none_password() {
    assert!(HttpConfig::default().password.is_none());
    assert!(FtpConfig::default().password.is_none());
    assert!(ProxyConfig::default().proxy_password.is_none());
}
