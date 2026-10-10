//! 审查（安全详评）回归：-S/--debug 打印响应头时掩码 Set-Cookie 值。
//!
//! 此前响应头原文打印，会话令牌随 Set-Cookie 泄漏到终端/粘贴日志；
//! 请求侧早有掩码，响应侧对齐。掩码只作用域值：cookie 名与属性
//! （Path/Expires/Secure）保留，保证排障能力。

use ut_retriever::redact_set_cookie_value;

#[test]
fn session_cookie_value_is_redacted() {
    assert_eq!(
        redact_set_cookie_value("SESSIONID=abc123def456; Path=/; HttpOnly; Secure"),
        "SESSIONID=<redacted>; Path=/; HttpOnly; Secure"
    );
}

#[test]
fn cookie_name_and_attributes_survive() {
    let out = redact_set_cookie_value(
        "SID=xyz; Domain=.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    );
    assert!(out.starts_with("SID=<redacted>"), "{out}");
    assert!(out.contains("Domain=.example.com"), "{out}");
    assert!(
        out.contains("Expires=Wed, 21 Oct 2026 07:28:00 GMT"),
        "{out}"
    );
    assert!(!out.contains("xyz"), "secret value must not appear: {out}");
}

#[test]
fn value_without_attributes_is_redacted() {
    assert_eq!(redact_set_cookie_value("TOKEN=secret"), "TOKEN=<redacted>");
}

#[test]
fn deletion_cookie_value_is_kept() {
    // 删除型 cookie：SID=; Expires=过去时间 — 空值无秘密
    assert_eq!(
        redact_set_cookie_value("SID=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        "SID=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    );
}

#[test]
fn malformed_header_without_equals_is_fully_redacted() {
    assert_eq!(redact_set_cookie_value("garbage-no-equals"), "<redacted>");
}

#[test]
fn value_may_contain_equals_and_semicolon_in_quotes() {
    // 值本身含 '='：首个 '=' 分隔 name/value；分号在引号内的场景
    // 属服务器奇技淫巧——按首个分号截断即可，绝不输出原值
    let out = redact_set_cookie_value("V=\"a=b;c\"; Path=/");
    assert!(!out.contains("a=b;c"), "{out}");
    assert!(out.starts_with("V=<redacted>"), "{out}");
}
