//! 审查（安全详评）回归：--secure-protocol=tlsv1/tlsv1.1 必须硬报错，
//! 不得静默映射为 TLS 1.2（对显式请求的静默改写）。
//!
//! apply_args 在报错路径直接 exit(2)，进程内测试无法捕获，
//! 因此用二进制子进程验证（对齐 log_redirect_check.rs 的方式）。

use std::path::PathBuf;
use std::process::Command;

fn utwget_bin() -> std::path::PathBuf {
    // CARGO_BIN_EXE_* 由 cargo 指向本包刚构建的二进制，
    // 避免误用过期的 target/release 产物
    PathBuf::from(env!("CARGO_BIN_EXE_utwget"))
}

fn run_secure_protocol(value: &str) -> (i32, String) {
    let out = Command::new(utwget_bin())
        .args([
            "--secure-protocol",
            value,
            "--tries=1",
            "--timeout=2",
            "http://127.0.0.1:1/nope",
        ])
        .output()
        .expect("failed to run utwget");
    let stderr = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    (out.status.code().unwrap_or(-1), stderr)
}

#[test]
fn tlsv1_is_rejected_not_silently_upgraded() {
    for value in ["tlsv1", "tlsv1.1", "tls1.1", "TLSv1"] {
        let (code, stderr) = run_secure_protocol(value);
        assert_eq!(code, 2, "--secure-protocol={} must exit 2", value);
        assert!(
            stderr.contains("SSL/TLS method is not supported"),
            "--secure-protocol={} must print the rejection message, got: {}",
            value,
            stderr
        );
    }
}

#[test]
fn sslv2_and_sslv3_still_rejected() {
    for value in ["sslv2", "sslv3"] {
        let (code, stderr) = run_secure_protocol(value);
        assert_eq!(code, 2, "--secure-protocol={} must exit 2", value);
        assert!(stderr.contains("SSL/TLS method is not supported"));
    }
}

#[test]
fn valid_values_are_not_rejected() {
    // 合法值必须被接受：连接 127.0.0.1:1 会因拒绝连接失败（exit 4），
    // 但绝不出现配置拒绝（exit 2 / "not supported"）。
    for value in ["auto", "pfs", "tlsv1_2", "tlsv1.2", "tlsv1_3"] {
        let (code, stderr) = run_secure_protocol(value);
        assert_ne!(
            code, 2,
            "--secure-protocol={} must not be a config error",
            value
        );
        assert!(
            !stderr.contains("SSL/TLS method is not supported"),
            "--secure-protocol={} must be accepted, got: {}",
            value,
            stderr
        );
    }
}

// ============================================================================
// --header 语法校验（审查功能3）：无冒号/冒号前空白/含换行 → exit 2
// ============================================================================

#[test]
fn header_without_colon_is_rejected_with_exit_2() {
    let out = Command::new(utwget_bin())
        .args([
            "--header=InvalidNoColon",
            "--tries=1",
            "http://127.0.0.1:1/",
        ])
        .output()
        .expect("failed to run utwget");
    assert_eq!(
        out.status.code(),
        Some(2),
        "wget exits 2 for invalid header"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("InvalidNoColon"),
        "error must name the header: {stderr}"
    );
}

#[test]
fn header_with_space_before_colon_is_rejected() {
    let out = Command::new(utwget_bin())
        .args(["--header=Name : v", "--tries=1", "http://127.0.0.1:1/"])
        .output()
        .expect("failed to run utwget");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn header_with_newline_is_rejected() {
    let out = Command::new(utwget_bin())
        .args([
            "--header=X-Test: v\nX-Inject: 1",
            "--tries=1",
            "http://127.0.0.1:1/",
        ])
        .output()
        .expect("failed to run utwget");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn well_formed_header_is_accepted() {
    let out = Command::new(utwget_bin())
        .args(["--header=X-Test: ok", "--tries=1", "http://127.0.0.1:1/"])
        .output()
        .expect("failed to run utwget");
    assert_ne!(
        out.status.code(),
        Some(2),
        "valid header must not be a config error"
    );
}
