//! Unit tests for utility functions.

use ut_core::utils::{safe_filename, parse_size_string, format_timestamp};
use ut_core::types::{RestrictOs, CaseRestriction};
use ut_core::utils::safe_filename_with_restrictions;

// ============================================================================
// safe_filename Tests
// ============================================================================

#[test]
fn test_safe_filename_simple() {
    assert_eq!(safe_filename("file.txt"), "file.txt");
}

#[test]
fn test_safe_filename_with_slash() {
    assert_eq!(safe_filename("path/to/file.txt"), "path_to_file.txt");
}

#[test]
fn test_safe_filename_with_backslash() {
    assert_eq!(safe_filename("path\\to\\file.txt"), "path_to_file.txt");
}

#[test]
fn test_safe_filename_multiple_slashes() {
    assert_eq!(safe_filename("a/b/c/d/file.txt"), "a_b_c_d_file.txt");
}

#[test]
fn test_safe_filename_no_extension() {
    assert_eq!(safe_filename("filename"), "filename");
}

// 审查 §3.5：Windows 保留设备名单源化——stem 判定逻辑收敛到 core，
// URL 派生与 Content-Disposition 派生两条路径统一（前缀仅 cfg(windows)
// 生效，Linux 无危害不改名）。
#[test]
fn test_windows_reserved_stem_detection() {
    use ut_core::utils::is_windows_reserved_stem;
    assert!(is_windows_reserved_stem("CON"));
    assert!(is_windows_reserved_stem("con.txt"));
    assert!(is_windows_reserved_stem("LPT9"));
    assert!(!is_windows_reserved_stem("console.txt"));
    assert!(!is_windows_reserved_stem("connection"));
}

#[cfg(windows)]
#[test]
fn test_safe_filename_windows_reserved_gets_prefix() {
    assert_eq!(safe_filename("CON"), "_CON");
    assert_eq!(safe_filename("nul.txt"), "_nul.txt");
}


#[test]
fn test_safe_filename_dots() {
    assert_eq!(safe_filename(".hidden"), ".hidden");
    // ".." is sanitized to "_" to prevent path traversal when joined into
    // a filesystem path (defense in depth, see url.rs normalize_dot_segments).
    assert_eq!(safe_filename(".."), "_");
    assert_eq!(safe_filename("."), "_");
}

#[test]
fn test_safe_filename_special_chars() {
    // Characters like ? * < > etc. should be preserved on Unix
    assert_eq!(safe_filename("file?name.txt"), "file?name.txt");
    assert_eq!(safe_filename("file*name.txt"), "file*name.txt");
}

#[test]
fn test_safe_filename_unicode() {
    assert_eq!(safe_filename("文件.txt"), "文件.txt");
    assert_eq!(safe_filename("файл.txt"), "файл.txt");
}

#[test]
fn test_safe_filename_empty() {
    assert_eq!(safe_filename(""), "");
}

#[test]
fn test_safe_filename_control_chars() {
    // Control characters should be escaped
    let result = safe_filename("file\x01name.txt");
    assert!(result.contains("\\x"));
}

// ============================================================================
// safe_filename_with_restrictions Tests
// ============================================================================

#[test]
fn test_safe_filename_restrictions_unix() {
    let result = safe_filename_with_restrictions(
        "file.txt",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::None,
    );
    assert_eq!(result, "file.txt");
}

#[test]
fn test_safe_filename_restrictions_windows() {
    let result = safe_filename_with_restrictions(
        "file<name>.txt",
        RestrictOs::Windows,
        false,
        false,
        CaseRestriction::None,
    );
    // < is forbidden on Windows
    assert_eq!(result, "file_name_.txt");
}

#[test]
fn test_safe_filename_restrictions_lowercase() {
    let result = safe_filename_with_restrictions(
        "FILE.TXT",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::Lowercase,
    );
    assert_eq!(result, "file.txt");
}

#[test]
fn test_safe_filename_restrictions_uppercase() {
    let result = safe_filename_with_restrictions(
        "file.txt",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::Uppercase,
    );
    assert_eq!(result, "FILE.TXT");
}

#[test]
fn test_safe_filename_restrictions_ctrl_chars() {
    let result = safe_filename_with_restrictions(
        "file\x01name.txt",
        RestrictOs::Unix,
        true,
        false,
        CaseRestriction::None,
    );
    assert!(result.contains("\\x"));
}

#[test]
fn test_safe_filename_restrictions_nonascii() {
    let result = safe_filename_with_restrictions(
        "文件.txt",
        RestrictOs::Unix,
        false,
        true,
        CaseRestriction::None,
    );
    assert!(result.contains("\\x"));
}

#[test]
fn test_safe_filename_restrictions_empty() {
    let result = safe_filename_with_restrictions(
        "",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::None,
    );
    assert_eq!(result, "_");
}

// ============================================================================
// parse_size_string Tests
// ============================================================================

#[test]
fn test_parse_size_string_bytes() {
    assert_eq!(parse_size_string("1024"), Some(1024));
    assert_eq!(parse_size_string("0"), Some(0));
    assert_eq!(parse_size_string("1"), Some(1));
}

#[test]
fn test_parse_size_string_kilobytes() {
    assert_eq!(parse_size_string("1K"), Some(1024));
    assert_eq!(parse_size_string("1k"), Some(1024));
    assert_eq!(parse_size_string("2K"), Some(2048));
    assert_eq!(parse_size_string("10K"), Some(10240));
}

#[test]
fn test_parse_size_string_megabytes() {
    assert_eq!(parse_size_string("1M"), Some(1024 * 1024));
    assert_eq!(parse_size_string("1m"), Some(1024 * 1024));
    assert_eq!(parse_size_string("5M"), Some(5 * 1024 * 1024));
}

#[test]
fn test_parse_size_string_gigabytes() {
    assert_eq!(parse_size_string("1G"), Some(1024 * 1024 * 1024));
    assert_eq!(parse_size_string("1g"), Some(1024 * 1024 * 1024));
    assert_eq!(parse_size_string("2G"), Some(2 * 1024 * 1024 * 1024));
}

#[test]
fn test_parse_size_string_terabytes() {
    let tb: u64 = 1024 * 1024 * 1024 * 1024;
    assert_eq!(parse_size_string("1T"), Some(tb));
    assert_eq!(parse_size_string("1t"), Some(tb));
}

#[test]
fn test_parse_size_string_decimal() {
    assert_eq!(parse_size_string("1.5K"), Some(1536));
    assert_eq!(parse_size_string("0.5M"), Some(512 * 1024));
    assert_eq!(parse_size_string("2.5G"), Some((2.5 * 1024.0 * 1024.0 * 1024.0) as u64));
}

#[test]
fn test_parse_size_string_with_whitespace() {
    assert_eq!(parse_size_string(" 1024 "), Some(1024));
    assert_eq!(parse_size_string(" 1K "), Some(1024));
}

#[test]
fn test_parse_size_string_invalid() {
    assert_eq!(parse_size_string(""), None);
    assert_eq!(parse_size_string("abc"), None);
    assert_eq!(parse_size_string("1X"), None); // Invalid suffix
}

#[test]
fn test_parse_size_string_large() {
    assert_eq!(parse_size_string("100M"), Some(100 * 1024 * 1024));
    assert_eq!(parse_size_string("1000K"), Some(1000 * 1024));
}

// ============================================================================
// format_timestamp Tests
// ============================================================================

#[test]
fn test_format_timestamp_epoch() {
    assert_eq!(format_timestamp(0), "1970-01-01 00:00:00");
}

#[test]
fn test_format_timestamp_positive() {
    // 2024-01-01 00:00:00 UTC
    let ts = 1704067200;
    let result = format_timestamp(ts);
    assert!(result.contains("2024"));
    assert!(result.contains("01"));
}

#[test]
fn test_format_timestamp_negative() {
    // Before epoch
    let result = format_timestamp(-1);
    // Should still produce a valid string representation
    assert!(!result.is_empty());
}

#[test]
fn test_format_timestamp_large() {
    // Year 2100
    let ts = 4102444800;
    let result = format_timestamp(ts);
    assert!(result.contains("2100"));
}

// ============================================================================
// Edge Cases
// ============================================================================

#[test]
fn test_safe_filename_preserves_extension() {
    assert_eq!(safe_filename("file.tar.gz"), "file.tar.gz");
    assert_eq!(safe_filename("archive.tar.bz2"), "archive.tar.bz2");
}

#[test]
fn test_parse_size_string_fractional() {
    // Test fractional values
    let result = parse_size_string("0.25K");
    assert_eq!(result, Some(256));
}

#[test]
fn test_parse_size_string_very_large() {
    // Test large values
    let result = parse_size_string("100T");
    assert!(result.is_some());
    let value = result.unwrap();
    assert!(value > 1_000_000_000_000);
}

#[test]
fn test_format_timestamp_consistency() {
    // Test that formatting is consistent
    let ts1 = 1609459200; // 2021-01-01 00:00:00 UTC
    let ts2 = 1609459200 + 86400; // One day later

    let fmt1 = format_timestamp(ts1);
    let fmt2 = format_timestamp(ts2);

    // Both should be valid date strings
    assert!(fmt1.contains("-"));
    assert!(fmt2.contains("-"));
    assert_ne!(fmt1, fmt2);
}

// ============================================================================
// Content-Disposition RFC5987 path-separator stripping (security M2)
// ============================================================================

#[test]
fn content_disposition_rfc5987_strips_path_separators() {
    use ut_retriever::utils::parse_content_disposition;

    // Percent-encoded path traversal must not survive into the filename.
    let cd = "attachment; filename*=UTF-8''%2E%2E%2F%2E%2E%2Fetc%2Fpasswd";
    let name = parse_content_disposition(cd).expect("should parse");
    assert!(
        !name.contains('/') && !name.contains('\\'),
        "decoded filename must not contain path separators, got: {}",
        name
    );
    assert_eq!(name, "passwd");
}

#[test]
fn content_disposition_rfc5987_normal_name_unchanged() {
    use ut_retriever::utils::parse_content_disposition;

    let cd = "attachment; filename*=UTF-8''report%202026.pdf";
    let name = parse_content_disposition(cd).expect("should parse");
    assert_eq!(name, "report 2026.pdf");
}

// ============================================================================
// Stale keep-alive connection retryability (M1)
// ============================================================================

#[test]
fn stale_connection_error_is_retryable() {
    // A pooled keep-alive connection closed by the peer before any response
    // bytes must be retried on a fresh connection (GNU wget retr.c behavior),
    // not fail the whole download.
    let e = ut_core::WgetError::StaleConnection;
    assert!(e.is_retryable(), "StaleConnection must be retryable");
}

// SS-10: 换行族/NUL 无论 ctrl 开关一律替换（终端多行记录伪造防护）
#[test]
fn safe_filename_newline_replaced_even_with_unix_restrictions() {
    use ut_core::types::{CaseRestriction, RestrictOs};
    // ctrl=false 模拟 --restrict-file-names=unix（显式关闭控制字符转义）
    let result = safe_filename_with_restrictions(
        "bad\nname\rwith\x00nul",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::None,
    );
    assert!(!result.contains('\n'));
    assert!(!result.contains('\r'));
    assert!(!result.contains('\0'));
    assert_eq!(result, "bad_name_with_nul");
}

#[test]
fn safe_filename_esc_still_governed_by_ctrl_flag() {
    use ut_core::types::{CaseRestriction, RestrictOs};
    // ESC（非换行族）在 ctrl=false 时保留既有语义
    let result = safe_filename_with_restrictions(
        "a\u{1b}b",
        RestrictOs::Unix,
        false,
        false,
        CaseRestriction::None,
    );
    assert_eq!(result, "a\u{1b}b");
    // ctrl=true 时转义
    let result = safe_filename_with_restrictions(
        "a\u{1b}b",
        RestrictOs::Unix,
        true,
        false,
        CaseRestriction::None,
    );
    assert_eq!(result, "a\\x1Bb");
}

// ============================================================================
// 重定向超限是终态错误（审查 P0-6）
// ============================================================================

#[test]
fn too_many_redirects_is_terminal_not_retryable() {
    // wget retr.c：重定向超限映射为 WRONGCODE（exit 8），不重试。
    // 若标记为可重试，任何经 Protocol 包装的路径都会整链从第一跳
    // 重走 × --tries（默认 20）并带退避睡眠。
    let e = ut_core::WgetError::TooManyRedirects { max: 20 };
    assert!(
        !e.is_retryable(),
        "TooManyRedirects must be terminal (wget WRONGCODE, exit 8), not retryable"
    );
}
