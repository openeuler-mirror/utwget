//! progress status 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use ut_progress::status::*;

    #[test]
    fn dot_success_line_format() {
        // "  {:>12}" → two-space indent + right-aligned 12-wide size field
        // (values < 1024 render as plain bytes via format_size)
        assert_eq!(dot_success_line(100, 5678), "           100 saved [5678]");
        assert_eq!(dot_success_line(1234, 5678), "         1.21K saved [5678]");
    }

    #[test]
    fn dot_error_line_format() {
        assert_eq!(dot_error_line("boom"), "ERROR: boom");
    }

    #[test]
    fn dot_static_lines() {
        assert_eq!(
            dot_already_exists_line(),
            "File already exists; not retrieving."
        );
        assert_eq!(
            dot_not_modified_line(),
            "The file is already fully retrieved; nothing to do."
        );
        assert_eq!(dot_redirected_line("http://x/"), "Redirected to: http://x/");
    }

    #[test]
    fn sanitize_terminal_strips_esc_sequences() {
        assert_eq!(sanitize_terminal("\u{1b}]0;pwned\u{7}"), "]0;pwned");
        assert_eq!(sanitize_terminal("ok\r\nInjected"), "okInjected");
        assert_eq!(sanitize_terminal("plain"), "plain");
    }

    #[test]
    fn dot_error_line_strips_control_chars() {
        assert_eq!(dot_error_line("bad\u{1b}[31mstuff"), "ERROR: bad[31mstuff");
    }

    #[test]
    fn bar_error_line_has_timestamp() {
        let line = bar_error_line("kaboom");
        assert!(line.ends_with(" kaboom"));
        // YYYY-MM-DD HH:MM:SS prefix
        assert_eq!(line.len(), 19 + 1 + "kaboom".len());
        assert!(line.as_bytes()[4] == b'-' && line.as_bytes()[7] == b'-');
    }

    #[test]
    fn bar_success_line_reports_bits_when_requested() {
        // P-1：report-speed=bits → ×8 比特显示（5 B/s = 40 b/s）
        let line = bar_success_line("f", 10, Some(10), Duration::from_secs(2), 5.0, true);
        assert!(
            line.contains("40.0 b/s"),
            "expected 40.0 b/s, got: {}",
            line
        );
    }
}
