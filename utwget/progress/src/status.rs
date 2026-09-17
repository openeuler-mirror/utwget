//! Final status-line rendering for progress displays.
//!
//! Pure functions: status data in → display string out. The terminal
//! mechanics (clearing the in-progress bar/dot line, newlines, flushing)
//! stay with the display impls in `bar.rs` / `dot.rs`; this module never
//! touches `io::stderr` itself, so every line format is unit-testable
//! (架构 M6: 业务状态渲染与终端操作解耦).

use std::time::Duration;

/// The "已保存 / saved" line printed after a successful download (bar mode).
#[allow(clippy::too_many_arguments)]
pub fn bar_success_line(
    filename: &str,
    downloaded: u64,
    total: Option<u64>,
    elapsed: Duration,
    speed: f64,
    report_speed_bytes: bool,
) -> String {
    let speed_str = if report_speed_bytes {
        format!("{:.0} B/s", speed)
    } else {
        crate::format_speed(speed)
    };
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    ut_core::i18n::translate_with_args(
        "utwget.status_saved",
        &[
            ("url", filename.to_string()),
            ("downloaded", downloaded.to_string()),
            ("total", total.unwrap_or(downloaded).to_string()),
            ("duration", crate::format_duration(elapsed)),
            ("speed", speed_str),
            ("timestamp", timestamp),
        ],
    )
}

/// The timestamped error line printed after a failed download (bar mode).
pub fn bar_error_line(err: &str) -> String {
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    format!("{} {}", timestamp, err)
}

/// The "file already exists" note (--no-clobber / -nc skip).
pub fn already_exists_line() -> String {
    ut_core::i18n::translate("utwget.status_already_exists")
}

/// The "already fully retrieved" note (-N timestamping skip).
pub fn not_modified_line() -> String {
    ut_core::i18n::translate("utwget.status_fully_retrieved")
}

/// The "redirected to" note printed when a download follows a redirect.
pub fn redirected_line(new_url: &str) -> String {
    ut_core::i18n::translate_with_args("utwget.status_redirected_to", &[("url", new_url.to_string())])
}

// ---- dot-mode lines (plain ASCII, GNU wget dot progress style) ----

/// The "saved [..]" summary line after a successful download (dot mode).
pub fn dot_success_line(downloaded: u64, total_downloaded: u64) -> String {
    format!("  {:>12} saved [{}]", crate::format_size(downloaded), total_downloaded)
}

/// The error line (dot mode).
pub fn dot_error_line(err: &str) -> String {
    format!("ERROR: {}", err)
}

/// The "file already exists" note (dot mode; plain English, matching the
/// historical dot-mode output byte-for-byte).
pub fn dot_already_exists_line() -> String {
    "File already exists; not retrieving.".to_string()
}

/// The "already fully retrieved" note (dot mode).
pub fn dot_not_modified_line() -> String {
    "The file is already fully retrieved; nothing to do.".to_string()
}

/// The "redirected to" note (dot mode).
pub fn dot_redirected_line(new_url: &str) -> String {
    format!("Redirected to: {}", new_url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
        assert_eq!(dot_already_exists_line(), "File already exists; not retrieving.");
        assert_eq!(
            dot_not_modified_line(),
            "The file is already fully retrieved; nothing to do."
        );
        assert_eq!(dot_redirected_line("http://x/"), "Redirected to: http://x/");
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
    fn bar_success_line_reports_bytes_when_requested() {
        let line = bar_success_line("f", 10, Some(10), Duration::from_secs(2), 5.0, true);
        assert!(line.contains("B/s"), "expected plain B/s, got: {}", line);
    }
}
