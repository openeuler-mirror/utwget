//! Final status-line rendering for progress displays.
//!
//! Pure functions: status data in → display string out. The terminal
//! mechanics (clearing the in-progress bar/dot line, newlines, flushing)
//! stay with the display impls in `bar.rs` / `dot.rs`; this module never
//! touches `io::stderr` itself, so every line format is unit-testable
//! (架构 M6: 业务状态渲染与终端操作解耦).

use std::time::Duration;

/// Filter C0/C1 control characters out of a server-controlled string
/// before it reaches the terminal (架构 SS-7：ESC/CSI 可污染终端标题
/// 或伪造输出；URL/reason 等不可信输入统一经此净化)。
fn sanitize_terminal(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// The "已保存 / saved" line printed after a successful download (bar mode).
#[allow(clippy::too_many_arguments)]
pub fn bar_success_line(
    filename: &str,
    downloaded: u64,
    total: Option<u64>,
    elapsed: Duration,
    speed: f64,
    report_speed_bits: bool,
) -> String {
    let speed_str = if report_speed_bits {
        // 架构 P-1：bits 模式按比特显示（×8）
        crate::format_speed_bits(speed)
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
    // err 可能携带服务器可控内容（reason phrase / URL）
    format!("{} {}", timestamp, sanitize_terminal(err))
}

/// The "file already exists" note (--no-clobber / -nc skip).
pub fn already_exists_line() -> String {
    ut_core::i18n::translate("utwget.status_already_exists")
}

/// The "already fully retrieved" note (304 Not Modified path).
pub fn not_modified_line() -> String {
    ut_core::i18n::translate("utwget.status_fully_retrieved")
}

/// 架构 #11（功能实测）：-N 时间戳跳过文案——wget
/// "Server file no newer than local file %s -- not retrieving."
///（zh_CN.po: 远程文件比本地文件 %s 更老 -- 不获取。）。
pub fn timestamp_skip_line(local_path: &std::path::Path) -> String {
    let zh = std::env::var("LANG")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .starts_with("zh");
    if zh {
        format!(
            "远程文件比本地文件 {} 更老 -- 不获取。",
            local_path.display()
        )
    } else {
        format!(
            "Server file no newer than local file {} -- not retrieving.",
            local_path.display()
        )
    }
}

/// The "redirected to" note printed when a download follows a redirect.
pub fn redirected_line(new_url: &str) -> String {
    ut_core::i18n::translate_with_args(
        "utwget.status_redirected_to",
        &[("url", sanitize_terminal(new_url))],
    )
}

// ---- dot-mode lines (plain ASCII, GNU wget dot progress style) ----

/// The "saved [..]" summary line after a successful download (dot mode).
pub fn dot_success_line(downloaded: u64, total_downloaded: u64) -> String {
    format!(
        "  {:>12} saved [{}]",
        crate::format_size(downloaded),
        total_downloaded
    )
}

/// The error line (dot mode).
pub fn dot_error_line(err: &str) -> String {
    format!("ERROR: {}", sanitize_terminal(err))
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
    format!("Redirected to: {}", sanitize_terminal(new_url))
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
