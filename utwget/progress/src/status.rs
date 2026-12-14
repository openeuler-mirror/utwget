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
#[doc(hidden)]
pub fn sanitize_terminal(s: &str) -> String {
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

/// -N 时间戳跳过文案（架构 #11）——生产路径唯一实现是引擎侧
/// `ut_retriever::progress_port::timestamp_skip_line`（引擎是唯一
/// 生产者）；此处 re-export 保持既有路径稳定（审查 P2-3.18 去重）。
pub use ut_retriever::progress_port::timestamp_skip_line;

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
