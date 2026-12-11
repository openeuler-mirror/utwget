pub mod bar;
pub mod dot;
pub mod silent;
pub mod status;
pub mod verbose;

pub use ut_core::ProgressStyle;

pub use dot::DotProgress;
pub use silent::SilentProgress;
pub use verbose::VerboseProgress;

// 审查 §3.3（依赖倒置修复）：ProgressDisplay trait / FinishStatus /
// format_size 的所有权已迁至引擎（ut-retriever::progress_port）——
// 端口归引擎所有，UI crate 实现端口。此处 re-export 保持
// `ut_progress::ProgressDisplay` / `ut_progress::FinishStatus` /
// `ut_progress::format_size` 等既有调用路径稳定。
pub use ut_retriever::progress_port::{format_size, FinishStatus, ProgressDisplay};

use std::time::Duration;

pub fn format_speed(bytes_per_sec: f64) -> String {
    const UNITS: &[&str] = &[" B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    const BIBYTE: f64 = 1024.0;

    let mut speed = bytes_per_sec;
    let mut unit_idx = 0;
    while speed >= BIBYTE && unit_idx < UNITS.len() - 1 {
        speed /= BIBYTE;
        unit_idx += 1;
    }
    if unit_idx == UNITS.len() - 1 && speed > 99.99 {
        speed = 99.99;
    }

    let precision = if speed >= 99.95 {
        0
    } else if speed >= 9.995 {
        1
    } else {
        2
    };
    format!("{:4.*}{}", precision, speed, UNITS[unit_idx])
}

/// Formats download speed with a 2-space prefix, matching GNU wget's
/// `"  %4.*f%s"` format used in the progress bar.
///
/// The result is always 10 characters wide for KB/s and above:
/// - 2 leading spaces
/// - 4-char wide number with variable precision
/// - 4-char unit string (KB/s, MB/s, etc.)
pub fn format_speed_with_prefix(bytes_per_sec: f64) -> String {
    const UNITS: &[&str] = &[" B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    const BIBYTE: f64 = 1024.0;

    let mut speed = bytes_per_sec;
    let mut unit_idx = 0;
    while speed >= BIBYTE && unit_idx < UNITS.len() - 1 {
        speed /= BIBYTE;
        unit_idx += 1;
    }
    if unit_idx == UNITS.len() - 1 && speed > 99.99 {
        speed = 99.99;
    }

    let precision = if speed >= 99.95 {
        0
    } else if speed >= 9.995 {
        1
    } else {
        2
    };
    format!("  {:4.*}{}", precision, speed, UNITS[unit_idx])
}

/// Formats an ETA (estimated time of arrival) in a short human-readable form,
/// matching GNU wget's `eta_to_human_short()` function.
///
/// Format rules:
/// - `< 100s`: `"36s"`
/// - `< 6000s (100m)`: `"6m 51s"`
/// - `< 48h`: `"1h 23m"`
/// - `< 100d`: `"2d 5h"`
/// - `>= 100d`: `"365d"`
pub fn format_eta(secs: u64) -> String {
    if secs < 100 {
        format!("{}s", secs)
    } else if secs < 100 * 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 48 * 3600 {
        format!("{}h {}m", secs / 3600, (secs / 60) % 60)
    } else if secs < 100 * 86400 {
        format!("{}d {}h", secs / 86400, (secs / 3600) % 24)
    } else {
        format!("{}d", secs / 86400)
    }
}

pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        format!(
            "{}h{:02}m{:02}s",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

pub fn create_progress_display(
    style: ProgressStyle,
    force_noscroll: bool,
) -> Box<dyn ProgressDisplay> {
    create_progress_display_with_bps(style, force_noscroll, false)
}

/// Like [`create_progress_display`] with `--report-speed=bits` support:
/// `report_bps` displays the speed as raw bits/bytes per second instead
/// of the human-readable unit form (report 9.1-3: config.report_bps was
/// set but never consumed by the progress crate).
pub fn create_progress_display_with_bps(
    style: ProgressStyle,
    force_noscroll: bool,
    report_bps: bool,
) -> Box<dyn ProgressDisplay> {
    match style {
        ProgressStyle::Bar => {
            Box::new(bar::BarProgress::new(force_noscroll).with_report_speed_bits(report_bps))
        }
        ProgressStyle::Dot {
            bytes_per_dot,
            dots_per_line,
            spacing,
        } => Box::new(dot::DotProgress::new(bytes_per_dot, dots_per_line, spacing)),
        ProgressStyle::Verbose => Box::new(verbose::VerboseProgress::new()),
        ProgressStyle::Silent => Box::new(silent::SilentProgress),
    }
}

/// Format a speed in BITS per second (--report-speed=bits, GNU wget):
/// the byte rate is multiplied by 8 and rendered with bit units
/// ("b/s", "Kib/s", "Mib/s", ...). 架构 P-1：此前 bits 模式显示的是
/// 字节（"B/s"），与 wget 相反。
pub fn format_speed_bits(bytes_per_sec: f64) -> String {
    const UNITS: &[&str] = &[" b/s", "Kib/s", "Mib/s", "Gib/s", "Tib/s"];
    const KIBIT: f64 = 1024.0;

    let bits = bytes_per_sec * 8.0;
    let mut speed = bits;
    let mut unit_idx = 0;
    while speed >= KIBIT && unit_idx < UNITS.len() - 1 {
        speed /= KIBIT;
        unit_idx += 1;
    }
    if unit_idx == UNITS.len() - 1 && speed > 99.99 {
        speed = 99.99;
    }
    let precision = if speed >= 99.95 {
        0
    } else if speed >= 9.995 {
        1
    } else {
        2
    };
    format!("{:4.*}{}", precision, speed, UNITS[unit_idx])
}

// ── 审查 §6-I7：SIGWINCH 终端 resize 强制重绘 ──
// 旗标与 bar 同 crate（cli 的信号处理器设置；bar 的 update 消费）——
// 引擎/UI 分层不受影响（cli → ut-progress 依赖方向本就存在）。
static RESIZE_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 信号处理器（SIGWINCH）调用：请求进度条强制重绘（原子操作，
/// async-signal-safe）。
pub fn request_resize() {
    RESIZE_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// bar 的 update 消费：有 resize 请求时跳过节流立即重绘。
pub(crate) fn take_resize_request() -> bool {
    RESIZE_REQUESTED.swap(false, std::sync::atomic::Ordering::SeqCst)
}
