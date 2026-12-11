//! Dot-style progress display implementation.
//!
//! This module provides a classic "dot" progress indicator for download operations,
//! displaying progress as a series of dots printed to stderr. Each dot represents
//! a fixed amount of downloaded data, providing a simple visual indication of
//! download activity.
//!
//! # Display Format
//!
//! ```text
//!        0 ..........
//!    10.0K ..........
//!    20.0K ..........
//! ```
//!
//! The display shows the total downloaded size at the start of each line,
//! followed by a configurable number of dots.

use crate::{FinishStatus, ProgressDisplay};
use std::io::{self, Write};
use std::time::Duration;

/// A dot-style progress display that shows download progress as dots.
///
/// This display renders progress as a series of dots, where each dot represents
/// a fixed number of bytes downloaded. Lines are broken after a configurable
/// number of dots, with the total downloaded size shown at the start of each line.
///
/// # Configuration
///
/// - `bytes_per_dot`: Number of bytes each dot represents (default: 1024)
/// - `dots_per_line`: Number of dots per line before wrapping (default: 50)
/// - `spacing`: Insert a space every N dots for readability (default: 10)
///
/// # Example
///
/// ```text
///        0 ..........  ..........  ..........  ..........  ..........
///   50.0K ..........  ..........  ..........  ..........  ..........
/// ```
pub struct DotProgress {
    bytes_per_dot: usize,
    dots_per_line: usize,
    spacing: usize,
    current_bytes: usize,
    current_dots: usize,
    total_downloaded: u64,
    line_count: usize,
    finished: bool,
    /// 审查 §5.4-高1 之二：百分比显示所需的总长度（GNU dp->total_length）。
    total_length: Option<u64>,
    /// -c 续传起点（GNU dp->initial_length——行统计不计 initial 所属
    /// 行的部分）。
    initial_length: u64,
    /// 上次行统计的时间点（本行速率 = 本行字节 / Δt，GNU
    /// dp->last_timer_value）。
    last_row_elapsed: Duration,
}

impl DotProgress {
    /// Creates a new `DotProgress` instance with the specified configuration.
    ///
    /// # Arguments
    ///
    /// * `bytes_per_dot` - Number of bytes each dot represents. A dot is printed
    ///   for every `bytes_per_dot` bytes downloaded.
    /// * `dots_per_line` - Number of dots to print before starting a new line.
    ///   After this many dots, a newline is printed and the current total is shown.
    /// * `spacing` - Insert a space every N dots for improved readability.
    ///   Set to 0 to disable spacing.
    ///
    /// # Returns
    ///
    /// A new `DotProgress` instance configured with the specified parameters.
    ///
    /// # Example
    ///
    /// ```
    /// use ut_progress::DotProgress;
    /// let progress = DotProgress::new(1024, 50, 10);
    /// ```
    pub fn new(bytes_per_dot: usize, dots_per_line: usize, spacing: usize) -> Self {
        DotProgress {
            bytes_per_dot,
            dots_per_line,
            spacing,
            current_bytes: 0,
            current_dots: 0,
            total_downloaded: 0,
            line_count: 0,
            finished: false,
            total_length: None,
            initial_length: 0,
            last_row_elapsed: Duration::ZERO,
        }
    }

    /// Emits a single dot to the progress display.
    ///
    /// This method handles the actual printing of a dot character to stderr,
    /// including spacing between dots and line wrapping when the configured
    /// number of dots per line is reached.
    ///
    /// When a line wraps, the current total downloaded size is printed at
    /// the start of the new line.
    fn emit_dot(&mut self, elapsed: Duration) {
        if self.finished {
            return;
        }

        // NOTE: do NOT zero `current_bytes` here — the caller subtracts
        // bytes_per_dot before calling. Zeroing it discarded the partial
        // remainder (bytes towards the next dot), making the dot count
        // systematically UNDERCOUNT real progress (report 8.3-1; GNU wget
        // dot.c keeps the remainder across updates).

        let mut stderr = io::stderr();

        // GNU progress.c dot_draw（420-422）：行首 header——本行起始的
        // KB 数（rows * ROW_BYTES / 1024），"%6sK" 右对齐。此前行首
        // 显示的是累计下载量（"  {:>12} " + format_size），与 wget 的
        // 输出格式不兼容（解析 dot 输出的脚本全部失效）。
        if self.current_dots == 0 {
            let row_bytes = self.bytes_per_dot * self.dots_per_line;
            let kb = self.line_count * row_bytes / 1024;
            let _ = stderr.write_all(format!("\n{:>6}K", kb).as_bytes());
        }

        if self.spacing > 0 && (self.current_dots % self.spacing == 0) {
            let _ = stderr.write_all(b" ");
        }

        let _ = stderr.write_all(b".");

        self.current_dots += 1;
        if self.current_dots >= self.dots_per_line {
            self.current_dots = 0;
            self.line_count += 1;
            // GNU print_row_stats（310-357）：行末统计——百分比（%3d%%，
            // 总长已知时）+ 本行速率（" %4.*f%c"，' ' 表 B/s）。
            self.print_row_stats(&mut stderr, elapsed, false);
        }

        let _ = stderr.flush();
    }

    /// GNU print_row_stats（progress.c:310-357）：行末/收尾统计——
    /// 百分比 + 本行速率。
    fn print_row_stats(&self, stderr: &mut io::Stderr, elapsed: Duration, last: bool) {
        let row_bytes = self.bytes_per_dot * self.dots_per_line;
        // bytes_displayed：已用点数标示的字节量（含 -c 续传的起点）。
        let mut bytes_displayed =
            self.line_count * row_bytes + self.current_dots * self.bytes_per_dot;
        if last {
            bytes_displayed += self.current_bytes;
        }

        // 百分比：向下取整（12.8% → 12%——13% 刻度未到；100% 只在
        // 完成时显示，GNU 同语义）。
        if let Some(total) = self.total_length.filter(|t| *t > 0) {
            let pct = (100.0 * bytes_displayed as f64 / total as f64) as i64;
            let _ = stderr.write_all(format!("{:>3}%", pct).as_bytes());
        }

        // 本行速率：本行字节 / Δt（GNU last_timer_value 差分）。
        let dt = elapsed.saturating_sub(self.last_row_elapsed);
        let row_bytes_u64 = row_bytes as u64;
        let bytes_this_row = if last {
            (self.current_dots as u64 * self.bytes_per_dot as u64 + self.current_bytes as u64)
                as f64
                - if self.line_count as u64 * row_bytes_u64 <= self.initial_length {
                    (self.initial_length % row_bytes_u64) as f64
                } else {
                    0.0
                }
        } else {
            row_bytes as f64
                - if (self.line_count as u64 - 1) * row_bytes_u64 <= self.initial_length {
                    (self.initial_length % row_bytes_u64) as f64
                } else {
                    0.0
                }
        };
        let rate = if dt.as_secs_f64() > 0.0 {
            bytes_this_row / dt.as_secs_f64()
        } else {
            0.0
        };
        const NAMES: [char; 5] = [' ', 'K', 'M', 'G', 'T'];
        let mut units = 0usize;
        let mut value = rate;
        while value >= 1024.0 && units < NAMES.len() - 1 {
            value /= 1024.0;
            units += 1;
        }
        let precision = if value >= 99.95 {
            0
        } else if value >= 9.995 {
            1
        } else {
            2
        };
        let _ = stderr.write_all(format!(" {:.*}{}", precision, value, NAMES[units]).as_bytes());
    }
}

impl DotProgress {
    /// Number of dots emitted so far (test introspection).
    pub fn dots_emitted(&self) -> usize {
        // total dots = completed lines * dots_per_line + dots on current line
        self.line_count * self.dots_per_line + self.current_dots
    }

    /// Create a dot progress with default wget parameters (1KB per dot,
    /// 50 dots per line, 10 dots between spaces).
    pub fn with_defaults() -> Self {
        Self::new(1024, 50, 10)
    }
}

impl ProgressDisplay for DotProgress {
    /// Initializes the dot progress display for a new download.
    ///
    /// Prints the initial line with zero bytes and starts the dot sequence.
    ///
    /// # Arguments
    ///
    /// * `_url` - The URL being downloaded (not displayed in dot mode).
    /// * `_total_size` - The total expected file size (not used in dot mode).
    /// * `_resume_from` - Resume offset if continuing a partial download (not used).
    fn begin(&mut self, _url: &str, total_size: Option<u64>, resume_from: Option<u64>) {
        self.current_bytes = 0;
        self.current_dots = 0;
        self.total_downloaded = 0;
        self.line_count = 0;
        self.finished = false;
        // 审查 §5.4-高1 之二：百分比所需的 total_length 与 -c 续传起点
        // （GNU dp->total_length / dp->initial_length）。
        self.total_length = total_size;
        self.initial_length = resume_from.unwrap_or(0);
        self.last_row_elapsed = Duration::ZERO;
        // GNU begin 不打印任何内容——行首 header 由首个点/finish 打印
        // （"%6sK" 格式）。
    }

    /// Updates the progress display based on bytes downloaded.
    ///
    /// Calculates how many new dots should be printed based on the increase
    /// in downloaded bytes since the last update, and emits them.
    ///
    /// # Arguments
    ///
    /// * `downloaded` - Total bytes downloaded so far.
    /// * `_elapsed` - Time elapsed since download started (not used in dot mode).
    fn update(&mut self, downloaded: u64, elapsed: Duration) {
        if self.finished {
            return;
        }

        let delta = downloaded.saturating_sub(self.total_downloaded);
        self.total_downloaded = downloaded;
        self.current_bytes += delta as usize;

        while self.current_bytes >= self.bytes_per_dot {
            self.current_bytes -= self.bytes_per_dot;
            self.emit_dot(elapsed);
        }
    }

    /// Finalizes the dot progress display with the given status.
    ///
    /// Prints a final newline if needed and displays the completion status,
    /// including the total downloaded size for successful downloads or
    /// an error message for failures.
    ///
    /// # Arguments
    ///
    /// * `status` - The final status of the download operation.
    fn finish(&mut self, status: FinishStatus) {
        self.finished = true;

        let mut stderr = io::stderr();

        // GNU dot_finish（progress.c:460-490）：行首 header（dots==0 时）、
        // 剩余点补空格对齐（spacing-aware）、行末统计（last=true：
        // 百分比 + 收尾速率）、"\n\n"。此前只打印换行，输出格式与
        // wget 不兼容（解析 dot 输出的脚本全部失效）。
        if self.current_dots == 0 {
            let row_bytes = self.bytes_per_dot * self.dots_per_line;
            let kb = self.line_count * row_bytes / 1024;
            let _ = stderr.write_all(format!("\n{:>6}K", kb).as_bytes());
        }
        for i in self.current_dots..self.dots_per_line {
            if self.spacing > 0 && i % self.spacing == 0 {
                let _ = stderr.write_all(b" ");
            }
            let _ = stderr.write_all(b" ");
        }
        let final_elapsed = match &status {
            FinishStatus::Success { elapsed, .. } => *elapsed,
            _ => Duration::ZERO,
        };
        self.print_row_stats(&mut stderr, final_elapsed, true);
        let _ = stderr.write_all(b"\n\n");

        match status {
            FinishStatus::Success { downloaded, .. } => {
                let _ = stderr.write_all(
                    format!(
                        "{}\n",
                        crate::status::dot_success_line(downloaded, self.total_downloaded)
                    )
                    .as_bytes(),
                );
            }
            FinishStatus::Error(ref err) => {
                let _ = stderr
                    .write_all(format!("{}\n", crate::status::dot_error_line(err)).as_bytes());
            }
            FinishStatus::AlreadyExists => {
                let _ = stderr.write_all(
                    format!("{}\n", crate::status::dot_already_exists_line()).as_bytes(),
                );
            }
            FinishStatus::NotModified(_) => {
                let _ = stderr
                    .write_all(format!("{}\n", crate::status::dot_not_modified_line()).as_bytes());
            }
            FinishStatus::Redirected(ref new_url) => {
                let _ = stderr.write_all(
                    format!("{}\n", crate::status::dot_redirected_line(new_url)).as_bytes(),
                );
            }
        }

        let _ = stderr.flush();
    }

    /// Handles URL redirection (no-op for dot mode).
    ///
    /// The dot progress display does not show URL information, so this
    /// method does nothing.
    ///
    /// # Arguments
    ///
    /// * `_new_url` - The new URL after redirection.
    fn set_redirected(&mut self, _new_url: &str) {}

    /// Resets the progress display to its initial state.
    ///
    /// Clears all counters and resets the finished flag, preparing the
    /// display for a new download operation.
    fn reset(&mut self) {
        self.current_bytes = 0;
        self.current_dots = 0;
        self.total_downloaded = 0;
        self.line_count = 0;
        self.finished = false;
    }

    /// Returns whether this display is interactive.
    ///
    /// Dot progress is not considered interactive as it doesn't require
    /// terminal cursor control or line updates.
    ///
    /// # Returns
    ///
    /// Always returns `false` for dot progress display.
    fn is_interactive(&self) -> bool {
        false
    }
}
