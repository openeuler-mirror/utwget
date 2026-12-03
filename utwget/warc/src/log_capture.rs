//! In-memory capture of the diagnostic log for `--warc-keep-log`.
//!
//! GNU wget tees every log line into a temp file while the WARC is open
//! (log.c `log_set_warc_log_fp`) and archives it at close as
//! `metadata://gnu.org/software/wget/warc/wget.log`. utwget 的诊断日志
//! 走 `log` crate：cli 的 env_logger 格式化钩子对每条已输出的记录调用
//! [`append`]，`WarcWriterImpl::close` 时把累积缓冲归档为同名 metadata
//! 记录。eprintln! 风格的 UI 状态行不属于 log 输出，不在捕获范围
//! （审查功能6：此前 --warc-keep-log 只写 MANIFEST+args，不含日志）。

use std::sync::{Mutex, OnceLock};

/// 8 MiB cap: a runaway log must not turn into an unbounded buffer.
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

static CAPTURE: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

fn buffer() -> &'static Mutex<Vec<u8>> {
    CAPTURE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Append one formatted log line (must already include its trailing newline).
pub fn append(line: &str) {
    if let Ok(mut buf) = buffer().lock() {
        if buf.len() + line.len() <= MAX_CAPTURE_BYTES {
            buf.extend_from_slice(line.as_bytes());
        }
    }
}

/// Drain the captured log (called when the WARC writer closes).
pub fn take() -> Vec<u8> {
    buffer()
        .lock()
        .map(|mut b| std::mem::take(&mut *b))
        .unwrap_or_default()
}
