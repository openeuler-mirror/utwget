//! 进程级停机旗标与可中断 sleep。
//!
//! cli 的信号处理器（async-signal-safe，仅原子操作）经
//! `request_stop()` 设置本旗标；retriever 的长退避/节流 sleep 以
//! 100ms 块轮询此旗标——`--wait 3600` / `--waitretry` 的退避在
//! Ctrl-C 后即时响应，不再睡满全程。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// 进程级停机旗标（cli 信号处理器 → retriever 的可中断 sleep）。
#[doc(hidden)]
pub static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// 请求停机（async-signal-safe：仅原子存储）。cli 的 SIGINT/SIGTERM
/// 处理器调用；与 cli 自己的 SIGINT_RECEIVED/SIGTERM_RECEIVED 并行
/// （依赖方向：cli → retriever，retriever 看不到 cli 的旗标）。
pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// 是否已请求停机。
pub fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}

/// 复位停机旗标（供嵌入/测试在两次独立运行之间隔离状态）。
pub fn reset() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
}

/// 可中断 sleep：以 100ms 块睡眠并轮询停机旗标。
///
/// 返回 `true` = 停机已请求（sleep 被打断）；`false` = 睡满全程。
pub fn interruptible_sleep(total: Duration) -> bool {
    StopToken::process_global().interruptible_sleep(total)
}

/// A handle to a stop flag.
///
/// [`StopToken::process_global`] (the default) reads the process-wide flag set
/// by the CLI signal handler; [`StopToken::isolated`] owns an independent flag
/// so embedded callers and tests can drive stop without touching process
/// state. Cloning is cheap (shared `Arc` for isolated tokens).
#[derive(Clone, Debug)]
pub enum StopToken {
    /// Reads the process-global flag (`STOP_REQUESTED`).
    ProcessGlobal,
    /// An independent flag owned by this token and its clones.
    Isolated(Arc<AtomicBool>),
}

impl Default for StopToken {
    fn default() -> Self {
        Self::process_global()
    }
}

impl StopToken {
    /// A token that reads the process-global stop flag.
    pub fn process_global() -> Self {
        StopToken::ProcessGlobal
    }

    /// A token with an independent, initially-clear flag.
    pub fn isolated() -> Self {
        StopToken::Isolated(Arc::new(AtomicBool::new(false)))
    }

    /// Whether stop has been requested on this token's flag.
    pub fn is_requested(&self) -> bool {
        match self {
            StopToken::ProcessGlobal => stop_requested(),
            StopToken::Isolated(flag) => flag.load(Ordering::SeqCst),
        }
    }

    /// Request stop on this token's flag.
    pub fn request(&self) {
        match self {
            StopToken::ProcessGlobal => request_stop(),
            StopToken::Isolated(flag) => flag.store(true, Ordering::SeqCst),
        }
    }

    /// Clear this token's flag.
    pub fn reset(&self) {
        match self {
            StopToken::ProcessGlobal => reset(),
            StopToken::Isolated(flag) => flag.store(false, Ordering::SeqCst),
        }
    }

    /// Interruptible sleep on this token's flag (100 ms slices). Returns
    /// `true` when stop interrupted the sleep.
    pub fn interruptible_sleep(&self, total: Duration) -> bool {
        const SLICE: Duration = Duration::from_millis(100);
        let deadline = std::time::Instant::now() + total;
        while !self.is_requested() {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let slice = deadline.saturating_duration_since(now).min(SLICE);
            std::thread::sleep(slice);
        }
        true
    }
}

#[doc(hidden)]
pub fn test_flag_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
