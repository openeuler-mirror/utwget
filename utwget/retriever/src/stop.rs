//! 进程级停机旗标与可中断 sleep（审查 P2-3.20）。
//!
//! cli 的信号处理器（async-signal-safe，仅原子操作）经
//! `request_stop()` 设置本旗标；retriever 的长退避/节流 sleep 以
//! 100ms 块轮询此旗标——`--wait 3600` / `--waitretry` 的退避在
//! Ctrl-C 后即时响应，不再睡满全程。

use std::sync::atomic::{AtomicBool, Ordering};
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

/// 可中断 sleep：以 100ms 块睡眠并轮询停机旗标。
///
/// 返回 `true` = 停机已请求（sleep 被打断）；`false` = 睡满全程。
pub fn interruptible_sleep(total: Duration) -> bool {
    const SLICE: Duration = Duration::from_millis(100);
    let deadline = std::time::Instant::now() + total;
    while !stop_requested() {
        let now = std::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let slice = deadline.saturating_duration_since(now).min(SLICE);
        std::thread::sleep(slice);
    }
    true
}

/// 审查 5-3 补：测试锁——进程级旗标的测试互斥（stop/throttle 的
/// 测试并行运行时互扰）。#[doc(hidden)] pub：迁移后的外部测试目标
/// 也使用（cfg(test) 门控在库 crate 不编译，测试不可见）。
#[doc(hidden)]
pub fn test_flag_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
