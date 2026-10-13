//! 进程级停机旗标与可中断 sleep（审查 P2-3.20）。
//!
//! cli 的信号处理器（async-signal-safe，仅原子操作）经
//! `request_stop()` 设置本旗标；retriever 的长退避/节流 sleep 以
//! 100ms 块轮询此旗标——`--wait 3600` / `--waitretry` 的退避在
//! Ctrl-C 后即时响应，不再睡满全程。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// 进程级停机旗标（cli 信号处理器 → retriever 的可中断 sleep）。
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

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
/// 测试并行运行时互扰）。
#[cfg(test)]
pub(crate) fn test_flag_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::{interruptible_sleep, request_stop};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    /// 并行测试共享进程级旗标——持锁 + 同步置位/复位（此前异步
    /// 线程在 100ms 后置位，窗口泄漏到并行运行的 throttle 测试——
    /// interruptible_sleep 被打断、聚合断言失败）。
    fn reset_stop() {
        super::STOP_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn sleep_completes_then_interrupted() {
        let _guard = super::test_flag_lock();
        // 阶段一：无停机请求 → 睡满全程。
        reset_stop();
        let t0 = Instant::now();
        let interrupted = interruptible_sleep(Duration::from_millis(150));
        assert!(!interrupted, "no stop request → sleep runs full");
        assert!(t0.elapsed() >= Duration::from_millis(140));

        // 阶段二：置位（模拟 Ctrl-C）→ 3600s 等待在第一个 100ms 块
        // 轮询即中断（即时响应契约）。
        reset_stop();
        request_stop();
        let t0 = Instant::now();
        let interrupted = interruptible_sleep(Duration::from_secs(3600));
        assert!(interrupted, "stop request must interrupt the sleep");
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "Ctrl-C must respond promptly (first block poll), got {:?}",
            t0.elapsed()
        );
        reset_stop();
    }
}
