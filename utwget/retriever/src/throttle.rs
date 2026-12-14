//! 检索间全局节流器（--wait / --random-wait，审查 P1-2.1/2.2）。
//!
//! 串行与并行下载路径共用的"检索间等待"单点实现：CLI 串行多 URL
//! 循环此前完全没有 --wait（审查 P1-2.1），并行 worker 的等待是
//! per-worker sleep（聚合请求率 ≈ N/wait，审查 P1-2.2）。

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 检索间全局节流器。
///
/// GNU retr.c sleep_between_retrievals（retr.c:1333-1375）语义：
/// - **首次检索不睡**（C 静态 first_retrieval 标志，进程级）；
/// - 之后每个检索前睡 `--wait`；`--random-wait` 时每个节拍独立抽取
///   [0.5×wait, 1.5×wait) 抖动；
/// - 同一下载的重试等待走另一条路径（--waitretry 线性退避 / 固定
///   --wait，见 `retry.rs::calculate_backoff`），不经此节流器。
///
/// 节拍模型（槽位预留）：`acquire()` 在锁内把 next_slot 推进一个
/// 间隔（必要时阻塞至该时刻），保证检索开始时刻 ≥ 前一检索开始
/// 时刻 + 间隔。串行路径与 GNU 行为一致（下载时长 < wait 时逐次
/// 推迟 wait）；并行路径跨 worker 共享同一实例 → **聚合请求率 =
/// 1/wait**（此前 per-worker sleep 的聚合率是 N/wait，审查 P1-2.2）。
/// 与 GNU 的唯一偏差：单次下载时长超过 wait 时，GNU 在其结束后仍
/// 睡 wait，槽位模型不再追加——该下载的聚合速率已低于 1/wait，
/// 追加等待无节流意义。
pub struct RetrievalThrottle {
    wait: Option<Duration>,
    random_wait: bool,
    state: Mutex<ThrottleState>,
}

struct ThrottleState {
    /// 下一个检索的最早开始时刻。
    next_slot: Instant,
    /// 首次检索免睡（GNU first_retrieval 静态标志，进程级）。
    first: bool,
}

impl RetrievalThrottle {
    /// `wait` 为 `--wait`（None = 不节流）；`random_wait` 为
    /// `--random-wait`（每个节拍 [0.5×wait, 1.5×wait) 抖动）。
    pub fn new(wait: Option<Duration>, random_wait: bool) -> Self {
        Self {
            wait,
            random_wait,
            state: Mutex::new(ThrottleState {
                next_slot: Instant::now(),
                first: true,
            }),
        }
    }

    /// 每次检索前调用：预留下一节拍，必要时阻塞至该时刻。
    /// `wait` 未设置时为 no-op（热路径零开销）。
    pub fn acquire(&self) {
        let Some(wait) = self.wait else { return };
        // 每个节拍独立抽取抖动（GNU：每次 sleep 前一次 random_float）。
        let interval = if self.random_wait {
            use rand::Rng;
            let r: f64 = rand::thread_rng().gen_range(0.0..1.0);
            Duration::from_secs_f64((0.5 + r) * wait.as_secs_f64())
        } else {
            wait
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.first {
            st.first = false;
            st.next_slot = Instant::now() + interval;
            return;
        }
        let now = Instant::now();
        let start = st.next_slot.max(now);
        st.next_slot = start + interval;
        drop(st);
        let sleep_for = start.saturating_duration_since(now);
        if !sleep_for.is_zero() {
            // 审查 P2-3.20：节流等待可被停机请求打断（Ctrl-C 即时
            // 响应；打断后调用方的停机检查接管，节拍已预留无副作用）。
            crate::stop::interruptible_sleep(sleep_for);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RetrievalThrottle;
    use std::time::{Duration, Instant};

    /// 回归（审查 P1-2.1）：首次检索不睡，后续每次推迟至少一个 wait。
    #[test]
    fn first_acquire_is_free_subsequent_slots_wait() {
        let t = RetrievalThrottle::new(Some(Duration::from_millis(120)), false);
        let t0 = Instant::now();
        t.acquire();
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "first acquisition must not sleep"
        );
        t.acquire();
        let d2 = t0.elapsed();
        assert!(
            d2 >= Duration::from_millis(110),
            "second acquisition must wait a full interval, got {:?}",
            d2
        );
        t.acquire();
        let d3 = t0.elapsed();
        assert!(
            d3 >= Duration::from_millis(220),
            "third acquisition must wait a second interval, got {:?}",
            d3
        );
    }

    /// 无 --wait 时零开销（热路径 no-op）。
    #[test]
    fn no_wait_is_noop() {
        let t = RetrievalThrottle::new(None, true);
        let t0 = Instant::now();
        for _ in 0..5 {
            t.acquire();
        }
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "no --wait must be a no-op"
        );
    }

    /// --random-wait 抖动范围 [0.5w, 1.5w)（GNU 0.5+random_float）。
    #[test]
    fn random_wait_jitters_within_half_to_one_and_half() {
        let t = RetrievalThrottle::new(Some(Duration::from_millis(200)), true);
        t.acquire();
        let t0 = Instant::now();
        t.acquire();
        let d = t0.elapsed();
        assert!(
            d >= Duration::from_millis(90) && d <= Duration::from_millis(320),
            "jittered interval must be within [0.5w, 1.5w) plus slack, got {:?}",
            d
        );
    }

    /// 回归（审查 P1-2.2）：并行 worker 共享同一实例 → 聚合请求率
    /// = 1/wait。4 个 worker 各 2 次获取，8 次获取必须跨越 ≥7 个
    /// 间隔（槽位预留的聚合节流）。持 stop 测试锁——interruptible_
    /// sleep 的全局停机旗标被并行测试置位时本测试的等待会被打断。
    #[test]
    fn shared_throttle_aggregates_parallel_workers() {
        let _guard = crate::stop::test_flag_lock();
        let t = std::sync::Arc::new(RetrievalThrottle::new(
            Some(Duration::from_millis(100)),
            false,
        ));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || {
                    t.acquire();
                    t.acquire();
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker");
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(650),
            "8 acquisitions over 4 workers must span >=7 intervals (aggregate rate 1/wait), got {:?}",
            elapsed
        );
    }
}
