//! throttle 的 crate 内测试。

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};
    use ut_retriever::throttle::RetrievalThrottle;

    /// 回归：首次检索不睡，后续每次推迟至少一个 wait。
    #[test]
    fn first_acquire_is_free_subsequent_slots_wait() {
        let _guard = ut_retriever::stop::test_flag_lock();
        let t = RetrievalThrottle::new(Some(Duration::from_millis(120)), false);
        let t0 = Instant::now();
        t.acquire(&ut_retriever::stop::StopToken::process_global());
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "first acquisition must not sleep"
        );
        t.acquire(&ut_retriever::stop::StopToken::process_global());
        let d2 = t0.elapsed();
        assert!(
            d2 >= Duration::from_millis(110),
            "second acquisition must wait a full interval, got {:?}",
            d2
        );
        t.acquire(&ut_retriever::stop::StopToken::process_global());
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
            t.acquire(&ut_retriever::stop::StopToken::process_global());
        }
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "no --wait must be a no-op"
        );
    }

    /// --random-wait 抖动范围 [0.5w, 1.5w)（GNU 0.5+random_float）。
    #[test]
    fn random_wait_jitters_within_half_to_one_and_half() {
        let _guard = ut_retriever::stop::test_flag_lock();
        let t = RetrievalThrottle::new(Some(Duration::from_millis(200)), true);
        t.acquire(&ut_retriever::stop::StopToken::process_global());
        let t0 = Instant::now();
        t.acquire(&ut_retriever::stop::StopToken::process_global());
        let d = t0.elapsed();
        assert!(
            d >= Duration::from_millis(90) && d <= Duration::from_millis(320),
            "jittered interval must be within [0.5w, 1.5w) plus slack, got {:?}",
            d
        );
    }

    /// 回归：并行 worker 共享同一实例 → 聚合请求率
    /// = 1/wait。4 个 worker 各 2 次获取，8 次获取必须跨越 ≥7 个
    /// 间隔（槽位预留的聚合节流）。持 stop 测试锁——interruptible_
    /// sleep 的全局停机旗标被并行测试置位时本测试的等待会被打断。
    #[test]
    fn shared_throttle_aggregates_parallel_workers() {
        let _guard = ut_retriever::stop::test_flag_lock();
        let t = std::sync::Arc::new(RetrievalThrottle::new(
            Some(Duration::from_millis(100)),
            false,
        ));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || {
                    t.acquire(&ut_retriever::stop::StopToken::process_global());
                    t.acquire(&ut_retriever::stop::StopToken::process_global());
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
