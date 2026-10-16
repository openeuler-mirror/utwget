//! retriever stop 的 crate 内测试。

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use ut_retriever::stop::{interruptible_sleep, request_stop};

    /// 并行测试共享进程级旗标——持锁 + 同步置位/复位（此前异步
    /// 线程在 100ms 后置位，窗口泄漏到并行运行的 throttle 测试——
    /// interruptible_sleep 被打断、聚合断言失败）。
    fn reset_stop() {
        ut_retriever::stop::STOP_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn sleep_completes_then_interrupted() {
        let _guard = ut_retriever::stop::test_flag_lock();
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

    #[test]
    fn body_stream_honors_stop_request() {
        use std::io::Read;
        use ut_retriever::progress_port::NoopProgress;
        use ut_retriever::response::read_until_eof;
        use ut_retriever::types::RetrieveError;

        struct Infinite;
        impl Read for Infinite {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'x');
                Ok(buf.len())
            }
        }

        let _guard = ut_retriever::stop::test_flag_lock();
        reset_stop();
        request_stop();

        let mut reader = Infinite;
        let mut sink: Vec<u8> = Vec::new();
        let mut progress = NoopProgress;
        let err = match read_until_eof(
            &mut reader,
            &mut sink,
            &mut progress,
            0,
            None,
            &ut_retriever::stop::StopToken::process_global(),
        ) {
            Ok(_) => panic!("a stop request must interrupt body streaming"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RetrieveError::Interrupted),
            "expected Interrupted, got {err:?}"
        );

        reset_stop();
    }
}
