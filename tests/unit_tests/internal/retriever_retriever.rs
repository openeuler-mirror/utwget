//! retriever 主模块的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod shared_downloaded_tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use ut_retriever::retriever::Retriever;

    fn silent_retriever() -> Retriever {
        let progress = Box::new(ut_retriever::progress_port::NoopProgress);
        Retriever::new(Arc::new(ut_core::Config::default()), progress)
    }

    /// 回归（审查高危#2）：并行 worker 必须共享会话级字节计数，
    /// 否则 N 个 worker 各自对比 --quota，总量可达 N×quota。
    #[test]
    fn session_downloaded_aggregates_shared_counter() {
        let shared = Arc::new(AtomicU64::new(0));
        let mut r1 = silent_retriever();
        let mut r2 = silent_retriever();
        r1.set_shared_downloaded(shared.clone());
        r2.set_shared_downloaded(shared.clone());

        // 两个 worker 各下载 700/300 字节：会话总量必须反映两者之和。
        r1.add_downloaded(700);
        r2.add_downloaded(300);

        assert_eq!(r1.session_downloaded(), 1000);
        assert_eq!(r2.session_downloaded(), 1000);
        // 本地计数仍按 worker 分开（供统计上报）。
        assert_eq!(r1.total_downloaded(), 700);
        assert_eq!(r2.total_downloaded(), 300);
        assert_eq!(shared.load(Ordering::Relaxed), 1000);
    }

    #[test]
    fn set_shared_downloaded_carries_over_prior_local_bytes() {
        let shared = Arc::new(AtomicU64::new(0));
        let mut r = silent_retriever();
        r.add_downloaded(50);
        // 共享计数建立时，先前已下载的字节并入会话总量，保持单调。
        r.set_shared_downloaded(shared.clone());
        assert_eq!(r.session_downloaded(), 50);
        r.add_downloaded(10);
        assert_eq!(r.session_downloaded(), 60);
        assert_eq!(shared.load(Ordering::Relaxed), 60);
    }

    #[test]
    fn without_sharing_session_equals_local() {
        let mut r = silent_retriever();
        r.add_downloaded(42);
        assert_eq!(r.session_downloaded(), r.total_downloaded());
    }
}
