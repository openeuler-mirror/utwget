//! h2_integration 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod pool_eviction_tests {
    use ut_retriever::h2_integration::{ConnectionPool, H2PoolEntry};

    #[derive(PartialEq, Debug)]
    struct MockConn {
        inflight: bool,
    }

    impl H2PoolEntry for MockConn {
        fn has_inflight_work(&self) -> bool {
            self.inflight
        }
    }

    /// 回归（审查 P2-3.15）：全部在途时不再驱逐——此前退回 LRU 驱逐
    /// 在途连接，drop 即切断其正在消费的 body 流（>8 主机并行递归
    /// 时偶发截断）；容量临时超出，在途连接完成后由后续 put 回收。
    #[test]
    fn all_inflight_entries_are_not_evicted() {
        // 1. 全部在途（含 put 时的驱逐检查）→ 不驱逐，容量临时超出。
        let pool = ConnectionPool::new(2);
        pool.put("h".into(), 1, MockConn { inflight: true });
        pool.put("h".into(), 2, MockConn { inflight: true });
        pool.put("h".into(), 3, MockConn { inflight: true });
        assert_eq!(pool.len(), 3, "in-flight entries must NOT be evicted");

        // 2. 存在无在途工作的受害者 → 正常驱逐（容量不超）。
        let pool = ConnectionPool::new(2);
        pool.put("h".into(), 1, MockConn { inflight: false });
        pool.put("h".into(), 2, MockConn { inflight: true });
        pool.put("h".into(), 3, MockConn { inflight: false });
        assert_eq!(
            pool.len(),
            2,
            "the oldest non-inflight entry must be evicted"
        );

        // 3. 在途连接完成（同键替换为非在途）→ 后续 put 触发驱逐回收。
        pool.put("h".into(), 1, MockConn { inflight: false });
        pool.put("h".into(), 4, MockConn { inflight: false });
        assert!(
            pool.len() <= 3,
            "capacity must be reclaimed once inflight work completes, got {}",
            pool.len()
        );
    }
}
