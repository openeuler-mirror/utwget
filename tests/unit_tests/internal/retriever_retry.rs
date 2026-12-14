//! retriever retry 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod backoff_tests {
    use std::sync::Arc;
    use ut_core::Config;
    use ut_retriever::progress_port::NoopProgress;
    use ut_retriever::Retriever;

    fn r(config: Config) -> Retriever {
        Retriever::new(Arc::new(config), Box::new(NoopProgress))
    }

    #[test]
    fn retry_backoff_uses_exact_wait_not_jitter() {
        // GNU retr.c:1355-1359：重试（count>1）用精确 --wait；抖动只
        // 作用于检索之间的等待（递归循环已实现）。
        let config = Config {
            wait: Some(std::time::Duration::from_secs(7)),
            random_wait: true,
            // Config 默认 wait_retry=Some(10s)（GNU init.c:479）——
            // 本用例验证 --wait 分支，显式清空。
            wait_retry: None,
            ..Default::default()
        };
        let retriever = r(config);
        assert_eq!(
            retriever.calculate_backoff(0),
            std::time::Duration::from_secs(7)
        );
        assert_eq!(
            retriever.calculate_backoff(3),
            std::time::Duration::from_secs(7)
        );
    }

    #[test]
    fn waitretry_linear_backoff_unchanged() {
        let config = Config {
            wait_retry: Some(std::time::Duration::from_secs(10)),
            ..Default::default()
        };
        let retriever = r(config);
        // count = attempt + 2：attempt 0 → 1s，attempt 2 → 3s，
        // 超过 waitretry 封顶 10s。
        assert_eq!(
            retriever.calculate_backoff(0),
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            retriever.calculate_backoff(2),
            std::time::Duration::from_secs(3)
        );
        assert_eq!(
            retriever.calculate_backoff(20),
            std::time::Duration::from_secs(10)
        );
    }
}
