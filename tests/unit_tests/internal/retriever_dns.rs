//! retriever dns 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod resolver_cap_tests {
    use std::time::Duration;
    use ut_retriever::dns::*;

    /// 回归（审查 §3.4-A8）：resolve_with_timeout 的缓存查找/解析此前
    /// 在 connect.rs 整段复制（DRY 违例），且 detach 的 resolver 线程
    /// 无并发上限。此测试验证内联回退路径在正常解析下行为一致。
    #[test]
    fn resolve_without_timeout_collects_addresses() {
        let addrs = resolve_with_timeout("127.0.0.1", 80, None).expect("resolve");
        assert!(addrs.iter().any(|a| a.ip().is_loopback()));
    }

    #[test]
    fn resolve_with_timeout_succeeds_for_localhost() {
        let addrs =
            resolve_with_timeout("127.0.0.1", 443, Some(Duration::from_secs(5))).expect("resolve");
        assert!(addrs.iter().any(|a| a.ip().is_loopback()));
    }
}
