//! error 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod retryable_gate_tests {
    use ut_core::*;

    /// 回归（审查 §3.2 端到端测试揪出）：SocketError（连接建立阶段
    /// IO 错误，含 ECONNREFUSED）此前在 is_retryable() 中被无条件判
    /// 可重试，绕过 retriever 侧 --retry-connrefused 门控——死站点在
    /// 默认配置下被 --tries × --waitretry 退避锤击数分钟。
    #[test]
    fn socket_error_is_not_unconditionally_retryable() {
        let refused = WgetError::SocketError(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert!(
            !refused.is_retryable(),
            "SocketError must be gated by config (--retry-connrefused), not unconditionally retryable"
        );
        // 传输中途的瞬时 IO 仍可重试（retr.c 语义）。
        assert!(WgetError::ProtocolIo("read timeout".into()).is_retryable());
        assert!(WgetError::ReadTimeout.is_retryable());
    }
}
