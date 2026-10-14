//! utils/retry 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod gateway_timeout_tests {
    use std::sync::Arc;
    use ut_core::{Config, WgetError};
    use ut_retriever::types::RetrieveError;
    use ut_retriever::utils::retry::is_retryable;

    #[test]
    fn gateway_timeout_504_is_retryable_by_default() {
        let config = Arc::new(Config::default());
        let err = RetrieveError::Response(WgetError::Http {
            status: 504,
            message: "Gateway Timeout".to_string(),
        });
        assert!(
            is_retryable(&err, &config),
            "504 must retry (GNU http.c:4154 GATEWAYTIMEOUT nonfatal)"
        );
        // 其他 5xx 仍走 --retry-on-http-error 门控。
        let err = RetrieveError::Response(WgetError::Http {
            status: 500,
            message: "Internal Server Error".to_string(),
        });
        assert!(!is_retryable(&err, &config));
    }
}
