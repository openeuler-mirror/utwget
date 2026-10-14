//! 重试域：`--tries` 重试策略与门控。
//!
//! 从 utils.rs 大杂烩按域拆出；`crate::utils::*` 路径经根模块
//! re-export 保持稳定。

use ut_core::{Config, WgetError};

use crate::types::RetrieveError;

/// Check if an error is retryable based on configuration.
#[doc(hidden)]
pub fn is_retryable(err: &RetrieveError, config: &Config) -> bool {
    match err {
        RetrieveError::Protocol(e) => {
            if e.is_retryable() {
                return true;
            }
            match e {
                // 连接建立阶段 IO 错误（SocketError，含 ECONNREFUSED）：
                // wget 默认不重试拒连，--retry-connrefused 才开。
                WgetError::SocketError(_) | WgetError::ConnectionRefused => {
                    config.retry_connrefused
                }
                WgetError::HostNotFound(_) => config.retry_on_host_error,
                _ => false,
            }
        }
        RetrieveError::Response(e) => {
            if let WgetError::Http { status, .. } = e {
                if *status == 504 {
                    return true;
                }
                return config.retry_on_http_error.iter().any(|&s| s == *status);
            }
            false
        }
        _ => false,
    }
}
