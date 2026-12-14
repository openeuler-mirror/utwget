//! 重试域（审查 §3.6 拆分）：`--tries` 重试策略与门控。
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
                // 审查 §3.2 端到端测试揪出：此前 SocketError 在
                // WgetError::is_retryable() 中被无条件判可重试，绕过
                // 本门控，死站点被 --tries × --waitretry 锤击数分钟。
                WgetError::SocketError(_) | WgetError::ConnectionRefused => {
                    config.retry_connrefused
                }
                WgetError::HostNotFound(_) => config.retry_on_host_error,
                _ => false,
            }
        }
        RetrieveError::Response(e) => {
            if let WgetError::Http { status, .. } = e {
                // 审查 §4.3-M3：504 Gateway Timeout 默认可重试（GNU
                // http.c:4154-4158 GATEWAYTIMEOUT → http_loop 非致命
                // 可重试）——此前 5xx 一律走 --retry-on-http-error 门控，
                // 代理/网关瞬时 504 直接失败。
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
