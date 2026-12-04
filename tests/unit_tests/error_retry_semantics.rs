//! 重试语义错误归类单元测试（core::error + retriever::utils::is_retryable）。

use ut_core::WgetError;

// ========== 协议审查 Y2：请求写出失败为终态错误 ==========

#[test]
fn test_request_write_failed_is_not_retryable() {
    // 请求写出失败时请求可能已到达服务器——静默重试会重放非幂等
    // 请求（POST/PUT 双执行），必须终态。
    let err = WgetError::RequestWriteFailed("connection reset".to_string());
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("not retrying"));
}

#[test]
fn test_request_write_failed_maps_to_network_fail_exit() {
    // exit 4 对齐 wget CONERROR（exits.c → WGET_EXIT_NETWORK_FAIL）。
    use utwget_cli::exit_status::ExitStatus;
    let err = WgetError::RequestWriteFailed("broken pipe".to_string());
    assert_eq!(ExitStatus::from_error(&err), ExitStatus::NetworkFail);
    assert_eq!(ExitStatus::NetworkFail.to_exit_code(), 4);
}
