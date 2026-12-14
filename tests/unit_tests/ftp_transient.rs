//! FTP 瞬时（4yz）错误映射单元测试。
//!

use ut_core::WgetError;
use ut_ftp::command::FtpCommandError;
use ut_ftp::FtpError;

#[test]
fn test_four_yz_command_failures_map_to_transient() {
    let err: WgetError = FtpError::CommandFailed {
        code: 425,
        message: "Can't open data connection".to_string(),
    }
    .into();
    assert!(matches!(err, WgetError::FtpTransient(_)), "got: {}", err);
    assert!(
        err.is_retryable(),
        "4yz must be retryable per wget FTPRETRINT"
    );
    assert!(err.to_string().contains("425"));
}

#[test]
fn test_five_yz_stays_permanent_and_non_retryable() {
    let err: WgetError = FtpError::CommandFailed {
        code: 553,
        message: "Could not create file".to_string(),
    }
    .into();
    assert!(matches!(err, WgetError::FtpServerError(_)), "got: {}", err);
    assert!(!err.is_retryable());
}

#[test]
fn test_unexpected_four_yz_response_maps_to_transient() {
    // PASV 等命令收到 4yz 实际应答（UnexpectedCode）同样是瞬时失败。
    let err: WgetError = FtpError::Protocol(FtpCommandError::UnexpectedCode {
        expected: 227,
        actual: 425,
        message: "Can't open data connection".to_string(),
    })
    .into();
    assert!(matches!(err, WgetError::FtpTransient(_)), "got: {}", err);
    assert!(err.is_retryable());
}

#[test]
fn test_parse_and_input_errors_stay_non_retryable() {
    // ParseError / InvalidInput / 命令层协议违规仍是协议错误，不重试。
    let err: WgetError = FtpError::ParseError("bad response".to_string()).into();
    assert!(matches!(err, WgetError::FtpProtocol(_)), "got: {}", err);
    assert!(!err.is_retryable());
}
