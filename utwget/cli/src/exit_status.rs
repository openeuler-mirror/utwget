//! Application exit status (GNU wget exits.h semantics).
//!
//! Extracted from the monolithic `app.rs` (arch review 3.2): a
//! self-contained enum + mapping with no App dependencies.

use ut_core::error::WgetError;

/// Represents the exit status of the application, returned to the operating system.
///
/// Maps to the standard wget exit codes (see `exits.h` in original wget):
///
/// | Code | Name              | Meaning                                     |
/// |------|-------------------|---------------------------------------------|
/// |  0   | SUCCESS           | All URLs downloaded successfully            |
/// |  1   | GENERIC_ERROR     | Generic error                               |
/// |  2   | PARSE_ERROR       | Command-line or config parse error          |
/// |  3   | IO_FAIL           | File I/O error                              |
/// |  4   | NETWORK_FAIL      | Network/connectivity failure                |
/// |  5   | SSL_AUTH_FAIL     | SSL/TLS certificate verification failure    |
/// |  6   | SERVER_AUTH_FAIL  | Server authentication failure               |
/// |  7   | PROTOCOL_ERROR    | Remote server returned invalid response     |
/// |  8   | SERVER_ERROR      | Remote server returned error                |
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExitStatus {
    /// All URLs completed successfully (exit code 0).
    Success,
    /// Generic error (exit code 1).
    Error,
    /// File I/O error: cannot open, write, or close a local file (exit code 3).
    IoFail,
    /// Network failure: DNS, connection, timeout (exit code 4).
    NetworkFail,
    /// SSL/TLS certificate verification failed (exit code 5).
    SslAuthFail,
    /// Server authentication failed: bad credentials (exit code 6).
    ServerAuthFail,
    /// Protocol error: malformed response from server (exit code 7).
    ProtocolError,
    /// Server returned an error response (exit code 8).
    ServerError,
}

impl ExitStatus {
    /// Maps a `WgetError` to the corresponding exit status code.
    ///
    /// Mirrors GNU wget's exit-code mapping from `exits.c` and `http.c`:
    /// - HTTP 4xx/5xx → `ServerError` (8)
    /// - FTP file not found → `ServerError` (8) (FTPNSFOD)
    /// - Retry limit exceeded → `NetworkFail` (4) (TRYLIMEXC)
    /// - TLS init failed → `Error` (1) (SSLINITFAILED → UNKNOWN)
    /// - URL parse / unsupported scheme → `Error` (1) (URLERROR → UNKNOWN)
    pub fn from_error(err: &ut_core::error::WgetError) -> Self {
        use ut_core::error::TlsError;
        match err {
            WgetError::FileNotFound(_)
            | WgetError::CannotCreateDir(_)
            | WgetError::WriteError(_) => ExitStatus::IoFail,

            // 架构 E4：-nc "已存在跳过"不是错误（wget 对 -nc 跳过只
            // 打日志，进程退出码不受影响）→ Success(0)。此前映射
            // IoFail(3) 使批量下载因个别已存在文件而整体报错。
            WgetError::FileExists(_) => ExitStatus::Success,

            WgetError::HostNotFound(_)
            | WgetError::ConnectionRefused
            | WgetError::ConnectionTimeout(_)
            | WgetError::ReadTimeout
            | WgetError::SocketError(_)
            // DNS failures are network failures (arch 6.3-1: previously
            // matched via msg.contains("DNS") on WgetError::Other, which
            // broke silently when the message wording changed).
            | WgetError::DnsResolution(_)
            | WgetError::DnsTimeout => ExitStatus::NetworkFail,

            // Transient protocol/FTP network I/O failures are network
            // failures (wget retr.c read/write errors → NETWORK_FAIL).
            // RequestWriteFailed is terminal (非幂等请求不可重放) but
            // still a network-class failure (审查协议 Y2).
            WgetError::ProtocolIo(_) | WgetError::FtpIo(_) | WgetError::RequestWriteFailed(_) => ExitStatus::NetworkFail,

            // Deterministic garbage from the server (wget HERR → exit 7).
            WgetError::MalformedResponse(_) => ExitStatus::ProtocolError,

            // 架构 E2：TLS 握手失败多为网络/协议层问题（wget
            // CONSSLERR → NETWORK_FAIL 4）；证书语义失败（CertError/
            // 自签/过期等）保持 SslAuthFail 5。
            WgetError::Tls(TlsError::HandshakeFailed(_)) => ExitStatus::NetworkFail,

            WgetError::Tls(TlsError::CertError(_))
            | WgetError::Tls(TlsError::HostnameMismatch { .. })
            | WgetError::Tls(TlsError::CertExpired)
            | WgetError::Tls(TlsError::CertNotYetValid)
            | WgetError::Tls(TlsError::SelfSigned)
            | WgetError::Tls(TlsError::UnknownAuthority(_))
            | WgetError::CertVerificationFailed { .. }
            | WgetError::TlsInitFailed => ExitStatus::SslAuthFail,

            WgetError::AuthFailed(_)
            | WgetError::FtpLoginRefused => ExitStatus::ServerAuthFail,

            // 配置类 TLS 错误（--ciphers 无法解析）是用户输入问题，
            // 属普通失败而非网络/证书语义
            WgetError::Tls(TlsError::CipherError(_)) => ExitStatus::Error,

            WgetError::Http { status: 400..=599, .. }
            | WgetError::FtpServerError(_)
            // FTPRETRINT 重试耗尽 → WGET_EXIT_SERVER_ERROR（exits.c:58）
            | WgetError::FtpTransient(_)
            | WgetError::FtpFileNotFound(_)
            | WgetError::TooManyRedirects { .. } => ExitStatus::ServerError,

            WgetError::UnsupportedMethod(_)
            | WgetError::UrlParse(_)
            | WgetError::UnsupportedScheme(_) => ExitStatus::Error,

            WgetError::RetryLimitExceeded { .. } => ExitStatus::NetworkFail,

            WgetError::QuotaExceeded { .. }
            | WgetError::MetalinkParse(_)
            | WgetError::MetalinkDownload(_)
            | WgetError::MetalinkChecksum { .. }
            | WgetError::Warc(_)
            | WgetError::Config(_) => ExitStatus::Error,

            WgetError::Other(_) => ExitStatus::Error,

            _ => ExitStatus::Error,
        }
    }

    /// Converts the exit status to the numeric exit code.
    pub fn to_exit_code(self) -> u8 {
        match self {
            ExitStatus::Success => 0,
            ExitStatus::Error => 1,
            ExitStatus::IoFail => 3,
            ExitStatus::NetworkFail => 4,
            ExitStatus::SslAuthFail => 5,
            ExitStatus::ServerAuthFail => 6,
            ExitStatus::ProtocolError => 7,
            ExitStatus::ServerError => 8,
        }
    }

    /// Update `current` with `new` using GNU wget's aggregation logic
    /// (exits.c:74-84): the first non-zero status wins, but a lower
    /// non-zero status replaces a higher one.
    ///
    /// ```text
    /// if new != 0 && (current == 0 || new < current)
    ///     current = new
    /// ```
    pub fn aggregate(current: ExitStatus, new: ExitStatus) -> ExitStatus {
        if new != ExitStatus::Success
            && (current == ExitStatus::Success || new < current)
        {
            new
        } else {
            current
        }
    }

    /// Converts a `u8` discriminant back to an `ExitStatus`.
    ///
    /// This is the inverse of `as u8` for use with atomic counters.
    /// Returns `ExitStatus::Error` for invalid values.
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            0 => ExitStatus::Success,
            1 => ExitStatus::Error,
            3 => ExitStatus::IoFail,
            4 => ExitStatus::NetworkFail,
            5 => ExitStatus::SslAuthFail,
            6 => ExitStatus::ServerAuthFail,
            7 => ExitStatus::ProtocolError,
            8 => ExitStatus::ServerError,
            _ => ExitStatus::Error,
        }
    }
}
