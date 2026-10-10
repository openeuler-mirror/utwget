//! Error types for utwget.
//!
//! This module defines all error types used throughout the application,
//! including network errors, TLS errors, FTP errors, and configuration errors.

use std::path::PathBuf;
use std::time::Duration;

/// Main error type for wget operations.
///
/// Represents all possible errors that can occur during download operations,
/// including network, TLS, HTTP, FTP, and file system errors.
#[derive(Debug, thiserror::Error)]
pub enum WgetError {
    /// DNS resolution failed for the given hostname.
    #[error("host not found: {0}")]
    HostNotFound(String),

    /// Connection was refused by the remote host.
    #[error("connection refused")]
    ConnectionRefused,

    /// Connection attempt timed out.
    #[error("connection timed out after {0:?}")]
    ConnectionTimeout(Duration),

    /// Read timed out while waiting for data (`--read-timeout`/`--timeout`).
    ///
    /// GNU wget maps read timeouts to TIMEOUT, which exits.c reports as
    /// NETWORK_FAIL (4). Kept distinct from `ConnectionTimeout` (which is
    /// about establishing the connection) for diagnostics, but both share
    /// the same exit code and retry semantics.
    #[error("read timed out")]
    ReadTimeout,

    /// Socket I/O error.
    #[error("socket error: {0}")]
    SocketError(#[from] std::io::Error),

    /// TLS/SSL error.
    #[error("TLS error: {0}")]
    Tls(#[from] TlsError),

    /// Certificate verification failed.
    #[error("certificate verification failed for {host}")]
    CertVerificationFailed { host: String },

    /// TLS initialization failed.
    #[error("TLS initialization failed")]
    TlsInitFailed,

    /// HTTP error response.
    #[error("HTTP {status}: {message}")]
    Http { status: u16, message: String },

    /// Too many HTTP redirects encountered.
    #[error("too many redirects (>{max})")]
    TooManyRedirects { max: u32 },

    /// Authentication failed.
    #[error("authentication failed for {0}")]
    AuthFailed(String),

    /// Unsupported HTTP method.
    #[error("unsupported HTTP method: {0}")]
    UnsupportedMethod(String),

    /// FTP login was refused.
    #[error("FTP login refused")]
    FtpLoginRefused,

    /// FTP server returned an error.
    #[error("FTP server error: {0}")]
    FtpServerError(String),

    /// FTP protocol violation or command failure (negative completion code
    /// outside the cases with dedicated variants). Structured alternative to
    /// formatting FtpError into stringly-typed carriers (arch 6.3-10).
    #[error("FTP protocol error: {0}")]
    FtpProtocol(String),

    /// FTP transient negative completion (RFC 959 4yz reply, e.g. 425 "Can't
    /// open data connection", 426 "Connection closed; transfer aborted").
    ///
    /// 协议审查 F1：4yz 是瞬时失败，wget 对 RETR 后的 4xx 应答返回
    /// FTPRETRINT 并由 ftp_loop_internal 按 --tries 重试（ftp.c:
    /// 1627-1664、1999-2013）；此前 4yz 落入 FtpProtocol 且不可重试，
    /// 瞬时数据连接失败没有第二次机会。重试耗尽后 exit 8（exits.c
    /// FTPRETRINT → WGET_EXIT_SERVER_ERROR）。
    #[error("FTP transient error: {0}")]
    FtpTransient(String),

    /// FTP file not found.
    #[error("FTP file not found: {0}")]
    FtpFileNotFound(String),

    /// Local file not found.
    #[error("file not found: {0}")]
    FileNotFound(PathBuf),

    /// File already exists (noclobber mode).
    #[error("file already exists (noclobber): {0}")]
    FileExists(PathBuf),

    /// Cannot create directory.
    #[error("cannot create directory: {0}")]
    CannotCreateDir(PathBuf),

    /// File write error.
    #[error("write error: {0}")]
    WriteError(#[source] std::io::Error),

    /// URL parsing failed.
    #[error("URL parse error: {0}")]
    UrlParse(String),

    /// Unsupported URL scheme.
    #[error("unsupported URL scheme: {0}")]
    UnsupportedScheme(String),

    /// Download quota exceeded.
    #[error("quota exceeded: downloaded {downloaded}, limit {quota}")]
    QuotaExceeded { downloaded: u64, quota: u64 },

    /// A pooled keep-alive connection died before the response head
    /// arrived (server closed an idle connection). GNU wget silently
    /// retries once on a fresh connection (retr.c); marking this
    /// retryable reproduces that behavior instead of failing the
    /// whole download.
    #[error("connection closed before response received (stale keep-alive connection)")]
    StaleConnection,

    /// The server misunderstood our Range request: a 206 response whose
    /// Content-Range does not start at the requested resume offset.
    /// Fatal for this download — appending the 206 tail fragment would
    /// corrupt the local file, so we bail out with the file untouched,
    /// exactly like GNU wget's RANGEERR ("The Range request was somehow
    /// misunderstood by the server, quitting.", http.c:4056-4063).
    #[error("the Range request was somehow misunderstood by the server (Content-Range mismatch), quitting")]
    RangeMismatch,

    /// Response body was truncated: the server closed the connection before
    /// all bytes promised by Content-Length were delivered.
    #[error("response body truncated: got {received} of {expected} bytes")]
    BodyTruncated { received: u64, expected: u64 },

    /// Maximum retry count exceeded.
    #[error("retry limit exceeded ({tries} tries)")]
    RetryLimitExceeded { tries: u32 },

    /// Metalink file parsing failed.
    #[error("metalink parse error: {0}")]
    MetalinkParse(String),

    /// Metalink download failed.
    #[error("metalink download error: {0}")]
    MetalinkDownload(String),

    /// Metalink checksum verification failed.
    #[error("metalink checksum mismatch: expected {expected}, got {actual}")]
    MetalinkChecksum { expected: String, actual: String },

    /// WARC archive error.
    #[error("WARC error: {0}")]
    Warc(String),

    /// Configuration error.
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    /// DNS resolution failure (hostname could not be resolved).
    #[error("DNS resolution error: {0}")]
    DnsResolution(String),

    /// DNS resolution timed out.
    #[error("DNS resolution timeout")]
    DnsTimeout,

    /// Async task join error (tokio spawn_blocking / spawn task panicked or was cancelled).
    #[error("task join error: {0}")]
    TaskJoin(String),

    /// Protocol-level I/O error during HTTP/FTP request/response read/write.
    ///
    /// These are transient network failures on an otherwise well-formed
    /// exchange (connection reset mid-transfer, TLS write failure, ...),
    /// so they are retryable per `--tries`, matching GNU wget's retr.c
    /// behavior of re-attempting after read/write errors.
    #[error("protocol I/O error: {0}")]
    ProtocolIo(String),

    /// The request could not be fully written to the connection after
    /// (possibly partial) delivery.
    ///
    /// 协议审查 Y2：请求写出失败时请求可能已到达服务器——静默重试
    /// 会重放非幂等请求（POST/PUT 双执行），与 H2 路径"发送后失败须
    /// 终态"的设计注释一致。终态错误；exit 4 对齐 wget CONERROR
    /// （exits.c → WGET_EXIT_NETWORK_FAIL）。
    #[error("request write failed (request may have been delivered; not retrying): {0}")]
    RequestWriteFailed(String),

    /// Server sent bytes that do not parse as an HTTP response head.
    ///
    /// Distinct from `ProtocolIo`: a garbage response is a deterministic
    /// protocol violation (wget HERR → PROTOCOL_ERROR, exit 7), NOT a
    /// transient network condition, so it is never retried.
    #[error("malformed response from server: {0}")]
    MalformedResponse(String),

    /// HTTP/2 specific error (h2 stream, HPACK, etc.).
    #[error("HTTP/2 error: {0}")]
    Http2(String),

    /// FTP I/O error (connection, data transfer, control channel).
    #[error("FTP I/O error: {0}")]
    FtpIo(String),

    /// Generic error with message.
    #[error("{0}")]
    Other(String),
}

/// Result type alias for wget operations.
pub type Result<T> = std::result::Result<T, WgetError>;

/// TLS/SSL related errors.
///
/// Represents errors that can occur during TLS handshake, certificate
/// verification, or secure communication.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// TLS handshake failed.
    #[error("TLS handshake failed: {0}")]
    HandshakeFailed(String),

    /// Certificate validation error.
    #[error("certificate error: {0}")]
    CertError(String),

    /// Invalid certificate file.
    #[error("invalid certificate file: {0}")]
    InvalidCertFile(PathBuf),

    /// Invalid private key file.
    #[error("invalid private key file: {0}")]
    InvalidKeyFile(PathBuf),

    /// Private key file permissions are too permissive (group/other can read).
    /// Matches ssh-style protection: refuse to use a key accessible by anyone
    /// except the owner.
    #[error("private key file permissions too open: {0} (mode should be 0600 or stricter)")]
    InsecureKeyFile(PathBuf),

    /// Client certificate file permissions are too permissive.
    /// Soft warning: we still load it but the user should fix the perms.
    #[error(
        "client certificate file permissions too open: {0} (recommended mode 0644 or stricter)"
    )]
    InsecureCertFile(PathBuf),

    /// Unsupported TLS protocol version.
    #[error("unsupported protocol version: {0}")]
    UnsupportedProtocol(String),

    /// Cipher suite negotiation error.
    #[error("cipher suite error: {0}")]
    CipherError(String),

    /// Certificate hostname mismatch.
    #[error("hostname mismatch: expected {expected}, got {got}")]
    HostnameMismatch { expected: String, got: String },

    /// Certificate has expired.
    #[error("certificate expired")]
    CertExpired,

    /// Certificate is not yet valid.
    #[error("certificate not yet valid")]
    CertNotYetValid,

    /// Self-signed certificate encountered.
    #[error("self-signed certificate")]
    SelfSigned,

    /// Certificate signed by unknown authority.
    #[error("unknown authority: {0}")]
    UnknownAuthority(String),

    /// TLS I/O error.
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration errors.
///
/// Represents errors that can occur when parsing or applying
/// configuration settings.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Unknown configuration option.
    #[error("unknown config option: {0}")]
    UnknownOption(String),

    /// Invalid value for a configuration option.
    #[error("invalid value for '{option}': {reason}")]
    InvalidValue { option: String, reason: String },

    /// Error reading configuration file.
    #[error("config file error at {path}: {reason}")]
    FileError { path: PathBuf, reason: String },

    /// Failed to read configuration file.
    #[error("cannot read config file: {0}")]
    ReadFailed(#[source] std::io::Error),

    /// Duplicate configuration option.
    #[error("duplicate config option: {0}")]
    DuplicateOption(String),

    /// Required option is missing.
    #[error("missing required option: {0}")]
    MissingOption(String),
}

impl WgetError {
    /// Determines if the error is retryable.
    ///
    /// Some errors (like connection refused, timeouts, or server errors)
    /// may succeed on retry, while others (like file not found or
    /// authentication failures) will likely fail again.
    ///
    /// # Returns
    ///
    /// `true` if the operation might succeed on retry, `false` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use ut_core::error::WgetError;
    ///
    /// let err = WgetError::ReadTimeout;
    /// assert!(err.is_retryable());
    ///
    /// let err = WgetError::AuthFailed("example.com".to_string());
    /// assert!(!err.is_retryable());
    /// ```
    ///
    /// 注意：`ConnectionRefused` 与 `SocketError`（连接建立阶段 IO 错误，
    /// 含 ECONNREFUSED）**不在**无条件可重试列表——wget 默认不重试
    /// 拒连（--retry-connrefused 才开），由 retriever 的
    /// `is_retryable(err, config)` 按 config 门控。此前 SocketError
    /// 被无条件判为可重试，绕过该门控：死站点在默认配置下被
    /// --tries × --waitretry 退避锤击数分钟（审查 §3.2 端到端测试揪出）。
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            WgetError::ConnectionTimeout(_)
                | WgetError::ReadTimeout
                // Transient network I/O on the protocol channel (request
                // write, response head/body read, FTP transfer): retr.c
                // re-attempts these per --tries (read timeout included,
                // mapped to ReadTimeout by classify_read_error).
                | WgetError::ProtocolIo(_)
                | WgetError::FtpIo(_)
                // FTP 4yz transient negative completion (425/426/421/450/...)
                // — wget maps these to FTPRETRINT/CONERROR and retries
                // (审查协议 F1).
                | WgetError::FtpTransient(_)
                | WgetError::Http { status: 500..=599, .. }
                | WgetError::BodyTruncated { .. }
                | WgetError::StaleConnection // NOT TooManyRedirects: the redirect limit is terminal
                                             // (wget retr.c maps it to WRONGCODE, exit 8, no retry).
                                             // Re-walking the whole chain from hop 1 per --tries with
                                             // backoff would just hammer the same redirect loop.
        )
    }
}

#[cfg(test)]
mod retryable_gate_tests {
    use super::*;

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
