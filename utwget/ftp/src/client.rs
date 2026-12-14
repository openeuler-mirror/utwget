//! FTP client implementation.
//!
//! This module provides a complete FTP client for file transfer operations.
//! It supports both active and passive mode, IPv4 and IPv6, and various
//! FTP commands for file and directory operations.
//!
//! # Example
//!
//! ```no_run
//! use ut_ftp::client::FtpClient;
//!
//! let mut client = FtpClient::new();
//! client.connect("ftp.example.com", 21).unwrap();
//! client.login("user", "password").unwrap();
//! client.type_binary().unwrap();
//! // ... perform operations
//! client.quit().unwrap();
//! ```

use std::io::{self, Read, Write};
use std::net::TcpStream;

use crate::command::{BufferedTransport, FtpCommand, FtpCommandError, FtpResponse, Transport};
use crate::data_conn::{self, DataConnection};
use crate::listing::{parse_listing, FtpEntry};

/// Errors that can occur during FTP operations.
///
/// This enum covers all possible error conditions when using the FTP client,
/// including connection failures, authentication issues, command errors,
/// and I/O problems.
#[derive(Debug, thiserror::Error)]
pub enum FtpError {
    /// Failed to establish a connection to the FTP server.
    #[error("connection error: {0}")]
    Connect(String),
    /// The server refused the login attempt.
    #[error("login refused: {0}")]
    LoginRefused(String),
    /// An FTP command failed with a negative response.
    #[error("command failed ({code}): {message}")]
    CommandFailed { code: u16, message: String },
    /// Failed to establish a data connection for file transfer.
    #[error("data connection failed: {0}")]
    DataConnectFailed(String),
    /// File transfer operation failed.
    #[error("transfer failed: {0}")]
    TransferFailed(String),
    /// The requested file was not found on the server.
    #[error("file not found: {0}")]
    FileNotFound(String),
    /// Failed to parse server response or URL.
    #[error("parse error: {0}")]
    ParseError(String),
    /// Invalid input containing control characters (potential command injection).
    #[error("invalid input: contains control characters (potential command injection)")]
    InvalidInput,
    /// An I/O error occurred during the operation.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// An FTP protocol error occurred.
    #[error("FTP protocol error: {0}")]
    Protocol(#[from] FtpCommandError),
}

/// I/O buffer size for FTP data transfers (64KB).
const FTP_IO_BUFFER_SIZE: usize = 64 * 1024;

/// Validates that input does not contain control characters that could
/// be used for FTP command injection (CRLF injection).
///
/// FTP commands are terminated by CRLF, so embedding \r or \n in
/// user-supplied values like filenames allows arbitrary command execution.
/// Null bytes can also cause issues with C string handling.
pub(crate) fn validate_ftp_input(input: &str) -> Result<(), FtpError> {
    if input.contains('\r') || input.contains('\n') || input.contains('\0') {
        return Err(FtpError::InvalidInput);
    }
    // Also reject other ASCII control characters that could cause issues
    if input.chars().any(|c| c.is_ascii_control()) {
        return Err(FtpError::InvalidInput);
    }
    Ok(())
}

impl From<ut_core::WgetError> for FtpError {
    fn from(e: ut_core::WgetError) -> Self {
        FtpError::Connect(e.to_string())
    }
}

impl From<FtpError> for ut_core::WgetError {
    /// Lossless-ish boundary mapping (arch 6.3-10): dedicated FtpError
    /// variants map to their WgetError counterparts instead of being
    /// stringified into FtpIo/Other at every call site.
    fn from(e: FtpError) -> Self {
        match e {
            FtpError::Connect(msg) => ut_core::WgetError::SocketError(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                format!("FTP connect error: {}", msg),
            )),
            FtpError::LoginRefused(_) => ut_core::WgetError::FtpLoginRefused,
            FtpError::FileNotFound(msg) => ut_core::WgetError::FtpFileNotFound(msg),
            FtpError::CommandFailed { code, message } => {
                if (500..=599).contains(&code) {
                    ut_core::WgetError::FtpServerError(format!("{} {}", code, message))
                } else if (400..=499).contains(&code) {
                    // 协议审查 F1：RFC 959 4yz = 瞬时负完成（425 数据
                    // 连接打不开、426 传输中途断开…）。wget 映射为
                    // FTPRETRINT 并按 --tries 重试（ftp.c:1627-1664）。
                    ut_core::WgetError::FtpTransient(format!("{} {}", code, message))
                } else {
                    ut_core::WgetError::FtpProtocol(format!("{} {}", code, message))
                }
            }
            FtpError::DataConnectFailed(msg) => {
                ut_core::WgetError::FtpIo(format!("data connection: {}", msg))
            }
            FtpError::TransferFailed(msg) => {
                ut_core::WgetError::FtpIo(format!("transfer: {}", msg))
            }
            FtpError::ParseError(msg) => ut_core::WgetError::FtpProtocol(format!("parse: {}", msg)),
            FtpError::InvalidInput => ut_core::WgetError::FtpProtocol("invalid input".into()),
            FtpError::Io(e) => ut_core::WgetError::SocketError(e),
            FtpError::Protocol(e) => {
                // 协议审查 F1：命令应答码错配中的 4yz 实际应答（如 PASV
                // 收到 425）同样是瞬时失败；其余仍为协议违规。
                if let FtpCommandError::UnexpectedCode { actual, .. } = &e {
                    if (400..=499).contains(actual) {
                        return ut_core::WgetError::FtpTransient(e.to_string());
                    }
                }
                ut_core::WgetError::FtpProtocol(format!("command: {}", e))
            }
        }
    }
}

/// Result of fetching metadata from an FTP URL.
///
/// Contains information about the remote resource including whether it's
/// a directory or file, its size, modification time, and directory listing
/// if applicable.

/// FTP client for file transfer operations.
///
/// This struct manages an FTP control connection and provides methods
/// for all standard FTP operations including file transfer, directory
/// navigation, and file management.
///
/// The client supports both passive (PASV/EPSV) and active (PORT/EPRT)
/// modes, with passive mode being the default. It also handles both
/// IPv4 and IPv6 connections automatically.
/// 审查 4.3a：注入 TCP connector（连接池不参与 FTPS 控制连接时的
/// socket 建造器，DNS 缓存/SSRF 检查管线复用）。类型本体归位本文件
/// （plain FTP 的 connector 字段在此；FTPS 经 re-export 共享——
/// 此前定义在 ftps.rs，plain 客户端引用 crate::ftps::TcpConnector
/// 模块归属错位）。
pub type TcpConnector =
    std::sync::Arc<dyn Fn(&str, u16) -> std::io::Result<TcpStream> + Send + Sync>;

pub struct FtpClient {
    /// Control connection transport.
    ctrl: Option<Box<dyn Transport>>,
    /// Injected TCP connector (审查 §4.4)：共享 DNS 缓存、地址族过滤、
    /// connect-time SSRF 与 --connect-timeout（与 FtpsClient 相同的
    /// 加固管线）；None 时回退裸 TcpStream::connect。
    connector: Option<crate::ftps::TcpConnector>,
    /// Connected host name.
    host: Option<String>,
    /// Whether to use passive mode for data connections.
    passive: bool,
    /// Whether the connection is over IPv6.
    is_ipv6: bool,
    /// Whether binary (image) mode is active.
    binary: bool,
    /// Current working directory on the server.
    current_dir: String,
    /// Configurable timeout for control and data connections.
    /// Defaults to 30s for control, 60s for data (matching previous
    /// hardcoded values), but can be overridden by --timeout/--read-timeout.
    timeout: std::time::Duration,
}

impl FtpClient {
    /// Create a new FTP client with default settings.
    ///
    /// The client is created in passive mode with binary transfer mode enabled.
    ///
    /// # Returns
    ///
    /// A new `FtpClient` instance ready to connect.
    /// Inject a TCP connector (审查 §4.4：plain FTP 此前无 connect
    /// timeout 管线，`--connect-timeout` 对 FTP 全程无效——FTPS 侧
    /// 已有同样的注入点）。
    pub fn with_connector(mut self, connector: crate::ftps::TcpConnector) -> Self {
        self.connector = Some(connector);
        self
    }

    pub fn new() -> Self {
        FtpClient {
            connector: None,
            ctrl: None,
            host: None,
            passive: true,
            is_ipv6: false,
            binary: true,
            current_dir: String::new(),
            timeout: std::time::Duration::from_secs(30),
        }
    }

    /// Set the timeout for control and data connections.
    ///
    /// This replaces the previous hardcoded 30s (control) / 60s (data)
    /// timeouts, allowing `--timeout` / `--read-timeout` to be honored.
    /// The data connection uses 2× this timeout (to allow more time for
    /// large transfers), matching the previous 30s/60s ratio.
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Data-connection timeout: 2× the control timeout, preserving the
    /// historical 30s/60s ratio while honoring --timeout/--read-timeout
    /// (M14: data connections used a hardcoded 60s regardless of config).
    fn data_timeout(&self) -> std::time::Duration {
        self.timeout * 2
    }

    /// Configure passive mode for data connections.
    ///
    /// Passive mode is enabled by default. When disabled, the client will
    /// attempt to use active mode (PORT/EPRT commands).
    ///
    /// # Arguments
    ///
    /// * `passive` - `true` to enable passive mode, `false` for active mode.
    ///
    /// # Returns
    ///
    /// The modified client instance for method chaining.
    pub fn with_passive(mut self, passive: bool) -> Self {
        self.passive = passive;
        self
    }

    /// Connect to an FTP server.
    ///
    /// Establishes a TCP connection to the specified host and port,
    /// then reads the server's welcome message.
    ///
    /// # Arguments
    ///
    /// * `host` - The hostname or IP address of the FTP server.
    /// * `port` - The port number (typically 21 for FTP).
    ///
    /// # Returns
    ///
    /// The server's welcome response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::Connect` if the connection fails or the server
    /// refuses the connection.
    pub fn connect(&mut self, host: &str, port: u16) -> Result<FtpResponse, FtpError> {
        // 架构 F9：裸 IPv6 字面量必须加方括号——"2001:db8::1:21" 无法
        // 解析为 socket 地址，连接必然失败。
        let addr = if !host.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        let stream = match &self.connector {
            // 注入的 connector：DNS 缓存/地址族/SSRF/--connect-timeout。
            Some(connector) => {
                connector(host, port).map_err(|e| FtpError::Connect(e.to_string()))?
            }
            None => {
                std::net::TcpStream::connect(&addr).map_err(|e| FtpError::Connect(e.to_string()))?
            }
        };
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(self.timeout)).ok();
        // 审查 §4.4-F7：控制通道也设写超时——发送缓冲满且对端不读时
        // 写阻塞无界（TCP 发送缓冲满的场景）。
        stream.set_write_timeout(Some(self.timeout)).ok();

        // Correctly detect IPv6 address:
        // - Starts with '[' (bracketed notation like [::1])
        // - Parses as IPv6 address (like ::1 or 2001:db8::1)
        // Note: host.contains(':') is WRONG because "example.com:21" contains ':'
        // but is not an IPv6 address.
        if host.starts_with('[') || host.parse::<std::net::Ipv6Addr>().is_ok() {
            self.is_ipv6 = true;
        }

        // 协议审查 F3：EPSV/PASV 的选择依据应是控制套接字的实际地址族
        // （wget 按控制连接族选 EPSV，ftp-basic.c）——仅凭主机字面量判断
        // 时，AAAA-only 域名解析到 IPv6 仍走 PASV，IPv6-only 客户端的
        // 数据连接不可达。以连接后的本地地址族为准。
        if let Ok(local) = stream.local_addr() {
            self.is_ipv6 = local.is_ipv6();
        }

        let mut transport: Box<dyn Transport> = Box::new(BufferedTransport::new(Box::new(stream)));
        let welcome = FtpResponse::read(transport.as_mut())?;

        if !welcome.is_positive_completion {
            return Err(FtpError::Connect(format!(
                "server refused connection: {} {}",
                welcome.code, welcome.text
            )));
        }

        self.ctrl = Some(transport);
        self.host = Some(host.to_string());
        self.current_dir = String::new();

        log::debug!("FTP connected to {}:{}", host, port);
        log::debug!("FTP welcome: {} {}", welcome.code, welcome.text);

        Ok(welcome)
    }

    /// Connect to an FTP server using a pre-established transport.
    ///
    /// This method is useful for FTPS or when a custom transport is needed.
    /// The transport should already be connected to the server.
    ///
    /// # Arguments
    ///
    /// * `stream` - A boxed transport implementing the `Transport` trait.
    /// * `host` - The hostname for reference (used for data connections).
    ///
    /// # Returns
    ///
    /// The server's welcome response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::Connect` if the server refuses the connection.
    pub fn connect_with_stream(
        &mut self,
        stream: Box<dyn Transport>,
        host: &str,
    ) -> Result<FtpResponse, FtpError> {
        let mut transport: Box<dyn Transport> = Box::new(BufferedTransport::new(stream));
        let welcome = FtpResponse::read(transport.as_mut())?;

        if !welcome.is_positive_completion {
            return Err(FtpError::Connect(format!(
                "server refused connection: {} {}",
                welcome.code, welcome.text
            )));
        }

        // 协议审查 F3：与 connect() 一致——按控制套接字的实际地址族
        // 判定 EPSV/PASV，覆盖 FTPS 预建连接等路径。
        if let Some(local) = transport.local_addr() {
            self.is_ipv6 = local.is_ipv6();
        }

        self.ctrl = Some(transport);
        self.host = Some(host.to_string());
        self.current_dir = String::new();

        Ok(welcome)
    }

    /// Authenticate with the FTP server.
    ///
    /// Sends USER and PASS commands to authenticate. If the server accepts
    /// the username alone (rare), no password is sent.
    ///
    /// # Arguments
    ///
    /// * `user` - The username for authentication.
    /// * `password` - The password for authentication.
    ///
    /// # Returns
    ///
    /// The server's response to the authentication.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::LoginRefused` if the server rejects the credentials.
    /// Returns `FtpError::CommandFailed` for other authentication failures.
    pub fn login(&mut self, user: &str, password: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(user)?;
        validate_ftp_input(password)?;
        self.send_cmd(&format!("USER {}", user))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            return Ok(resp);
        }

        if resp.is_positive_intermediate {
            // 审查 §4.4-F6：OPIE/SKEY 一次性密码质询检测——331 响应
            // 带 "otp-md4/otp-md5/opiekey/s/key" 字样时，服务器期待
            // 一次性口令应答，发送静态密码必然失败（GNU
            // ftp-basic.c:201-238 ENABLE_OPIE 计算一次性口令；utwget
            // 暂不支持，fail-closed 给出明确错误而非误导性的
            // "530 login incorrect"）。完整 OPIE 支持见审查报告。
            let challenge = resp.text.to_ascii_lowercase();
            if challenge.contains("otp-md5")
                || challenge.contains("otp-md4")
                || challenge.contains("opiekey")
                || challenge.contains("opie-")
                || challenge.contains("s/key")
            {
                return Err(FtpError::CommandFailed {
                    code: resp.code,
                    message: format!(
                        "server requires OPIE/S-KEY one-time password, which is not supported: {}",
                        resp.text
                    ),
                });
            }
            self.send_cmd(&format!("PASS {}", password))?;
            let pass_resp = self.read_response()?;

            if pass_resp.is_positive_completion {
                return Ok(pass_resp);
            }

            if pass_resp.is_permanent_negative {
                return Err(FtpError::LoginRefused(pass_resp.text));
            }

            return Err(FtpError::CommandFailed {
                code: pass_resp.code,
                message: pass_resp.text,
            });
        }

        Err(FtpError::LoginRefused(resp.text))
    }

    /// Change the current working directory on the server.
    ///
    /// Sends the CWD command to navigate to the specified path.
    ///
    /// # Arguments
    ///
    /// * `path` - The directory path to change to.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the directory doesn't exist
    /// or the command fails.
    pub fn cwd(&mut self, path: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(path)?;
        self.send_cmd(&format!("CWD {}", path))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            self.current_dir = path.to_string();
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Change to the parent directory.
    ///
    /// Sends the CDUP command to move up one directory level.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if already at the root or
    /// the command fails.
    pub fn cdup(&mut self) -> Result<FtpResponse, FtpError> {
        self.send_cmd("CDUP")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Get the current working directory path.
    ///
    /// Sends the PWD command and parses the response to extract
    /// the directory path.
    ///
    /// # Returns
    ///
    /// The current working directory path as a string.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::ParseError` if the response cannot be parsed.
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn pwd(&mut self) -> Result<String, FtpError> {
        self.send_cmd("PWD")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            extract_quoted_path(&resp.text).ok_or_else(|| {
                FtpError::ParseError(format!("cannot parse PWD response: {}", resp.text))
            })
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Set binary (image) transfer mode.
    ///
    /// Sends the TYPE I command. This is the default mode and should be
    /// used for transferring binary files to prevent corruption.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn type_binary(&mut self) -> Result<FtpResponse, FtpError> {
        self.send_cmd("TYPE I")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            self.binary = true;
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Set ASCII (text) transfer mode.
    ///
    /// Sends the TYPE A command. This mode performs line ending conversion
    /// and should only be used for text files.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn type_ascii(&mut self) -> Result<FtpResponse, FtpError> {
        self.send_cmd("TYPE A")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            self.binary = false;
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Get the size of a file on the server.
    ///
    /// Sends the SIZE command to query the file size. Not all servers
    /// support this command.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to query.
    ///
    /// # Returns
    ///
    /// `Some(size)` if the command succeeds, `None` if the server doesn't
    /// support SIZE or the file doesn't exist.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::ParseError` if the response cannot be parsed.
    pub fn size(&mut self, filename: &str) -> Result<Option<u64>, FtpError> {
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("SIZE {}", filename))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            resp.text.trim().parse::<u64>().map(Some).map_err(|_| {
                FtpError::ParseError(format!("cannot parse SIZE response: {}", resp.text))
            })
        } else if resp.text.starts_with("550") {
            // 550 = 文件不存在（与 RETR 的 FileNotFound→exit 8 映射一致）。
            // 审查 §4.4：此前与"不支持 SIZE"混为 Ok(None)，-N 会把
            // 文件缺失误当"远端不新"跳过下载。
            Err(FtpError::FileNotFound(format!("SIZE {}", filename)))
        } else {
            // 502（SIZE 未实现）等：None 表示"服务器不支持"，调用方
            // 降级处理。
            Ok(None)
        }
    }

    /// Get the modification time of a file on the server.
    ///
    /// Sends the MDTM command to query the last modification time.
    /// Not all servers support this command.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to query.
    ///
    /// # Returns
    ///
    /// `Some(datetime)` if the command succeeds, `None` if the server
    /// doesn't support MDTM or the file doesn't exist.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::ParseError` if the response cannot be parsed.
    pub fn mdtm(
        &mut self,
        filename: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, FtpError> {
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("MDTM {}", filename))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            let ts = resp.text.trim();
            parse_ftp_timestamp(ts)
                .map(Some)
                .ok_or_else(|| FtpError::ParseError(format!("cannot parse MDTM response: {}", ts)))
        } else if resp.text.starts_with("550") {
            // 审查 §4.4：同 SIZE——文件不存在不能与"不支持 MDTM"混谈。
            Err(FtpError::FileNotFound(format!("MDTM {}", filename)))
        } else {
            Ok(None)
        }
    }

    /// Set the restart position for the next transfer.
    ///
    /// Sends the REST command to specify a byte offset for resuming
    /// an interrupted transfer.
    ///
    /// # Arguments
    ///
    /// * `position` - The byte offset to resume from.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the server doesn't support
    /// restart or the command fails.
    pub fn rest(&mut self, position: u64) -> Result<FtpResponse, FtpError> {
        self.send_cmd(&format!("REST {}", position))?;
        let resp = self.read_response()?;
        if resp.is_positive_intermediate {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Create a directory on the server.
    ///
    /// Sends the MKD command to create the specified directory.
    ///
    /// # Arguments
    ///
    /// * `dirname` - The name of the directory to create.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the directory already exists
    /// or the command fails.
    pub fn mkdir(&mut self, dirname: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(dirname)?;
        self.send_cmd(&format!("MKD {}", dirname))?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Remove a directory on the server.
    ///
    /// Sends the RMD command to remove the specified directory.
    /// The directory must be empty.
    ///
    /// # Arguments
    ///
    /// * `dirname` - The name of the directory to remove.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the directory doesn't exist,
    /// is not empty, or the command fails.
    pub fn rmdir(&mut self, dirname: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(dirname)?;
        self.send_cmd(&format!("RMD {}", dirname))?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Delete a file on the server.
    ///
    /// Sends the DELE command to remove the specified file.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to delete.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the file doesn't exist
    /// or the command fails.
    pub fn delete(&mut self, filename: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("DELE {}", filename))?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Rename a file or directory on the server.
    ///
    /// Sends RNFR and RNTO commands to rename the specified resource.
    ///
    /// # Arguments
    ///
    /// * `from` - The current name of the file or directory.
    /// * `to` - The new name for the file or directory.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the source doesn't exist,
    /// the destination already exists, or the command fails.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<FtpResponse, FtpError> {
        // Validate both parameters to prevent command injection
        validate_ftp_input(from)?;
        validate_ftp_input(to)?;

        self.send_cmd(&format!("RNFR {}", from))?;
        let resp = self.read_response()?;
        if !resp.is_positive_intermediate {
            return Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            });
        }

        self.send_cmd(&format!("RNTO {}", to))?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Send a no-operation command to keep the connection alive.
    ///
    /// Sends the NOOP command. This is useful for preventing connection
    /// timeouts during long periods of inactivity.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn noop(&mut self) -> Result<FtpResponse, FtpError> {
        self.send_cmd("NOOP")?;
        self.read_response()
    }

    /// Get the server's system type.
    ///
    /// Sends the SYST command to query the operating system type
    /// of the server.
    ///
    /// # Returns
    ///
    /// The system type string (e.g., "UNIX", "Windows_NT").
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn syst(&mut self) -> Result<String, FtpError> {
        self.send_cmd("SYST")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp.text)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// Get the list of features supported by the server.
    ///
    /// Sends the FEAT command to query supported extensions and features.
    ///
    /// # Returns
    ///
    /// A vector of feature strings supported by the server.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    pub fn feat(&mut self) -> Result<Vec<String>, FtpError> {
        self.send_cmd("FEAT")?;
        let resp = self.read_response()?;
        if resp.is_positive_completion {
            Ok(resp.lines)
        } else {
            Err(FtpError::CommandFailed {
                code: resp.code,
                message: resp.text,
            })
        }
    }

    /// List the contents of a directory on the server.
    ///
    /// Sends the LIST command and parses the response as directory entries.
    /// Supports Unix, Windows, and VMS listing formats automatically.
    ///
    /// # Arguments
    ///
    /// * `directory` - The directory to list, or `None` for the current directory.
    ///
    /// # Returns
    ///
    /// A vector of `FtpEntry` items representing the directory contents.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::DataConnectFailed` if the data connection fails.
    /// Returns `FtpError::TransferFailed` if the transfer fails.
    /// 审查 §4.4 低危：目录/文本传输五段管线（开数据连接 → 发命令 →
    /// 1xx 校验 → 读循环+64MB 上限 → 226 完成确认）此前在
    /// list/list_raw/nlst 三处逐行复制（FTPS 侧已有 dir_transfer 对应
    /// 物）。收敛为单一实现，`cmd` 由调用方构造。
    fn dir_transfer(&mut self, cmd: &str, label: &str) -> Result<Vec<u8>, FtpError> {
        let mut data_conn = self.open_data_connection()?;
        self.send_cmd(cmd)?;

        let transfer_resp = self.read_response()?;
        if !transfer_resp.is_positive_preliminary {
            return Err(FtpError::DataConnectFailed(format!(
                "expected 1xx for {}, got {}: {}",
                label, transfer_resp.code, transfer_resp.text
            )));
        }

        let mut data = Vec::new();
        let mut buf = [0u8; FTP_IO_BUFFER_SIZE];
        const MAX_LISTING_SIZE: usize = 64 * 1024 * 1024; // 64MB limit
        loop {
            let n = data_conn
                .stream
                .read(&mut buf)
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
            if data.len() > MAX_LISTING_SIZE {
                return Err(FtpError::TransferFailed(format!(
                    "{} response too large (exceeds 64MB)",
                    label
                )));
            }
        }

        let done_resp = self.read_response()?;
        if !done_resp.is_positive_completion {
            return Err(FtpError::TransferFailed(format!(
                "transfer not confirmed: {} {}",
                done_resp.code, done_resp.text
            )));
        }

        drop(data_conn);
        Ok(data)
    }

    pub fn list(&mut self, directory: Option<&str>) -> Result<Vec<FtpEntry>, FtpError> {
        if let Some(dir) = directory {
            validate_ftp_input(dir)?;
        }
        let cmd = match directory {
            Some(dir) => format!("LIST {}", dir),
            None => "LIST".to_string(),
        };
        let listing_data = self.dir_transfer(&cmd, "LIST")?;

        let listing_str = String::from_utf8_lossy(&listing_data);
        let entries = parse_listing(&listing_str);
        log::debug!("FTP LIST: {} entries", entries.len());
        Ok(entries)
    }

    /// LIST with the RAW server output preserved (架构 F11)：wget 的
    /// .listing 写原始 LIST 文本（ftp_get_listing），解析条目用于
    /// 下载，原始输出供 --no-remove-listing 存档与时间戳解析。
    pub fn list_raw(
        &mut self,
        directory: Option<&str>,
    ) -> Result<(String, Vec<FtpEntry>), FtpError> {
        if let Some(dir) = directory {
            validate_ftp_input(dir)?;
        }
        let cmd = match directory {
            Some(dir) => format!("LIST {}", dir),
            None => "LIST".to_string(),
        };
        let listing_data = self.dir_transfer(&cmd, "LIST")?;

        let raw = String::from_utf8_lossy(&listing_data).into_owned();
        let entries = parse_listing(&raw);
        Ok((raw, entries))
    }

    /// List the names of files in a directory.
    ///
    /// Sends the NLST command to get a simple list of file names
    /// without additional metadata.
    ///
    /// # Arguments
    ///
    /// * `directory` - The directory to list, or `None` for the current directory.
    ///
    /// # Returns
    ///
    /// A vector of file/directory names as strings.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::DataConnectFailed` if the data connection fails.
    /// Returns `FtpError::TransferFailed` if the transfer fails.
    pub fn nlst(&mut self, directory: Option<&str>) -> Result<Vec<String>, FtpError> {
        if let Some(dir) = directory {
            validate_ftp_input(dir)?;
        }
        let cmd = match directory {
            Some(dir) => format!("NLST {}", dir),
            None => "NLST".to_string(),
        };
        let data = self.dir_transfer(&cmd, "NLST")?;

        let text = String::from_utf8_lossy(&data);
        Ok(text.lines().map(|l| l.to_string()).collect())
    }

    /// Retrieve a file from the server.
    ///
    /// Sends the RETR command to download a file. Supports resuming
    /// interrupted transfers via the `resume_pos` parameter.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to retrieve.
    /// * `output` - A writer to receive the file data.
    /// * `resume_pos` - Optional byte offset to resume from.
    ///
    /// # Returns
    ///
    /// The total number of bytes transferred (including resume offset).
    ///
    /// # Errors
    ///
    /// Returns `FtpError::DataConnectFailed` if the data connection fails.
    /// Returns `FtpError::TransferFailed` if the transfer fails.
    pub fn retr<W: Write>(
        &mut self,
        filename: &str,
        output: &mut W,
        resume_pos: Option<u64>,
    ) -> Result<u64, FtpError> {
        if let Some(pos) = resume_pos {
            self.rest(pos)?;
        }

        let mut data_conn = self.open_data_connection()?;

        validate_ftp_input(filename)?;
        self.send_cmd(&format!("RETR {}", filename))?;

        let transfer_resp = self.read_response()?;
        if !transfer_resp.is_positive_preliminary {
            // 架构 F4/E1：RETR 被拒（典型 550 文件不存在）此前一律报
            // DataConnectFailed → FtpIo → exit 1；wget 是 FTPNSFOD →
            // exit 8。550 明确映射 FileNotFound，其余 5xx 映射
            // CommandFailed（经 FtpServerError 同样到 exit 8），4xx
            // 属临时错误走 CommandFailed 通用路径。
            if transfer_resp.code == 550 {
                return Err(FtpError::FileNotFound(format!(
                    "RETR {}: {}",
                    filename, transfer_resp.text
                )));
            }
            return Err(FtpError::CommandFailed {
                code: transfer_resp.code,
                message: format!(
                    "expected 1xx for RETR, got {}: {}",
                    transfer_resp.code, transfer_resp.text
                ),
            });
        }

        let start_pos = resume_pos.unwrap_or(0);
        let mut total_bytes = start_pos;
        let mut buf = [0u8; FTP_IO_BUFFER_SIZE];
        loop {
            let n = data_conn
                .stream
                .read(&mut buf)
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            if n == 0 {
                break;
            }
            output
                .write_all(&buf[..n])
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            total_bytes += n as u64;
        }

        let done_resp = self.read_response()?;
        if !done_resp.is_positive_completion {
            return Err(FtpError::TransferFailed(format!(
                "transfer not confirmed: {} {}",
                done_resp.code, done_resp.text
            )));
        }

        drop(data_conn);

        log::debug!("FTP RETR {}: {} bytes", filename, total_bytes);
        Ok(total_bytes)
    }

    /// Store a file on the server.
    ///
    /// Sends the STOR command to upload a file.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name to give the file on the server.
    /// * `input` - A reader providing the file data.
    ///
    /// # Returns
    ///
    /// The number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::DataConnectFailed` if the data connection fails.
    /// Returns `FtpError::TransferFailed` if the transfer fails.
    pub fn stor<R: Read>(&mut self, filename: &str, input: &mut R) -> Result<u64, FtpError> {
        let mut data_conn = self.open_data_connection()?;

        validate_ftp_input(filename)?;
        self.send_cmd(&format!("STOR {}", filename))?;

        let transfer_resp = self.read_response()?;
        if !transfer_resp.is_positive_preliminary {
            return Err(FtpError::DataConnectFailed(format!(
                "expected 1xx for STOR, got {}: {}",
                transfer_resp.code, transfer_resp.text
            )));
        }

        let mut total_bytes = 0u64;
        let mut buf = [0u8; FTP_IO_BUFFER_SIZE];
        loop {
            let n = input
                .read(&mut buf)
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            if n == 0 {
                break;
            }
            data_conn
                .stream
                .write_all(&buf[..n])
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            total_bytes += n as u64;
        }

        let done_resp = self.read_response()?;
        if !done_resp.is_positive_completion {
            return Err(FtpError::TransferFailed(format!(
                "transfer not confirmed: {} {}",
                done_resp.code, done_resp.text
            )));
        }

        drop(data_conn);

        log::debug!("FTP STOR {}: {} bytes", filename, total_bytes);
        Ok(total_bytes)
    }

    /// Close the FTP connection.
    ///
    /// Sends the QUIT command and closes the control connection.
    /// This method is also called automatically when the client is dropped.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success.
    pub fn quit(&mut self) -> Result<(), FtpError> {
        if let Some(ref mut ctrl) = self.ctrl {
            // Send QUIT command, but don't fail if it errors
            // (server might have already closed the connection)
            if let Err(e) = FtpCommand::send(ctrl.as_mut(), "QUIT") {
                log::debug!("FTP QUIT send failed: {}", e);
            } else if let Err(e) = FtpResponse::read(ctrl.as_mut()) {
                log::debug!("FTP QUIT response read failed: {}", e);
            }
            let _ = ctrl.flush();
        }
        self.ctrl = None;
        self.host = None;
        Ok(())
    }

    /// Open a data connection for file transfer.
    ///
    /// Uses passive mode (PASV/EPSV) or active mode (PORT/EPRT) depending
    /// on the client configuration.
    ///
    /// In passive mode, the server provides an address to connect to.
    /// In active mode, the client binds a local listener, tells the server
    /// the address via PORT/EPRT, and accepts the server's incoming connection.
    fn open_data_connection(&mut self) -> Result<DataConnection, FtpError> {
        // Compute before taking the mutable ctrl borrow.
        let data_timeout = Some(self.data_timeout());
        let ctrl = self
            .ctrl
            .as_deref_mut()
            .ok_or_else(|| FtpError::DataConnectFailed("no control connection".into()))?;
        if self.passive {
            data_conn::enter_passive_mode(ctrl, self.is_ipv6, data_timeout)
                .map_err(|e| FtpError::DataConnectFailed(e.to_string()))
        } else {
            // Active mode: bind a local listener, send PORT/EPRT, and return
            // a lazy connection whose accept() is deferred until the first
            // read() — i.e., after the data transfer command (LIST/RETR) is
            // sent on the control connection.  This matches RFC 959 and
            // GNU wget's ftp.c:1383-1389 ordering.
            //
            // H-7: the advertised IP is the CONTROL connection's local IP
            // (getsockname, ftp-basic.c), not the listener's — binding to
            // 0.0.0.0 and reading the listener's local_addr() advertises
            // `PORT 0,0,0,0,...`, which compliant servers reject.
            let (listener, ip, port) = {
                let ctrl_ip = self
                    .ctrl
                    .as_deref()
                    .and_then(|t| t.local_addr())
                    .map(|a| a.ip());
                data_conn::bind_active_listener(ctrl_ip)
                    .map_err(|e| FtpError::DataConnectFailed(e.to_string()))?
            };

            // Send PORT or EPRT command
            match ip {
                std::net::IpAddr::V4(v4) => {
                    let octets = v4.octets();
                    let port_hi = port / 256;
                    let port_lo = port % 256;
                    let cmd = format!(
                        "PORT {},{},{},{},{},{}",
                        octets[0], octets[1], octets[2], octets[3], port_hi, port_lo
                    );
                    self.send_cmd(&cmd)?;
                    let resp = self.read_response()?;
                    if !resp.is_positive_completion {
                        return Err(FtpError::DataConnectFailed(format!(
                            "PORT command failed: {} {}",
                            resp.code, resp.text
                        )));
                    }
                    log::debug!("FTP active mode PORT {}", cmd);
                }
                std::net::IpAddr::V6(v6) => {
                    let cmd = format!("EPRT |2|{}|{}|", v6, port);
                    self.send_cmd(&cmd)?;
                    let resp = self.read_response()?;
                    if !resp.is_positive_completion {
                        return Err(FtpError::DataConnectFailed(format!(
                            "EPRT command failed: {} {}",
                            resp.code, resp.text
                        )));
                    }
                    log::debug!("FTP active mode EPRT {}", cmd);
                }
            }

            // Return a lazy active connection: accept() is deferred until
            // the first read() call, which happens after the transfer command
            // (LIST/RETR) is sent and the 1xx preliminary response is received.
            Ok(DataConnection::new_active_with_timeout(
                listener,
                data_timeout,
            ))
        }
    }

    /// Send an FTP command over the control connection.
    fn send_cmd(&mut self, cmd: &str) -> Result<(), FtpError> {
        let ctrl = self
            .ctrl
            .as_deref_mut()
            .ok_or_else(|| FtpError::Connect("not connected".into()))?;
        FtpCommand::send(ctrl, cmd)?;
        Ok(())
    }

    /// Read an FTP response from the control connection.
    fn read_response(&mut self) -> Result<FtpResponse, FtpError> {
        let ctrl = self
            .ctrl
            .as_deref_mut()
            .ok_or_else(|| FtpError::Connect("not connected".into()))?;
        let resp = FtpResponse::read(ctrl)?;
        log::debug!("FTP RESP: {} {}", resp.code, resp.text);
        Ok(resp)
    }
}

impl Drop for FtpClient {
    /// Automatically close the connection when the client is dropped.
    fn drop(&mut self) {
        if self.ctrl.is_some() {
            let _ = self.quit();
        }
    }
}

use chrono::TimeZone;

/// Extract a quoted path from a PWD response.
fn extract_quoted_path(text: &str) -> Option<String> {
    let start = text.find('"')?;
    let end = text[start + 1..].find('"')?;
    Some(text[start + 1..start + 1 + end].to_string())
}

/// Parse an MDTM timestamp (YYYYMMDDHHMMSS) into a DateTime.
pub fn parse_ftp_timestamp(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = s.trim();
    if s.len() != 14 {
        return None;
    }

    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[4..6].parse().ok()?;
    let day: u32 = s[6..8].parse().ok()?;
    let hour: u32 = s[8..10].parse().ok()?;
    let minute: u32 = s[10..12].parse().ok()?;
    let second: u32 = s[12..14].parse().ok()?;

    chrono::Utc
        .with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
}

impl Default for FtpClient {
    /// Create a new FTP client with default settings.
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod guard_tests {
    // Inline coverage for the FTP command-injection guard (arch 4.4: the
    // ftp crate previously had zero tests outside ftps.rs EPSV parsing).
    use super::validate_ftp_input;

    #[test]
    fn accepts_ordinary_paths_and_names() {
        assert!(validate_ftp_input("pub/docs/report.txt").is_ok());
        assert!(validate_ftp_input("my file.txt").is_ok());
        assert!(validate_ftp_input("a%20b.txt").is_ok());
        assert!(validate_ftp_input("").is_ok()); // empty = CWD to root
    }

    #[test]
    fn rejects_crlf_injection() {
        // FTP commands are CRLF-terminated: embedded CR/LF would let a
        // hostile path append arbitrary commands (e.g. "x\r\nDELE file").
        assert!(validate_ftp_input("x\r\nDELE important").is_err());
        assert!(validate_ftp_input("x\nDELE important").is_err());
        assert!(validate_ftp_input("x\rDELE").is_err());
    }

    #[test]
    fn rejects_null_and_other_control_characters() {
        assert!(validate_ftp_input("x\0y").is_err());
        assert!(validate_ftp_input("\x01").is_err());
        assert!(validate_ftp_input("\x1b[31m").is_err()); // ESC
    }

    #[test]
    fn accepts_high_bytes_and_unicode() {
        // Non-ASCII names are legal (percent-decoded from the URL); only
        // ASCII control characters are rejected.
        assert!(validate_ftp_input("文件.txt").is_ok());
        assert!(validate_ftp_input("café.png").is_ok());
    }
}
