//! FTPS (FTP over TLS/SSL) implementation
//! TLS 管道架构决策（架构 M5，2026-09-17 复核）：
//! workspace 存在三处 rustls 封装——ut-net（同步 + Transport 抽象，支持
//! poll 超时/peek/is_alive）、ut-ftp/ftps（同步 + 直连 TcpStream，需要
//! conn.reader()/writer() 的字节级精确控制以满足 FTP 控制通道"逐字节
//! 读响应、不越过头部边界"的语义，并向数据连接注入缓存的 ClientConfig
//! Arc 以实现 --ftps-resume-ssl）、ut-http/h2（tokio-rustls 异步）。
//! TLS **配置**构建已统一走 net::RustlsConnector::build_config 单源；
//! 握手/流封装的差异是结构性的（async/sync 分裂 + FTP 字节级语义 +
//! 会话恢复注入），强行合并需要 net 暴露 Connection 内部或重写 FTP
//! 响应读取，回归风险大于约百行重复的收益。决策：维持三处封装，
//! 仅配置单源。
//!
//! Supports both explicit and implicit FTPS:
//! - Explicit FTPS: Connect to standard FTP port (21), then upgrade with AUTH TLS
//! - Implicit FTPS: Connect directly to TLS port (990) with TLS handshake

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use crate::client::{validate_ftp_input, FtpError};
use crate::command::FtpResponse;
use ut_core::types::SecureProtocol;

/// HTTP CONNECT proxy tunnel for FTPS connections.
///
/// When set, BOTH the control connection and every passive data
/// connection are established through an HTTP CONNECT tunnel to the
/// proxy (the plain-FTP engine already honors --ftp-proxy; without
/// this, FTPS would silently bypass the proxy).
#[derive(Debug, Clone)]
struct HttpProxyTunnel {
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
}

/// FTPS configuration
#[derive(Debug, Clone)]
pub struct FtpsConfig {
    /// Whether to verify server certificate
    pub verify_certificate: bool,
    /// Path to CA certificate file
    pub ca_cert: Option<std::path::PathBuf>,
    /// Path to client certificate file
    pub client_cert: Option<std::path::PathBuf>,
    /// Path to client private key file
    pub client_key: Option<std::path::PathBuf>,
    /// CRL file for certificate revocation checking (--crl-file, M20).
    /// Empty/None disables revocation checking.
    pub crl_file: Option<std::path::PathBuf>,
    /// Public key pins (--pinnedpubkey, M20). SHA-256 base64 hashes.
    pub pinned_pubkey: Option<String>,
    /// Cipher suite selection (--ciphers, M20). OpenSSL/GnuTLS-style names.
    pub ciphers: Option<String>,
    /// Whether to require TLS for data connection
    pub require_data_tls: bool,
    /// Minimum/maximum TLS protocol version (mirrors --secure-protocol).
    pub secure_protocol: SecureProtocol,
    /// --ftps-clear-data-connection: only encrypt control channel,
    /// data transfers use cleartext (sends PROT C instead of PROT P).
    pub clear_data_connection: bool,
    /// --ftps-resume-ssl: resume TLS session for data connections.
    /// When true, the data connection should reuse the TLS session
    /// from the control connection (RFC 4217 §3.2).
    ///
    /// Implemented by sharing ONE rustls `ClientConfig` (carrying an
    /// in-memory session cache) between the control and every data
    /// connection of this client: the data handshake then resumes the
    /// session established by the control handshake (rustls stores the
    /// server's session tickets in the config's `Resumption` cache).
    pub resume_ssl: bool,
    /// Use active mode (PORT/EPRT) for data connections instead of
    /// passive mode (PASV). Matches GNU wget's --no-passive-ftp behavior.
    /// When true, the client binds a local listener and the server
    /// connects to it. This is useful when the client is behind a
    /// firewall that blocks incoming connections to the server's PASV port.
    pub active_mode: bool,
}

impl Default for FtpsConfig {
    fn default() -> Self {
        Self {
            verify_certificate: true,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            crl_file: None,
            pinned_pubkey: None,
            ciphers: None,
            require_data_tls: false,
            secure_protocol: SecureProtocol::Auto,
            clear_data_connection: false,
            resume_ssl: false,
            active_mode: false,
        }
    }
}

/// Try to parse a complete FTP response (RFC 959) from a byte buffer.
///
/// Returns `Some((response, consumed))` if the buffer contains a full
/// response (single- or multi-line), where `consumed` is the number of
/// bytes that make up the response. Returns `None` if more data is needed.
///
/// - Single-line: `"NNN text\r\n"`
/// - Multi-line: `"NNN-text\r\n...NNN text\r\n"` where intermediate lines use
///   `NNN-` and the final line uses `NNN ` (code + space).
pub fn parse_complete_response(data: &[u8]) -> Option<(FtpResponse, usize)> {
    let s = std::str::from_utf8(data).ok()?;
    let first_line_end = s.find('\n')?;
    let first_line = s[..first_line_end].trim_end_matches('\r');
    if first_line.len() < 3 {
        return None;
    }
    let code: u16 = first_line[..3].parse().ok()?;

    let classify = |code: u16| -> (bool, bool, bool, bool, bool) {
        (
            (100..200).contains(&code),
            (200..300).contains(&code),
            (300..400).contains(&code),
            (400..500).contains(&code),
            (500..600).contains(&code),
        )
    };

    // Single-line response: "NNN ..." (no '-' after code, or line too short)
    if first_line.len() < 4 || first_line.as_bytes()[3] != b'-' {
        let text = if first_line.len() > 4 {
            first_line[4..].trim().to_string()
        } else {
            String::new()
        };
        let text_clone = text.clone();
        let (ppc, pco, pi, tn, pn) = classify(code);
        return Some((
            FtpResponse {
                code,
                text,
                lines: vec![text_clone],
                is_positive_preliminary: ppc,
                is_positive_completion: pco,
                is_positive_intermediate: pi,
                is_transient_negative: tn,
                is_permanent_negative: pn,
            },
            first_line_end + 1,
        ));
    }

    // Multi-line response: first line is "NNN-..."
    let mut lines = vec![first_line[4..].to_string()];
    let mut pos = first_line_end + 1;
    loop {
        let rest = &s[pos..];
        let line_end = rest.find('\n')?;
        let line = rest[..line_end].trim_end_matches('\r');
        pos += line_end + 1;
        // 审查 §4.4-F2：裸码终行（"226"）与 "NNN " 两种形态。
        if let Some(rest) = crate::command::is_multiline_terminal(line, code) {
            lines.push(rest.to_string());
            break;
        }
        lines.push(line.to_string());
    }
    let text = lines.join("\n");
    let (ppc, pco, pi, tn, pn) = classify(code);
    Some((
        FtpResponse {
            code,
            text,
            lines,
            is_positive_preliminary: ppc,
            is_positive_completion: pco,
            is_positive_intermediate: pi,
            is_transient_negative: tn,
            is_permanent_negative: pn,
        },
        pos,
    ))
}

/// FTP bounce attack validation for PASV responses.
///
/// The PASV-advertised IP must match the control connection's peer IP.
/// `peer` is `None` when the peer address cannot be determined; in that
/// case the connection is allowed (the call site logs a warning), mirroring
/// the plain-FTP behavior in data_conn.rs. Comparing against the DNS
/// hostname instead of the peer IP is wrong: a hostname string almost never
/// equals the server's IP, which broke every FTPS-over-domain-name
/// connection (P0 fix).
pub fn validate_pasv_ip(
    pasv_ip: std::net::IpAddr,
    peer: Option<std::net::IpAddr>,
) -> Result<(), String> {
    match peer {
        Some(p) if p != pasv_ip => Err(format!(
            "PASV returned {} but control connection is to {}; possible bounce attack",
            pasv_ip, p
        )),
        _ => Ok(()),
    }
}

/// Injected TCP connector for direct connections: shared DNS-cache /
/// family-filter / SSRF pipeline provided by the retriever.
// 审查 4.3a：TcpConnector 类型定义归位 client.rs（plain FTP 的
// connector 字段在此；FTPS 同享，re-export 保持既有路径稳定）。
pub use crate::client::TcpConnector;

/// FTPS client supporting FTP over TLS/SSL
pub struct FtpsClient {
    /// Raw TCP stream (before TLS upgrade)
    raw_stream: Option<TcpStream>,
    /// TLS connection (after TLS upgrade)
    ctrl_tls: Option<TlsConnection>,
    host: Option<String>,
    passive: bool,
    _is_ipv6: bool,
    binary: bool,
    current_dir: String,
    config: FtpsConfig,
    is_tls: bool,
    /// Optional HTTP CONNECT proxy tunnel (--ftp-proxy applied to FTPS).
    http_proxy: Option<HttpProxyTunnel>,
    /// Unconsumed plaintext bytes from a previously read TLS record. When
    /// one TLS record delivers TWO FTP responses (e.g. "150 ...\r\n226
    /// ...\r\n" in a single burst), the second response must be preserved
    /// for the next read_response() call instead of being discarded (M10).
    pending_response_bytes: Vec<u8>,
    /// Cached TLS client config, shared across control and data connections
    /// when `--ftps-resume-ssl` is set (M11): rustls session resumption
    /// requires the SAME ClientConfig Arc so its session cache remembers
    /// the server's tickets from the control handshake.
    tls_config_cache: Option<Arc<ClientConfig>>,
    /// Optional injected TCP connector for DIRECT connections. When set
    /// (retriever passes its shared DNS-cache/family-filter/SSRF/connect-
    /// timeout pipeline), `open_tcp` routes direct connections through it
    /// instead of a bare `TcpStream::connect`.
    tcp_connector: Option<TcpConnector>,
    /// Data-connection timeout. Defaults to 60s; overridden via
    /// `with_timeout` from --timeout/--read-timeout (M14: was hardcoded
    /// 60s regardless of configuration).
    data_timeout: Duration,
    /// 审查 §4.4-F3：控制通道超时（此前硬编码 30s，--timeout/
    /// --read-timeout 对控制连接无效；慢服务器/代理场景 30s 即断）。
    control_timeout: Duration,
}

/// Wrapper for TLS connection
struct TlsConnection {
    stream: TcpStream,
    conn: ClientConnection,
}

impl TlsConnection {
    fn complete_handshake(&mut self) -> io::Result<()> {
        loop {
            // Flush queued handshake output FIRST. In TLS 1.3 the client
            // flight (CKE/CV/Finished) is queued as a side effect of
            // processing the server's Finished — the same moment
            // is_handshaking() flips to false. Checking is_handshaking()
            // first would exit with the flight still buffered in
            // sendable_tls: the server then waits forever for our Finished
            // while we wait for the next response (mutual deadlock).
            if self.conn.wants_write() {
                self.conn.write_tls(&mut self.stream)?;
                continue;
            }

            if !self.conn.is_handshaking() {
                break;
            }

            // Process records already buffered from a previous read_tls
            // before blocking on the socket for more (a handshake flight and
            // trailing data may arrive in the same TCP segment; read_tls()
            // itself only pulls new bytes from the socket).
            self.conn
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

            // Processing may have queued output (e.g. the TLS 1.3 client
            // flight) — go flush it before blocking on read.
            if self.conn.wants_write() {
                continue;
            }

            if self.conn.wants_read() {
                if self.conn.read_tls(&mut self.stream)? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "connection closed",
                    ));
                }
                continue;
            }

            break;
        }
        Ok(())
    }

    /// Read decrypted application data from the TLS connection.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // Process any records already buffered from a previous read_tls
            // before blocking on the socket for more (records may have been
            // pulled in the same TCP segment as the handshake flight).
            self.conn
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            // Try to read from the TLS reader first
            match self.conn.reader().read(buf) {
                Ok(0) => {}
                Ok(n) => return Ok(n),
                Err(e)
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        || e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            // No buffered data: pull more TLS records from the network
            match self.conn.read_tls(&mut self.stream) {
                Ok(0) => return Ok(0),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl FtpsClient {
    /// Create a new FTPS client with default configuration
    pub fn new() -> Self {
        Self {
            raw_stream: None,
            ctrl_tls: None,
            host: None,
            passive: true,
            _is_ipv6: false,
            binary: true,
            current_dir: String::new(),
            config: FtpsConfig::default(),
            is_tls: false,
            http_proxy: None,
            pending_response_bytes: Vec::new(),
            tls_config_cache: None,
            tcp_connector: None,
            data_timeout: Duration::from_secs(60),
            control_timeout: Duration::from_secs(30),
        }
    }

    /// Create a new FTPS client with custom configuration
    pub fn with_config(config: FtpsConfig) -> Self {
        Self {
            raw_stream: None,
            ctrl_tls: None,
            host: None,
            passive: true,
            _is_ipv6: false,
            binary: true,
            current_dir: String::new(),
            config,
            is_tls: false,
            http_proxy: None,
            pending_response_bytes: Vec::new(),
            tls_config_cache: None,
            tcp_connector: None,
            data_timeout: Duration::from_secs(60),
            control_timeout: Duration::from_secs(30),
        }
    }

    /// Route control and passive data connections through an HTTP CONNECT
    /// proxy (production counterpart: retriever wires `--ftp-proxy` here for
    /// `ftps://` URLs).
    pub fn with_http_proxy(
        mut self,
        host: String,
        port: u16,
        user: Option<String>,
        password: Option<String>,
    ) -> Self {
        self.http_proxy = Some(HttpProxyTunnel {
            host,
            port,
            user,
            password,
        });
        self
    }

    /// Inject a TCP connector for DIRECT (non-proxy) connections.
    ///
    /// 审查（架构详评 1）：FTPS 直连此前走裸 `TcpStream::connect`，
    /// 绕过 retriever 的 DNS 缓存 / --force-ipv4v6 / 连接期 SSRF 检查。
    /// retriever 注入其共享连接管线后，FTPS 与 HTTP/plain-FTP 同源。
    pub fn with_tcp_connector(mut self, connector: TcpConnector) -> Self {
        self.tcp_connector = Some(connector);
        self
    }

    /// Establish a TCP connection to `host:port`, going through the HTTP
    /// CONNECT proxy when one is configured.
    ///
    /// The CONNECT response head is consumed by `connect_via_proxy` with
    /// byte-level reads; any bytes the proxy pushed PAST the head
    /// terminator are returned and treated as a protocol violation here —
    /// starting the TLS/FTP session out of sync would corrupt the whole
    /// transfer (review bug#11: the old BufReader implementation silently
    /// DROPPED those bytes instead, desyncing the TLS handshake).
    fn open_tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<TcpStream, FtpError> {
        if let Some(p) = &self.http_proxy {
            let (stream, leftover) = ut_net::proxy::connect_via_proxy(
                &p.host,
                p.port,
                host,
                port,
                timeout,
                timeout,
                p.user.as_deref(),
                p.password.as_deref(),
            )
            .map_err(|e| FtpError::Connect(e.to_string()))?;
            if !leftover.is_empty() {
                return Err(FtpError::Connect(format!(
                    "proxy tunnel returned {} unexpected byte(s) after the CONNECT response; \
                     refusing to start the session out of sync",
                    leftover.len()
                )));
            }
            Ok(stream)
        } else if let Some(connector) = &self.tcp_connector {
            // Injected connector: shared DNS cache, address-family filter,
            // connect-time SSRF and timeouts (mirror the plain-FTP path).
            connector(host, port).map_err(|e| FtpError::Connect(e.to_string()))
        } else {
            // Fallback: honor `timeout` — the previous code ignored the
            // parameter entirely here (审查架构1：直连分支 timeout 失效).
            use std::net::ToSocketAddrs;
            let addrs: Vec<std::net::SocketAddr> = (host, port)
                .to_socket_addrs()
                .map_err(|e| FtpError::Connect(e.to_string()))?
                .collect();
            let mut last: Option<std::io::Error> = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, timeout) {
                    Ok(s) => return Ok(s),
                    Err(e) => last = Some(e),
                }
            }
            Err(FtpError::Connect(
                last.map(|e| e.to_string())
                    .unwrap_or_else(|| "connection failed".to_string()),
            ))
        }
    }

    /// Target for passive data connections.
    ///
    /// Without a proxy the PASV/EPSV-advertised address is used as-is.
    /// Through a proxy we always tunnel to the CONTROL host at the
    /// advertised port: the advertised IP often is only reachable from
    /// the server's own network (not the proxy's), and connecting to the
    /// control host instead also neutralizes the FTP bounce attack, since
    /// the advertised IP:port is never dialed.
    fn data_connect(&self, advertised_host: &str, port: u16) -> Result<TcpStream, FtpError> {
        if self.http_proxy.is_some() {
            let host = self
                .host
                .clone()
                .unwrap_or_else(|| advertised_host.to_string());
            self.open_tcp(&host, port, self.data_timeout)
        } else {
            self.open_tcp(advertised_host, port, self.data_timeout)
        }
    }

    /// Set passive mode
    pub fn with_passive(mut self, passive: bool) -> Self {
        self.passive = passive;
        self
    }

    /// Set the data-connection timeout (M14: honors --timeout/--read-timeout
    /// instead of a hardcoded 60s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.data_timeout = timeout;
        self
    }

    /// Set the CONTROL-channel timeout（审查 §4.4-F3：--timeout/
    /// --read-timeout 覆盖此前硬编码的 30s）。
    pub fn with_control_timeout(mut self, timeout: Duration) -> Self {
        self.control_timeout = timeout;
        self
    }

    /// Connect using implicit FTPS (direct TLS to port 990)
    pub fn connect_implicit(&mut self, host: &str, port: u16) -> Result<FtpResponse, FtpError> {
        // 审查 §4.4-F3：控制通道超时来自 --timeout/--read-timeout。
        let stream = self.open_tcp(host, port, self.control_timeout)?;
        stream.set_read_timeout(Some(self.control_timeout)).ok();

        // Perform TLS handshake immediately
        let tls_conn = self.wrap_tls(stream, host)?;

        self.ctrl_tls = Some(tls_conn);
        self.host = Some(host.to_string());
        self.is_tls = true;

        // Read welcome message over TLS
        let welcome = self.read_response()?;

        log::debug!("FTPS (implicit) connected to {}:{}", host, port);
        Ok(welcome)
    }

    /// Connect using explicit FTPS (connect to port 21, then upgrade with AUTH TLS)
    pub fn connect_explicit(&mut self, host: &str, port: u16) -> Result<FtpResponse, FtpError> {
        // First connect as plain FTP
        // 审查 §4.4-F3：控制通道超时来自 --timeout/--read-timeout。
        let mut stream = self.open_tcp(host, port, self.control_timeout)?;
        stream.set_read_timeout(Some(self.control_timeout)).ok();

        // Read welcome message
        let welcome = self.read_response_from_stream(&mut stream)?;

        if !welcome.is_positive_completion {
            return Err(FtpError::Connect(format!(
                "server refused connection: {} {}",
                welcome.code, welcome.text
            )));
        }

        self.raw_stream = Some(stream);
        self.host = Some(host.to_string());

        log::debug!("FTP connected to {}:{}", host, port);

        // Send AUTH TLS command to upgrade to TLS
        self.upgrade_to_tls(host)?;

        Ok(welcome)
    }

    /// Read FTP response from a plain TCP stream.
    ///
    /// Handles multi-line FTP responses (RFC 959):
    /// - Intermediate lines start with "NNN-" (code + dash)
    /// - Final line starts with "NNN " (code + space)
    fn read_response_from_stream(&self, stream: &mut TcpStream) -> Result<FtpResponse, FtpError> {
        // Helper: read one line (terminated by \n) from the TCP stream byte-by-byte
        // to avoid buffering data that belongs to the next response.
        // 审查 P1-2.5：补齐与 plain FTP 相同的 8KB 单行上限——此前
        // 1 字节循环读无 cap，恶意服务器发送无限长行耗尽内存。
        fn read_line(stream: &mut TcpStream) -> Result<String, FtpError> {
            let mut bytes = Vec::new();
            let mut buf = [0u8; 1];
            loop {
                let n = stream.read(&mut buf).map_err(FtpError::Io)?;
                if n == 0 {
                    if bytes.is_empty() {
                        return Err(FtpError::Connect("connection closed".into()));
                    }
                    break; // EOF mid-line: return what we have
                }
                bytes.push(buf[0]);
                if buf[0] == b'\n' {
                    break;
                }
                if bytes.len() > crate::command::MAX_FTP_LINE_LEN {
                    return Err(FtpError::ParseError(format!(
                        "FTP response line too long (exceeds {} bytes)",
                        crate::command::MAX_FTP_LINE_LEN
                    )));
                }
            }
            String::from_utf8(bytes)
                .map_err(|e| FtpError::ParseError(format!("invalid UTF-8 in response: {}", e)))
        }

        // First line: must contain at least the 3-digit code.
        let first_line = read_line(stream)?;
        let trimmed = first_line.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 3 {
            return Err(FtpError::ParseError(format!(
                "response too short: {}",
                trimmed
            )));
        }
        let code: u16 = trimmed[..3]
            .parse()
            .map_err(|_| FtpError::ParseError(format!("invalid code: {}", &trimmed[..3])))?;
        log::debug!("FTPS < {}", trimmed);

        let classify = |code: u16| -> (bool, bool, bool, bool, bool) {
            (
                (100..200).contains(&code),
                (200..300).contains(&code),
                (300..400).contains(&code),
                (400..500).contains(&code),
                (500..600).contains(&code),
            )
        };

        // Multi-line response: first line is "NNN-..."
        if trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-' {
            let mut lines = vec![trimmed[4..].to_string()];
            loop {
                let line = read_line(stream)?;
                let t = line.trim_end_matches(['\r', '\n']);
                log::debug!("FTPS < {}", t);
                // 审查 §4.4-F2：裸码终行（"226"）与 "NNN " 两种形态。
                if let Some(rest) = crate::command::is_multiline_terminal(t, code) {
                    lines.push(rest.to_string());
                    break;
                }
                lines.push(t.to_string());
            }
            let text = lines.join("\n");
            let (ppc, pco, pi, tn, pn) = classify(code);
            return Ok(FtpResponse {
                code,
                text,
                lines,
                is_positive_preliminary: ppc,
                is_positive_completion: pco,
                is_positive_intermediate: pi,
                is_transient_negative: tn,
                is_permanent_negative: pn,
            });
        }

        // Single-line response
        let text = if trimmed.len() > 4 {
            trimmed[4..].trim().to_string()
        } else {
            String::new()
        };
        let text_clone = text.clone();
        let (ppc, pco, pi, tn, pn) = classify(code);
        Ok(FtpResponse {
            code,
            text,
            lines: vec![text_clone],
            is_positive_preliminary: ppc,
            is_positive_completion: pco,
            is_positive_intermediate: pi,
            is_transient_negative: tn,
            is_permanent_negative: pn,
        })
    }

    /// Send command to plain TCP stream
    fn send_cmd_to_stream(&self, stream: &mut TcpStream, cmd: &str) -> Result<(), FtpError> {
        let cmd_bytes = format!("{}\r\n", cmd);
        stream
            .write_all(cmd_bytes.as_bytes())
            .map_err(FtpError::Io)?;
        stream.flush().map_err(FtpError::Io)?;
        let log_cmd = if cmd.starts_with("PASS ") {
            "PASS <redacted>"
        } else {
            cmd
        };
        log::debug!("FTPS > {}", log_cmd);
        Ok(())
    }

    /// Upgrade plain FTP connection to TLS (AUTH TLS)
    fn upgrade_to_tls(&mut self, host: &str) -> Result<(), FtpError> {
        // Get the raw stream
        let mut stream = self
            .raw_stream
            .take()
            .ok_or_else(|| FtpError::Connect("no control connection".into()))?;

        // Send AUTH TLS command
        self.send_cmd_to_stream(&mut stream, "AUTH TLS")?;
        let resp = self.read_response_from_stream(&mut stream)?;

        if !resp.is_positive_completion {
            // Try AUTH SSL as fallback
            self.send_cmd_to_stream(&mut stream, "AUTH SSL")?;
            let resp2 = self.read_response_from_stream(&mut stream)?;
            if !resp2.is_positive_completion {
                return Err(FtpError::Connect(format!(
                    "server does not support TLS: {} {}",
                    resp2.code, resp2.text
                )));
            }
        }

        // Wrap the stream with TLS
        let tls_conn = self.wrap_tls(stream, host)?;
        self.ctrl_tls = Some(tls_conn);
        self.is_tls = true;

        // Set protection level to private (encrypted data channel)
        self.send_cmd("PBSZ 0")?;
        let _ = self.read_response()?;

        // Set protection level: PROT P (private/encrypted) or PROT C
        // (cleartext) depending on --ftps-clear-data-connection.
        if self.config.clear_data_connection {
            self.send_cmd("PROT C")?;
            let resp = self.read_response()?;
            if resp.is_positive_completion {
                self.config.require_data_tls = false;
                log::debug!("FTPS: data channel set to cleartext (PROT C)");
            } else {
                log::warn!(
                    "FTPS: server refused PROT C ({}); data channel may be encrypted",
                    resp.text.trim()
                );
            }
        } else {
            self.send_cmd("PROT P")?;
            let resp = self.read_response()?;
            if resp.is_positive_completion {
                self.config.require_data_tls = true;
            } else {
                // RFC 4217 §3.1: if the user requested FTPS (encrypted, PROT P)
                // but the server refuses, this is a security policy violation.
                // GNU wget's `ftp_prot` returns FTPNOPROT (an error). We do
                // the same instead of silently downgrading to cleartext.
                // The user can explicitly allow cleartext data with
                // --ftps-clear-data-connection.
                return Err(FtpError::Connect(format!(
                    "server refused PROT P ({}); encrypted data channel required \
                     (use --ftps-clear-data-connection to allow unencrypted data)",
                    resp.text.trim()
                )));
            }
        }

        log::debug!("FTPS: TLS upgrade complete");
        Ok(())
    }

    /// Wrap a TCP stream with TLS
    fn wrap_tls(&mut self, stream: TcpStream, host: &str) -> Result<TlsConnection, FtpError> {
        let config = self.build_tls_config()?;
        // IDN → punycode for SNI (M19; rustls ServerName rejects non-ASCII).
        let ascii_host = ut_core::url::to_punycode(host);
        let server_name = ServerName::try_from(ascii_host.as_str())
            .map_err(|e| FtpError::Connect(format!("invalid server name: {}", e)))?
            .to_owned();

        let conn = ClientConnection::new(config, server_name)
            .map_err(|e| FtpError::Connect(format!("TLS error: {}", e)))?;

        let mut tls = TlsConnection { stream, conn };
        tls.complete_handshake()
            .map_err(|e| FtpError::Connect(format!("TLS handshake failed: {}", e)))?;

        Ok(tls)
    }

    /// Build TLS client configuration
    ///
    /// Delegates to `ut_net::tls::RustlsConnector::build_config` (M20):
    /// single source of truth for TLS policy — CRL checking
    /// (--crl-file), public key pinning (--pinnedpubkey), cipher suite
    /// selection (--ciphers), protocol versions and client certificates
    /// all behave identically to the HTTPS path. The previous hand-rolled
    /// copy here silently ignored crl/pin/ciphers and duplicated
    /// SkipServerVerification.
    ///
    /// With `--ftps-resume-ssl` the built config is cached on the client:
    /// rustls session resumption needs the same `ClientConfig` Arc (its
    /// `Resumption` session cache stores the server's tickets from the
    /// control handshake) so every data-connection handshake resumes (M11).
    fn build_tls_config(&mut self) -> Result<Arc<ClientConfig>, FtpError> {
        if let Some(ref cached) = self.tls_config_cache {
            return Ok(cached.clone());
        }

        let tls_config = ut_net::tls::TlsConfig {
            check_certificate: if self.config.verify_certificate {
                ut_core::types::CheckCertMode::On
            } else {
                ut_core::types::CheckCertMode::Off
            },
            ca_cert: self.config.ca_cert.clone(),
            cert_file: self.config.client_cert.clone(),
            private_key: self.config.client_key.clone(),
            ca_directory: None,
            secure_protocol: self.config.secure_protocol,
            ciphers: self.config.ciphers.clone(),
            crl_file: self.config.crl_file.clone(),
            pinned_pubkey: self.config.pinned_pubkey.clone(),
            cert_type: ut_core::types::KeyFileType::Pem,
            private_key_type: ut_core::types::KeyFileType::Pem,
            connect_timeout: Some(self.control_timeout),
        };

        let built = ut_net::tls::RustlsConnector::build_config(&tls_config)
            .map_err(|e| FtpError::Connect(format!("TLS configuration error: {}", e)))?;
        // Re-wrap: build_config disables resumption only for the Pfs mode
        // internally; nothing further to tweak here.
        let _ = &built;
        let arc = Arc::new(built);
        if self.config.resume_ssl {
            self.tls_config_cache = Some(arc.clone());
        }
        Ok(arc)
    }

    /// Send an FTP command over the TLS connection.
    fn send_cmd(&mut self, cmd: &str) -> Result<(), FtpError> {
        if let Some(ref mut tls) = self.ctrl_tls {
            let mut writer = tls.conn.writer();
            writer
                .write_all(format!("{}\r\n", cmd).as_bytes())
                .map_err(FtpError::Io)?;
            writer.flush().map_err(FtpError::Io)?;

            // Flush TLS layer
            while tls.conn.wants_write() {
                tls.conn.write_tls(&mut tls.stream).map_err(FtpError::Io)?;
            }
        } else {
            return Err(FtpError::Connect("not connected (TLS required)".into()));
        }

        let log_cmd = if cmd.starts_with("PASS ") {
            "PASS <redacted>"
        } else {
            cmd
        };
        log::debug!("FTPS > {}", log_cmd);
        Ok(())
    }

    /// Read an FTP response from the TLS connection.
    ///
    /// Handles multi-line FTP responses (RFC 959):
    /// - Intermediate lines start with "NNN-" (code + dash)
    /// - Final line starts with "NNN " (code + space)
    ///
    /// Accumulates decrypted plaintext from TLS records into a buffer and
    /// delegates to [`parse_complete_response`] to detect a full response.
    /// This avoids the previous bug where `data.find("\r\n")` always matched
    /// the first line, causing multi-line responses to hang indefinitely.
    fn read_response(&mut self) -> Result<FtpResponse, FtpError> {
        // Seed with unconsumed plaintext from a previous response burst (M10).
        let mut data: Vec<u8> = std::mem::take(&mut self.pending_response_bytes);

        let tls = self
            .ctrl_tls
            .as_mut()
            .ok_or_else(|| FtpError::Connect("not connected (TLS required)".into()))?;

        loop {
            // Process any TLS records already buffered from a previous
            // read_tls() FIRST. Records that arrived in the same TCP segment
            // as the final handshake flight (or as a previous response) sit
            // in rustls' internal deframer buffer; read_tls() blocks for NEW
            // socket data regardless, so skipping this step deadlocks until
            // the peer sends more (or times out).
            tls.conn
                .process_new_packets()
                .map_err(|e| FtpError::Connect(format!("TLS error: {}", e)))?;

            // Drain any plaintext rustls has already produced BEFORE pulling
            // more ciphertext.
            //
            // Note: rustls' reader() signals "plaintext buffer drained,
            // connection alive, needs more ciphertext" as Err(WouldBlock)
            // (see check_no_bytes_state), and Err(UnexpectedEof) for a
            // peer EOF without close_notify. Both must end the drain loop
            // (read_tls below handles them), not propagate as errors.
            let mut reader = tls.conn.reader();
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => data.extend_from_slice(&buf[..n]),
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        break;
                    }
                    Err(e) => return Err(FtpError::Io(e)),
                }
            }

            // Try to parse a complete FTP response from the accumulated bytes.
            // 审查 P1-2.5：补齐与 plain FTP 相同的 64KB 多行应答总量
            // 上限——此前等待完整应答时无限累积解密明文（恶意服务器
            // 持续发送无换行明文耗尽内存）。
            if data.len() > crate::command::MAX_FTP_RESPONSE_SIZE {
                return Err(FtpError::ParseError(format!(
                    "FTP multi-line response too large (exceeds {} bytes)",
                    crate::command::MAX_FTP_RESPONSE_SIZE
                )));
            }
            if let Some((response, consumed)) = parse_complete_response(&data) {
                log::debug!(
                    "FTPS < {} {}",
                    response.code,
                    response.lines.last().map(|s| s.as_str()).unwrap_or("")
                );
                // Preserve any bytes after this response (a second response
                // delivered in the same TLS record) for the next call (M10).
                self.pending_response_bytes = data[consumed..].to_vec();
                return Ok(response);
            }

            // No complete response yet: read more ciphertext from the TCP
            // stream into the TLS state machine. `read_tls` blocks (blocking
            // socket) until data or EOF; loop back to process it.
            let n = tls.conn.read_tls(&mut tls.stream).map_err(FtpError::Io)?;

            if n == 0 {
                // TLS stream hit close_notify/EOF without a complete response.
                return Err(FtpError::ParseError(format!(
                    "connection closed; partial response: {} bytes",
                    data.len()
                )));
            }
            // Otherwise loop to process the new records.
        }
    }

    /// Login to the FTPS server.
    ///
    /// # Arguments
    ///
    /// * `user` - The username for authentication.
    /// * `password` - The password for authentication.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::LoginRefused` if authentication fails.
    pub fn login(&mut self, user: &str, password: &str) -> Result<FtpResponse, FtpError> {
        validate_ftp_input(user)?;
        validate_ftp_input(password)?;
        self.send_cmd(&format!("USER {}", user))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            return Ok(resp);
        }

        if resp.is_positive_intermediate {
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

    /// Set binary (image) transfer mode.
    ///
    /// # Returns
    ///
    /// The server's response on success.
    ///
    /// # Errors
    ///
    /// Returns `FtpError::CommandFailed` if the command fails.
    /// 审查 P2-3.5：NOOP 探活——控制连接复用的存活检查（FtpClient
    /// 同名方法语义）。
    pub fn noop(&mut self) -> Result<FtpResponse, FtpError> {
        self.send_cmd("NOOP")?;
        self.read_response()
    }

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

    /// Change the current working directory.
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
    /// Returns `FtpError::CommandFailed` if the directory doesn't exist.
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

    /// Get the size of a file on the server.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to query.
    ///
    /// # Returns
    ///
    /// `Some(size)` if the command succeeds, `None` if unsupported.
    pub fn size(&mut self, filename: &str) -> Result<Option<u64>, FtpError> {
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("SIZE {}", filename))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            resp.text.trim().parse::<u64>().map(Some).map_err(|_| {
                FtpError::ParseError(format!("cannot parse SIZE response: {}", resp.text))
            })
        } else if resp.text.starts_with("550") {
            // 550 = 文件不存在（与 RETR 的 FileNotFound→exit 8 映射
            // 一致）。审查 §4.4-F1：FTPS 侧此前未同步 plain FTP 已修
            // 的 550→FileNotFound 修复（client.rs），-N 会把文件缺失
            // 误当"服务器不支持"静默跳过下载。
            Err(FtpError::FileNotFound(format!("SIZE {}", filename)))
        } else {
            // 502（SIZE 未实现）等：None 表示"服务器不支持"，调用方
            // 降级处理。
            Ok(None)
        }
    }

    /// Close the FTPS connection.
    ///
    /// Sends the QUIT command and closes the TLS connection.
    pub fn quit(&mut self) -> Result<(), FtpError> {
        if self.ctrl_tls.is_some() || self.raw_stream.is_some() {
            let _ = self.send_cmd("QUIT");
            let _ = self.read_response();
        }
        self.raw_stream = None;
        self.ctrl_tls = None;
        self.host = None;
        Ok(())
    }

    /// Get the modification time of a file.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to query.
    ///
    /// # Returns
    ///
    /// `Some(datetime)` if the command succeeds, `None` if unsupported.
    pub fn mdtm(
        &mut self,
        filename: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, FtpError> {
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("MDTM {}", filename))?;
        let resp = self.read_response()?;

        if resp.is_positive_completion {
            // Parse MDTM response: YYYYMMDDHHMMSS. Uses the same strict
            // parser as the plain-FTP client (M16: the previous lenient
            // version silently defaulted malformed fields to
            // 1970-01-01 00:00:00, corrupting --timestamping comparisons).
            let timestamp = resp.text.trim();
            match crate::client::parse_ftp_timestamp(timestamp) {
                Some(dt) => Ok(Some(dt)),
                None => Ok(None),
            }
        } else if resp.text.starts_with("550") {
            // 审查 §4.4-F1：同 SIZE——文件不存在不能与"不支持 MDTM"
            // 混谈（未同步 plain FTP 已修的 550→FileNotFound）。
            Err(FtpError::FileNotFound(format!("MDTM {}", filename)))
        } else {
            Ok(None)
        }
    }

    /// Enter passive mode and return the data connection address.
    ///
    /// EPSV (RFC 2428) is tried first: it is scheme-independent and the
    /// only passive mode that works over IPv6 control connections — PASV
    /// advertises a dotted-quad IPv4 address, which made FTPS over IPv6
    /// unusable. Any non-2xx EPSV reply falls back to PASV（审查
    /// §4.4-F5：GNU ftp_epsv 对非 2xx 一律 FTPNOPASV → 调用方回退）.
    fn enter_passive(&mut self) -> Result<(String, u16), FtpError> {
        if self.send_cmd("EPSV").is_ok() {
            let resp = self.read_response()?;
            if resp.is_positive_completion {
                let port = crate::data_conn::parse_epsv_port(resp.text.trim())
                    .map_err(|e| FtpError::ParseError(e.to_string()))?;
                // EPSV returns only a port; the data server is the control
                // connection's peer (RFC 2428 §3).
                let host = self
                    .control_peer_ip()
                    .ok_or_else(|| {
                        FtpError::DataConnectFailed(
                            "EPSV: cannot determine data connection address".to_string(),
                        )
                    })?
                    .to_string();
                log::debug!("FTPS EPSV data port {}", port);
                return Ok((host, port));
            }
            // 审查 §4.4-F5：EPSV 任何非 2xx 都回退 PASV（GNU
            // ftp-basic.c ftp_epsv 对非 2xx 一律返回 FTPNOPASV、调用方
            // 回退）——此前仅 500-504 回退，425/421 等瞬态码直接报错。
            log::debug!("FTPS EPSV rejected ({}), falling back to PASV", resp.code);
        }

        self.send_cmd("PASV")?;
        let resp = self.read_response()?;

        if !resp.is_positive_completion {
            return Err(FtpError::DataConnectFailed(format!(
                "PASV failed: {} {}",
                resp.code, resp.text
            )));
        }

        // Parse PASV response via the SHARED parser (data_conn.rs): paren +
        // parenless forms, strict 6-number check — previously FTPS kept a
        // second, paren-only copy (审查架构1：PASV/EPSV 双实现).
        let text = resp.text.trim();
        let addr = crate::data_conn::parse_pasv_response(text)
            .map_err(|e| FtpError::ParseError(e.to_string()))?;
        let host = addr.ip().to_string();
        let port = addr.port();

        // FTP bounce attack protection: validate that the PASV-returned IP
        // matches the control connection's peer IP. A malicious server could
        // redirect the data connection to an arbitrary IP:port (port scan /
        // SSRF). The comparison must use the control socket's peer address
        // (as the plain-FTP check in data_conn.rs:199-221 does), NOT the DNS
        // hostname in `self.host`: a hostname string almost never equals the
        // server's IP, which made every FTPS-over-domain-name connection fail
        // with a spurious bounce-attack error (P0 fix).
        let pasv_ip: std::net::IpAddr = host
            .parse()
            .map_err(|_| FtpError::ParseError(format!("invalid PASV address: {}", host)))?;
        // GNU wget does NOT validate the PASV IP (ftp.c connects directly);
        // a mismatch (NAT'd data server) is a warning, not an error (M12).
        // Through a proxy the check is meaningless (the control peer is the
        // proxy) and the advertised address is never dialed anyway
        // (data_connect tunnels to the control host), so skip it.
        if self.http_proxy.is_none() {
            if let Some(peer_ip) = self.control_peer_ip() {
                if validate_pasv_ip(pasv_ip, Some(peer_ip)).is_err() {
                    log::warn!(
                        "FTPS PASV address {}:{} does not match control connection peer {}; \
                         connecting anyway (possible FTP bounce attack, GNU wget behavior)",
                        host,
                        port,
                        peer_ip
                    );
                }
            } else {
                log::warn!("cannot determine FTPS control connection peer for PASV validation");
            }
        }

        Ok((host, port))
    }

    /// Returns the IP address of the control connection's remote peer.
    ///
    /// The underlying TCP socket lives in `TlsConnection.stream` after the
    /// TLS upgrade and in `raw_stream` before it.
    fn control_peer_ip(&self) -> Option<std::net::IpAddr> {
        if let Some(ref tls) = self.ctrl_tls {
            return tls.stream.peer_addr().ok().map(|a| a.ip());
        }
        if let Some(ref raw) = self.raw_stream {
            return raw.peer_addr().ok().map(|a| a.ip());
        }
        None
    }

    /// Enter active mode (PORT/EPRT) and return a TcpListener to accept
    /// the server's data connection.
    ///
    /// In active mode, the client binds a local TCP listener and sends
    /// the PORT (IPv4) or EPRT (IPv6) command. The server then connects
    /// to the client's listener for data transfer.
    ///
    /// This is the FTPS counterpart of plain FTP's `enter_active_mode()`
    /// in data_conn.rs. The control channel is already TLS-wrapped.
    fn enter_active(&mut self) -> Result<std::net::TcpListener, FtpError> {
        // Active mode cannot work through an HTTP CONNECT proxy: the proxy
        // only forwards client-initiated tunnels and cannot route the
        // server's reverse data connection back to the client.
        if self.http_proxy.is_some() {
            return Err(FtpError::DataConnectFailed(
                "active FTPS mode (--no-passive-ftp) cannot be combined with --ftp-proxy; \
                 use passive mode instead"
                    .into(),
            ));
        }
        // H-7: advertise the CONTROL connection's local IP (GNU wget uses
        // getsockname, ftp-basic.c), not the listener's — binding to
        // 0.0.0.0 and reading the listener's local_addr() advertises
        // `PORT 0,0,0,0,...`, which compliant servers reject. The helper
        // also picks the listener family to match the control connection
        // (IPv6 control connection → IPv6 listener, so EPRT is usable).
        let (listener, ip, port) = {
            let ctrl_ip = self.control_peer_ip();
            crate::data_conn::bind_active_listener(ctrl_ip)
                .map_err(|e| FtpError::DataConnectFailed(e.to_string()))?
        };

        // Send PORT or EPRT command depending on address family
        let cmd = match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                let port_hi = port / 256;
                let port_lo = port % 256;
                format!(
                    "PORT {},{},{},{},{},{}",
                    octets[0], octets[1], octets[2], octets[3], port_hi, port_lo
                )
            }
            std::net::IpAddr::V6(v6) => {
                format!("EPRT |2|{}|{}|", v6, port)
            }
        };

        self.send_cmd(&cmd)?;
        let resp = self.read_response()?;
        if !resp.is_positive_completion {
            return Err(FtpError::DataConnectFailed(format!(
                "{} failed: {} {}",
                cmd, resp.code, resp.text
            )));
        }
        log::debug!("FTPS active mode: {}", cmd);

        Ok(listener)
    }

    /// Retrieve a file from the server.
    ///
    /// # Arguments
    ///
    /// * `filename` - The name of the file to retrieve.
    /// * `output` - A writer to receive the file data.
    /// * `resume_pos` - Optional byte offset to resume from.
    ///
    /// # Returns
    ///
    /// The total number of bytes transferred.
    pub fn retr<W: Write>(
        &mut self,
        filename: &str,
        output: &mut W,
        resume_pos: Option<u64>,
    ) -> Result<u64, FtpError> {
        // Enter data connection mode (passive or active)
        let listener = if self.config.active_mode {
            Some(self.enter_active()?)
        } else {
            None
        };
        let (data_host, data_port) = if self.config.active_mode {
            (String::new(), 0) // not used in active mode
        } else {
            self.enter_passive()?
        };

        // Send REST if resuming
        if let Some(pos) = resume_pos {
            self.send_cmd(&format!("REST {}", pos))?;
            let resp = self.read_response()?;
            // RFC 959: REST is acknowledged with 350 (Ready for requested action).
            // Some servers reply 2xx instead; anything else means the server
            // does not support restart, so the transfer cannot resume.
            if !resp.is_positive_preliminary && !resp.is_positive_completion {
                return Err(FtpError::CommandFailed {
                    code: resp.code,
                    message: format!("REST {} failed: {}", pos, resp.text),
                });
            }
        }

        // Send RETR command
        validate_ftp_input(filename)?;
        self.send_cmd(&format!("RETR {}", filename))?;
        let transfer_resp = self.read_response()?;

        if !transfer_resp.is_positive_preliminary {
            // 架构 F4/E1：同 client.rs——550 → FileNotFound（exit 8），
            // 其余 5xx → CommandFailed（FtpServerError → exit 8）。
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

        // Establish data connection: accept (active) or connect (passive)
        let mut data_tcp = if let Some(listener) = listener {
            // Active mode: accept the server's incoming connection
            let (stream, addr) = listener.accept().map_err(|e| {
                FtpError::DataConnectFailed(format!("active mode accept failed: {}", e))
            })?;
            log::debug!("FTPS active mode data connection from {}", addr);
            stream
        } else {
            // Passive mode: connect to the server's data port
            self.data_connect(&data_host, data_port)?
        };
        // Apply the configured data timeout (M14: honors
        // --timeout/--read-timeout via with_timeout; default 60s). Without
        // this, a server that stops sending but keeps the socket open would
        // block indefinitely.
        data_tcp
            .set_read_timeout(Some(self.data_timeout))
            .map_err(FtpError::Io)?;
        data_tcp
            .set_write_timeout(Some(self.data_timeout))
            .map_err(FtpError::Io)?;

        // Wrap with TLS if PROT P was negotiated
        if self.config.require_data_tls {
            let host = self.host.clone().unwrap_or_else(|| "unknown".to_string());
            let mut data_tls = self.wrap_tls(data_tcp, &host)?;

            // Read data over encrypted channel
            let start_pos = resume_pos.unwrap_or(0);
            let mut total_bytes = start_pos;
            let mut buf = [0u8; 64 * 1024];

            loop {
                let n = data_tls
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

            // Read final response
            let done_resp = self.read_response()?;
            if !done_resp.is_positive_completion {
                return Err(FtpError::TransferFailed(format!(
                    "transfer not confirmed: {} {}",
                    done_resp.code, done_resp.text
                )));
            }

            log::debug!("FTPS RETR {}: {} bytes (encrypted)", filename, total_bytes);
            return Ok(total_bytes);
        }

        // Fallback: unencrypted data channel (PROT P was refused)
        // Read data
        let start_pos = resume_pos.unwrap_or(0);
        let mut total_bytes = start_pos;
        let mut buf = [0u8; 64 * 1024];

        loop {
            let n = std::io::Read::read(&mut data_tcp, &mut buf)
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            if n == 0 {
                break;
            }
            output
                .write_all(&buf[..n])
                .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
            total_bytes += n as u64;
        }

        // Read final response
        let done_resp = self.read_response()?;
        if !done_resp.is_positive_completion {
            return Err(FtpError::TransferFailed(format!(
                "transfer not confirmed: {} {}",
                done_resp.code, done_resp.text
            )));
        }

        log::debug!("FTPS RETR {}: {} bytes", filename, total_bytes);
        Ok(total_bytes)
    }

    /// List the names of files in a directory via `NLST`.
    ///
    /// Sends the `NLST` command over a (possibly encrypted) data connection
    /// and returns the list of entry names (one per line). When `directory`
    /// is `None`, the current directory is listed.
    /// Run a directory-listing command (NLST/LIST) over a data connection
    /// and return the raw listing text. Shared by [`Self::nlst`] and
    /// [`Self::list`].
    fn dir_transfer(
        &mut self,
        directory: Option<&str>,
        cmd_name: &str,
    ) -> Result<String, FtpError> {
        if let Some(dir) = directory {
            validate_ftp_input(dir)?;
        }
        // Enter data connection mode (passive or active)
        let listener = if self.config.active_mode {
            Some(self.enter_active()?)
        } else {
            None
        };
        let (data_host, data_port) = if self.config.active_mode {
            (String::new(), 0)
        } else {
            self.enter_passive()?
        };
        let cmd = match directory {
            Some(dir) => format!("{} {}", cmd_name, dir),
            None => cmd_name.to_string(),
        };
        self.send_cmd(&cmd)?;
        let transfer_resp = self.read_response()?;
        if !transfer_resp.is_positive_preliminary {
            return Err(FtpError::DataConnectFailed(format!(
                "expected 1xx for {}, got {}: {}",
                cmd_name, transfer_resp.code, transfer_resp.text
            )));
        }

        let mut data_tcp = if let Some(listener) = listener {
            let (stream, addr) = listener.accept().map_err(|e| {
                FtpError::DataConnectFailed(format!("active mode accept failed: {}", e))
            })?;
            log::debug!("FTPS active mode data connection from {}", addr);
            stream
        } else {
            self.data_connect(&data_host, data_port)?
        };
        // Apply the configured data timeout (M14).
        data_tcp
            .set_read_timeout(Some(self.data_timeout))
            .map_err(FtpError::Io)?;
        data_tcp
            .set_write_timeout(Some(self.data_timeout))
            .map_err(FtpError::Io)?;

        let mut data = Vec::new();
        const MAX_NLST_SIZE: usize = 64 * 1024 * 1024; // 64MB limit
        if self.config.require_data_tls {
            let host = self.host.clone().unwrap_or_else(|| "unknown".to_string());
            let mut data_tls = self.wrap_tls(data_tcp, &host)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = data_tls
                    .read(&mut buf)
                    .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if data.len() > MAX_NLST_SIZE {
                    return Err(FtpError::TransferFailed(
                        "NLST response too large (exceeds 64MB)".into(),
                    ));
                }
            }
        } else {
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = std::io::Read::read(&mut data_tcp, &mut buf)
                    .map_err(|e| FtpError::TransferFailed(e.to_string()))?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if data.len() > MAX_NLST_SIZE {
                    return Err(FtpError::TransferFailed(
                        "NLST response too large (exceeds 64MB)".into(),
                    ));
                }
            }
        }

        let done_resp = self.read_response()?;
        if !done_resp.is_positive_completion {
            return Err(FtpError::TransferFailed(format!(
                "transfer not confirmed: {} {}",
                done_resp.code, done_resp.text
            )));
        }

        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    /// List directory entry NAMES via NLST.
    pub fn nlst(&mut self, directory: Option<&str>) -> Result<Vec<String>, FtpError> {
        let text = self.dir_transfer(directory, "NLST")?;
        Ok(text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    /// List a directory with full details via LIST and parse the entries
    /// (permissions, sizes, types) — the FTPS counterpart of
    /// `FtpClient::list`, needed for directory downloads and `.listing`
    /// output (GNU wget ftp_get_listing).
    pub fn list(
        &mut self,
        directory: Option<&str>,
    ) -> Result<Vec<crate::listing::FtpEntry>, FtpError> {
        let text = self.dir_transfer(directory, "LIST")?;
        Ok(crate::listing::parse_listing(&text))
    }

    /// LIST with the RAW server output preserved（架构 F11，见
    /// `FtpClient::list_raw`）。
    pub fn list_raw(
        &mut self,
        directory: Option<&str>,
    ) -> Result<(String, Vec<crate::listing::FtpEntry>), FtpError> {
        let text = self.dir_transfer(directory, "LIST")?;
        let entries = crate::listing::parse_listing(&text);
        Ok((text, entries))
    }
}

impl Default for FtpsClient {
    /// Create a new FTPS client with default settings.
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FtpsClient {
    /// Automatically close the connection when dropped.
    fn drop(&mut self) {
        let _ = self.quit();
    }
}

#[cfg(test)]
mod read_line_cap_tests {
    use super::FtpsClient;
    use std::io::Write as _;

    /// 回归（审查 P1-2.5）：FTPS 明文阶段 read_line 补齐 8KB 单行
    /// 上限——恶意服务器发送超长欢迎行必须 ParseError 而非无限
    /// 累积耗尽内存（plain FTP 路径有 8KB cap，此前 FTPS 两条读取
    /// 路径都没有）。
    #[test]
    fn overlong_greeting_line_is_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let long_line = vec![b'A'; crate::command::MAX_FTP_LINE_LEN + 64];
            let _ = s.write_all(&long_line);
            let _ = s.flush();
            // 保持连接到客户端断开（避免 EOF 竞态掩盖上限触发）。
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        let mut client = FtpsClient::new();
        let err = client
            .connect_explicit("127.0.0.1", port)
            .expect_err("overlong greeting must be rejected");
        assert!(
            matches!(err, crate::FtpError::ParseError(ref m) if m.contains("too long")),
            "got: {:?}",
            err
        );
    }
}
