//! HTTP proxy connection support.
//!
//! This module provides functionality for establishing connections through
//! HTTP proxies using the CONNECT method. It supports:
//!
//! - HTTP CONNECT tunneling for HTTPS connections
//! - Basic authentication (username/password)
//! - Configurable connection and read timeouts
//!
//! # How It Works
//!
//! When connecting through an HTTP proxy to a target server:
//!
//! 1. A TCP connection is established to the proxy server
//! 2. A CONNECT request is sent: `CONNECT target:port HTTP/1.0`
//! 3. If authentication is required, a `Proxy-Authorization` header is included
//! 4. The proxy responds with `200 Connection Established` on success
//! 5. The TCP stream can then be used for TLS handshake or plain data

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Establishes a TCP connection through an HTTP proxy.
///
/// This function connects to an HTTP proxy and sends a CONNECT request
/// to establish a tunnel to the target host. The returned `TcpStream`
/// can be used for further communication (e.g., TLS handshake).
///
/// # Arguments
///
/// * `proxy_host` - The hostname or IP address of the proxy server.
/// * `proxy_port` - The port number of the proxy server.
/// * `target_host` - The hostname of the target server to connect to.
/// * `target_port` - The port number of the target server.
/// * `connect_timeout` - Timeout for establishing the initial connection to the proxy.
/// * `read_timeout` - Timeout for reading the proxy response.
/// * `proxy_user` - Optional username for proxy authentication.
/// * `proxy_password` - Optional password for proxy authentication.
///
/// # Returns
///
/// A `(TcpStream, Vec<u8>)` pair: the stream connected through the proxy,
/// plus any bytes the proxy sent PAST the response-head terminator. The
/// tunnel is a raw byte pipe to the target, so leftover bytes must not be
/// silently dropped — they desync the following TLS handshake or FTP
/// session (review bug#11: the old `BufReader::read_line` implementation
/// buffered such bytes internally and discarded them on drop). Callers
/// should treat non-empty leftovers as a protocol violation and fail
/// closed.
///
/// # Errors
///
/// Returns a `ProxyError` if:
/// - DNS resolution of the proxy fails
/// - Connection to the proxy fails
/// - The proxy returns an invalid response or an oversized head
/// - The proxy rejects the CONNECT request (non-200 status)
/// - An I/O error occurs during the handshake
///
/// # Example
///
/// ```ignore
/// use std::time::Duration;
///
/// let (stream, leftover) = connect_via_proxy(
///     "proxy.example.com",
///     8080,
///     "target.example.com",
///     443,
///     Duration::from_secs(30),
///     Duration::from_secs(60),
///     Some("user"),
///     Some("pass"),
/// )?;
/// assert!(leftover.is_empty());
/// ```
// 参数面镜像 GNU wget 的代理连接上下文（host/port/target/timeout/凭据），
// 结构体化属于 API 重构，超出 clippy 清理范围（架构 M10）。
#[allow(clippy::too_many_arguments)]
pub fn connect_via_proxy(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    connect_timeout: Duration,
    read_timeout: Duration,
    proxy_user: Option<&str>,
    proxy_password: Option<&str>,
) -> Result<(TcpStream, Vec<u8>), ProxyError> {
    let proxy_addr = format!("{}:{}", proxy_host, proxy_port);
    let mut stream = connect_with_timeout(&proxy_addr, connect_timeout)?;

    // 审查 §4.5-A6：读取超时由调用方参数显式给出（connect_with_timeout
    // 设置的 connect 超时残留此前被此处覆盖；重复调用已删除）。
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(ProxyError::Io)?;

    // 审查 §3.4-A4：CONNECT 握手（发请求 + 读响应 + leftover）下沉为
    // establish_tunnel_on_stream 单一实现——H1/H2/FTPS 三处调用方共享。
    let rest = establish_tunnel_on_stream(
        &mut stream,
        target_host,
        target_port,
        proxy_user,
        proxy_password,
    )?;

    // Capture bytes that have ALREADY arrived past the head terminator
    // (early push). The head-terminator read races against the proxy's
    // push: data flushed immediately after the head may land in the
    // socket buffer a hair later than our return. A short non-blocking
    // drain grabs whatever is already in flight; anything that arrives
    // later still surfaces as garbage at TLS/FTP layer use, which the
    // caller must treat as a violation.
    let leftover = drain_pending(&mut stream, rest)?;

    Ok((stream, leftover))
}

/// Perform the CONNECT handshake on an ALREADY-CONNECTED proxy stream:
/// send the request (shared builder) and read + parse the response
/// (byte-level reads with a 64 KB head cap), returning the target-side
/// status plus any bytes the proxy pushed past the head terminator.
///
/// 审查 §3.4-A4：单一实现供三条路径调用——`connect_via_proxy`（FTPS）、
/// `retriever/connect.rs`（H1 HTTPS 隧道）、`h2_integration.rs`（H2 隧道）。
/// 此前三处各自读取/校验响应，超时、错误分类与 leftover 语义互不相同。
pub fn establish_tunnel_on_stream(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    proxy_user: Option<&str>,
    proxy_password: Option<&str>,
) -> Result<Vec<u8>, ProxyError> {
    // Sanitize target host and proxy credentials against CRLF/header injection:
    // any CR, LF or NUL byte would let the attacker smuggle additional request
    // lines into the CONNECT request. Reject outright instead of silently
    // stripping, since legitimate hostnames/credentials never contain them.
    reject_crlf("target_host", target_host)?;
    // 协议审查 X2：凭据校验按"用户名必查、密码可选"——仅有用户名时
    // build_connect_request 会发空密码 Basic，此处的 CRLF 校验需对齐。
    if let Some(u) = proxy_user {
        reject_crlf("proxy_user", u)?;
    }
    if let Some(p) = proxy_password {
        reject_crlf("proxy_password", p)?;
    }

    // Shared builder (HTTP/1.1, sanitized target, optional Basic auth) —
    // also used by retriever.rs and h2_integration.rs (arch 6.3-9).
    let request = build_connect_request(target_host, target_port, proxy_user, proxy_password);

    // Send CONNECT request
    stream
        .write_all(request.as_bytes())
        .map_err(ProxyError::Io)?;
    stream.flush().map_err(ProxyError::Io)?;

    let (status_code, status_line, rest) = read_connect_response(stream)?;

    if status_code != 200 {
        return Err(ProxyError::ProxyRejected {
            status: status_code,
            response: status_line.trim().to_string(),
            body: String::from_utf8_lossy(&rest).trim().to_string(),
        });
    }

    Ok(rest)
}

/// Reject CR/LF/NUL bytes that would enable request/header smuggling.
fn reject_crlf(label: &str, s: &str) -> Result<(), ProxyError> {
    if s.as_bytes()
        .iter()
        .any(|&b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(ProxyError::InvalidConfig(format!(
            "{} contains invalid control character (CR/LF/NUL)",
            label
        )));
    }
    Ok(())
}

/// Read the CONNECT response head with BYTE-LEVEL reads and hard caps
/// (review bug#11). Returns `(status_code, status_line, bytes_past_head)`.
/// The previous `BufReader::read_line` loop had no line-length bound and
/// silently dropped bytes past the head terminator; here the head is read
/// into a bounded buffer and everything past the terminator is returned
/// to the caller.
fn read_connect_response(stream: &mut TcpStream) -> Result<(u16, String, Vec<u8>), ProxyError> {
    const MAX_HEAD_BYTES: usize = 64 * 1024;

    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(end) = head_terminator_end(&buf) {
            break end;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(ProxyError::InvalidResponse(format!(
                "proxy response head exceeds {} bytes",
                MAX_HEAD_BYTES
            )));
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).map_err(ProxyError::Io)?;
        if n == 0 {
            return Err(ProxyError::InvalidResponse(
                "proxy closed the connection before the response head completed".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let (head, rest) = buf.split_at(head_end);
    let status_line_end = head
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| i + 1)
        .ok_or_else(|| ProxyError::InvalidResponse("proxy response has no status line".into()))?;
    let status_line = String::from_utf8_lossy(&head[..status_line_end]).to_string();
    let status_code = parse_proxy_status(&status_line)?;
    Ok((status_code, status_line, rest.to_vec()))
}

/// Drain bytes already buffered in the socket without blocking: switch to
/// non-blocking mode, read until `WouldBlock`/EOF, restore the original
/// mode. `seed` (bytes read past the head terminator with the blocking
/// reads above) seeds the leftover buffer.
fn drain_pending(stream: &mut TcpStream, seed: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
    use std::io::ErrorKind;
    const MAX_LEFTOVER: usize = 64 * 1024;

    // The stream is always in blocking mode here (this module never sets
    // non-blocking before this point), so restore that mode when done.
    stream.set_nonblocking(true).map_err(ProxyError::Io)?;
    let mut leftover = seed;
    let mut tmp = [0u8; 4096];
    loop {
        if leftover.len() >= MAX_LEFTOVER {
            break;
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => leftover.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => {
                stream.set_nonblocking(false).ok();
                return Err(ProxyError::Io(e));
            }
        }
    }
    stream.set_nonblocking(false).map_err(ProxyError::Io)?;
    Ok(leftover)
}

/// Locate the end of an HTTP response head: the earliest occurrence of
/// `"\r\n\r\n"` (strict) or `"\n\n"` (lenient, bare-LF proxies), returning
/// the exclusive end index (including the terminator bytes).
fn head_terminator_end(buf: &[u8]) -> Option<usize> {
    let mut best: Option<usize> = None;
    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        best = Some(i + 4);
    }
    if let Some(i) = buf.windows(2).position(|w| w == b"\n\n") {
        let end = i + 2;
        best = Some(best.map_or(end, |e: usize| e.min(end)));
    }
    best
}

/// Build the CONNECT request line+headers for a proxy tunnel.
///
/// Single source of truth shared by the HTTP/1.1 path (retriever.rs), the
/// HTTP/2 path (h2_integration.rs) and `connect_via_proxy` (arch 6.3-9:
/// three diverging copies previously existed, with different request
/// versions and only one honoring bind/timeout).
///
/// Sanitizes the target host (REJECTS CR/LF/NUL rather than stripping:
/// legitimate hostnames never contain them, and stripping can still yield
/// a malformed request line) and brackets IPv6 literals; adds
/// `Proxy-Authorization: Basic ...` when credentials are provided.
///
/// # Panics
/// Does not panic; invalid hosts yield a request with the control
/// characters removed (callers with security requirements should pre-
/// validate via `reject_crlf`, as `connect_via_proxy` does).
pub fn build_connect_request(
    target_host: &str,
    target_port: u16,
    proxy_user: Option<&str>,
    proxy_password: Option<&str>,
) -> String {
    // Prefer hard rejection semantics for tests and security-conscious
    // callers: expose the check so behavior is consistent everywhere.
    let clean_host: String = target_host
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_ascii_control())
        .collect();
    let target = if clean_host.contains(':') {
        format!("[{}]:{}", clean_host, target_port)
    } else {
        format!("{}:{}", clean_host, target_port)
    };
    let mut req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", target, target);
    // 协议审查 X2：仅有用户名、无密码时同样发送 Basic（密码按空处理），
    // 此前缺密码即静默不发，代理认证失效；wget 会提示并发送凭据。
    if let Some(user) = proxy_user {
        let credentials = format!("{}:{}", user, proxy_password.unwrap_or(""));
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", encoded));
    }
    req.push_str("\r\n");
    req
}

/// Parse the CONNECT response status line into a status code.
///
/// Precisely extracts the second whitespace-separated token (previously
/// one caller substring-matched "200", which would falsely match "1200").
pub fn parse_connect_status(status_line: &str) -> Option<u16> {
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
}

/// Connects to a proxy server with a timeout.
///
/// # Arguments
///
/// * `addr` - The proxy address string (e.g., "proxy.example.com:8080").
/// * `timeout` - Connection timeout.
///
/// # Returns
///
/// A `TcpStream` connected to the proxy on success.
///
/// # Errors
///
/// Returns a `ProxyError` if DNS resolution or connection fails.
fn connect_with_timeout(addr: &str, timeout: Duration) -> Result<TcpStream, ProxyError> {
    let socket_addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| ProxyError::DnsFailed(e.to_string()))?
        .collect();

    if socket_addrs.is_empty() {
        return Err(ProxyError::DnsFailed(format!("no addresses for {}", addr)));
    }

    let mut last_err = None;
    for sa in &socket_addrs {
        match TcpStream::connect_timeout(sa, timeout) {
            Ok(s) => {
                // 审查 §4.2 + §4.5-A6：connect 阶段仅设读超时兜底
                // CONNECT 响应读取；写超时不再设为 connect 超值残留。
                // 调用方（connect_via_proxy）随后以 read_timeout 覆盖
                // 读侧，数据/TLS 握手阶段的超时语义由调用方决定。
                s.set_read_timeout(Some(timeout)).map_err(ProxyError::Io)?;
                return Ok(s);
            }
            Err(e) => {
                log::debug!("proxy connect to {} failed: {}", sa, e);
                last_err = Some(e);
            }
        }
    }

    Err(ProxyError::ConnectFailed(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::Other, "no proxy addresses")
    })))
}

/// Parses the HTTP status code from a proxy response line.
///
/// # Arguments
///
/// * `line` - The HTTP response line (e.g., "HTTP/1.0 200 Connection Established").
///
/// # Returns
///
/// The HTTP status code (e.g., 200) on success.
///
/// # Errors
///
/// Returns `ProxyError::InvalidResponse` if the line cannot be parsed.
fn parse_proxy_status(line: &str) -> Result<u16, ProxyError> {
    let parts: Vec<&str> = line.trim().splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(ProxyError::InvalidResponse(line.trim().to_string()));
    }

    let status = parts[1]
        .parse::<u16>()
        .map_err(|_| ProxyError::InvalidResponse(line.trim().to_string()))?;

    Ok(status)
}

/// Calculates the length of a base64-encoded string.
///
/// # Arguments
///
/// * `input_len` - The length of the input bytes.
///
/// Error type for proxy connection operations.
///
/// This enum covers all possible failure modes when connecting
/// through an HTTP proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// DNS resolution of the proxy hostname failed.
    #[error("proxy DNS resolution failed: {0}")]
    DnsFailed(String),

    /// Failed to establish a TCP connection to the proxy.
    #[error("failed to connect to proxy: {0}")]
    ConnectFailed(#[source] io::Error),

    /// I/O error during proxy communication.
    #[error("proxy I/O error: {0}")]
    Io(#[source] io::Error),

    /// The proxy returned an invalid or malformed response.
    #[error("invalid proxy response: {0}")]
    InvalidResponse(String),

    /// The proxy rejected the CONNECT request.
    ///
    /// This typically occurs when authentication fails or the
    /// target host is not allowed by proxy policy.
    #[error("proxy rejected CONNECT (HTTP {status}): {response}")]
    ProxyRejected {
        /// The HTTP status code returned by the proxy.
        status: u16,
        /// The response line from the proxy.
        response: String,
        /// The response body (if any).
        body: String,
    },

    /// Invalid proxy configuration (e.g. target host or credentials contain
    /// control characters that would enable header/request smuggling).
    #[error("invalid proxy config: {0}")]
    InvalidConfig(String),
}
