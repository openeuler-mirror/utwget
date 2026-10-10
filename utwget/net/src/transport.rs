//! Transport abstraction layer.
//!
//! This module provides a trait-based abstraction for network transports,
//! allowing the same interface to be used for both plain TCP and TLS
//! connections. It supports:
//!
//! - Read and write operations
//! - Readiness polling for async-like behavior
//! - Connection state checking
//! - Type erasure for dynamic dispatch
//!
//! # Example
//!
//! ```ignore
//! use ut_net::transport::{Transport, TcpTransport, Interest};
//! use std::time::Duration;
//!
//! let mut transport = TcpTransport::new(tcp_stream);
//!
//! // Write data
//! transport.write(b"GET / HTTP/1.1\r\n\r\n")?;
//!
//! // Poll for readiness
//! let ready = transport.poll_ready(Interest::READABLE, Duration::from_secs(10))?;
//!
//! // Read response
//! let mut buf = vec![0u8; 1024];
//! let n = transport.read(&mut buf)?;
//! ```

use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::time::Duration;

/// Trait for network transport implementations.
///
/// This trait provides a common interface for both plain TCP and TLS
/// connections. Implementations must support reading, writing, polling
/// for readiness, and connection state checking.
///
/// All operations return `io::Error`: TLS record errors are surfaced by
/// rustls as `io::Error` anyway, and the previous associated `Error` type
/// split `dyn Transport` into two incompatible object types
/// (`Error = io::Error` vs `Error = TlsError`) — 审查架构4.
pub trait Transport: Send {
    /// Reads data from the transport.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to read data into.
    ///
    /// # Returns
    ///
    /// The number of bytes read on success, or an error on failure.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes data to the transport.
    ///
    /// This method writes all data in the buffer, blocking if necessary.
    ///
    /// # Arguments
    ///
    /// * `buf` - The data to write.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error on failure.
    fn write(&mut self, buf: &[u8]) -> io::Result<()>;

    /// Polls the transport for readiness.
    ///
    /// Checks whether the transport is ready for reading or writing
    /// within the specified timeout.
    ///
    /// # Arguments
    ///
    /// * `interest` - What operations to check for (readable/writable).
    /// * `timeout` - Maximum time to wait for readiness.
    ///
    /// # Returns
    ///
    /// - `Ok(true)` - The transport is ready for the requested operation(s).
    /// - `Ok(false)` - The timeout expired before the transport became ready.
    /// - `Err(_)` - An error occurred during polling.
    fn poll_ready(&mut self, interest: Interest, timeout: Duration) -> io::Result<bool>;

    /// Peeks data from the transport without consuming it.
    ///
    /// The peeked data will still be available for subsequent reads.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to peek data into.
    ///
    /// # Returns
    ///
    /// The number of bytes peeked on success, or an error on failure.
    fn peek(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Closes the transport.
    ///
    /// This shuts down both the read and write sides of the connection.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error on failure.
    fn close(&mut self) -> io::Result<()>;

    /// Checks if the transport is still alive.
    ///
    /// This performs a non-blocking check to see if the connection
    /// has been closed by the peer.
    ///
    /// # Returns
    ///
    /// `true` if the connection is alive, `false` otherwise.
    fn is_alive(&self) -> bool;

    /// CL 读满后的超发探测（审查 §4.2-H1/S4）：socket 级 MSG_PEEK
    /// 非阻塞、不消费。默认 `None` = 无法探测（mock/缓冲型实现），
    /// 调用方按 clean 处理。真持 socket 的实现覆写。
    fn probe_over_send(&self) -> Option<crate::transport::OverSendProbe> {
        None
    }

    /// Take the underlying `TcpStream` out of the transport, for a TLS
    /// upgrade (FTPS / HTTPS CONNECT).
    ///
    /// 审查 §3.4-A2：取代 `as_any_mut` + downcast —— TLS 升级不再依赖
    /// 类型反射，trait 对象的抽象意义得以保留：mock、缓冲型或经代理
    /// 包装的 Transport 返回 `None`，升级调用方报明确错误；只有真正
    /// 持有 `TcpStream` 的实现覆写此方法。
    // &mut 是升级语义所需（FTPS/CONNECT 隧道中取出底层流后连接
    // 不可再用）；wrong_self_convention 的 into_* = self-by-value
    // 惯例在此不适用。
    #[allow(clippy::wrong_self_convention)]
    fn into_tcp_stream(&mut self) -> Option<TcpStream> {
        None
    }
}

/// Specifies what operations to poll for.
///
/// This is used with [`Transport::poll_ready`] to specify
/// which operations (readable, writable, or both) to wait for.
#[derive(Debug, Clone, Copy)]
pub struct Interest {
    /// Wait for the transport to be readable.
    pub readable: bool,
    /// Wait for the transport to be writable.
    pub writable: bool,
}

impl Interest {
    /// Interest in readable operations only.
    pub const READABLE: Interest = Interest {
        readable: true,
        writable: false,
    };

    /// Interest in writable operations only.
    pub const WRITABLE: Interest = Interest {
        readable: false,
        writable: true,
    };

    /// Interest in both readable and writable operations.
    pub const BOTH: Interest = Interest {
        readable: true,
        writable: true,
    };
}

/// TCP transport implementation.
///
/// Wraps a `TcpStream` and implements the `Transport` trait for
/// plain TCP connections.
///
/// # Example
///
/// ```ignore
/// use std::net::TcpStream;
/// use ut_net::transport::TcpTransport;
///
/// let stream = TcpStream::connect("example.com:80")?;
/// let transport = TcpTransport::new(stream);
/// ```
pub struct TcpTransport {
    /// The underlying TCP stream, or `None` if taken/closed.
    stream: Option<TcpStream>,
    /// Leftover bytes from a previous read (e.g. beyond a CONNECT response header).
    /// Drained first on every `read` call so the caller sees them before live socket data.
    prefix: Vec<u8>,
}

impl TcpTransport {
    /// Creates a new TCP transport from a `TcpStream`.
    ///
    /// # Arguments
    ///
    /// * `stream` - The TCP stream to wrap.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use std::net::TcpStream;
    /// use ut_net::transport::TcpTransport;
    ///
    /// let stream = TcpStream::connect("example.com:80")?;
    /// let transport = TcpTransport::new(stream);
    /// ```
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream: Some(stream),
            prefix: Vec::new(),
        }
    }

    /// Prepend leftover bytes that were read from the socket before this
    /// transport was created (e.g. data beyond a CONNECT response header).
    /// These bytes are drained first on every `read` call.
    pub fn with_prefix(stream: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            stream: Some(stream),
            prefix,
        }
    }

    /// Takes the underlying `TcpStream` out of the transport.
    ///
    /// After calling this method, the transport is no longer usable.
    ///
    /// # Returns
    ///
    /// The `TcpStream` on success, or an error if the stream was already taken.
    pub fn take_stream(&mut self) -> io::Result<TcpStream> {
        self.stream
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stream already taken"))
    }

    /// Returns a reference to the underlying `TcpStream`.
    ///
    /// # Returns
    ///
    /// A reference to the stream, or an error if the stream was taken.
    pub fn stream_ref(&self) -> io::Result<&TcpStream> {
        self.stream
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stream already taken"))
    }

    /// Returns a mutable reference to the underlying `TcpStream`.
    ///
    /// # Returns
    ///
    /// A mutable reference to the stream, or an error if the stream was taken.
    pub fn stream_mut(&mut self) -> io::Result<&mut TcpStream> {
        self.stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stream already taken"))
    }

    /// Sets the read timeout for the underlying stream.
    ///
    /// # Arguments
    ///
    /// * `timeout` - The read timeout, or `None` to disable.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error if the stream was taken.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream_mut()?.set_read_timeout(timeout)
    }

    /// Sets the write timeout for the underlying stream.
    ///
    /// # Arguments
    ///
    /// * `timeout` - The write timeout, or `None` to disable.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error if the stream was taken.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream_mut()?.set_write_timeout(timeout)
    }

    /// Sets the non-blocking mode for the underlying stream.
    ///
    /// # Arguments
    ///
    /// * `nonblocking` - `true` for non-blocking, `false` for blocking.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error if the stream was taken.
    pub fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.stream_mut()?.set_nonblocking(nonblocking)
    }
}

impl Transport for TcpTransport {
    /// Reads data from the TCP stream.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to read data into.
    ///
    /// # Returns
    ///
    /// The number of bytes read on success, or an I/O error on failure.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.prefix.is_empty() {
            let n = buf.len().min(self.prefix.len());
            buf[..n].copy_from_slice(&self.prefix[..n]);
            self.prefix.drain(..n);
            return Ok(n);
        }
        self.stream_mut()?.read(buf)
    }

    /// Writes all data to the TCP stream.
    ///
    /// This method writes all data in the buffer, blocking if necessary.
    ///
    /// # Arguments
    ///
    /// * `buf` - The data to write.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an I/O error on failure.
    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let stream = self.stream_mut()?;
        stream.write_all(buf)?;
        stream.flush()?;
        Ok(())
    }

    /// Polls the TCP stream for readiness using `poll(2)`.
    ///
    /// # Arguments
    ///
    /// * `interest` - What operations to check for.
    /// * `timeout` - Maximum time to wait.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if ready, `Ok(false)` if timeout, or an I/O error.
    fn poll_ready(&mut self, interest: Interest, timeout: Duration) -> io::Result<bool> {
        let stream = self.stream_mut()?;
        let fd = stream.as_raw_fd();
        stream.set_nonblocking(true)?;

        let result = poll_fd(fd, interest, timeout);

        let _ = stream.set_nonblocking(false);
        result
    }

    /// Peeks data from the TCP stream without consuming it.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to peek data into.
    ///
    /// # Returns
    ///
    /// The number of bytes peeked on success, or an I/O error on failure.
    fn peek(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream_mut()?.peek(buf)
    }

    /// Closes the TCP stream.
    ///
    /// Shuts down both read and write sides of the connection.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an I/O error on failure.
    fn close(&mut self) -> io::Result<()> {
        if let Some(stream) = self.stream.take() {
            stream.shutdown(std::net::Shutdown::Both)?;
        }
        Ok(())
    }

    /// Checks if the TCP stream is still alive.
    ///
    /// Uses the shared [`probe_socket_alive`] helper（审查 §4.2：三处
    /// 复制的 MSG_PEEK 探测收敛于此）。相较旧实现不再切换
    /// nonblocking 状态——`&self` 内部可变的语义本就不可靠，raw
    /// fd 的 MSG_DONTWAIT 探测无副作用。
    fn is_alive(&self) -> bool {
        use std::os::unix::io::AsRawFd;
        self.stream.as_ref().map_or(false, |s| {
            crate::transport::probe_socket_alive(s.as_raw_fd())
        })
    }

    fn probe_over_send(&self) -> Option<crate::transport::OverSendProbe> {
        use std::os::unix::io::AsRawFd;
        self.stream
            .as_ref()
            .map(|s| crate::transport::probe_socket_over_send(s.as_raw_fd()))
    }

    // &mut 是升级语义所需（FTPS/CONNECT 隧道中取出底层流后连接
    // 不可再用）；wrong_self_convention 的 into_* = self-by-value
    // 惯例在此不适用。
    #[allow(clippy::wrong_self_convention)]
    fn into_tcp_stream(&mut self) -> Option<TcpStream> {
        self.take_stream().ok()
    }
}

/// Non-destructive liveness probe over a raw socket fd: MSG_PEEK |
/// MSG_DONTWAIT recv. 对端关闭（EOF→0）、RST（ECONNRESET）判死；
/// EAGAIN/EWOULDBLOCK 表示无数据但存活。审查 §4.2：transport 的
/// TcpTransport、TLS 的 TlsTransport、retriever 的连接池三处复制的
/// 探测逻辑收敛于此（连接池旧实现用阻塞 peek——空闲存活连接会让
/// 探测真阻塞）。
#[cfg(unix)]
pub fn probe_socket_alive(fd: std::os::unix::io::RawFd) -> bool {
    unsafe {
        let mut buf = [0u8; 1];
        let n = libc::recv(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        );
        if n == 0 {
            return false; // 对端关闭（EOF）
        }
        if n < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return errno == libc::EAGAIN || errno == libc::EWOULDBLOCK;
        }
        true // 有待读数据
    }
}

/// CL 读满后的超发探测结果（审查 §4.2-H1/S4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverSendProbe {
    /// 有待读数据——服务器超发，连接带脏数据，不可回池。
    DataPending,
    /// 无数据且连接存活——干净，可回池。
    Clean,
    /// 对端关闭/连接重置——不可回池。
    Dead,
}

/// Tri-state 超发探测 over a raw socket fd：MSG_PEEK | MSG_DONTWAIT
/// recv，非阻塞且不消费数据（S4：旧探测消费 1 字节证据）。与
/// [`probe_socket_alive`] 的区别：区分"有待读数据"与"干净"——
/// alive 版两者都返回 true（连接池语义只需要 alive）。
#[cfg(unix)]
pub fn probe_socket_over_send(fd: std::os::unix::io::RawFd) -> OverSendProbe {
    unsafe {
        let mut buf = [0u8; 1];
        let n = libc::recv(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        );
        if n == 0 {
            return OverSendProbe::Dead;
        }
        if n < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                OverSendProbe::Clean
            } else {
                OverSendProbe::Dead
            };
        }
        OverSendProbe::DataPending
    }
}

/// Polls a file descriptor for readiness using `poll(2)`.
///
/// This is a Unix-specific implementation that uses the `poll` system call
/// to wait for the file descriptor to become ready for reading or writing.
///
/// # Arguments
///
/// * `fd` - The file descriptor to poll.
/// * `interest` - What operations to check for.
/// * `timeout` - Maximum time to wait. `Duration::MAX` means infinite wait.
///
/// # Returns
///
/// - `Ok(true)` - The file descriptor is ready.
/// - `Ok(false)` - The timeout expired.
/// - `Err(_)` - An error occurred during polling.
#[cfg(unix)]
pub(crate) fn poll_fd(fd: i32, interest: Interest, timeout: Duration) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };

    if interest.readable {
        pfd.events |= libc::POLLIN;
    }
    if interest.writable {
        pfd.events |= libc::POLLOUT;
    }

    if pfd.events == 0 {
        return Ok(true);
    }

    let timeout_ms = if timeout == Duration::MAX {
        -1
    } else {
        timeout.as_millis().min(i32::MAX as u128) as i32
    };

    loop {
        let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };

        match ret {
            -1 => {
                // 审查 §4.5-A7：EINTR 重试——信号驱动的进程
                // （SIGCHLD/SIGWINCH/进度条信号）会伪造 poll 失败；
                // net/tcp.rs 的 connect poll 已做 EINTR 重试，两处不
                // 一致。与 tcp.rs 相同：重试并按剩余时间继续（简化为
                // 重启完整 timeout——poll 被信号打断的时间片不可知，
                // 语义上略放宽）。
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(errno));
            }
            0 => return Ok(false),
            _ => {
                return Ok((pfd.revents
                    & (libc::POLLIN | libc::POLLOUT | libc::POLLHUP | libc::POLLERR))
                    != 0);
            }
        }
    }
}

/// Polls a file descriptor for readiness (non-Unix fallback).
///
/// This is a simple fallback implementation for non-Unix platforms
/// that uses busy-waiting with sleep.
///
/// # Arguments
///
/// * `_fd` - The file descriptor (ignored).
/// * `interest` - What operations to check for.
/// * `timeout` - Maximum time to wait.
///
/// # Returns
///
/// `Ok(true)` if interested in readable/writable, `Ok(false)` on timeout.
#[cfg(not(unix))]
pub(crate) fn poll_fd(_fd: i32, _interest: Interest, _timeout: Duration) -> io::Result<bool> {
    // 审查 §4.2：非 unix 的"假就绪"回退（interest 非 0 立即返回
    // Ok(true)、超时逻辑永不生效）是静默的功能性破坏——后续阻塞
    // 读写无限挂。改为显式 Unsupported，让调用方走错误路径而非
    // 伪成就绪。net crate 的目标平台是 unix（utwget 本身即 unix
    // 工具）；如需 Windows 支持应实现 IOCP/WSAPoll 而非伪造。
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "poll_fd is only implemented on unix platforms",
    ))
}

impl std::fmt::Debug for TcpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpTransport")
            .field("alive", &self.stream.is_some())
            .finish()
    }
}

/// On drop, shut down both sides of the TCP connection so the remote
/// sees a clean FIN rather than a RST.  Best-effort (errors ignored).
impl Drop for TcpTransport {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}
