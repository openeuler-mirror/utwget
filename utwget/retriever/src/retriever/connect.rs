//! Connection establishment for the retriever: DNS-filtered TCP connect
//! with `--bind-address` support (libc syscalls), pooled TCP acquisition,
//! HTTP CONNECT tunneling, and response-body source adapters.
//!
//! Split from the monolithic `retriever.rs` . Declared as
//! a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

use super::Retriever;
use crate::types::RetrieveError;
use log::debug;
use std::io::{self, Read};
use ut_core::WgetError;

impl Retriever {
    /// Create a TCP connection with optional timeout, bind address, and address family restrictions.
    ///
    /// Resolves the hostname (with optional DNS timeout), filters addresses by IPv4/IPv6 preferences
    /// (`--inet4-only`, `--inet6-only`, `--prefer-family`), and attempts to connect to each resolved
    /// address until one succeeds.
    ///
    /// # Arguments
    ///
    /// * `host` - The target hostname.
    /// * `port` - The target TCP port.
    ///
    /// # Returns
    ///
    /// A connected `TcpStream`.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if DNS resolution fails, no suitable address is found, or all connection
    /// attempts fail. Connect to a remote address with an optional local bind.
    ///
    /// Delegates to `ut_net::tcp::connect_with_bind` — the single socket-level bind+connect
    /// implementation for the workspace 。
    fn connect_with_bind(
        remote: &std::net::SocketAddr,
        bind_addr: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<std::net::TcpStream, std::io::Error> {
        ut_net::tcp::connect_with_bind(remote, bind_addr, timeout)
    }

    ///
    /// 返回：
    /// - `Ok((stream, addr))` = 首个成功连接（addr 供 WARC-IP-Address）；
    /// - `Err(Some(err))` = 全部地址失败（err 为最后一个错误）；
    /// - `Err(None)` = 线程 spawn 失败（调用方退回顺序路径）。
    fn connect_happy_eyeballs(
        addrs: &[std::net::SocketAddr],
        connect_timeout: Option<std::time::Duration>,
        bind_addr: Option<&str>,
        stop: &crate::stop::StopToken,
    ) -> Result<(std::net::TcpStream, std::net::SocketAddr), Option<std::io::Error>> {
        use std::sync::mpsc;
        const CONNECTION_ATTEMPT_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

        let (tx, rx) =
            mpsc::channel::<Result<(std::net::TcpStream, std::net::SocketAddr), std::io::Error>>();
        let mut spawned = 0usize;
        for (i, addr) in addrs.iter().enumerate() {
            if stop.is_requested() {
                break;
            }
            let tx = tx.clone();
            let addr = *addr;
            let bind = bind_addr.map(String::from);
            let spawned_ok = std::thread::Builder::new()
                .name("happy-eyeballs-connect".into())
                .spawn(move || {
                    // 交错延迟：第 i 个地址在首选之后 i×250ms 才发起。
                    std::thread::sleep(CONNECTION_ATTEMPT_DELAY * i as u32);
                    let result = match bind.as_deref() {
                        Some(bind) => Self::connect_with_bind(&addr, bind, connect_timeout),
                        None => match connect_timeout {
                            Some(t) => std::net::TcpStream::connect_timeout(&addr, t),
                            None => std::net::TcpStream::connect(addr),
                        },
                    };
                    let _ = tx.send(result.map(|s| (s, addr)));
                })
                .is_ok();
            if spawned_ok {
                spawned += 1;
            } else if spawned == 0 {
                return Err(None);
            }
        }
        drop(tx);

        // 首个成功者胜出；全部失败返回最后一个错误。
        let mut last_err: Option<std::io::Error> = None;
        let mut received = 0usize;
        while received < spawned {
            match rx.recv() {
                Ok(Ok((stream, addr))) => return Ok((stream, addr)),
                Ok(Err(e)) => {
                    last_err = Some(e);
                    received += 1;
                }
                Err(_) => break,
            }
        }
        Err(last_err.or_else(|| {
            Some(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection failed",
            ))
        }))
    }

    pub(super) fn create_tcp_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<std::net::TcpStream, RetrieveError> {
        // Try to get a connection from the pool first
        if let Some(conn) = self.ctx.connection_pool.get_tcp(host, port) {
            debug!("reusing pooled TCP connection to {}:{}", host, port);
            return Ok(conn);
        }

        if self.ctx.stop.is_requested() {
            return Err(RetrieveError::Interrupted);
        }

        // Single shared resolution pipeline (owned by `ut_net::Connector`):
        // DNS cache + address-family filter + prefer-family ordering +
        // connect-time SSRF check.
        let sorted_addresses = self
            .ctx
            .connector
            .resolve(host, port)
            .map_err(RetrieveError::Protocol)?;

        // Try to connect to each address
        let connect_timeout = self.config.connect_timeout.or(self.config.timeout);

        if sorted_addresses.len() > 1 {
            match Self::connect_happy_eyeballs(
                &sorted_addresses,
                connect_timeout,
                self.config.bind_address.as_deref(),
                &self.ctx.stop,
            ) {
                Ok((stream, addr)) => {
                    self.request
                        .transfer
                        .last_server_ip
                        .set(Some(addr.ip().to_string()));
                    self.ctx
                        .connector
                        .apply_timeouts(&stream)
                        .map_err(RetrieveError::Io)?;
                    return Ok(stream);
                }
                Err(Some(e)) => {
                    return Err(RetrieveError::Protocol(WgetError::SocketError(e)));
                }
                Err(None) => {}
            }
        }

        if self.ctx.stop.is_requested() {
            return Err(RetrieveError::Interrupted);
        }

        // Connect through the shared connector: bind + connect-timeout +
        // read/write timeouts are applied identically to every path.
        let (stream, addr) = self
            .ctx
            .connector
            .connect_addrs(&sorted_addresses)
            .map_err(RetrieveError::Protocol)?;

        // Record the reached server IP for WARC-IP-Address (8.1-2).
        self.request
            .transfer
            .last_server_ip
            .set(Some(addr.ip().to_string()));
        Ok(stream)
    }
    /// Establish an HTTP CONNECT tunnel through a proxy for HTTPS connections.
    ///
    /// Sends a CONNECT request to the proxy, reads the response, and returns
    /// a cloned stream ready for TLS wrapping.
    ///
    /// # Arguments
    ///
    /// * `stream` - The TCP stream connected to the proxy.
    /// * `host` - The target hostname for the tunnel.
    /// * `port` - The target port for the tunnel.
    ///
    /// # Returns
    ///
    /// A cloned `TcpStream` with the tunnel established.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the proxy returns a non-200 status or if I/O fails.
    pub(super) fn establish_connect_tunnel(
        &self,
        stream: &mut std::net::TcpStream,
        host: &str,
        port: u16,
        proxy_user: Option<&str>,
        proxy_password: Option<&str>,
    ) -> Result<(std::net::TcpStream, Vec<u8>), RetrieveError> {
        let leftover = ut_net::proxy::establish_tunnel_on_stream(
            stream,
            host,
            port,
            proxy_user,
            proxy_password,
        )
        .map_err(|e| RetrieveError::Protocol(WgetError::Other(format!("proxy CONNECT: {}", e))))?;

        if !leftover.is_empty() {
            return Err(RetrieveError::Protocol(WgetError::Other(format!(
                "proxy CONNECT response contained {} unexpected bytes after header; \
                 refusing to start TLS handshake out of sync (possible malicious proxy)",
                leftover.len()
            ))));
        }

        // Return the stream and any leftover bytes for TLS wrapping
        let cloned = stream.try_clone().map_err(RetrieveError::Io)?;
        Ok((cloned, leftover))
    }
}

///
/// This lets the binary-safe response reader work
/// uniformly over both plain `TcpStream` and TLS transports.
pub(super) struct TransportRead<'a> {
    inner: &'a mut Box<dyn ut_net::Transport>,
}

impl<'a> TransportRead<'a> {
    pub(super) fn new(inner: &'a mut Box<dyn ut_net::Transport>) -> Self {
        TransportRead { inner }
    }
}

impl<'a> Read for TransportRead<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner
            .read(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

/// Owned adapter that wraps a boxed `Transport` and exposes `std::io::Read`.
///
/// The inner transport is stored as an `Option` so it can be extracted after
/// the response body is fully read, allowing the connection to be returned to
/// the TLS connection pool for Keep-Alive reuse.
pub(crate) struct OwnedTransportRead {
    inner: Option<Box<dyn ut_net::Transport>>,
}

impl OwnedTransportRead {
    pub(super) fn new(inner: Box<dyn ut_net::Transport>) -> Self {
        OwnedTransportRead { inner: Some(inner) }
    }

    /// Extract the underlying transport, if still present.
    ///
    /// Returns `None` if the transport was already taken (e.g. after a
    /// previous return-to-pool). This is used after the response body is
    /// fully consumed to return the connection to the pool for Keep-Alive.
    pub(super) fn take_inner(&mut self) -> Option<Box<dyn ut_net::Transport>> {
        self.inner.take()
    }
}

impl Read for OwnedTransportRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.as_mut() {
            Some(t) => t
                .read(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string())),
            None => Ok(0), // transport already taken; behave as EOF
        }
    }
}

/// The source of a response body reader.
///
/// Distinguishes between a non-poolable reader (plain HTTP, proxy, or
/// in-memory HTTP/2 buffer) and a poolable TLS transport (direct HTTPS).
/// The `Tcp` variant (direct HTTP) can be returned to the TCP pool, and
/// the `Tls` variant (direct HTTPS) can be returned to the TLS pool for
/// Keep-Alive reuse after the body is fully consumed.
pub(crate) enum BodySource {
    /// Non-poolable reader: proxy tunnel, or HTTP/2 in-memory buffer.
    /// Cannot be returned to any connection pool.
    Plain(Box<dyn Read + Send>),
    /// Poolable plain TCP transport (direct HTTP only).
    Tcp(std::net::TcpStream),
    /// Poolable TLS transport (direct HTTPS only).
    Tls(OwnedTransportRead),
}

impl Read for BodySource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            BodySource::Plain(p) => p.read(buf),
            BodySource::Tcp(s) => s.read(buf),
            BodySource::Tls(t) => t.read(buf),
        }
    }
}

impl BodySource {
    /// CL 读满后的超发探测：socket 级 MSG_PEEK
    /// 非阻塞、不消费数据。
    ///
    /// 返回 `Some(true)` = 干净可回池；`Some(false)` = 超发或对端
    /// 关闭（弃连）；`None` = 无法探测（代理隧道/H2 内存缓冲——
    /// 无 socket 访问，按 clean 处理，已在模块文档记录）。
    pub(crate) fn probe_over_send(&mut self) -> Option<bool> {
        use ut_net::transport::OverSendProbe;
        match self {
            BodySource::Plain(_) => None,
            BodySource::Tcp(s) => {
                use std::os::unix::io::AsRawFd;
                Some(matches!(
                    ut_net::transport::probe_socket_over_send(s.as_raw_fd()),
                    OverSendProbe::Clean
                ))
            }
            BodySource::Tls(t) => t
                .inner
                .as_ref()
                .and_then(|tr| tr.probe_over_send())
                .map(|probe| matches!(probe, OverSendProbe::Clean)),
        }
    }
}

/// Information needed to return a connection to the TLS connection pool
/// after the response body is fully consumed.
///
/// `None` means the connection should not be reused (e.g. proxy tunnel where
/// the pool key differs, or a non-reusable response).
pub(crate) type ReturnInfo = (String, u16); // (host, port)
