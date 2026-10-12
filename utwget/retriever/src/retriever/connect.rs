//! Connection establishment for the retriever: DNS-filtered TCP connect
//! with `--bind-address` support (libc syscalls), pooled TCP acquisition,
//! HTTP CONNECT tunneling, and response-body source adapters.
//!
//! Split from the monolithic `retriever.rs` (arch review 3.2). Declared as
//! a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

use super::Retriever;
use crate::dns::is_private_ip;
use crate::types::RetrieveError;
use log::{debug, warn};
use std::io::{self, Read};
use ut_core::WgetError;

impl Retriever {
    /// Create a TCP connection with optional timeout, bind address, and address family restrictions.
    ///
    /// Resolves the hostname (with optional DNS timeout), filters addresses by
    /// IPv4/IPv6 preferences (`--inet4-only`, `--inet6-only`, `--prefer-family`),
    /// and attempts to connect to each resolved address until one succeeds.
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
    /// Returns `RetrieveError` if DNS resolution fails, no suitable address is found,
    /// or all connection attempts fail.
    /// Connect to a remote address with an optional local bind.
    ///
    /// Delegates to `ut_net::tcp::connect_with_bind` — the single
    /// socket-level bind+connect implementation for the workspace
    /// (架构 M2：此前本文件保留了一份约 200 行的裸 libc 复制实现，
    /// 与 net 层的 stub 行为分叉)。
    fn connect_with_bind(
        remote: &std::net::SocketAddr,
        bind_addr: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<std::net::TcpStream, std::io::Error> {
        ut_net::tcp::connect_with_bind(remote, bind_addr, timeout)
    }

    /// 审查 P2-3.3：RFC 8305 Happy Eyeballs 并行建连——多地址主机
    /// 此前顺序逐地址尝试，双栈站点 IPv6 不可达时每个地址都等满
    /// 完整超时（`--prefer-family` 仅重排地址）。并行建连：首选族
    /// 地址立即发起，次优地址按 250ms Connection Attempt Delay 交错
    /// （RFC 8305 §5，首选族有 head start），首个成功者胜出，其余
    /// 连接在通道 drop 后由线程内 drop 关闭。
    ///
    /// 返回：
    /// - `Ok((stream, addr))` = 首个成功连接（addr 供 WARC-IP-Address）；
    /// - `Err(Some(err))` = 全部地址失败（err 为最后一个错误）；
    /// - `Err(None)` = 线程 spawn 失败（调用方退回顺序路径）。
    fn connect_happy_eyeballs(
        addrs: &[std::net::SocketAddr],
        connect_timeout: Option<std::time::Duration>,
        bind_addr: Option<&str>,
    ) -> Result<
        (std::net::TcpStream, std::net::SocketAddr),
        Option<std::io::Error>,
    > {
        use std::sync::mpsc;
        const CONNECTION_ATTEMPT_DELAY: std::time::Duration =
            std::time::Duration::from_millis(250);

        let (tx, rx) = mpsc::channel::<
            Result<(std::net::TcpStream, std::net::SocketAddr), std::io::Error>,
        >();
        let mut spawned = 0usize;
        for (i, addr) in addrs.iter().enumerate() {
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
        if let Some(conn) = self.connection_pool.get_tcp(host, port) {
            debug!("reusing pooled TCP connection to {}:{}", host, port);
            return Ok(conn);
        }

        let _addr_str = format!("{}:{}", host, port);

        // Resolve addresses with optional DNS timeout.
        // A process-wide DNS cache (TTL 60s) avoids repeated lookups for the
        // same host. Disabled when --no-dns-cache is set.
        let addresses: Vec<std::net::SocketAddr> = {
            // 审查 §3.4-A8：缓存查找与超时解析此前在此整段复制 dns.rs 的
            // 实现（DRY 违例，改一处漏一处）——改调 dns::cache_lookup /
            // dns::resolve_with_timeout 单点实现（后者含 resolver 线程
            // 并发上限）。
            let cached = if !self.config.no_dns_cache {
                crate::dns::cache_lookup(host, port)
            } else {
                None
            };
            match cached {
                Some(addrs) => {
                    debug!("DNS cache hit for {}:{}", host, port);
                    addrs
                }
                None => {
                    let timeout = self.config.dns_timeout.or(self.config.timeout);
                    let collected = crate::dns::resolve_with_timeout(host, port, timeout)
                        .map_err(RetrieveError::Protocol)?;
                    // Store in cache (unless disabled)
                    if !self.config.no_dns_cache && !collected.is_empty() {
                        crate::dns::cache_insert(host, port, collected.clone());
                    }
                    collected
                }
            }
        };

        if addresses.is_empty() {
            return Err(RetrieveError::Protocol(WgetError::HostNotFound(
                host.to_string(),
            )));
        }

        // Filter addresses based on address family settings
        log::debug!(
            "IPv4 filter: {}, IPv6 filter: {}",
            self.config.force_ipv4,
            self.config.force_ipv6
        );
        log::debug!("Before filter: {:?}", addresses);
        let filtered_addresses: Vec<std::net::SocketAddr> = addresses
            .into_iter()
            .filter(|addr| {
                if self.config.force_ipv4 {
                    matches!(addr, std::net::SocketAddr::V4(_))
                } else if self.config.force_ipv6 {
                    matches!(addr, std::net::SocketAddr::V6(_))
                } else {
                    true
                }
            })
            .collect();
        log::debug!("After filter: {:?}", filtered_addresses);

        // Apply prefer_family ordering
        let mut sorted_addresses = filtered_addresses;
        match self.config.prefer_family {
            ut_core::AddressFamily::Ipv4 | ut_core::AddressFamily::PreferIpv4 => {
                sorted_addresses.sort_by(|a, b| {
                    let a_is_v4 = matches!(a, std::net::SocketAddr::V4(_));
                    let b_is_v4 = matches!(b, std::net::SocketAddr::V4(_));
                    b_is_v4.cmp(&a_is_v4) // IPv4 first
                });
            }
            ut_core::AddressFamily::Ipv6 | ut_core::AddressFamily::PreferIpv6 => {
                sorted_addresses.sort_by(|a, b| {
                    let a_is_v6 = matches!(a, std::net::SocketAddr::V6(_));
                    let b_is_v6 = matches!(b, std::net::SocketAddr::V6(_));
                    b_is_v6.cmp(&a_is_v6) // IPv6 first
                });
            }
            ut_core::AddressFamily::Unspecified => {}
        }

        if sorted_addresses.is_empty() {
            return Err(RetrieveError::Protocol(WgetError::Other(
                if self.config.force_ipv4 {
                    format!("no IPv4 addresses found for {}", host)
                } else if self.config.force_ipv6 {
                    format!("no IPv6 addresses found for {}", host)
                } else {
                    format!("no addresses found for {}", host)
                },
            )));
        }

        // Connect-time SSRF protection: when --block-private-redirects is
        // set, also check the RESOLVED address of every connection target,
        // not just literal IPs in the redirect Location. A redirect to
        // `http://internal.corp/` (hostname resolving to 169.254.169.254)
        // or a DNS-rebinding host never matches the literal-IP check in
        // the redirect handler — here the hostname has become a concrete
        // socket address, so this is the single choke point that catches
        // all connection targets (initial URL, redirects, recursive).
        // Pin 语义（架构 SS-2）：下面的私网校验与本次连接遍历的是同一
        // `sorted_addresses` 列表——"校验过的地址即连接的地址"，解析
        // 结果不存在二次重解析窗口。
        if self.config.block_private_redirects {
            for addr in &sorted_addresses {
                if is_private_ip(&addr.ip()) {
                    warn!(
                        "SSRF risk: {} resolves to private/loopback IP {}",
                        host,
                        addr.ip()
                    );
                    eprintln!(
                        "utwget: WARNING: {} resolves to private/loopback IP {} (potential SSRF); blocked by --block-private-redirects",
                        host,
                        addr.ip()
                    );
                    return Err(RetrieveError::Protocol(WgetError::Other(
                        format!(
                            "connection to private/loopback address {} (host {}) blocked (--block-private-redirects)",
                            addr.ip(),
                            host
                        ),
                    )));
                }
            }
        }

        // Try to connect to each address
        let connect_timeout = self.config.connect_timeout.or(self.config.timeout);
        let mut last_error = None;

        // 审查 P2-3.3：Happy Eyeballs 并行建连（≥2 地址时）。单地址或
        // 线程 spawn 失败（Err(None)）退回顺序路径。
        if sorted_addresses.len() > 1 {
            match Self::connect_happy_eyeballs(
                &sorted_addresses,
                connect_timeout,
                self.config.bind_address.as_deref(),
            ) {
                Ok((stream, addr)) => {
                    self.last_server_ip.set(Some(addr.ip().to_string()));
                    if let Some(timeout) = self.config.read_timeout.or(self.config.timeout) {
                        stream
                            .set_read_timeout(Some(timeout))
                            .map_err(RetrieveError::Io)?;
                    }
                    if let Some(timeout) = self.config.timeout {
                        stream
                            .set_write_timeout(Some(timeout))
                            .map_err(RetrieveError::Io)?;
                    }
                    return Ok(stream);
                }
                Err(Some(e)) => {
                    return Err(RetrieveError::Protocol(WgetError::SocketError(e)));
                }
                Err(None) => {}
            }
        }

        for addr in sorted_addresses {
            debug!("trying to connect to {}", addr);
            // (on success the address is recorded below for WARC-IP-Address)

            // Apply bind address if set: create a socket, bind to the
            // specified local address, then connect to the remote.
            let stream_result = if let Some(ref bind_addr) = self.config.bind_address {
                debug!(
                    "--bind-address={} requested for connection to {}",
                    bind_addr, addr
                );
                Self::connect_with_bind(&addr, bind_addr, connect_timeout)
            } else if let Some(timeout) = connect_timeout {
                std::net::TcpStream::connect_timeout(&addr, timeout)
            } else {
                std::net::TcpStream::connect(addr)
            };

            match stream_result {
                Ok(stream) => {
                    // Record the reached server IP for WARC-IP-Address (8.1-2).
                    self.last_server_ip.set(Some(addr.ip().to_string()));

                    // Apply read timeout if set
                    if let Some(timeout) = self.config.read_timeout.or(self.config.timeout) {
                        stream
                            .set_read_timeout(Some(timeout))
                            .map_err(RetrieveError::Io)?;
                    }

                    // Apply write timeout (using same timeout value)
                    if let Some(timeout) = self.config.timeout {
                        stream
                            .set_write_timeout(Some(timeout))
                            .map_err(RetrieveError::Io)?;
                    }

                    return Ok(stream);
                }
                Err(e) => {
                    last_error = Some(e);
                    // 上一行刚 last_error = Some(e)，但用 if let 而非 unwrap
                    // 让编译器类型推导更稳健，避免 review 提到的 unwrap 残留。
                    if let Some(ref le) = last_error {
                        debug!("failed to connect to {}: {}", addr, le);
                    }
                }
            }
        }

        Err(RetrieveError::Protocol(WgetError::SocketError(
            last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "connection failed")
            }),
        )))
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
        // 审查 §3.4-A4：CONNECT 握手下沉 net::proxy 单一实现（与 H2、
        // FTPS 路径共享读取/校验/leftover 语义）。凭据优先级保持：
        // --proxy-user/--proxy-password 先、URL 内嵌代理 userinfo 兜底
        // （wget initialize_proxy_configuration, http.c:2021-2052）。
        let leftover = ut_net::proxy::establish_tunnel_on_stream(
            stream,
            host,
            port,
            proxy_user,
            proxy_password,
        )
        .map_err(|e| RetrieveError::Protocol(WgetError::Other(format!("proxy CONNECT: {}", e))))?;

        // 审查 §4.6-L23：恶意代理在 CONNECT 响应头后注入的字节若继续
        // 送入 TLS 握手，握手输入被污染——fail-closed（与 H2 路径一致）。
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
    /// CL 读满后的超发探测（审查 §4.2-H1/S4）：socket 级 MSG_PEEK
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
