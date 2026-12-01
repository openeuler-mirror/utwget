//! TCP connection utilities.
//!
//! This module provides functions for establishing TCP connections with:
//!
//! - Configurable timeouts
//! - Address family filtering (IPv4/IPv6)
//! - Optional local address binding
//! - Multi-address resolution and connection attempts

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::dns::DnsError;
use crate::transport::TcpTransport;
use ut_core::AddressFamily;

/// Establishes a TCP connection to a host.
///
/// This function resolves the hostname to one or more IP addresses,
/// filters them by the requested address family, and attempts to
/// connect to each address until one succeeds.
///
/// # Arguments
///
/// * `host` - The hostname to connect to.
/// * `port` - The port number to connect to.
/// * `family` - The address family preference (IPv4, IPv6, or unspecified).
/// * `timeout` - Connection timeout for each address attempt.
/// * `bind_address` - Optional local address to bind for the connection.
///
/// # Returns
///
/// A `TcpStream` connected to the host on success.
///
/// # Errors
///
/// Returns a `ConnectError` if:
/// - DNS resolution fails
/// - All resolved addresses fail to connect
///
/// # Example
///
/// ```ignore
/// use std::time::Duration;
/// use ut_core::AddressFamily;
///
/// let stream = connect_to_host(
///     "example.com",
///     443,
///     AddressFamily::Unspecified,
///     Duration::from_secs(30),
///     None,
/// )?;
/// ```
pub fn connect_to_host(
    host: &str,
    port: u16,
    family: AddressFamily,
    timeout: Duration,
    bind_address: Option<std::net::IpAddr>,
) -> Result<TcpStream, ConnectError> {
    let addrs = resolve_addresses(host, port, family)?;

    if addrs.is_empty() {
        return Err(ConnectError::DnsFailed(DnsError::HostNotFound(
            host.to_string(),
        )));
    }

    let mut last_err = None;

    for addr in &addrs {
        match connect_single(addr, timeout, bind_address) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                log::debug!("connect to {} failed: {}", addr, e);
                last_err = Some(e);
            }
        }
    }

    Err(ConnectError::AllAddressesFailed {
        host: host.to_string(),
        tried: addrs.len(),
        last_error: last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "no addresses available")
        }),
    })
}

/// Resolves a hostname to socket addresses with address family filtering.
///
/// # Arguments
///
/// * `host` - The hostname to resolve.
/// * `port` - The port number to associate with addresses.
/// * `family` - The address family to filter by.
///
/// # Returns
///
/// A vector of `SocketAddr` values matching the address family.
///
/// # Errors
///
/// Returns a `ConnectError` if resolution fails or returns no matching addresses.
fn resolve_addresses(
    host: &str,
    port: u16,
    family: AddressFamily,
) -> Result<Vec<SocketAddr>, ConnectError> {
    let addr = format!("{}:{}", host, port);
    let mut addrs: Vec<SocketAddr> = (addr.as_str(), 0u16)
        .to_socket_addrs()
        .map_err(|e| ConnectError::DnsFailed(DnsError::ResolveFailed {
            host: host.to_string(),
            detail: e.to_string(),
        }))?
        .filter(|a| matches_family(a, family))
        .map(|mut a| {
            a.set_port(port);
            a
        })
        .collect();

    // Sort to prefer the right address family
    match family {
        AddressFamily::PreferIpv4 => addrs.sort_by(|a, b| {
            use std::net::IpAddr::{V4, V6};
            match (&a.ip(), &b.ip()) {
                (V4(_), V6(_)) => std::cmp::Ordering::Less,
                (V6(_), V4(_)) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            }
        }),
        AddressFamily::PreferIpv6 => addrs.sort_by(|a, b| {
            use std::net::IpAddr::{V4, V6};
            match (&a.ip(), &b.ip()) {
                (V6(_), V4(_)) => std::cmp::Ordering::Less,
                (V4(_), V6(_)) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            }
        }),
        _ => {}
    }

    if addrs.is_empty() {
        return Err(ConnectError::DnsFailed(DnsError::NoAddresses {
            host: host.to_string(),
            port,
        }));
    }

    Ok(addrs)
}

/// Checks if a socket address matches the requested address family.
///
/// # Arguments
///
/// * `addr` - The socket address to check.
/// * `family` - The address family to match against.
///
/// # Returns
///
/// `true` if the address matches the family filter.
fn matches_family(addr: &SocketAddr, family: AddressFamily) -> bool {
    use std::net::IpAddr::{V4, V6};
    match (addr.ip(), family) {
        (V4(_), AddressFamily::Ipv4) => true,
        (V6(_), AddressFamily::Ipv6) => true,
        (V4(_), AddressFamily::Ipv6) => false,
        (V6(_), AddressFamily::Ipv4) => false,
        // Prefer variants accept all addresses (sorting handles preference)
        (_, AddressFamily::PreferIpv4) => true,
        (_, AddressFamily::PreferIpv6) => true,
        (_, AddressFamily::Unspecified) => true,
    }
}

/// Establishes a TCP connection to a single address.
///
/// If a bind address is specified and compatible with the target address,
/// the connection will be made from that local address.
///
/// # Arguments
///
/// * `addr` - The socket address to connect to.
/// * `timeout` - Connection timeout.
/// * `bind_address` - Optional local address to bind.
///
/// # Returns
///
/// A `TcpStream` on success, or an I/O error on failure.
/// Establishes a TCP connection to `remote`, binding the local socket to
/// `bind_addr` first. Used by `--bind-address`.
///
/// This is the SINGLE socket-level bind+connect implementation for the
/// whole workspace (架构 M2：此前 retriever 用约 200 行裸 libc 复制了
/// 一份，net 层却 warn 后忽略 bind——两条路径行为分叉。现在 retriever
/// 与 net 的 connect_single 都走这里).
///
/// Uses `libc` syscalls to create a socket, bind, then connect with an
/// optional timeout (non-blocking connect + poll + SO_ERROR, restoring
/// blocking mode afterwards).
///
/// # Arguments
///
/// * `remote` - The target address (its family selects the socket domain).
/// * `bind_addr` - Local bind address as a string. A bare IP is accepted
///   (port 0, OS-assigned); a family mismatch with `remote` falls back to
///   the wildcard address of the remote's family.
/// * `timeout` - Optional connect timeout; `None` blocks indefinitely.
///
/// # Returns
///
/// A connected, blocking `TcpStream` on success.
///
/// # Errors
///
/// Returns the underlying `io::Error` on parse/bind/connect/poll failure.
pub fn connect_with_bind(
    remote: &SocketAddr,
    bind_addr: &str,
    timeout: Option<Duration>,
) -> io::Result<TcpStream> {
    // Parse the bind address. If no port is given, use port 0 (OS picks).
    let bind: SocketAddr = match bind_addr.parse() {
        Ok(a) => a,
        Err(_) => {
            // Try as host:port or just host (port 0)
            let addr = format!("{}:0", bind_addr);
            addr.parse().map_err(|e: std::net::AddrParseError| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid bind address: {}", e))
            })?
        }
    };

    // Use a SocketAddr in the same family as the remote.
    let bind = match remote {
        SocketAddr::V4(_) => match bind {
            SocketAddr::V4(_) => bind,
            SocketAddr::V6(_) => {
                // Fall back to 0.0.0.0:0
                "0.0.0.0:0".parse().unwrap()
            }
        },
        SocketAddr::V6(_) => match bind {
            SocketAddr::V6(_) => bind,
            SocketAddr::V4(_) => {
                // Fall back to [::]:0
                "[::]:0".parse().unwrap()
            }
        },
    };

    // Create socket via libc, bind, connect, then wrap as TcpStream.
    unsafe {
        let domain = if remote.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
        let fd = libc::socket(domain, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Bind — 在 match 分支内完成内存复制，避免局部 sockaddr 变量
        // 离开作用域后产生悬垂指针 (dangling pointer) 导致 UB。
        let mut bind_storage: [u8; 128] = [0u8; 128];
        let bind_len: libc::socklen_t = match &bind {
            SocketAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as u16;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() };
                let sa_len = std::mem::size_of::<libc::sockaddr_in>();
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in as *const u8,
                    bind_storage.as_mut_ptr(),
                    sa_len,
                );
                sa_len as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as u16;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_addr.s6_addr = v6.ip().octets();
                let sa_len = std::mem::size_of::<libc::sockaddr_in6>();
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in6 as *const u8,
                    bind_storage.as_mut_ptr(),
                    sa_len,
                );
                sa_len as libc::socklen_t
            }
        };

        if libc::bind(fd, bind_storage.as_ptr() as *const libc::sockaddr, bind_len) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }

        // Connect — 同样在 match 分支内完成复制
        let mut remote_storage: [u8; 128] = [0u8; 128];
        let remote_len: libc::socklen_t = match remote {
            SocketAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as u16;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() };
                let sa_len = std::mem::size_of::<libc::sockaddr_in>();
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in as *const u8,
                    remote_storage.as_mut_ptr(),
                    sa_len,
                );
                sa_len as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as u16;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_addr.s6_addr = v6.ip().octets();
                let sa_len = std::mem::size_of::<libc::sockaddr_in6>();
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in6 as *const u8,
                    remote_storage.as_mut_ptr(),
                    sa_len,
                );
                sa_len as libc::socklen_t
            }
        };

        // Set non-blocking if timeout is set
        if timeout.is_some() {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let conn_ret = libc::connect(
            fd,
            remote_storage.as_ptr() as *const libc::sockaddr,
            remote_len,
        );

        if conn_ret < 0 {
            let errno = *libc::__errno_location();
            if timeout.is_some() && (errno == libc::EINPROGRESS || errno == libc::EWOULDBLOCK) {
                // Wait for connect with poll
                let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                // is_some() 已检查过；用 if let 让编译器知道 timeout 在该分支内非 None，
                // 避免 unwrap 残留。
                // u128 毫秒数必须 clamp 到 c_int 正域：无界截断会把极大
                // 的 --connect-timeout（如 u64::MAX ms）变成负数，而
                // poll() 的负超时语义是"永久阻塞"（arch 4.3）。
                let timeout_ms = if let Some(t) = timeout {
                    t.as_millis().min(libc::c_int::MAX as u128) as libc::c_int
                } else {
                    unreachable!("timeout.is_some() guarded above")
                };
                let poll_ret = libc::poll(&mut pfd, 1, timeout_ms);
                if poll_ret <= 0 {
                    libc::close(fd);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connect with bind timed out",
                    ));
                }
                // Check for errors
                let mut soerr: libc::c_int = 0;
                let mut soerr_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let getsockopt_ret = libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut soerr as *mut _ as *mut libc::c_void,
                    &mut soerr_len,
                );
                if getsockopt_ret < 0 || soerr != 0 {
                    libc::close(fd);
                    let errno = if soerr != 0 { soerr } else { io::Error::last_os_error().raw_os_error().unwrap_or(0) };
                    return Err(io::Error::from_raw_os_error(errno));
                }
            } else {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
        }

        // Restore blocking mode
        if timeout.is_some() {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }

        // Convert fd to TcpStream
        use std::os::unix::io::FromRawFd;
        Ok(TcpStream::from_raw_fd(fd))
    }
}

fn connect_single(
    addr: &SocketAddr,
    timeout: Duration,
    bind_address: Option<std::net::IpAddr>,
) -> io::Result<TcpStream> {
    if let Some(bind) = bind_address {
        let bind_compatible = match (bind, addr) {
            (std::net::IpAddr::V4(_), SocketAddr::V4(_)) => Some(bind),
            (std::net::IpAddr::V6(_), SocketAddr::V6(_)) => Some(bind),
            _ => None,
        };

        if let Some(bind_addr) = bind_compatible {
            // Real bind support via the shared libc implementation (架构
            // M2)：此前此路径 warn 后忽略 bind，与 retriever 的行为分叉。
            return connect_with_bind(addr, &bind_addr.to_string(), Some(timeout));
        }
    }

    let stream = TcpStream::connect_timeout(addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Error type for TCP connection operations.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// DNS resolution failed.
    #[error("DNS resolution failed: {0}")]
    DnsFailed(#[from] DnsError),

    /// All resolved addresses failed to connect.
    #[error("all {tried} addresses failed for {host}: {last_error}")]
    AllAddressesFailed {
        /// The hostname that was being connected to.
        host: String,
        /// Number of addresses that were tried.
        tried: usize,
        /// The last error encountered.
        last_error: io::Error,
    },
}

/// Establishes a TCP connection and returns a `TcpTransport`.
///
/// This is a convenience function that wraps [`connect_to_host`] and
/// creates a `TcpTransport` from the resulting stream.
///
/// # Arguments
///
/// * `host` - The hostname to connect to.
/// * `port` - The port number to connect to.
/// * `family` - The address family preference.
/// * `timeout` - Connection timeout.
/// * `bind_address` - Optional local address to bind.
///
/// # Returns
///
/// A `TcpTransport` on success, or a `ConnectError` on failure.
pub fn connect_to_host_transport(
    host: &str,
    port: u16,
    family: AddressFamily,
    timeout: Duration,
    bind_address: Option<std::net::IpAddr>,
) -> Result<TcpTransport, ConnectError> {
    let stream = connect_to_host(host, port, family, timeout, bind_address)?;
    Ok(TcpTransport::new(stream))
}
