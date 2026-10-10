//! TCP connection utilities.
//!
//! This module provides functions for establishing TCP connections with:
//!
//! - Configurable timeouts
//! - Address family filtering (IPv4/IPv6)
//! - Optional local address binding
//! - Multi-address resolution and connection attempts

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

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
/// Parse a `--bind-address` string into a local `SocketAddr` for the
/// given remote (审查 §4.9：H2 直连此前完全忽略 --bind-address，H1/H2
/// 的解析逻辑必须单一来源)。裸 IP 接受（端口 0，OS 分配）；家族与
/// remote 不匹配时回退到 remote 家族的通配地址。
pub fn parse_bind_addr(bind_addr: &str, remote: &SocketAddr) -> io::Result<SocketAddr> {
    // Parse the bind address. If no port is given, use port 0 (OS picks).
    let bind: SocketAddr = match bind_addr.parse() {
        Ok(a) => a,
        Err(_) => {
            // Try as host:port or just host (port 0)
            let addr = format!("{}:0", bind_addr);
            addr.parse().map_err(|e: std::net::AddrParseError| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid bind address: {}", e),
                )
            })?
        }
    };

    // Use a SocketAddr in the same family as the remote.
    Ok(match remote {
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
    })
}

pub fn connect_with_bind(
    remote: &SocketAddr,
    bind_addr: &str,
    timeout: Option<Duration>,
) -> io::Result<TcpStream> {
    let bind = parse_bind_addr(bind_addr, remote)?;

    // Create socket via libc, bind, connect, then wrap as TcpStream.
    unsafe {
        let domain = if remote.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        // SOCK_CLOEXEC（审查 §4.2）：fd 会泄漏给子进程——`-b` 后台
        // 模式 fork 或 askpass 子进程继承所有 socket，连接存续期间
        // 泄漏 fd。Linux 2.6.27+ 支持 socket type | SOCK_CLOEXEC。
        let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        let fd = libc::socket(domain, sock_type, 0);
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
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                };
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
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                };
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
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if timeout.is_some() && (errno == libc::EINPROGRESS || errno == libc::EWOULDBLOCK) {
                // Wait for connect with poll
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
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
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_millis(timeout_ms.max(0) as u64);
                let poll_ret = loop {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    let remain_ms =
                        remaining.as_millis().min(libc::c_int::MAX as u128) as libc::c_int;
                    let r = libc::poll(&mut pfd, 1, remain_ms);
                    if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        // 审查 §4.2：信号中断的 poll 此前与超时混为一谈
                        //（poll_ret <= 0 一律当 TimedOut）——信号驱动的
                        // 进程（SIGCHLD/SIGWINCH）会伪造超时。重试并
                        // 按剩余时间继续。
                        continue;
                    }
                    break r;
                };
                if poll_ret < 0 {
                    let err = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
                if poll_ret == 0 {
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
                    let errno = if soerr != 0 {
                        soerr
                    } else {
                        io::Error::last_os_error().raw_os_error().unwrap_or(0)
                    };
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
