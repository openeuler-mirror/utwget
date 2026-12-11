//! HTTP/2 protocol support.
//!
//! This module provides HTTP/2 client implementation using the `h2` crate.
//! HTTP/2 offers significant performance improvements over HTTP/1.1 through:
//! - Binary framing with streams and multiplexing
//! - Header compression (HPACK)
//! - Server push
//! - Stream priorities
//!
//! # Async 边界声明（审查 §3.4）
//!
//! 本模块是 workspace 中**唯一**的 tokio/async 消费者（`http2` feature
//! 门控）。其余全部代码路径——HTTP/1.1、FTP/FTPS、DNS、TLS、文件 IO
//! ——均为同步阻塞模型，不接触任何 runtime。原因：h2 crate 只提供
//! async API，而 wget 的并发度天然有限（`-j` worker 数），不值得为
//! H2 之外的路径引入 async 传染。
//!
//! 同步世界经 `shared_h2_runtime()`（本模块底部的 `OnceLock<Runtime>`
//! 单例）+ `runtime.block_on(...)` 桥接进入本模块。规则：
//!
//! 1. **tokio 依赖不得泄漏出本模块**（及其在 retriever 的
//!    `h2_integration.rs` 桥接层）——其他 crate 的 Cargo.toml 不出现
//!    tokio；`async fn`/`.await` 不出现在本模块之外。
//! 2. 同步线程内 `block_on` 会独占调度线程：调用方（worker 线程）
//!    本就是"一线程一请求"的阻塞模型，此代价可接受；禁止在 runtime
//!    线程内再 `block_on`（本模块已在桥接点防御性检测）。
//! 3. "连接复用"概念因此分裂为两个池：H1 走 retriever 的
//!    `tls_pool.rs`（阻塞 socket，空闲 300s + MSG_PEEK 探活），H2 走
//!    `h2_integration.rs` 的 `H2ConnectionPool`（LRU 8 条 + in-flight
//!    感知驱逐）。这是 H1/H2 传输类型不可互通的结构性结果（与上文
//!    TLS 三处封装同因），池**策略**组件化见审查报告 §3.5。
//!
//! # Features
//!
//! - Connection coalescing
//! - Stream multiplexing
//! - Header compression
//! - Flow control
//! - TLS with ALPN negotiation
//!
//! # Limitations
//!
//! - Server push is not currently supported
//! - Stream priorities are not implemented
//!
//! # Features
//!
//! - Connection coalescing
//! - Stream multiplexing
//! - Header compression
//! - Flow control
//! - TLS with ALPN negotiation
//!
//! # Limitations
//!
//! - Server push is not currently supported
//! - Stream priorities are not implemented

// TLS 管道架构决策（架构 M5，2026-09-17 复核）：
// workspace 存在三处 rustls 封装——ut-net（同步 + Transport 抽象，支持
// poll 超时/peek/is_alive）、ut-ftp/ftps（同步 + 直连 TcpStream，需要
// conn.reader()/writer() 的字节级精确控制以满足 FTP 控制通道"逐字节
// 读响应、不越过头部边界"的语义，并向数据连接注入缓存的 ClientConfig
// Arc 以实现 --ftps-resume-ssl）、ut-http/h2（tokio-rustls 异步）。
// TLS **配置**构建已统一走 net::RustlsConnector::build_config 单源；
// 握手/流封装的差异是结构性的（async/sync 分裂 + FTP 字节级语义 +
// 会话恢复注入），强行合并需要 net 暴露 Connection 内部或重写 FTP
// 响应读取，回归风险大于约百行重复的收益。决策：维持三处封装，
// 仅配置单源。

use std::sync::Arc;

use bytes::Bytes;
pub use h2::client;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Request, Response};
use rustls::ClientConfig;
use std::sync::OnceLock;
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio_rustls::TlsConnector;

/// 审查 §4.3：h2 API 的错误此前全是 `Box<dyn Error>`——调用方
///（h2_integration）只能 `downcast_ref::<io::Error>()` 靠运行时类型
/// 识别超时，类型化信息全丢。统一为类型化错误；`io::Error` 作
/// `#[from]` 保留底层 kind（TimedOut 归类仍可行）。
#[derive(Debug)]
pub enum H2Error {
    /// 底层 I/O 错误（含 connect/timeout 的 TimedOut kind）。
    Io(std::io::Error),
    /// TCP/TLS/HTTP-2 握手失败。
    Handshake(String),
    /// 连接建立失败（含 async 上下文误用）。
    Connect(String),
    /// 协议层失败（server 无 h2、流重置等）。
    Protocol(String),
}

impl std::fmt::Display for H2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H2Error::Io(e) => write!(f, "{}", e),
            H2Error::Handshake(s) => write!(f, "handshake failed: {}", s),
            H2Error::Connect(s) => write!(f, "connect failed: {}", s),
            H2Error::Protocol(s) => write!(f, "protocol error: {}", s),
        }
    }
}

impl std::error::Error for H2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            H2Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for H2Error {
    fn from(e: std::io::Error) -> Self {
        H2Error::Io(e)
    }
}

impl From<h2::Error> for H2Error {
    fn from(e: h2::Error) -> Self {
        H2Error::Protocol(e.to_string())
    }
}

impl From<rustls::pki_types::InvalidDnsNameError> for H2Error {
    fn from(e: rustls::pki_types::InvalidDnsNameError) -> Self {
        H2Error::Handshake(format!("invalid server name: {}", e))
    }
}

impl From<&str> for H2Error {
    fn from(s: &str) -> Self {
        H2Error::Protocol(s.to_string())
    }
}

impl From<String> for H2Error {
    fn from(s: String) -> Self {
        H2Error::Protocol(s)
    }
}

/// h2 API 的统一错误别名。
pub type H2Result<T> = Result<T, H2Error>;

impl H2Error {
    /// 是否为超时（调用方按 ReadTimeout/ConnectionTimeout 归类）。
    pub fn is_timeout(&self) -> bool {
        matches!(self, H2Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut)
    }
}

/// Shared global tokio runtime for HTTP/2 operations.
/// Using a single runtime avoids creating one per H2Client, which would
/// spawn a fresh thread pool each time.
static H2_RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Whether the current thread is executing inside a tokio runtime context.
///
/// All `H2Client` / `H2BodyStream` APIs are a synchronous facade over the
/// shared process-wide runtime: calling them from WITHIN an async context
/// would make `block_on` panic ("Cannot start a runtime from within a
/// runtime"). Entry points check this helper and return an error /
/// degraded result instead of panicking (review bug#12).
pub fn is_inside_async_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
}

/// 获取共享 H2 tokio runtime，或在不存在时创建。
///
/// 代码审查 S5：原 3 处 .expect("failed to create H2 runtime") 在系统资源
/// 耗尽时会 panic。现在统一返回 Result，调用方可优雅降级。
fn h2_runtime_or_err() -> H2Result<&'static Runtime> {
    if let Some(rt) = H2_RUNTIME.get() {
        return Ok(rt);
    }
    // 审查 P2-3.14：worker 数从固定 2 提升为可用核数（封顶 8）——
    // 全部 H2 连接驱动任务 + 被 block_on 的 future 共享这些线程，
    // 2 线程在多主机并行递归下易饱和（is_healthy 的 500ms poll_ready
    // cap 高负载下假阴性误杀连接）。块内 block_on 仍独占线程，但
    // 驱动任务有独立余量。
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    let _ = H2_RUNTIME.set(rt); // 竞争时 set 失败方持有的 Runtime 随 `let _` 正常 drop，无泄漏
    Ok(H2_RUNTIME.get().expect("runtime was just set"))
}

/// Returns the process-wide tokio runtime shared by all HTTP/2 code.
///
/// Single source of truth: both `ut-http` (client) and `ut-retriever`
/// (integration layer) drive their H2 work on THIS runtime (arch 6.3-3:
/// previously each crate lazily built its own 2-worker runtime).
pub fn shared_h2_runtime() -> H2Result<&'static Runtime> {
    h2_runtime_or_err()
}

/// HTTP/2 client for making requests.
pub struct H2Client {
    /// The h2 send-request handle.
    sender: SendRequest<Bytes>,
    /// Tokio runtime for async operations. This is a static reference
    /// to a shared runtime, avoiding one-runtime-per-connection overhead.
    runtime: &'static tokio::runtime::Runtime,
    /// 协议审查 K1：响应头/body 读取超时（--read-timeout/--timeout）。
    /// 此前 h2 的 response await 与 body 读取全部无界——静默服务器可以
    /// 无限挂死下载。`None` 保持无界（与未配置超时的 HTTP/1.1 路径一致）。
    read_timeout: Option<std::time::Duration>,
    /// 协议审查 K2：在途 body 流计数。每个经 `body_stream` 产出的
    /// H2BodyStream 持有同一个计数器（创建 +1，drop -1）；连接池驱逐
    /// 时跳过仍有在途流的连接，避免 LRU 淘汰切断正在消费的 body。
    inflight_bodies: Arc<std::sync::atomic::AtomicUsize>,
}

impl H2Client {
    /// Create a new HTTP/2 client from an existing sender.
    ///
    /// This is used when the connection is established externally (e.g., through a proxy tunnel).
    ///
    /// # Arguments
    ///
    /// * `sender` - An existing h2 SendRequest handle.
    /// * `read_timeout` - Timeout for response head/body reads (None = unbounded).
    ///
    /// # Returns
    ///
    /// A new `H2Client` instance.
    pub fn from_sender(
        sender: SendRequest<Bytes>,
        read_timeout: Option<std::time::Duration>,
    ) -> H2Result<Self> {
        // Use a shared global runtime to avoid creating one per connection.
        let runtime: &'static tokio::runtime::Runtime = h2_runtime_or_err()?;
        Ok(H2Client {
            sender,
            runtime,
            read_timeout,
            inflight_bodies: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Create a new HTTP/2 client connected to the given host and port.
    ///
    /// Performs a TLS handshake using the supplied `rustls::ClientConfig`
    /// (which the caller is expected to have configured with ALPN `h2`,
    /// `--no-check-certificate`, custom CAs, client certificates, etc.) and
    /// then the HTTP/2 handshake.
    ///
    /// # Arguments
    ///
    /// * `host` - The target hostname.
    /// * `port` - The target port (typically 443 for HTTPS).
    /// * `tls_config` - A pre-built rustls client config with ALPN `h2` set.
    /// * `connect_timeout` - Cap for TCP connect AND the TLS/HTTP-2 handshakes.
    /// * `read_timeout` - Cap for response head/body reads (None = unbounded).
    ///
    /// # Returns
    ///
    /// A new `H2Client` instance.
    pub fn connect(
        host: &str,
        port: u16,
        tls_config: ClientConfig,
        connect_timeout: Option<std::time::Duration>,
        read_timeout: Option<std::time::Duration>,
    ) -> H2Result<Self> {
        Self::connect_resolved(
            host,
            port,
            None,
            None,
            tls_config,
            connect_timeout,
            read_timeout,
        )
    }

    /// like [`Self::connect`]，但接受调用方**预解析**的 `SocketAddr`。
    ///
    /// 审查 §4.2：H2 直连此前用 tokio 内置解析——DNS 超时策略、缓存
    /// 与 H1 路径（retriever dns::resolve_with_timeout）行为分叉。
    /// retriever 侧解析后传入 `addr`（`None` 回退 tokio 解析）；
    /// `host` 仍用于 TLS SNI。
    ///
    /// 审查 §4.9：`bind` 为本地绑定地址（--bind-address 经
    /// `ut_net::tcp::parse_bind_addr` 预解析），经 tokio `TcpSocket`
    /// 绑定后建连——H2 直连不再忽略本地绑定。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_resolved(
        host: &str,
        port: u16,
        addr: Option<std::net::SocketAddr>,
        bind: Option<std::net::SocketAddr>,
        tls_config: ClientConfig,
        connect_timeout: Option<std::time::Duration>,
        read_timeout: Option<std::time::Duration>,
    ) -> H2Result<Self> {
        if is_inside_async_runtime() {
            // block_on from inside a runtime panics; fail cleanly instead
            // (review bug#12).
            return Err(H2Error::Connect(
                "H2Client::connect is a blocking facade; it must not be \
                 called from within an async runtime context"
                    .into(),
            ));
        }
        let runtime: &'static Runtime = h2_runtime_or_err()?;

        let tls_connector = TlsConnector::from(Arc::new(tls_config));

        // Honor --connect-timeout on the direct connect (the HTTP/1.1 path
        // does; the previous bare connect blocked indefinitely on a
        // black-holed address). IDN hosts are converted to punycode first
        // (M19), matching the TLS path — the previous raw hostname made
        // every IDN HTTP/2 connect fail and fall back to HTTP/1.1.
        // TCP 建连：`bind` 存在时经 tokio TcpSocket 本地绑定（--bind-
        // address，审查 §4.9：H2 直连此前完全忽略本地绑定，注释宣称
        // 「调用方经 addr 完成」但实际未实现）；`addr` 为调用方预解析
        // 的 SocketAddr（None 回退 tokio 内置解析）。
        let remote: std::net::SocketAddr = match addr {
            Some(a) => a,
            None => {
                let s = format!("{}:{}", ut_core::url::to_punycode(host), port);
                s.parse()
                    .map_err(|e| H2Error::Connect(format!("invalid target address: {}", e)))?
            }
        };
        let tcp = match connect_timeout {
            Some(t) => {
                let attempt = runtime.block_on(async {
                    tokio::time::timeout(t, async {
                        match bind {
                            Some(local) => {
                                let socket = if remote.is_ipv4() {
                                    tokio::net::TcpSocket::new_v4()?
                                } else {
                                    tokio::net::TcpSocket::new_v6()?
                                };
                                socket.bind(local)?;
                                socket.connect(remote).await
                            }
                            None => TcpStream::connect(remote).await,
                        }
                    })
                    .await
                });
                match attempt {
                    Ok(r) => r?,
                    Err(_) => {
                        return Err(H2Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "connect timeout",
                        )));
                    }
                }
            }
            None => match bind {
                Some(local) => runtime.block_on(async {
                    let socket = if remote.is_ipv4() {
                        tokio::net::TcpSocket::new_v4()?
                    } else {
                        tokio::net::TcpSocket::new_v6()?
                    };
                    socket.bind(local)?;
                    socket.connect(remote).await
                })?,
                None => runtime.block_on(TcpStream::connect(remote))?,
            },
        };

        // Parse server name for TLS (punycode for IDN hosts)
        let server_name =
            rustls::pki_types::ServerName::try_from(ut_core::url::to_punycode(host).to_string())?;

        // Perform TLS handshake. 协议审查 K1：握手此前无界——connect
        // 超时只覆盖 TCP，静默服务器可把 TLS 握手挂死。同样受
        // connect-timeout 约束。
        let tls_stream = match connect_timeout {
            Some(t) => {
                let attempt = runtime.block_on(async {
                    tokio::time::timeout(t, tls_connector.connect(server_name, tcp)).await
                });
                match attempt {
                    Ok(r) => r?,
                    Err(_) => {
                        return Err(H2Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TLS handshake timed out",
                        )));
                    }
                }
            }
            None => runtime.block_on(tls_connector.connect(server_name, tcp))?,
        };

        // Check if HTTP/2 was negotiated
        let alpn = tls_stream.get_ref().1.alpn_protocol();
        let use_http2 = alpn.map(|p| p == b"h2").unwrap_or(false);

        if !use_http2 {
            return Err(H2Error::Protocol("Server does not support HTTP/2".into()));
        }

        // Perform HTTP/2 handshake (connection preface). 协议审查 K1：
        // 同样受 connect-timeout 约束，防止握手半途挂死。
        let (sender, conn) = match connect_timeout {
            Some(t) => {
                let attempt = runtime.block_on(async {
                    tokio::time::timeout(t, client::handshake(tls_stream)).await
                });
                match attempt {
                    Ok(r) => r?,
                    Err(_) => {
                        return Err(H2Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "HTTP/2 handshake timed out",
                        )));
                    }
                }
            }
            None => runtime.block_on(client::handshake(tls_stream))?,
        };

        // Spawn the connection driver
        runtime.spawn(async move {
            if let Err(e) = conn.await {
                // 库代码走 log 体系（bug#12）；此前 eprintln! 绕过日志
                // 且无类别归属。
                log::error!("HTTP/2 connection error: {}", e);
            }
        });

        Ok(H2Client {
            sender,
            runtime,
            read_timeout,
            inflight_bodies: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Send an HTTP/2 request and receive the response.
    ///
    /// # Arguments
    ///
    /// * `request` - The HTTP request to send (body should be empty, use send_body for body data).
    ///
    /// # Returns
    ///
    /// The HTTP response with body stream and a send stream for body data.
    pub fn send_request(
        &mut self,
        request: Request<()>,
    ) -> H2Result<(Response<RecvStream>, SendStream<Bytes>)> {
        self.send_request_with_end(request, true)
    }

    /// Send a request, with explicit control over END_STREAM.
    ///
    /// `end_of_stream = false` must be used when the request carries a body
    /// that will be sent afterwards via [`Self::send_body`] — sending a
    /// POST/PUT with END_STREAM set and no data makes the server wait for a
    /// body that never arrives (M3).
    pub fn send_request_with_end(
        &mut self,
        request: Request<()>,
        end_of_stream: bool,
    ) -> H2Result<(Response<RecvStream>, SendStream<Bytes>)> {
        if is_inside_async_runtime() {
            return Err(H2Error::Connect(
                "H2Client::send_request_with_end must not be called from \
                 within an async runtime context (block_on would panic)"
                    .into(),
            ));
        }
        let read_timeout = self.read_timeout;
        let fut = async {
            let (response_future, send_stream) =
                self.sender.send_request(request, end_of_stream)?;
            let response = response_future.await?;
            Ok::<_, H2Error>((response, send_stream))
        };
        // 协议审查 K1：响应头接收此前无界——静默服务器可挂死整个下载。
        // 套上 read_timeout（--read-timeout/--timeout）；超时以
        // io::Error(TimedOut) 上抛，调用方按 ReadTimeout 语义归类（可重试）。
        let (response, send_stream) = match read_timeout {
            Some(t) => self
                .runtime
                .block_on(async { tokio::time::timeout(t, fut).await })
                .map_err(|_| {
                    H2Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out waiting for HTTP/2 response head",
                    ))
                })??,
            None => self.runtime.block_on(fut)?,
        };
        Ok((response, send_stream))
    }

    /// Wrap a response body stream as a blocking [`H2BodyStream`].
    pub fn body_stream(&self, recv: RecvStream) -> H2BodyStream {
        H2BodyStream::new_with_timeout(
            recv,
            self.runtime,
            self.read_timeout,
            self.inflight_bodies.clone(),
        )
    }

    /// 协议审查 K2：连接上是否仍有在途 body 流（供连接池驱逐判定）。
    pub fn has_inflight_bodies(&self) -> bool {
        self.inflight_bodies
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0
    }

    /// Check whether the connection is still usable, without sending data.
    ///
    /// Drives `SendRequest::ready()`: it resolves immediately when the
    /// connection can accept a new request and errors when the connection
    /// has been closed or reset (e.g. the peer closed an idle connection).
    /// A 500ms cap guards against a stalled link. Used by the connection
    /// pool to avoid handing out dead connections (M4).
    pub fn is_healthy(&mut self) -> bool {
        use std::future::poll_fn;
        use std::time::Duration;
        if is_inside_async_runtime() {
            // Degraded-but-safe: report unhealthy so the pool evicts this
            // connection instead of panicking on block_on (review bug#12).
            log::warn!("H2Client::is_healthy called from an async runtime context");
            return false;
        }
        self.runtime.block_on(async {
            matches!(
                tokio::time::timeout(
                    Duration::from_millis(500),
                    poll_fn(|cx| self.sender.poll_ready(cx)),
                )
                .await,
                Ok(Ok(()))
            )
        })
    }

    /// Send body data on a stream.
    ///
    /// # Arguments
    ///
    /// * `send_stream` - The send stream to write body data to.
    /// * `body` - The body data to send.
    ///
    /// # Returns
    ///
    /// Ok(()) on success.
    pub fn send_body(&mut self, send_stream: &mut SendStream<Bytes>, body: Bytes) -> H2Result<()> {
        if is_inside_async_runtime() {
            return Err(H2Error::Connect(
                "H2Client::send_body must not be called from within an \
                 async runtime context (block_on would panic)"
                    .into(),
            ));
        }
        self.runtime.block_on(async {
            send_stream.send_data(body, true)?;
            Ok(())
        })
    }
}

// 架构 H-14：无上限的 `read_body()`（整体读入内存，doc 引用的
// read_body_limited 亦不存在）已删除——全仓零调用者，主路径一律经
// H2BodyStream 流式写盘。保留它只留一个"将来被误用即 OOM"的隐患。

/// Streaming reader over an HTTP/2 response body (arch item 2).
///
/// Implements `std::io::Read` by driving `RecvStream::poll_data` through
/// the shared tokio runtime, releasing flow-control capacity for every
/// consumed frame — forgetting the release deadlocks large downloads.
/// Frames larger than the caller's buffer are buffered in `pending`.
pub struct H2BodyStream {
    recv: RecvStream,
    runtime: &'static tokio::runtime::Runtime,
    pending: Option<bytes::Bytes>,
    eof: bool,
    /// 协议审查 K1：单次 body 读取的超时上限（None = 无界）。
    read_timeout: Option<std::time::Duration>,
    /// 协议审查 K2：所属连接的在途 body 计数（drop 时 -1）。
    inflight: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl H2BodyStream {
    /// Test-only constructor without timeout/in-flight tracking.
    #[cfg(test)]
    pub(crate) fn new(recv: RecvStream, runtime: &'static tokio::runtime::Runtime) -> Self {
        H2BodyStream {
            recv,
            runtime,
            pending: None,
            eof: false,
            read_timeout: None,
            inflight: None,
        }
    }

    /// 生产构造路径：带读取超时，并在所属 H2Client 的在途计数上加一
    /// （drop 时减一），让连接池驱逐跳过仍有在途流的连接。
    pub(crate) fn new_with_timeout(
        recv: RecvStream,
        runtime: &'static tokio::runtime::Runtime,
        read_timeout: Option<std::time::Duration>,
        inflight: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        inflight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        H2BodyStream {
            recv,
            runtime,
            pending: None,
            eof: false,
            read_timeout,
            inflight: Some(inflight),
        }
    }
}

impl Drop for H2BodyStream {
    fn drop(&mut self) {
        if let Some(counter) = &self.inflight {
            counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl std::io::Read for H2BodyStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if is_inside_async_runtime() {
            // block_on from inside a runtime panics; surface a clean I/O
            // error instead (review bug#12).
            return Err(std::io::Error::other(
                "H2BodyStream::read must not be called from within an async \
                 runtime context (block_on would panic); drive H2 work from a \
                 plain thread",
            ));
        }
        // Serve the unconsumed tail of the previous frame first.
        if let Some(chunk) = self.pending.as_mut() {
            let n = buf.len().min(chunk.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            if n < chunk.len() {
                *chunk = chunk.slice(n..);
            } else {
                self.pending = None;
            }
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }
        // 协议审查 K1：body 读取此前无界——服务器停止发流时下载永久
        // 挂死。套上 read_timeout；超时以 io::Error(TimedOut) 返回，
        // 经 classify_read_error 归类为可重试的 ReadTimeout。
        let chunk = {
            let fut = async {
                use std::future::poll_fn;
                poll_fn(|cx| self.recv.poll_data(cx)).await
            };
            match self.read_timeout {
                Some(t) => self
                    .runtime
                    .block_on(async { tokio::time::timeout(t, fut).await })
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out waiting for HTTP/2 body data",
                        )
                    })?,
                None => self.runtime.block_on(fut),
            }
        };
        match chunk {
            Some(Ok(data)) => {
                // Release the flow-control window for the FULL frame, even
                // when part of it goes to `pending` — releasing only the
                // copied part deadlocks the peer on large responses.
                let _ = self.recv.flow_control().release_capacity(data.len());
                let n = buf.len().min(data.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.pending = Some(data.slice(n..));
                }
                Ok(n)
            }
            Some(Err(e)) => Err(std::io::Error::other(format!(
                "HTTP/2 body stream error: {}",
                e
            ))),
            None => {
                self.eof = true;
                Ok(0)
            }
        }
    }
}

#[cfg(test)]
mod body_stream_tests {
    // Streaming verification (arch item 2): an in-process h2 server driven
    // over a tokio duplex pair, exercising the H2BodyStream Read impl —
    // multi-frame reads, the pending-tail path (frame > caller buffer),
    // clean EOF, and mid-body connection loss.
    use super::H2BodyStream;
    use bytes::Bytes;
    use std::io::Read;

    fn rt() -> &'static tokio::runtime::Runtime {
        super::h2_runtime_or_err().unwrap()
    }

    /// Drive an h2 server task on `server_io` that answers the first
    /// request with `body` (one send_data, letting h2 frame it) and then
    /// drops the connection.
    fn serve_body(
        server_io: tokio::io::DuplexStream,
        body: Vec<u8>,
        abrupt_close: bool,
        done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        rt().spawn(async move {
            use std::future::poll_fn;
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let _ = request.into_parts().0;
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            eprintln!("[h2-test-server] headers queued");

            if abrupt_close {
                // Send half the body, then drop everything WITHOUT END_STREAM:
                // the client must observe an error, not a clean EOF. Flush
                // first (drive the connection so queued HEADERS/DATA reach
                // the wire) — dropping without flushing kills the connection
                // before the client even sees the headers.
                let half = body.len() / 2;
                let _ = send.send_data(Bytes::from(body[..half].to_vec()), false);
                let flush_deadline =
                    std::time::Instant::now() + std::time::Duration::from_millis(200);
                while std::time::Instant::now() < flush_deadline {
                    // poll_accept stays Pending forever without new requests;
                    // bound each poll so the deadline check actually runs.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(50),
                        poll_fn(|cx| conn.poll_accept(cx)),
                    )
                    .await;
                }
                eprintln!("[h2-test-server] abrupt: half sent, dropping connection");
                drop(send);
                drop(conn);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !done.load(std::sync::atomic::Ordering::SeqCst)
                    && std::time::Instant::now() < deadline
                {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                return;
            }

            // Send the body with the standard reserve/poll_capacity loop.
            // CRITICAL (this is the bug the debug cycle uncovered): h2 frames
            // are only WRITTEN while the server `Connection` is polled — the
            // send loop must drive `conn.poll_accept` concurrently (select!)
            // or the queued HEADERS/DATA frames never reach the wire and the
            // client stalls.
            let mut remaining: &[u8] = &body;
            loop {
                if remaining.is_empty() {
                    break;
                }
                send.reserve_capacity(remaining.len());
                tokio::select! {
                    granted = poll_fn(|cx| send.poll_capacity(cx)) => {
                        match granted {
                            Some(Ok(n)) if n > 0 => {
                                let n = n.min(remaining.len());
                                let chunk = Bytes::from(remaining[..n].to_vec());
                                remaining = &remaining[n..];
                                let last = remaining.is_empty();
                                send.send_data(chunk, last).unwrap();
                            }
                            _ => return,
                        }
                    }
                    // Flush queued frames while waiting for window space.
                    _ = poll_fn(|cx| conn.poll_accept(cx)) => {}
                }
            }
            eprintln!("[h2-test-server] body queued");

            // Hold the connection (poll it so queued frames flush) until the
            // client finished reading: dropping the server duplex half early
            // makes the client driver's ACK write fail with EPIPE — a duplex
            // artifact; real TCP half-closes do not behave this way.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !done.load(std::sync::atomic::Ordering::SeqCst)
                && std::time::Instant::now() < deadline
            {
                // Drive the connection so the queued END_STREAM/DATA flush;
                // bound each poll (poll_accept pends without new requests).
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    poll_fn(|cx| conn.poll_accept(cx)),
                )
                .await;
            }
            eprintln!("[h2-test-server] closing");
        });
    }

    fn client_recv(
        client_io: tokio::io::DuplexStream,
    ) -> (h2::RecvStream, h2::client::SendRequest<Bytes>) {
        // Mirrors production: the pool keeps the H2Client (and its
        // SendRequest) alive while the body streams. Dropping the last
        // SendRequest here would end the connection mid-body.
        rt().block_on(async move {
            let (mut send_req, connection) = h2::client::handshake(client_io).await.unwrap();
            rt().spawn(async move {
                let _ = connection.await;
            });
            eprintln!("[h2-test-client] sending request");
            let request = http::Request::builder()
                .method("GET")
                .uri("https://example.com/")
                .body(())
                .unwrap();
            let (response_future, _) = send_req.send_request(request, true).unwrap();
            eprintln!("[h2-test-client] awaiting response");
            let response = response_future.await.unwrap();
            eprintln!("[h2-test-client] got response");
            (response.into_body(), send_req)
        })
    }

    #[test]
    fn streams_multi_frame_body() {
        let expected: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve_body(server_io, expected.clone(), false, done.clone());
        let (recv, _send_req) = client_recv(client_io);
        let mut stream = H2BodyStream::new(recv, rt());
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, expected);
        drop(_send_req);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn pending_tail_serves_small_buffers() {
        // 100KB body, read through a 1KB buffer: frames larger than the
        // caller's buffer must be buffered in `pending`, not lost.
        let expected: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve_body(server_io, expected.clone(), false, done.clone());
        let (recv, _send_req) = client_recv(client_io);
        let mut stream = H2BodyStream::new(recv, rt());
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, expected);
    }

    #[test]
    fn clean_eof_after_full_body() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve_body(server_io, b"hello h2".to_vec(), false, done.clone());
        let (recv, _send_req) = client_recv(client_io);
        let mut stream = H2BodyStream::new(recv, rt());
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello h2");
        drop(_send_req);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        // Subsequent reads keep returning clean EOF.
        let mut buf = [0u8; 8];
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn abrupt_close_is_an_error_not_silent_short_data() {
        let body: Vec<u8> = vec![7u8; 10_000];
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve_body(server_io, body, true, done.clone());
        let (recv, _send_req) = client_recv(client_io);
        let mut stream = H2BodyStream::new(recv, rt());
        let mut out = Vec::new();
        let result = stream.read_to_end(&mut out);
        drop(_send_req);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(result.is_err(), "expected an error on abrupt close");
    }
}
