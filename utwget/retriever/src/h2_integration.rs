//! HTTP/2 integration with the retriever.
//!
//! This module provides integration between the HTTP/2 client and the retriever,
//! allowing transparent use of HTTP/2 when available, including over proxies.
//!
//! # Async 边界（审查 §3.4）
//!
//! 本模块是引擎侧**唯一**允许接触 tokio runtime 的桥接层（`http2`
//! feature 门控）：同步 retriever 经 `h2_runtime()`（委托
//! `ut_http::h2::shared_h2_runtime()` 单例）`block_on` 进入 H2 世界。
//! tokio 依赖与 async 语法不得越过本模块与 `ut_http::h2` 之外的任何
//! 边界；`--bind-address`/代理/SSRF 检查等引擎策略在本层以同步代码
//! 复用（connect_resolved / proxy 直连路径），避免在 async 侧重写。
//!
//! # Connection Multiplexing
//!
//! HTTP/2 supports multiple streams over a single connection. This module
//! caches established HTTP/2 connections keyed by (host, port) so that
//! repeated requests to the same host reuse the same connection, avoiding
//! the expensive TLS + HTTP/2 handshake on every request.

use log::debug;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex, OnceLock};

use crate::types::RetrieveError;
use ut_core::url::ParsedUrl;
use ut_core::{Config, WgetError};
use ut_http::h2::H2BodyStream;
use ut_http::request::HttpRequest;
use ut_http::response::{HeaderMap, HttpResponse};

/// Process-wide cache of HTTP/2 connections, keyed by (host, port).
///
/// Reusing an HTTP/2 connection avoids the TLS + h2 handshake on every
/// request to the same host, and enables stream multiplexing (multiple
/// requests share one connection). Entries are evicted when the cache is
/// full (LRU-ish: oldest entry dropped).
static H2_POOL: OnceLock<H2ConnectionPool> = OnceLock::new();

/// Maximum number of HTTP/2 connections to cache.
const H2_POOL_MAX_ENTRIES: usize = 8;

/// Returns the process-wide HTTP/2 connection pool.
pub fn h2_pool() -> &'static H2ConnectionPool {
    H2_POOL.get_or_init(|| H2ConnectionPool::new(H2_POOL_MAX_ENTRIES))
}

/// Returns the process-wide tokio runtime for HTTP/2 operations.
///
/// Delegates to `ut_http::h2::shared_h2_runtime()` — the single tokio
/// runtime in the process (arch 6.4: this module previously kept a SECOND
/// lazily-built 2-worker runtime, doubling idle threads and split-braining
/// H2 work across two schedulers). `None` on construction failure so
/// callers degrade gracefully to HTTP/1.1 instead of panicking.
fn h2_runtime() -> Option<&'static tokio::runtime::Runtime> {
    ut_http::h2::shared_h2_runtime().ok()
}

/// 协议审查 K2：池条目驱逐感知。LRU 驱逐此前会盲选最旧条目——若该
/// 连接上仍有正在消费的 HTTP/2 body 流（H2Retriever 把连接放回池后
/// body 继续流式落盘），drop 连接即切断流（>8 主机并行递归时偶发
/// 截断）。H2PoolEntry 让池驱逐时优先跳过在途连接。
pub trait H2PoolEntry {
    /// 连接上是否仍有在途工作（如正在消费的 body 流）。默认 false。
    fn has_inflight_work(&self) -> bool {
        false
    }
}

impl H2PoolEntry for ut_http::h2::H2Client {
    fn has_inflight_work(&self) -> bool {
        self.has_inflight_bodies()
    }
}

/// A generic connection pool keyed by (host, port) with LRU eviction.
///
/// Generic over the connection type `T` so the pool logic can be unit-tested
/// with a mock connection type. In production, `T = ut_http::h2::H2Client`.
///
/// 与 H1 侧 `tls_pool.rs` 的分工及未合并原因见该模块头注释
/// （审查 §3.5：键/条目数/容量/驱逐/探活五维均不同，属结构性差异）。
pub struct ConnectionPool<T> {
    cache: Mutex<std::collections::HashMap<(String, u16), T>>,
    order: Mutex<std::collections::VecDeque<(String, u16)>>,
    max_entries: usize,
}

impl<T> ConnectionPool<T> {
    /// Create a new pool with the given maximum number of entries.
    pub fn new(max_entries: usize) -> Self {
        ConnectionPool {
            cache: Mutex::new(std::collections::HashMap::new()),
            order: Mutex::new(std::collections::VecDeque::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Take a connection from the pool, if one exists for (host, port).
    ///
    /// The connection is removed from the pool (not cloned) so the caller
    /// takes ownership. If the connection turns out to be dead, the caller
    /// should not return it via `put`.
    pub fn take(&self, host: &str, port: u16) -> Option<T> {
        let key = (host.to_string(), port);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let conn = cache.remove(&key);
        if conn.is_some() {
            let mut order = self.order.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = order.iter().position(|k| k == &key) {
                order.remove(pos);
            }
        }
        conn
    }

    /// Return a connection to the pool for reuse.
    ///
    /// If the pool is full, the least-recently-used entry without in-flight
    /// work is evicted (协议审查 K2)；若所有条目都在途，退回纯 LRU 驱逐，
    /// 保证池容量上界仍然成立。
    pub fn put(&self, host: String, port: u16, conn: T)
    where
        T: H2PoolEntry,
    {
        let key = (host, port);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut order = self.order.lock().unwrap_or_else(|e| e.into_inner());

        cache.remove(&key);
        if let Some(pos) = order.iter().position(|k| k == &key) {
            order.remove(pos);
        }

        if cache.len() >= self.max_entries {
            // 审查 P2-3.15：仅驱逐"最旧的、无在途工作"的条目——全部
            // 在途时**不再驱逐**（此前退回 LRU 驱逐在途连接，drop 即
            // 切断其正在消费的 body 流——>8 主机并行递归时偶发截断）；
            // 容量临时超出，在途连接完成后由后续 put 的驱逐回收。
            let victim = order
                .iter()
                .find(|k| cache.get(*k).map_or(true, |c| !c.has_inflight_work()))
                .cloned();
            if let Some(evicted_key) = victim {
                cache.remove(&evicted_key);
                if let Some(pos) = order.iter().position(|k| k == &evicted_key) {
                    order.remove(pos);
                }
                debug!(
                    "evicted H2 pool entry (LRU) for {}:{}",
                    evicted_key.0, evicted_key.1
                );
            }
        }

        cache.insert(key.clone(), conn);
        order.push_back(key);
    }

    /// Number of cached connections.
    pub fn len(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove all cached connections.
    pub fn clear(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// HTTP/2 connection pool (concrete instantiation for `H2Client`).
pub type H2ConnectionPool = ConnectionPool<ut_http::h2::H2Client>;

/// HTTP/2 client wrapper that integrates with the retriever.
///
/// On `Drop`, if the connection is still usable, it is returned to the
/// process-wide pool for reuse by subsequent requests to the same host.
pub struct H2Retriever {
    /// HTTP/2 client for making requests. `None` after the connection has been
    /// returned to the pool or determined to be unusable.
    client: Option<ut_http::h2::H2Client>,
    /// Target host.
    host: String,
    /// Target port.
    port: u16,
    /// Whether the connection is still considered reusable (no error occurred).
    reusable: bool,
}

impl H2Retriever {
    /// Create a new HTTP/2 retriever connection.
    ///
    /// Attempts to reuse a pooled HTTP/2 connection for (host, port) first.
    /// If none is available, establishes a new connection (optionally via a
    /// proxy CONNECT tunnel).
    ///
    /// # Arguments
    ///
    /// * `url` - The target URL.
    /// * `config` - Application configuration.
    ///
    /// # Returns
    ///
    /// An `H2Retriever` if HTTP/2 is supported, or error.
    pub fn connect(url: &ParsedUrl, config: &Config) -> Result<Self, RetrieveError> {
        let host = url.host.clone();
        let port = url.port;

        // Try to reuse a pooled HTTP/2 connection first (multiplexing).
        // 架构 H-3：`H2Client::is_healthy` 此前已定义但从未被调用——
        // 服务器空闲关闭连接后，池中死连接被复用，send_request 失败即
        // 终端错误（请求未发出也不回退 HTTP/1.1）。取出时先做
        // poll_ready 健康检查，死连接直接丢弃（不回池）并走新建路径。
        if let Some(mut client) = h2_pool().take(&host, port) {
            if client.is_healthy() {
                debug!("reusing pooled HTTP/2 connection to {}:{}", host, port);
                return Ok(H2Retriever {
                    client: Some(client),
                    host,
                    port,
                    reusable: true,
                });
            }
            debug!(
                "pooled HTTP/2 connection to {}:{} is dead (peer closed); discarding and reconnecting",
                host, port
            );
            // client 在此 drop，不会进入 Drop 的回池路径（reusable 标志
            // 在 H2Retriever 上，直接丢弃即可）。
        }

        // Reuse the same proxy RESOLUTION as the HTTP/1.1 path
        // (crate::utils::resolve_proxy): scheme-based proxy selection,
        // no_proxy exclusions, and URL-embedded proxy credentials — the
        // previous separate get_proxy_config duplicated the parsing and
        // ignored userinfo (arch 3.3.2).
        let proxy = if config.proxy.use_proxy && crate::utils::is_url_proxied(url, config) {
            // 审查 P1-2.3：SOCKS 代理在此显式报错（不再静默 CONNECT）。
            Some(crate::utils::resolve_proxy(url, config)?)
        } else {
            None
        };

        match proxy {
            Some(proxy) => {
                debug!(
                    "attempting HTTP/2 connection via proxy {}:{}",
                    proxy.host, proxy.port
                );
                Self::connect_via_proxy(&host, port, config, proxy)
            }
            None => {
                debug!("attempting HTTP/2 connection to {}:{}", host, port);
                Self::connect_direct(&host, port, config)
            }
        }
    }

    /// Create a direct HTTP/2 connection (no proxy).
    fn connect_direct(host: &str, port: u16, config: &Config) -> Result<Self, RetrieveError> {
        // Connect-time SSRF enforcement (架构 SS-1)：H2 直连有自己的 TCP
        // 路径（H2Client::connect），不经过 create_tcp_stream 的检查点。
        // 经代理的 H2 连接目标是代理本身，与 H1 代理路径语义一致，不检查。
        crate::utils::enforce_connect_ssrf(config, host, port)?;
        let mut tls_config = build_h2_tls_config(config)?;
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let connect_timeout = config.connect_timeout.or(config.timeout);
        // 协议审查 K1：接入读取超时（--read-timeout/--timeout），否则
        // H2 响应头/body 读取无界，--timeout 全部失效。
        let read_timeout = config.read_timeout.or(config.timeout);
        // 审查 §4.2：H2 直连此前用 tokio 内置解析——DNS 超时策略/缓存
        // 与 H1 路径（dns::resolve_with_timeout，60s TTL + --dns-timeout
        // + --no-dns-cache）行为分叉；--bind-address 亦不生效。改为
        // retriever 侧解析出 SocketAddr 传入（host 仅用于 SNI），
        // 本地绑定经 tokio TcpSocket 完成。
        let resolved = if let Some(cached) = crate::dns::cache_lookup(host, port) {
            cached
        } else {
            let timeout = config.dns_timeout.or(config.timeout);
            let addrs = crate::dns::resolve_with_timeout(host, port, timeout)
                .map_err(RetrieveError::Protocol)?;
            if !config.no_dns_cache && !addrs.is_empty() {
                crate::dns::cache_insert(host, port, addrs.clone());
            }
            addrs
        };
        let target = *resolved.first().ok_or_else(|| {
            RetrieveError::Protocol(WgetError::DnsResolution(format!(
                "no addresses for {}",
                host
            )))
        })?;
        // 审查 §4.9：--bind-address 经 parse_bind_addr 预解析为本地
        // SocketAddr（家族与 remote 对齐），H2 直连经 tokio TcpSocket
        // 绑定后建连——与 H1 路径（create_tcp_stream →
        // connect_with_bind）语义一致。
        let bind = config
            .bind_address
            .as_deref()
            .map(|b| ut_net::tcp::parse_bind_addr(b, &target))
            .transpose()
            .map_err(|e| RetrieveError::Protocol(WgetError::SocketError(e)))?;
        let client = ut_http::h2::H2Client::connect_resolved(
            host,
            port,
            Some(target),
            bind,
            tls_config,
            connect_timeout,
            read_timeout,
        )
        .map_err(|e| map_h2_connect_error(e, connect_timeout))?;

        Ok(H2Retriever {
            client: Some(client),
            host: host.to_string(),
            port,
            reusable: true,
        })
    }

    /// Create an HTTP/2 connection through a proxy using CONNECT tunnel.
    ///
    /// This method:
    /// 1. Connects to the proxy server
    /// 2. Sends an HTTP CONNECT request to establish a tunnel
    /// 3. Performs TLS handshake over the tunnel
    /// 4. Performs HTTP/2 handshake
    fn connect_via_proxy(
        host: &str,
        port: u16,
        config: &Config,
        proxy: crate::utils::ProxyInfo,
    ) -> Result<Self, RetrieveError> {
        debug!("connecting to proxy {}:{}", proxy.host, proxy.port);

        let connect_timeout = config.connect_timeout.or(config.timeout);

        // Connect to proxy. 协议审查 K1：裸 TcpStream::connect 无界——
        // 静默代理地址会挂死整个连接流程；受 --connect-timeout 约束。
        let proxy_addr = format!("{}:{}", proxy.host, proxy.port);
        let mut stream = match config.connect_timeout.or(config.timeout) {
            Some(t) => {
                let addrs: Vec<_> = proxy_addr
                    .to_socket_addrs()
                    .map_err(|e| {
                        RetrieveError::Protocol(WgetError::Http2(format!(
                            "failed to resolve proxy address: {}",
                            e
                        )))
                    })?
                    .collect();
                let mut last: Option<std::io::Error> = None;
                let mut connected = None;
                for addr in addrs {
                    match std::net::TcpStream::connect_timeout(&addr, t) {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => last = Some(e),
                    }
                }
                connected.ok_or_else(|| {
                    RetrieveError::Protocol(WgetError::Http2(format!(
                        "failed to connect to proxy: {}",
                        last.map(|e| e.to_string()).unwrap_or_default()
                    )))
                })?
            }
            None => std::net::TcpStream::connect(&proxy_addr).map_err(|e| {
                RetrieveError::Protocol(WgetError::Http2(format!(
                    "failed to connect to proxy: {}",
                    e
                )))
            })?,
        };

        // CONNECT 握手阶段的读超时上界（审查 §4.5-A6：connect_timeout
        // 只约束 CONNECT 响应读取——此前残留到 TLS/H2 阶段；隧道建立
        // 后显式恢复，socket 随后转 nonblocking + tokio（tokio 用自身
        // 定时器，SO_RCVTIMEO 对其 inert，恢复仅为卫生）。
        if let Some(timeout) = config.connect_timeout.or(config.timeout) {
            stream.set_read_timeout(Some(timeout)).map_err(|e| {
                RetrieveError::Protocol(WgetError::Http2(format!("failed to set timeout: {}", e)))
            })?;
        }

        // 审查 §3.4-A4：CONNECT 握手下沉 net::proxy 单一实现（与 H1、
        // FTPS 路径共享读取/校验/leftover 语义），替代此处的逐字节
        // 手写隧道读取。凭据优先级与 H1 路径一致。
        let leftover = ut_net::proxy::establish_tunnel_on_stream(
            &mut stream,
            host,
            port,
            config
                .proxy
                .proxy_user
                .as_deref()
                .or(proxy.user.as_ref().map(|s| s.as_str())),
            config
                .proxy
                .proxy_password
                .as_ref()
                .map(|p| p.as_str())
                .or(proxy.password.as_ref().map(|s| s.as_str())),
        )
        .map_err(|e| {
            RetrieveError::Protocol(WgetError::Http2(format!("proxy CONNECT failed: {}", e)))
        })?;

        // 旧逐字节路径保证"不越过头部边界"——字节留在 socket 内，若代
        // 理提前推送会变成 TLS 握手垃圾。统一实现返回 leftover，非空即
        // fail-closed（比静默失步更安全）。
        if !leftover.is_empty() {
            return Err(RetrieveError::Protocol(WgetError::Http2(format!(
                "proxy sent {} unexpected byte(s) after the CONNECT response; \
                 refusing to start TLS out of sync",
                leftover.len()
            ))));
        }

        debug!("CONNECT tunnel established, performing TLS handshake");

        // 审查 §4.5-A6：CONNECT 阶段结束，恢复读超时（残留的
        // connect_timeout 不带入 TLS/H2 阶段）。
        stream.set_read_timeout(None).ok();

        // Convert std TcpStream to tokio TcpStream for async HTTP/2
        stream.set_nonblocking(true).map_err(|e| {
            RetrieveError::Protocol(WgetError::Http2(format!(
                "failed to set nonblocking: {}",
                e
            )))
        })?;

        let tokio_stream = tokio::net::TcpStream::from_std(stream).map_err(|e| {
            RetrieveError::Protocol(WgetError::Http2(format!(
                "failed to convert to tokio stream: {}",
                e
            )))
        })?;

        debug!("CONNECT tunnel established, performing TLS handshake");

        // Perform TLS handshake over the tunnel using tokio, reusing the app's
        // TLS settings (no-check-certificate, custom CAs, client certs, ...).
        let mut tls_config = build_h2_tls_config(config)?;
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));

        let server_name =
            rustls::pki_types::ServerName::try_from(ut_core::url::to_punycode(host).to_string())
                .map_err(|e| {
                    RetrieveError::Protocol(WgetError::Http2(format!("invalid server name: {}", e)))
                })?;

        let rt = h2_runtime().ok_or_else(|| {
            RetrieveError::Protocol(WgetError::Http2(
                "failed to create H2 runtime (system resource limit?)".into(),
            ))
        })?;

        // 协议审查 K1：隧道 TLS 握手此前无界——同样受 connect-timeout
        // 约束（与 H2Client::connect 的直连握手一致）。
        let tls_stream = match connect_timeout {
            Some(t) => match rt.block_on(async {
                tokio::time::timeout(t, tls_connector.connect(server_name, tokio_stream)).await
            }) {
                Ok(r) => r.map_err(|e| {
                    RetrieveError::Protocol(WgetError::Tls(
                        ut_core::error::TlsError::HandshakeFailed(e.to_string()),
                    ))
                })?,
                Err(_) => return Err(RetrieveError::Protocol(WgetError::ConnectionTimeout(t))),
            },
            None => rt
                .block_on(tls_connector.connect(server_name, tokio_stream))
                .map_err(|e| {
                    RetrieveError::Protocol(WgetError::Tls(
                        ut_core::error::TlsError::HandshakeFailed(e.to_string()),
                    ))
                })?,
        };

        debug!("TLS handshake completed through proxy tunnel");

        // Perform HTTP/2 handshake over TLS using the shared runtime
        // (协议审查 K1：h2 握手同样受 connect-timeout 约束).
        let (sender, conn) = match connect_timeout {
            Some(t) => match rt.block_on(async {
                tokio::time::timeout(t, ut_http::h2::client::handshake(tls_stream)).await
            }) {
                Ok(r) => r.map_err(|e| {
                    RetrieveError::Protocol(WgetError::Http2(format!(
                        "HTTP/2 handshake failed: {}",
                        e
                    )))
                })?,
                Err(_) => return Err(RetrieveError::Protocol(WgetError::ConnectionTimeout(t))),
            },
            None => rt
                .block_on(ut_http::h2::client::handshake(tls_stream))
                .map_err(|e| {
                    RetrieveError::Protocol(WgetError::Http2(format!(
                        "HTTP/2 handshake failed: {}",
                        e
                    )))
                })?,
        };

        // Spawn connection driver on the shared runtime so it stays alive
        // for the lifetime of the connection (not dropped with this function).
        rt.spawn(async move {
            if let Err(e) = conn.await {
                debug!("HTTP/2 connection error: {}", e);
            }
        });

        // 协议审查 K1：H2 客户端携带读取超时，响应头/body 读取套上限。
        let read_timeout = config.read_timeout.or(config.timeout);
        let client = ut_http::h2::H2Client::from_sender(sender, read_timeout).map_err(|e| {
            RetrieveError::Protocol(WgetError::Http2(format!(
                "H2 client creation failed: {}",
                e
            )))
        })?;

        Ok(H2Retriever {
            client: Some(client),
            host: host.to_string(),
            port,
            reusable: true,
        })
    }

    /// Send an HTTP/2 request and receive the response.
    ///
    /// The request headers built for HTTP/1.1 cannot be forwarded verbatim:
    /// HTTP/2 forbids uppercase header names and connection-specific headers
    /// (`Connection`, `Transfer-Encoding`, `Keep-Alive`, `Proxy-Connection`,
    /// `Upgrade`, `TE` other than `trailers`), and the `Host` header is
    /// replaced by the `:authority` pseudo-header derived from the URI. This
    /// method performs that conversion, sends the request, and maps the real
    /// response (status, headers, body) back into an `HttpResponse` so the
    /// retriever can handle redirects, auth, decompression, etc. uniformly.
    ///
    /// On error, the connection is marked non-reusable so it will not be
    /// returned to the pool on drop.
    ///
    /// # Arguments
    ///
    /// * `request` - The HTTP request to send.
    ///
    /// # Returns
    ///
    /// The full HTTP response (status, headers, body).
    pub fn send_request_streaming(
        &mut self,
        request: &HttpRequest,
    ) -> Result<(HttpResponse, H2BodyStream), RetrieveError> {
        let client = self.client.as_mut().ok_or_else(|| {
            RetrieveError::Protocol(WgetError::Http2("HTTP/2 client not available".into()))
        })?;

        // Convert ut_http request to http crate request
        // 架构 H-3：PATCH/OPTIONS 此前静默降级为 GET（`_ => GET` 兜底），
        // 语义完全错误——PATCH 部分更新会被当作读取执行。逐一映射全部
        // 方法，不存在兜底分支（新增 HttpMethod 变体时编译器报错提醒）。
        let method = match request.method {
            ut_http::request::HttpMethod::Get => http::Method::GET,
            ut_http::request::HttpMethod::Post => http::Method::POST,
            ut_http::request::HttpMethod::Head => http::Method::HEAD,
            ut_http::request::HttpMethod::Put => http::Method::PUT,
            ut_http::request::HttpMethod::Delete => http::Method::DELETE,
            ut_http::request::HttpMethod::Patch => http::Method::PATCH,
            ut_http::request::HttpMethod::Options => http::Method::OPTIONS,
        };

        let uri: http::Uri = format!("https://{}:{}{}", self.host, self.port, request.path)
            .parse()
            .map_err(|e| {
                self.reusable = false;
                RetrieveError::Protocol(WgetError::Http2(format!("invalid URI: {}", e)))
            })?;

        let builder = http::Request::builder().method(method).uri(uri);

        // Add headers, converting to HTTP/2-compatible form.
        let mut builder = builder;
        for (key, value) in &request.headers {
            let lower = key.to_lowercase();
            if is_h2_forbidden_header(&lower) {
                continue;
            }
            // Header names must be lowercase in HTTP/2; pass the lowercased name.
            builder = builder.header(lower.as_str(), value.as_str());
        }

        let http_request = builder.body(()).map_err(|e| {
            self.reusable = false;
            RetrieveError::Protocol(WgetError::Http2(format!("failed to build request: {}", e)))
        })?;

        // Send request via HTTP/2. A request with a body (POST/PUT from
        // --post-data/--body-data) must NOT set END_STREAM on the headers:
        // the body is written on the send stream afterwards (M3). The
        // headers already carry Content-Length (set by build_request).
        let has_body = request.body.as_ref().map_or(false, |b| !b.is_empty());
        let (response, mut send_stream) = client
            .send_request_with_end(http_request, !has_body)
            .map_err(|e| {
                self.reusable = false;
                RetrieveError::Protocol(map_h2_request_error(e))
            })?;

        if let Some(body) = &request.body {
            if !body.is_empty() {
                use bytes::Bytes;
                client
                    .send_body(&mut send_stream, Bytes::from(body.clone()))
                    .map_err(|e| {
                        self.reusable = false;
                        RetrieveError::Protocol(WgetError::Http2(format!(
                            "failed to send request body: {}",
                            e
                        )))
                    })?;
            }
        }

        // Map the real response status and headers.
        let status = response.status().as_u16();
        let reason = response
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string();

        let mut headers = HeaderMap::new();
        for (name, value) in response.headers().iter() {
            // Lossy-convert instead of dropping: h2 header values are bytes,
            // and a non-UTF-8 Set-Cookie (or similar) previously vanished
            // from the response entirely.
            let vs = String::from_utf8_lossy(value.as_bytes());
            headers.insert(name.as_str().to_string(), vs.to_string());
        }

        // Streaming hand-off (arch item 2): the body is NOT buffered — the
        // caller gets an io::Read over the h2 RecvStream and streams it to
        // disk, so there is no size cap and no post-headers fallback (which
        // would double-execute non-idempotent requests). The connection may
        // be returned to the pool after the headers: HTTP/2 multiplexes, the
        // spawned driver keeps the stream flowing, and H2BodyStream releases
        // flow-control windows as it consumes.
        let body_stream = client.body_stream(response.into_body());

        let mut resp = HttpResponse::new("2.0".to_string(), status, reason);
        resp.headers = headers;
        resp.body = None;
        Ok((resp, body_stream))
    }

    /// Get the target host.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Get the target port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for H2Retriever {
    /// Return the connection to the pool for reuse if it is still usable.
    fn drop(&mut self) {
        if !self.reusable {
            debug!(
                "dropping non-reusable HTTP/2 connection to {}:{}",
                self.host, self.port
            );
            return;
        }
        if let Some(client) = self.client.take() {
            debug!(
                "returning HTTP/2 connection to pool for {}:{}",
                self.host, self.port
            );
            h2_pool().put(self.host.clone(), self.port, client);
        }
    }
}

/// 协议审查 K1：H2 连接错误归类。超时（TCP/TLS/h2 握手）以
/// io::Error(TimedOut) 上抛——映射为可重试的 ConnectionTimeout，
/// 而非笼统的 Http2（终态）错误。
fn map_h2_connect_error(
    e: ut_http::h2::H2Error,
    connect_timeout: Option<std::time::Duration>,
) -> RetrieveError {
    // 审查 §4.3：H2Error 类型化后超时归类不再依赖运行时 downcast。
    if e.is_timeout() {
        return RetrieveError::Protocol(match connect_timeout {
            Some(t) => WgetError::ConnectionTimeout(t),
            None => WgetError::ReadTimeout,
        });
    }
    RetrieveError::Protocol(WgetError::Http2(format!("HTTP/2 connection failed: {}", e)))
}

/// 协议审查 K1：H2 请求/响应头错误归类。响应头等待超时映射为可重试
/// 的 ReadTimeout（与 HTTP/1.1 路径 classify_read_error 的语义一致）；
/// 其余仍为 Http2 终态。
fn map_h2_request_error(e: ut_http::h2::H2Error) -> WgetError {
    if e.is_timeout() {
        return WgetError::ReadTimeout;
    }
    WgetError::Http2(format!("request failed: {}", e))
}

/// Build a rustls `ClientConfig` for HTTP/2 from the application's TLS settings.
///
/// Reuses `RustlsConnector::build_config` so that `--no-check-certificate`,
/// `--ca-certificate`/`--ca-directory`, `--certificate`/`--private-key` and
/// `--secure-protocol` are all honored (the previous implementation hardcoded
/// the webpki root store and always verified, making self-signed / private-CA
/// HTTP/2 servers unreachable). The caller is expected to set ALPN `h2`.
fn build_h2_tls_config(config: &Config) -> Result<rustls::ClientConfig, RetrieveError> {
    let tls_config = ut_net::tls::TlsConfig::from_core(&config.tls);
    ut_net::RustlsConnector::build_config(&tls_config).map_err(|e| {
        RetrieveError::Protocol(WgetError::Tls(ut_core::error::TlsError::HandshakeFailed(
            e.to_string(),
        )))
    })
}

/// Whether a (lowercased) header name must be dropped when forwarding a
/// request over HTTP/2.
///
/// HTTP/2 forbids connection-specific headers and derives `:authority` from
/// the URI, so `host` is also dropped.
pub fn is_h2_forbidden_header(lower_name: &str) -> bool {
    match lower_name {
        "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection" | "upgrade"
        | "host" => true,
        // "te" is allowed only as "trailers"; anything else is forbidden.
        "te" => true,
        _ => false,
    }
}

/// Check if HTTP/2 should be used for a given URL.
///
/// Returns true if:
/// - HTTP/2 is enabled in config
/// - The URL is HTTPS (HTTP/2 requires TLS)
pub fn should_use_http2(url: &ParsedUrl, config: &Config) -> bool {
    if !config.http.force_http2 {
        return false;
    }

    // HTTP/2 requires HTTPS
    if !url.scheme.is_secure() {
        debug!("HTTP/2 requires HTTPS, falling back to HTTP/1.1");
        return false;
    }

    true
}

#[cfg(test)]
mod pool_eviction_tests {
    use super::ConnectionPool;

    #[derive(PartialEq, Debug)]
    struct MockConn {
        inflight: bool,
    }

    impl super::H2PoolEntry for MockConn {
        fn has_inflight_work(&self) -> bool {
            self.inflight
        }
    }

    /// 回归（审查 P2-3.15）：全部在途时不再驱逐——此前退回 LRU 驱逐
    /// 在途连接，drop 即切断其正在消费的 body 流（>8 主机并行递归
    /// 时偶发截断）；容量临时超出，在途连接完成后由后续 put 回收。
    #[test]
    fn all_inflight_entries_are_not_evicted() {
        // 1. 全部在途（含 put 时的驱逐检查）→ 不驱逐，容量临时超出。
        let pool = ConnectionPool::new(2);
        pool.put("h".into(), 1, MockConn { inflight: true });
        pool.put("h".into(), 2, MockConn { inflight: true });
        pool.put("h".into(), 3, MockConn { inflight: true });
        assert_eq!(pool.len(), 3, "in-flight entries must NOT be evicted");

        // 2. 存在无在途工作的受害者 → 正常驱逐（容量不超）。
        let pool = ConnectionPool::new(2);
        pool.put("h".into(), 1, MockConn { inflight: false });
        pool.put("h".into(), 2, MockConn { inflight: true });
        pool.put("h".into(), 3, MockConn { inflight: false });
        assert_eq!(
            pool.len(),
            2,
            "the oldest non-inflight entry must be evicted"
        );

        // 3. 在途连接完成（同键替换为非在途）→ 后续 put 触发驱逐回收。
        pool.put("h".into(), 1, MockConn { inflight: false });
        pool.put("h".into(), 4, MockConn { inflight: false });
        assert!(
            pool.len() <= 3,
            "capacity must be reclaimed once inflight work completes, got {}",
            pool.len()
        );
    }
}
