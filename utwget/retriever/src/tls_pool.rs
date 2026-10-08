//! TLS connection pool for reusing secure connections.
//!
//! This module provides a connection pool that supports both plain TCP
//! and TLS connections, allowing reuse of established connections to
//! improve performance for multiple requests to the same host.
//!
//! # 与 H2 连接池的分工（审查 §3.5）
//!
//! 同一"连接复用"关注点在本 crate 有两套实现——本模块（HTTP/1.1
//! keep-alive）与 `h2_integration.rs::ConnectionPool<H2Client>`（HTTP/2
//! 多路复用）。结构性差异而非疏漏：
//!
//! | | 本模块（H1） | H2 池 |
//! |---|---|---|
//! | 键 | (host, port, is_tls) | (host, port) |
//! | 每 key 条目 | Vec（可多条） | 1 条（多路复用） |
//! | 容量 | 256 key × 5 conn | 全局 8 条 |
//! | 驱逐 | 空闲 300s + 最旧 key | LRU + in-flight 感知 |
//! | 存活判定 | MSG_PEEK 探活（take 时） | has_inflight_work（驱逐时） |
//!
//! 强行合并需要策略对象参数化驱逐/探活/容量三轴，复杂度超过它消除
//! 的重复（~百行 map+cap+evict）。合并路径见审查报告 §3.5；在 H2
//! 使用面扩大前维持两套，各自有单测锚定语义。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ut_net::transport::Transport;

/// Maximum age of an idle connection before it's considered expired (5 minutes).
const MAX_IDLE_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// A pooled connection that can be either TCP or TLS.
enum PooledConnection {
    /// Plain TCP connection.
    Tcp(std::net::TcpStream),
    /// TLS connection wrapped in a trait object.
    Tls(Box<dyn Transport>),
}

impl PooledConnection {
    /// Check if the connection is still alive.
    fn is_alive(&self) -> bool {
        match self {
            // 架构 H-6：`peer_addr().is_ok()` 只读本地元数据，永远成功，
            // 探测不到半关闭/RST——死连接被复用后"写入看似成功"，直到
            // 读取才失败且（P0-4 修复前）不可重试。改为与 TLS 路径
            // （rustls_impl.rs is_alive）相同的 MSG_PEEK 探测：对端已关
            // 闭返回 0、连接被重置返回错，都判死；EAGAIN/EWOULDBLOCK
            // 表示无数据但连接存活。
            PooledConnection::Tcp(stream) => {
                // 审查 §4.2：三处 MSG_PEEK 探测收敛于 net 层
                // probe_socket_alive（MSG_DONTWAIT 无副作用）。此前
                // stream.peek() 在阻塞 socket 上会真阻塞——空闲存活
                // 连接让池探测挂死（WouldBlock 分支永不触发）。
                use std::os::unix::io::AsRawFd;
                tls_pool_probe(stream.as_raw_fd())
            }
            PooledConnection::Tls(transport) => transport.is_alive(),
        }
    }
}

/// 桥接到 net 层的共享存活探测（保持池内私有类型封装）。
fn tls_pool_probe(fd: std::os::unix::io::RawFd) -> bool {
    ut_net::transport_probe(fd)
}

/// A connection entry with metadata.
struct ConnectionEntry {
    /// The pooled connection.
    conn: PooledConnection,
    /// When this connection was last used.
    last_used: Instant,
}

/// Connection pool for reusing TCP and TLS connections.
///
/// This pool manages connections keyed by (host, port) and supports
/// both plain TCP and TLS connections. Connections are automatically
/// expired after a configurable idle timeout.
/// Maximum number of distinct (host, port) pool entries to prevent unbounded growth.
const MAX_POOL_ENTRIES: usize = 256;

/// A clonable handle to a shared TLS/TCP connection pool.
///
/// 内部状态用 `Arc<Mutex<...>>` 包装，多个 `TlsConnectionPool` 实例可
/// 共享同一池（如 AsyncRetriever 在 N 个 `spawn_blocking` 任务里复用同一
/// 个 pool），从而真正复用 keep-alive 连接。`Clone` 是廉价的 Arc 引用计数。
/// Keyed by (host, port, is_tls) → pooled connections.
type PoolMap = HashMap<(String, u16, bool), Vec<ConnectionEntry>>;

#[derive(Clone)]
pub struct TlsConnectionPool {
    /// Pooled connections keyed by (host, port, use_tls).
    /// Arc 让多个 Retriever / AsyncRetriever 任务共享同一连接池。
    pools: Arc<Mutex<PoolMap>>,
    /// Maximum connections per pool key.
    /// 所有 clone 共享同一 max_per_pool（因为 Arc<Mutex<HashMap>> 共享，
    /// max_per_pool 在 clone 时复制为相同值即可）。
    max_per_pool: usize,
}

impl TlsConnectionPool {
    /// Create a new TLS connection pool.
    ///
    /// # Arguments
    ///
    /// * `max_per_pool` - Maximum number of connections to pool per (host, port, use_tls) key.
    pub fn new(max_per_pool: usize) -> Self {
        TlsConnectionPool {
            pools: Arc::new(Mutex::new(HashMap::new())),
            max_per_pool,
        }
    }

    /// Get a connection from the pool.
    ///
    /// Returns a pooled connection if one is available and still alive.
    /// Expired connections are automatically removed.
    ///
    /// # Arguments
    ///
    /// * `host` - The target hostname.
    /// * `port` - The target port.
    /// * `use_tls` - Whether this is a TLS connection.
    ///
    /// # Returns
    ///
    /// A `PooledConnection` if one is available, `None` otherwise.
    fn get(&self, host: &str, port: u16, use_tls: bool) -> Option<PooledConnection> {
        let key = (host.to_string(), port, use_tls);

        // First, get a candidate connection from the pool
        let candidate = {
            let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pool) = pools.get_mut(&key) {
                // Remove expired connections
                pool.retain(|entry| entry.last_used.elapsed() < MAX_IDLE_AGE);
                // Pop a candidate connection
                pool.pop()
            } else {
                None
            }
        };

        // Now check is_alive() outside the lock to avoid holding lock during I/O
        if let Some(entry) = candidate {
            if entry.conn.is_alive() {
                debug!("reusing pooled connection to {}:{}", host, port);
                return Some(entry.conn);
            }
            // Connection is dead, don't return it to pool
            debug!("pooled connection to {}:{} is dead, discarding", host, port);
        }

        None
    }

    /// Return a connection to the pool for reuse.
    ///
    /// # Arguments
    ///
    /// * `host` - The target hostname.
    /// * `port` - The target port.
    /// * `use_tls` - Whether this is a TLS connection.
    /// * `conn` - The connection to return to the pool.
    fn put(&self, host: &str, port: u16, use_tls: bool, conn: PooledConnection) {
        let key = (host.to_string(), port, use_tls);
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        // Evict the least-recently-used entry if at capacity to prevent
        // unbounded memory growth. This preserves actively-used connections
        // and evicts idle ones, matching LRU cache behavior.
        if pools.len() >= MAX_POOL_ENTRIES && !pools.contains_key(&key) {
            // Find the pool entry with the oldest last_used time across all
            // connections in that entry's vector (the entry's "freshness" is
            // determined by its most-recently-used connection).
            if let Some(oldest_key) = pools
                .iter()
                .min_by_key(|(_, pool)| {
                    // Use the newest last_used in this pool as the key's timestamp
                    pool.iter()
                        .map(|e| e.last_used)
                        .max()
                        .unwrap_or(Instant::now())
                })
                .map(|(k, _)| k.clone())
            {
                pools.remove(&oldest_key);
            }
        }
        let pool = pools.entry(key).or_default();
        if pool.len() < self.max_per_pool {
            pool.push(ConnectionEntry {
                conn,
                last_used: Instant::now(),
            });
        }
    }

    /// Get a TCP connection from the pool.
    pub fn get_tcp(&self, host: &str, port: u16) -> Option<std::net::TcpStream> {
        match self.get(host, port, false) {
            Some(PooledConnection::Tcp(stream)) => Some(stream),
            _ => None,
        }
    }

    /// Return a TCP connection to the pool.
    pub fn put_tcp(&self, host: &str, port: u16, conn: std::net::TcpStream) {
        self.put(host, port, false, PooledConnection::Tcp(conn));
    }

    /// Get a TLS connection from the pool.
    pub fn get_tls(&self, host: &str, port: u16) -> Option<Box<dyn Transport>> {
        match self.get(host, port, true) {
            Some(PooledConnection::Tls(transport)) => Some(transport),
            _ => None,
        }
    }

    /// Return a TLS connection to the pool.
    pub fn put_tls(&self, host: &str, port: u16, conn: Box<dyn Transport>) {
        self.put(host, port, true, PooledConnection::Tls(conn));
    }

    /// Clear all connections from the pool.
    pub fn clear(&self) {
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        pools.clear();
    }

    /// Get the total number of pooled connections.
    pub fn total_pooled(&self) -> usize {
        let pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        pools.values().map(|pool| pool.len()).sum()
    }
}

use log::debug;
