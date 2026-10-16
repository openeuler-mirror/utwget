//! DNS cache and resolution utilities.
//!
//! This module owns the process-wide DNS cache and the shared resolution
//! pipeline (cache → address-family filter → prefer-family ordering →
//! connect-time SSRF check) consumed by every connection path (HTTP/1.1,
//! HTTP/2, FTP/FTPS) through [`crate::connect::Connector`]. The cache is keyed
//! by (host, port) because resolved SocketAddr values include the port.
//!
//! Also provides SSRF helper functions for IP address classification.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ut_core::WgetError;

/// DNS cache entry type: resolved addresses + when they were cached.
pub type DnsCacheEntry = (Vec<SocketAddr>, Instant);

/// DNS cache key: (host, port).
pub type DnsCacheKey = (String, u16);

/// DNS cache entry TTL (seconds).
pub const DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum number of cached DNS entries. Each entry holds a handful of
/// SocketAddrs; unbounded growth would let a workload touching many hosts
/// (or a malicious recursive page full of unique hostnames) balloon the
/// cache (M23). Oldest entries (by insertion, roughly) are evicted first.
pub const DNS_CACHE_MAX_ENTRIES: usize = 1024;

/// Process-wide DNS cache.
/// Caches resolved socket addresses with a TTL to avoid repeated DNS lookups
/// for the same host. The cache is keyed by (host, port) because the resolved
/// SocketAddr values include the port — caching by host alone would cause a
/// request to port 443 to reuse addresses resolved for port 80 (or vice versa).
/// Disabled when `--no-dns-cache` is set (per-Retriever).
static DNS_CACHE: OnceLock<Arc<Mutex<HashMap<DnsCacheKey, DnsCacheEntry>>>> = OnceLock::new();

fn process_cache() -> &'static Arc<Mutex<HashMap<DnsCacheKey, DnsCacheEntry>>> {
    DNS_CACHE.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

/// An injectable DNS cache handle.
///
/// [`DnsCache::process_global`] shares the process-wide cache (the CLI case);
/// [`DnsCache::new`] creates an isolated cache so embedded callers can keep
/// runs separate without touching the process-global state.
#[derive(Clone)]
pub struct DnsCache {
    inner: Arc<Mutex<HashMap<DnsCacheKey, DnsCacheEntry>>>,
}

impl DnsCache {
    /// A handle to the process-wide cache.
    pub fn process_global() -> Self {
        Self {
            inner: process_cache().clone(),
        }
    }

    /// An isolated, empty cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<DnsCacheKey, DnsCacheEntry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Look up a non-stale entry.
    pub fn lookup(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let cache = self.lock();
        let (addrs, cached_at) = cache.get(&(host.to_string(), port))?;
        if cached_at.elapsed() < DNS_CACHE_TTL {
            Some(addrs.clone())
        } else {
            None
        }
    }

    /// Store resolved addresses, evicting expired/oldest entries to bound
    /// memory.
    pub fn insert(&self, host: &str, port: u16, addrs: Vec<SocketAddr>) {
        let mut cache = self.lock();
        cache.retain(|_, (_, cached_at)| cached_at.elapsed() < DNS_CACHE_TTL);

        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
            let mut by_expiry: Vec<_> = cache.iter().map(|(k, (_, t))| (*t, k.clone())).collect();
            by_expiry.sort_by_key(|(t, _)| *t);
            let excess = cache.len() + 1 - DNS_CACHE_MAX_ENTRIES;
            for (_, key) in by_expiry.into_iter().take(excess) {
                cache.remove(&key);
            }
        }

        cache.insert((host.to_string(), port), (addrs, Instant::now()));
    }

    /// Remove all cached entries.
    pub fn clear(&self) {
        self.lock().clear();
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::process_global()
    }
}

/// Get the process-wide DNS cache (lazily initialized).
pub fn dns_cache() -> &'static Mutex<HashMap<DnsCacheKey, DnsCacheEntry>> {
    process_cache()
}

/// Clear the process-wide DNS cache (for tests or embedding where several
/// independent runs must not share cached resolutions).
pub fn clear_cache() {
    if let Ok(mut cache) = dns_cache().lock() {
        cache.clear();
    }
}

/// Look up a cached DNS entry.
///
/// Returns `Some(addresses)` if a non-stale cache entry exists, `None` otherwise.
pub fn cache_lookup(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    DnsCache::process_global().lookup(host, port)
}

/// Store resolved addresses in the DNS cache.
///
/// Evicts expired entries first, then — if still above the capacity limit —
/// drops the entries closest to expiry to bound memory (M23).
pub fn cache_insert(host: &str, port: u16, addrs: Vec<SocketAddr>) {
    DnsCache::process_global().insert(host, port, addrs);
}

pub const MAX_ACTIVE_RESOLVERS: usize = 64;

static ACTIVE_RESOLVERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// RAII permit held by the spawned resolver thread (decremented on drop,
/// including on panic unwind).
struct ResolverPermit;
impl Drop for ResolverPermit {
    fn drop(&mut self) {
        ACTIVE_RESOLVERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Resolve a hostname to socket addresses with an optional timeout.
///
/// Uses a background thread + channel pattern for timeout. On timeout, the
/// resolver thread is detached and will exit naturally when `to_socket_addrs()`
/// returns (channel send failure is silently ignored).
///
/// # Arguments
///
/// * `host` - The hostname to resolve.
/// * `port` - The target port.
/// * `timeout` - Optional DNS timeout duration.
///
/// # Returns
///
/// A vector of `SocketAddr` on success, or `WgetError` on failure.
pub fn resolve_with_timeout(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<Vec<SocketAddr>, WgetError> {
    use std::net::ToSocketAddrs;

    let addrs = if let Some(dns_timeout) = timeout {
        // 并发上限：满载时内联解析。
        if ACTIVE_RESOLVERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            >= MAX_ACTIVE_RESOLVERS
        {
            ACTIVE_RESOLVERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            log::warn!(
                "active DNS resolver threads at cap ({}); resolving inline (timeout not enforceable for this lookup)",
                MAX_ACTIVE_RESOLVERS
            );
            (host, port)
                .to_socket_addrs()
                .map_err(|e| WgetError::DnsResolution(format!("{}", e)))?
        } else {
            let host_owned = host.to_string();
            let (tx, rx) = std::sync::mpsc::channel();

            let _handle = std::thread::Builder::new()
                .name(format!("dns-resolve-{}", host))
                .spawn(move || {
                    // 线程持有 permit：完成（或 panic unwind）时递减。
                    // 超时路径不递减——permit 由 detach 的线程最终释放。
                    let _permit = ResolverPermit;
                    let result = (host_owned.as_str(), port).to_socket_addrs();
                    let _ = tx.send(result); // receiver may be dropped on timeout
                })
                .map_err(|e| {
                    ACTIVE_RESOLVERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    WgetError::DnsResolution(format!("failed to spawn DNS thread: {}", e))
                })?;

            match rx.recv_timeout(dns_timeout) {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(e)) => {
                    return Err(WgetError::DnsResolution(format!("{}", e)));
                }
                Err(_) => {
                    log::debug!(
                        "DNS resolution timeout for {}, detaching resolver thread",
                        host
                    );
                    return Err(WgetError::DnsTimeout);
                }
            }
        }
    } else {
        (host, port)
            .to_socket_addrs()
            .map_err(|e| WgetError::DnsResolution(format!("{}", e)))?
    };

    Ok(addrs.collect())
}

/// Returns true if the IP address is in a private (RFC 1918) or link-local
/// range, used for SSRF awareness on redirects.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to their
/// embedded IPv4 form first: `::ffff:127.0.0.1` would otherwise be
/// classified as a plain V6 address, bypassing every private-range check
/// while still connecting to 127.0.0.1 (H-2). Also covers loopback,
/// unspecified, broadcast, CGNAT (100.64.0.0/10), and IPv6 ULA/unique-local
/// ranges that cloud-internal services commonly use.
pub fn is_private_ip(addr: &IpAddr) -> bool {
    // Normalize IPv4-mapped IPv6 (::ffff:0:0/96) to the embedded IPv4
    // address so the V4 private ranges apply.
    let addr = match addr {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                // IPv4-compatible (::a.b.c.d, deprecated but still routable
                // on some stacks) — also normalize.
                if let Some(v4) = to_ipv4_compatible(v6) {
                    IpAddr::V4(v4)
                } else {
                    addr.to_owned()
                }
            }
        }
        _ => addr.to_owned(),
    };

    match addr {
        IpAddr::V4(v4) => {
            v4.is_private()        // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
                || v4.is_loopback()    // 127.0.0.0/8
                || v4.is_link_local()  // 169.254.0.0/16 (cloud metadata)
                || v4.is_unspecified() // 0.0.0.0
                || v4.is_broadcast()   // 255.255.255.255
                || is_cgnat_v4(&v4) // 100.64.0.0/10 (carrier/NAT44)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()     // ::1
                || v6.is_unspecified() // ::
                || v6.is_multicast()
                // IPv6 unique-local (fc00::/7): the V6 equivalent of RFC 1918
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // IPv6 link-local fe80::/10
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Returns `Some(v4)` for deprecated IPv4-compatible addresses (`::a.b.c.d`,
/// the first 96 bits zero and the last 32 bits nonzero). Distinct from
/// IPv4-mapped (`::ffff:a.b.c.d`) which `to_ipv4_mapped()` already covers.
fn to_ipv4_compatible(v6: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let segs = v6.segments();
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && !(segs[6] == 0 && segs[7] <= 1)
    {
        // Exclude :: (unspecified) and ::1 (loopback) which are V6-special.
        Some(std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ))
    } else {
        None
    }
}

/// Carrier-grade NAT range 100.64.0.0/10 (RFC 6598) — shared address space
/// used inside ISP and cloud networks; not covered by `Ipv4Addr::is_private`.
fn is_cgnat_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

/// Resolve `host:port` through the shared DNS cache and apply the configured
/// address-family filter and prefer-family ordering.
///
/// This is the single resolution pipeline shared by the HTTP, HTTP/2 and FTP
/// connect paths. When `--block-private-redirects` is set the resolved
/// addresses are additionally rejected if any is private/loopback: this is the
/// connect-time SSRF choke point (the validated list is the same one the
/// caller iterates, so there is no re-resolution window).
pub fn resolve_target_addrs(
    config: &ut_core::Config,
    dns: &DnsCache,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, WgetError> {
    let timeout = config.dns_timeout.or(config.timeout);
    let addresses: Vec<SocketAddr> = if config.no_dns_cache {
        resolve_with_timeout(host, port, timeout)?
    } else {
        match dns.lookup(host, port) {
            Some(a) => a,
            None => {
                let a = resolve_with_timeout(host, port, timeout)?;
                if !a.is_empty() {
                    dns.insert(host, port, a.clone());
                }
                a
            }
        }
    };

    if addresses.is_empty() {
        return Err(WgetError::HostNotFound(host.to_string()));
    }

    let mut addrs: Vec<SocketAddr> = addresses
        .into_iter()
        .filter(|addr| {
            if config.force_ipv4 {
                addr.is_ipv4()
            } else if config.force_ipv6 {
                addr.is_ipv6()
            } else {
                true
            }
        })
        .collect();

    match config.prefer_family {
        ut_core::AddressFamily::Ipv4 | ut_core::AddressFamily::PreferIpv4 => {
            addrs.sort_by_key(|a| !a.is_ipv4());
        }
        ut_core::AddressFamily::Ipv6 | ut_core::AddressFamily::PreferIpv6 => {
            addrs.sort_by_key(|a| !a.is_ipv6());
        }
        ut_core::AddressFamily::Unspecified => {}
    }

    if addrs.is_empty() {
        return Err(WgetError::Other(if config.force_ipv4 {
            format!("no IPv4 addresses found for {}", host)
        } else if config.force_ipv6 {
            format!("no IPv6 addresses found for {}", host)
        } else {
            format!("no addresses found for {}", host)
        }));
    }

    if config.block_private_redirects {
        for addr in &addrs {
            if is_private_ip(&addr.ip()) {
                log::warn!(
                    "SSRF risk: {} resolves to private/loopback IP {}",
                    host,
                    addr.ip()
                );
                return Err(WgetError::Other(format!(
                    "connection to private/loopback address {} (host {}) blocked (--block-private-redirects)",
                    addr.ip(),
                    host
                )));
            }
        }
    }

    Ok(addrs)
}
