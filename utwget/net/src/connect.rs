//! Unified connection establishment.
//!
//! [`Connector`] is the single owner of the connection configuration and the
//! DNS cache. It resolves through [`crate::dns::resolve_target_addrs`]
//! (cache → address-family filter → prefer-family ordering → connect-time
//! SSRF check) and then opens a socket honoring `--bind-address`,
//! `--connect-timeout` and the read/write timeouts.
//!
//! HTTP/1.1, HTTP/2 and FTP/FTPS all connect through this type so those
//! behaviours (timeouts, bind, SSRF, DNS caching) can no longer drift between
//! protocol paths.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use ut_core::{Config, WgetError};

use crate::dns::{resolve_target_addrs, DnsCache};

/// A configured connector: connection config plus a DNS cache handle.
#[derive(Clone)]
pub struct Connector {
    config: Arc<Config>,
    dns: DnsCache,
}

impl Connector {
    /// Build a connector that shares the process-wide DNS cache.
    pub fn from_config(config: Arc<Config>) -> Self {
        Self {
            config,
            dns: DnsCache::process_global(),
        }
    }

    /// Build a connector with an explicit (injectable) DNS cache.
    pub fn new(config: Arc<Config>, dns: DnsCache) -> Self {
        Self { config, dns }
    }

    /// The configuration this connector was built from.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The DNS cache this connector resolves through.
    pub fn dns(&self) -> &DnsCache {
        &self.dns
    }

    /// Resolve `host:port` through the shared pipeline (cache +
    /// address-family filter + prefer-family ordering + connect-time SSRF
    /// check). This is the single resolution entry point for every path.
    pub fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WgetError> {
        resolve_target_addrs(&self.config, &self.dns, host, port)
    }

    /// Apply the configured read (`--read-timeout`/`--timeout`) and write
    /// (`--timeout`) timeouts to a freshly connected stream.
    pub fn apply_timeouts(&self, stream: &TcpStream) -> io::Result<()> {
        if let Some(timeout) = self.config.read_timeout.or(self.config.timeout) {
            stream.set_read_timeout(Some(timeout))?;
        }
        if let Some(timeout) = self.config.timeout {
            stream.set_write_timeout(Some(timeout))?;
        }
        Ok(())
    }

    /// Connect to one specific resolved address, honoring `--bind-address`
    /// and `--connect-timeout`.
    pub fn connect_addr(&self, addr: &SocketAddr) -> io::Result<TcpStream> {
        let connect_timeout = self.config.connect_timeout.or(self.config.timeout);
        match self.config.bind_address.as_deref() {
            Some(bind) => crate::tcp::connect_with_bind(addr, bind, connect_timeout),
            None => match connect_timeout {
                Some(t) => TcpStream::connect_timeout(addr, t),
                None => TcpStream::connect(addr),
            },
        }
    }

    /// Connect to the first reachable address from `addrs`, applying the
    /// read/write timeouts on success. Returns the stream and the address it
    /// reached (for WARC-IP-Address).
    pub fn connect_addrs(
        &self,
        addrs: &[SocketAddr],
    ) -> Result<(TcpStream, SocketAddr), WgetError> {
        let mut last_error: Option<io::Error> = None;
        for addr in addrs {
            match self.connect_addr(addr) {
                Ok(stream) => {
                    self.apply_timeouts(&stream)?;
                    return Ok((stream, *addr));
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(WgetError::SocketError(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "connection failed")
        })))
    }

    /// Resolve then connect to the first reachable address.
    pub fn connect(&self, host: &str, port: u16) -> Result<(TcpStream, SocketAddr), WgetError> {
        let addrs = self.resolve(host, port)?;
        self.connect_addrs(&addrs)
    }
}
