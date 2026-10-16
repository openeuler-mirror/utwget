//! Network layer for utwget.
//!
//! This crate provides low-level networking functionality including:
//! - TCP connections with IPv4/IPv6 support
//! - TLS/SSL connections using rustls
//! - DNS resolution
//! - Connection pooling and management
//! - Proxy support

pub mod connect;
pub mod dns;
pub mod proxy;
pub mod tcp;
pub mod tls;
pub mod transport;

/// 共享 socket 存活探测（MSG_PEEK|MSG_DONTWAIT）。
pub use transport::probe_socket_alive as transport_probe;

pub use connect::Connector;
pub use dns::DnsCache;
pub use tls::{TlsConfig, TlsConnector};
pub use transport::{Interest, TcpTransport, Transport};

#[cfg(feature = "tls-rustls")]
pub use tls::RustlsConnector;
