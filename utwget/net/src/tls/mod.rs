//! TLS/SSL support module.
//!
//! This module provides TLS (Transport Layer Security) capabilities for
//! secure connections. It supports:
//!
//! - TLS 1.2 and TLS 1.3 protocols
//! - Certificate verification with custom CA certificates
//! - Client certificate authentication
//! - Skipping certificate verification (insecure, for testing)
//!
//! # Feature Flags
//!
//! - `tls-rustls` (default): Uses the `rustls` library for TLS implementation.
//!
//! # Example
//!
//! ```ignore
//! use ut_net::tls::{TlsConnector, TlsConfig, RustlsConnector};
//!
//! let connector = RustlsConnector::new();
//! let config = TlsConfig::default();
//!
//! // Connect with TLS
//! let tls_transport = connector.connect(tcp_transport, "example.com", 443, &config)?;
//! ```

use std::path::PathBuf;

pub use ut_core::error::TlsError;
use ut_core::{CheckCertMode, SecureProtocol};

mod policies;
pub mod rustls_impl;

#[doc(hidden)]
pub use policies::parse_cipher_list;

/// Trait for TLS connector implementations.
///
/// Implementations of this trait can establish TLS connections over
/// an existing TCP transport.
///
/// # Type Safety
///
/// The trait takes a `Box<dyn Transport>` (plain TCP) and returns
/// a `Box<dyn Transport>` (TLS), ensuring type-safe error
/// handling for TLS operations.
pub trait TlsConnector: Send + Sync {
    /// Establishes a TLS connection over an existing TCP transport.
    ///
    /// # Arguments
    ///
    /// * `tcp` - The underlying TCP transport to upgrade.
    /// * `host` - The hostname for SNI (Server Name Indication).
    /// * `port` - The port number (for logging/debugging).
    /// * `config` - TLS configuration options.
    ///
    /// # Returns
    ///
    /// A TLS transport on success, or a `TlsError` on failure.
    fn connect(
        &self,
        tcp: Box<dyn crate::transport::Transport>,
        host: &str,
        port: u16,
        config: &TlsConfig,
    ) -> Result<Box<dyn crate::transport::Transport>, TlsError>;
}

/// Configuration options for TLS connections.
///
/// This struct controls various aspects of TLS behavior including
/// certificate verification, protocol versions, and client authentication.
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Certificate verification mode.
    ///
    /// - `CheckCertMode::On` - Verify certificates (default)
    /// - `CheckCertMode::Off` - Skip verification (insecure)
    pub check_certificate: CheckCertMode,

    /// Path to a custom CA certificate file.
    ///
    /// If set, this CA certificate will be used to verify server certificates
    /// instead of the system's default CA store.
    pub ca_cert: Option<PathBuf>,

    /// Path to the client certificate file.
    ///
    /// Required for mutual TLS (mTLS) authentication.
    pub cert_file: Option<PathBuf>,

    /// Path to the client private key file.
    ///
    /// Required for mutual TLS (mTLS) authentication.
    pub private_key: Option<PathBuf>,

    /// Path to a directory containing CA certificates.
    ///
    /// All `.pem`, `.crt`, and `.cer` files in this directory will be loaded
    /// as trusted CA certificates.
    pub ca_directory: Option<PathBuf>,

    /// Minimum/maximum TLS protocol version.
    ///
    /// - `SecureProtocol::Auto` - Use default (TLS 1.2 and 1.3)
    /// - `SecureProtocol::TlsV1_2` - Use only TLS 1.2
    /// - `SecureProtocol::TlsV1_3` - Use only TLS 1.3
    /// - `SecureProtocol::Pfs` - Use protocols with perfect forward secrecy
    pub secure_protocol: SecureProtocol,

    /// Custom cipher suite specification.
    ///
    /// If set, restricts the cipher suites used for the connection.
    /// The format is implementation-specific.
    pub ciphers: Option<String>,

    /// Path to a CRL (Certificate Revocation List) file.
    ///
    /// When set, the TLS client will check the server certificate against
    /// the provided CRLs and reject any certificate that has been revoked.
    /// Supports both PEM and DER formats.
    pub crl_file: Option<PathBuf>,

    /// Public key hash(es) to pin (--pinnedpubkey).
    ///
    /// `sha256//<base64>` pins and/or PEM/DER public key (or certificate)
    /// file paths (see `policies::parse_pinnedpubkey`). Fail-closed on
    /// unparseable input (arch SS-8).
    pub pinned_pubkey: Option<String>,

    pub cert_type: ut_core::types::KeyFileType,
    pub private_key_type: ut_core::types::KeyFileType,

    /// 握手超时上界（审查 §4.5-A5：同步 TLS 握手此前靠 socket
    /// SO_RCVTIMEO 兜底——read-timeout 默认 900s，慢服务器/代理场景
    /// 握手挂 900s；H2 路径已套 connect_timeout，两路径语义不一致）。
    pub connect_timeout: Option<std::time::Duration>,
}

impl Default for TlsConfig {
    /// Creates a default TLS configuration.
    ///
    /// Default settings:
    /// - Certificate verification: enabled
    /// - Protocol: auto (TLS 1.2 and 1.3)
    /// - No custom CA, client cert, or cipher suites
    fn default() -> Self {
        Self {
            check_certificate: CheckCertMode::On,
            connect_timeout: None,
            ca_cert: None,
            cert_file: None,
            private_key: None,
            ca_directory: None,
            secure_protocol: SecureProtocol::Auto,
            ciphers: None,
            crl_file: None,
            pinned_pubkey: None,
            cert_type: ut_core::types::KeyFileType::Pem,
            private_key_type: ut_core::types::KeyFileType::Pem,
        }
    }
}

impl TlsConfig {
    /// Creates a `TlsConfig` from the core configuration.
    ///
    /// This converts the core library's TLS configuration to the
    /// net module's configuration format.
    ///
    /// # Arguments
    ///
    /// * `core` - The core TLS configuration.
    ///
    /// # Returns
    ///
    /// A new `TlsConfig` with the same settings.
    pub fn from_core(core: &ut_core::config::TlsConfig) -> Self {
        Self {
            check_certificate: core.check_certificate,
            ca_cert: core.ca_cert.clone(),
            cert_file: core.cert_file.clone(),
            private_key: core.private_key.clone(),
            ca_directory: core.ca_directory.clone(),
            secure_protocol: core.secure_protocol,
            ciphers: core.ciphers.clone(),
            crl_file: core.crl_file.clone(),
            pinned_pubkey: core.pinned_pubkey.clone(),
            cert_type: core.cert_type,
            private_key_type: core.private_key_type,
            connect_timeout: core.connect_timeout,
        }
    }
}

#[cfg(feature = "tls-rustls")]
pub use rustls_impl::RustlsConnector;
