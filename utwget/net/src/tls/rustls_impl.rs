//! rustls-based TLS implementation.
//!
//! This module provides a TLS connector implementation using the `rustls` library.
//! It supports:
//!
//! - TLS 1.2 and TLS 1.3
//! - Certificate verification with system or custom CA certificates
//! - Client certificate authentication (mTLS)
//! - Skipping certificate verification (insecure, for testing)
//!
//! # Security Considerations
//!
//! By default, server certificates are verified against the system's trusted
//! CA certificates. Use `CheckCertMode::Off` to disable verification only
//! for testing purposes.

use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use ut_core::types::KeyFileType;

use super::policies::{
    load_crls_from_file, parse_cipher_list, parse_pinnedpubkey, PinnedPubKeyVerifier,
};
use super::{CheckCertMode, TlsConfig, TlsConnector, TlsError};
use crate::transport::{Interest, Transport};
use ut_core::SecureProtocol;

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
/// Process-wide cache of compiled TLS ClientConfig, keyed by config signature.
///
/// Building a ClientConfig is expensive (loads CA certs, parses keys), so we
/// cache the result keyed by the relevant config fields. This avoids rebuilding
/// the config on every TLS connection when the same TLS settings are reused.
///
/// The cache is bounded to prevent memory exhaustion from crafted configurations.
static CONFIG_CACHE: OnceLock<Mutex<std::collections::HashMap<String, Arc<ClientConfig>>>> =
    OnceLock::new();

/// Maximum number of cached TLS configurations.
const MAX_CONFIG_CACHE_SIZE: usize = 32;

fn config_cache() -> &'static Mutex<std::collections::HashMap<String, Arc<ClientConfig>>> {
    CONFIG_CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// TLS connector using the rustls library.
///
/// This is the primary TLS implementation for the net module. It provides
/// a secure, modern TLS implementation with support for TLS 1.2 and 1.3.
///
/// # Example
///
/// ```ignore
/// use ut_net::tls::{TlsConnector, TlsConfig, RustlsConnector};
///
/// let connector = RustlsConnector::new();
/// let config = TlsConfig::default();
/// let tls_transport = connector.connect(tcp_transport, "example.com", 443, &config)?;
/// ```
pub struct RustlsConnector;

impl Default for RustlsConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl RustlsConnector {
    /// Creates a new rustls-based TLS connector.
    ///
    /// # Example
    ///
    /// ```
    /// use ut_net::tls::rustls_impl::RustlsConnector;
    ///
    /// let connector = RustlsConnector::new();
    /// ```
    pub fn new() -> Self {
        Self
    }

    /// Returns a cached `Arc<ClientConfig>` for the given `TlsConfig`,
    /// building it on first use and reusing it for subsequent calls with
    /// the same effective configuration.
    ///
    /// This dramatically reduces TLS setup overhead when many connections
    /// reuse the same TLS settings (the common case).
    ///
    /// # Cache semantics
    ///
    /// - 缓存键覆盖全部影响 `ClientConfig` 的字段（见
    ///   [`Self::config_signature`]）。
    /// - `ca_directory` 以**路径**参与键：目录**内容**在进程存续期间
    ///   的变化不可见（重建 ClientConfig 才会重扫目录）。对长驻进程
    ///   运行中加 CA 的场景需重启进程——此为已知且已文档化的折衷
    ///   （审查 §4.2）。
    /// - 容量满时按插入序淘汰最旧条目（近似 LRU），不再全清。
    pub fn cached_config(config: &TlsConfig) -> Result<Arc<ClientConfig>, TlsError> {
        let key = Self::config_signature(config);
        let cache = config_cache();
        // Fast path: config already cached
        if let Ok(map) = cache.lock() {
            if let Some(c) = map.get(&key) {
                return Ok(Arc::clone(c));
            }
        }
        // Slow path: build and cache
        let built = Arc::new(Self::build_config(config)?);
        if let Ok(mut map) = cache.lock() {
            // Evict at capacity: 插入序近似 LRU（缓存键是稳定字符串，
            // TTL 均匀），此前 map.clear() 全清驱逐会让热路径配置
            // 偶发冷启动重建（审查 §4.2）。
            while map.len() >= MAX_CONFIG_CACHE_SIZE {
                let oldest = map.keys().next().cloned();
                match oldest {
                    Some(k) => {
                        map.remove(&k);
                    }
                    None => break,
                }
            }
            map.insert(key, built.clone());
        }
        Ok(built)
    }

    /// Builds a cache key string from the TLS config fields that affect the
    /// resulting `ClientConfig`.
    fn config_signature(config: &TlsConfig) -> String {
        // M18: crl_file and pinned_pubkey change the built verifier (CRLs
        // added to the WebPkiServerVerifier; PinnedPubKeyVerifier wrapping)
        // and were previously omitted — two configs differing only in these
        // fields shared a cache entry, silently dropping or misapplying
        // the CRL/pin.
        //
        // 审查 §3.4-A3：cert_type / private_key_type 决定证书与私钥的
        // 解析格式（PEM vs DER/ASN.1），此前遗漏——两个仅密钥格式不同
        // 的 TlsConfig 命中同一条缓存，后到的 DER 请求静默复用按 PEM
        // 解析的配置（mTLS 错配且无告警）。
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
            config.check_certificate,
            config.ca_cert,
            config.cert_file,
            config.private_key,
            config.cert_type,
            config.private_key_type,
            config.ca_directory,
            config.secure_protocol,
            config.ciphers,
            config.crl_file,
            config.pinned_pubkey,
        )
    }

    /// Builds a rustls `ClientConfig` from the given `TlsConfig`.
    ///
    /// This method:
    /// 1. Loads CA certificates from file or directory if specified
    /// 2. Falls back to system root certificates if no custom CAs
    /// 3. Loads client certificate and key for mTLS if specified
    /// 4. Configures protocol versions based on `secure_protocol`
    ///
    /// # Arguments
    ///
    /// * `config` - The TLS configuration options.
    ///
    /// # Returns
    ///
    /// An `Arc<ClientConfig>` on success, or a `TlsError` on failure.
    pub fn build_config(config: &TlsConfig) -> Result<ClientConfig, TlsError> {
        // --ciphers 选项：解析 OpenSSL/GnuTLS 风格的 cipher 字符串为 rustls
        // cipher suite 列表。支持的格式：
        // - IANA 名称: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        // - OpenSSL 短名: AES256-GCM-SHA384
        // - 通配符: ALL, HIGH
        // 未知名称硬报错（审查：此前静默跳过并在全部未匹配时回落默认
        // 套件，用户以为已受限实际没有。对齐 wget：GnuTLS 优先级解析
        // 失败即失败）。
        let custom_cipher_suites: Option<Vec<rustls::SupportedCipherSuite>> =
            match config.ciphers.as_ref() {
                Some(c) => Some(parse_cipher_list(c).map_err(TlsError::CipherError)?),
                None => None,
            };

        if let Some(ref suites) = custom_cipher_suites {
            log::info!(
                "--ciphers matched {} cipher suite(s): {:?}",
                suites.len(),
                suites.iter().map(|s| s.suite()).collect::<Vec<_>>()
            );
        }

        // Build root certificate store
        let mut root_store = RootCertStore::empty();
        let should_verify = config.check_certificate != CheckCertMode::Off;
        if !should_verify {
            log::warn!(
                "TLS certificate verification is DISABLED (--no-check-certificate). \
                        This makes the connection vulnerable to man-in-the-middle attacks."
            );
        }

        if should_verify {
            // Load CA certificates from file if specified
            if let Some(ref ca_cert_path) = config.ca_cert {
                let certs = load_certs_from_file(ca_cert_path, KeyFileType::Pem)?;
                for cert in certs {
                    root_store
                        .add(cert)
                        .map_err(|e| TlsError::CertError(e.to_string()))?;
                }
            }

            // Load CA certificates from directory if specified
            if let Some(ref ca_dir) = config.ca_directory {
                load_certs_from_dir(ca_dir, &mut root_store)?;
            }

            // Load system root certificates when no custom CA is specified.
            // Try the OS native trust store first (matches GNU wget's
            // GnuTLS behavior of using the system CA bundle).
            //
            // 审查 §4.5-A4：系统信任库为空时 fail-closed（GNU+GnuTLS
            // 语义"加载失败即失败"）——此前静默回退 Mozilla 公共根，
            // 私有 CA/离线环境的用户会拿到"意外信任公共根"的配置
            // （安全 surprise）。错误信息指引用户显式传
            // --ca-certificate/--ca-directory。
            if root_store.is_empty() {
                let result = rustls_native_certs::load_native_certs();
                if !result.errors.is_empty() {
                    log::warn!(
                        "failed to load some native root certs: {} errors",
                        result.errors.len()
                    );
                }
                for cert in &result.certs {
                    root_store.add(cert.clone()).ok();
                }
                if root_store.is_empty() {
                    return Err(TlsError::CertError(
                        "no system root certificates available for TLS verification;                          pass --ca-certificate/--ca-directory explicitly to use a custom trust store"
                            .to_string(),
                    ));
                }
            }
        }

        // Load client certificate and private key if specified
        let client_auth = match (&config.cert_file, &config.private_key) {
            (Some(cert_path), Some(key_path)) => {
                let certs = load_certs_from_file(cert_path, config.cert_type)?;
                let key = load_private_key_from_file(key_path, config.private_key_type)?;
                Some((certs, key))
            }
            _ => None,
        };

        // Load CRL file if --crl-file is specified.
        // CRLs (Certificate Revocation Lists) allow the client to reject
        // certificates that have been revoked by the CA before their expiry.
        // Supports both PEM (-----BEGIN X509 CRL-----) and DER formats.
        let crls: Vec<rustls::pki_types::CertificateRevocationListDer<'static>> =
            if let Some(ref crl_path) = config.crl_file {
                match load_crls_from_file(crl_path) {
                    Ok(c) => {
                        log::info!("loaded {} CRL(s) from {}", c.len(), crl_path.display());
                        c
                    }
                    Err(e) => {
                        return Err(TlsError::CertError(format!(
                            "failed to load CRL file {}: {}",
                            crl_path.display(),
                            e
                        )));
                    }
                }
            } else {
                Vec::new()
            };

        // Build client config based on secure protocol setting
        let suites_ref = custom_cipher_suites.as_deref();
        let crls_ref = if crls.is_empty() {
            None
        } else {
            Some(&crls[..])
        };
        // Parse --pinnedpubkey into SHA-256 hash digests.
        // 架构 SS-8：显式提供但无法解析出任何有效 pin → 硬错误，
        // 绝不静默回退为普通 CA 校验。
        let pinned_pins: Vec<Vec<u8>> = match config.pinned_pubkey.as_ref() {
            Some(s) => parse_pinnedpubkey(s).map_err(TlsError::CertError)?,
            None => Vec::new(),
        };
        if config.pinned_pubkey.is_some() && pinned_pins.is_empty() {
            return Err(TlsError::CertError(
                "--pinnedpubkey provided but no valid pins could be parsed".into(),
            ));
        }
        let pinned_ref = if pinned_pins.is_empty() {
            None
        } else {
            Some(&pinned_pins[..])
        };
        let client_config = match config.secure_protocol {
            SecureProtocol::TlsV1_2 => Self::build_config_with_versions(
                &root_store,
                should_verify,
                client_auth,
                &[&rustls::version::TLS12],
                suites_ref,
                crls_ref,
                pinned_ref,
            )?,
            SecureProtocol::TlsV1_3 => Self::build_config_with_versions(
                &root_store,
                should_verify,
                client_auth,
                &[&rustls::version::TLS13],
                suites_ref,
                crls_ref,
                pinned_ref,
            )?,
            SecureProtocol::Auto => Self::build_config_with_versions(
                &root_store,
                should_verify,
                client_auth,
                rustls::ALL_VERSIONS,
                suites_ref,
                crls_ref,
                pinned_ref,
            )?,
            SecureProtocol::Pfs => {
                let mut config = Self::build_config_with_versions(
                    &root_store,
                    should_verify,
                    client_auth,
                    rustls::ALL_VERSIONS,
                    suites_ref,
                    crls_ref,
                    pinned_ref,
                )?;
                config.resumption = rustls::client::Resumption::disabled();
                config
            }
        };

        Ok(client_config)
    }

    /// Builds a `ClientConfig` with specific protocol versions.
    ///
    /// # Arguments
    ///
    /// * `root_store` - The root certificate store for verification.
    /// * `should_verify` - Whether to verify server certificates.
    /// * `client_auth` - Optional client certificate and key for mTLS.
    /// * `versions` - The TLS protocol versions to support.
    ///
    /// # Returns
    ///
    /// A `ClientConfig` on success, or a `TlsError` on failure.
    fn build_config_with_versions(
        root_store: &RootCertStore,
        should_verify: bool,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        custom_suites: Option<&[rustls::SupportedCipherSuite]>,
        crls: Option<&[rustls::pki_types::CertificateRevocationListDer<'static>]>,
        pinned_pins: Option<&[Vec<u8>]>,
    ) -> Result<ClientConfig, TlsError> {
        // Helper: wrap a verifier with PinnedPubKeyVerifier if pinned_pins is set.
        let wrap_verifier = |verifier: Arc<dyn ServerCertVerifier>| -> Arc<dyn ServerCertVerifier> {
            if let Some(pins) = pinned_pins {
                if !pins.is_empty() {
                    return Arc::new(PinnedPubKeyVerifier::new(verifier, pins.to_vec()));
                }
            }
            verifier
        };

        // 审查 §4.2：verifier 组装此前是 custom-suites × 默认 两条路径
        // 各 4 分支（共 8 段逐行复制的 builder.with_protocol_versions +
        // verifier 装配）——加一种 verifier 组合要改 8 处。收敛为：
        // provider 选择 → verifier 选择 → 统一 finish 三步。
        let builder_err_hint = |e: rustls::Error| -> TlsError {
            TlsError::HandshakeFailed(format!(
                "TLS configuration error: {} (hint: --ciphers may have excluded all suites usable with the selected protocol versions; try adding TLS13_AES_128_GCM_SHA256 or TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, or drop --ciphers)",
                e
            ))
        };

        enum Verifier {
            Skip,
            WebPki {
                crls: Vec<rustls::pki_types::CertificateRevocationListDer<'static>>,
            },
            WebPkiPlain,
            None,
        }
        let verifier = if !should_verify {
            Verifier::Skip
        } else if let Some(crl_list) = crls {
            Verifier::WebPki {
                crls: crl_list.to_vec(),
            }
        } else if pinned_pins.is_some() {
            Verifier::WebPkiPlain
        } else {
            Verifier::None
        };

        let use_custom_suites = custom_suites.map_or(false, |s| !s.is_empty());
        let maybe_cfg = if use_custom_suites {
            let suites = custom_suites.unwrap();
            let provider = Arc::new(rustls::crypto::CryptoProvider {
                cipher_suites: suites.to_vec(),
                ..rustls::crypto::ring::default_provider()
            });
            let builder = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .map_err(builder_err_hint)?;
            match verifier {
                Verifier::Skip => Some(builder.dangerous().with_custom_certificate_verifier(
                    wrap_verifier(Arc::new(SkipServerVerification)),
                )),
                Verifier::WebPki { ref crls } => {
                    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(
                        Arc::new(root_store.clone()),
                        Arc::new(rustls::crypto::ring::default_provider()),
                    )
                    .with_crls(crls.iter().cloned())
                    .build()
                    .map_err(|e| TlsError::CertError(format!("CRL verifier build error: {}", e)))?;
                    Some(
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(wrap_verifier(
                                v as Arc<dyn ServerCertVerifier>,
                            )),
                    )
                }
                Verifier::WebPkiPlain => {
                    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(
                        Arc::new(root_store.clone()),
                        Arc::new(rustls::crypto::ring::default_provider()),
                    )
                    .build()
                    .map_err(|e| TlsError::CertError(format!("verifier build error: {}", e)))?;
                    Some(
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(wrap_verifier(
                                v as Arc<dyn ServerCertVerifier>,
                            )),
                    )
                }
                Verifier::None => None,
            }
        } else {
            let builder = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(versions)
            .map_err(|e| {
                TlsError::HandshakeFailed(format!(
                    "TLS configuration error: {} (hint: check --ciphers vs protocol versions)",
                    e
                ))
            })?;
            match verifier {
                Verifier::Skip => Some(builder.dangerous().with_custom_certificate_verifier(
                    wrap_verifier(Arc::new(SkipServerVerification)),
                )),
                Verifier::WebPki { ref crls } => {
                    let v =
                        rustls::client::WebPkiServerVerifier::builder(Arc::new(root_store.clone()))
                            .with_crls(crls.iter().cloned())
                            .build()
                            .map_err(|e| {
                                TlsError::CertError(format!("CRL verifier build error: {}", e))
                            })?;
                    Some(
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(wrap_verifier(
                                v as Arc<dyn ServerCertVerifier>,
                            )),
                    )
                }
                Verifier::WebPkiPlain => {
                    let v =
                        rustls::client::WebPkiServerVerifier::builder(Arc::new(root_store.clone()))
                            .build()
                            .map_err(|e| {
                                TlsError::CertError(format!("verifier build error: {}", e))
                            })?;
                    Some(
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(wrap_verifier(
                                v as Arc<dyn ServerCertVerifier>,
                            )),
                    )
                }
                Verifier::None => None,
            }
        };

        // Verifier::None → 标准 root-store 路径（无需 dangerous verifier）。
        let cfg = match maybe_cfg {
            Some(cfg) => cfg,
            None => {
                if use_custom_suites {
                    let suites = custom_suites.unwrap();
                    let provider = Arc::new(rustls::crypto::CryptoProvider {
                        cipher_suites: suites.to_vec(),
                        ..rustls::crypto::ring::default_provider()
                    });
                    ClientConfig::builder_with_provider(provider)
                        .with_protocol_versions(versions)
                        .map_err(builder_err_hint)?
                        .with_root_certificates(root_store.clone())
                } else {
                    ClientConfig::builder_with_provider(Arc::new(
                        rustls::crypto::ring::default_provider(),
                    ))
                    .with_protocol_versions(versions)
                    .map_err(|e| {
                        TlsError::HandshakeFailed(format!(
                            "TLS configuration error: {} (hint: check --ciphers vs protocol versions)",
                            e
                        ))
                    })?
                    .with_root_certificates(root_store.clone())
                }
            }
        };

        match client_auth {
            Some((certs, key)) => cfg
                .with_client_auth_cert(certs, key)
                .map_err(|e| TlsError::CertError(e.to_string())),
            None => Ok(cfg.with_no_client_auth()),
        }
    }
}

impl TlsConnector for RustlsConnector {
    /// Establishes a TLS connection over an existing TCP transport.
    ///
    /// This method:
    /// 1. Extracts the underlying `TcpStream` from the transport
    /// 2. Builds a rustls client configuration
    /// 3. Creates a TLS connection with SNI
    /// 4. Performs the TLS handshake
    ///
    /// # Arguments
    ///
    /// * `tcp` - The TCP transport to upgrade to TLS.
    /// * `host` - The hostname for SNI (Server Name Indication).
    /// * `_port` - The port number (currently unused, for future use).
    /// * `config` - TLS configuration options.
    ///
    /// # Returns
    ///
    /// A TLS transport on success, or a `TlsError` on failure.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The transport is not a `TcpTransport`
    /// - The TLS configuration is invalid
    /// - The hostname is not valid for SNI
    /// - The TLS handshake fails
    fn connect(
        &self,
        mut tcp: Box<dyn Transport>,
        host: &str,
        _port: u16,
        config: &TlsConfig,
    ) -> Result<Box<dyn Transport>, TlsError> {
        let stream = tcp.into_tcp_stream().ok_or_else(|| {
            TlsError::HandshakeFailed(
                "transport does not expose a TcpStream for TLS upgrade (mock or wrapped transports are not upgradeable)".into(),
            )
        })?;

        let client_config = Self::cached_config(config)?;

        // IDN: rustls' ServerName rejects non-ASCII hostnames; convert to
        // punycode first (M19), matching wget+GnuTLS idna behavior. ASCII
        // hosts and IPs pass through unchanged.
        let ascii_host = ut_core::url::to_punycode(host);
        let server_name = ServerName::try_from(ascii_host.as_str())
            .map_err(|e| {
                TlsError::HandshakeFailed(format!("invalid server name '{}': {}", host, e))
            })?
            .to_owned();

        let conn = ClientConnection::new(client_config, server_name)
            .map_err(|e| TlsError::HandshakeFailed(e.to_string()))?;

        let mut tls = TlsTransport {
            stream: Some(stream),
            conn: Some(conn),
            peek_buf: Vec::new(),
            alive: true,
        };

        // 审查 §4.5-A5：握手期间以 --connect-timeout 作为读/写超时
        // 上界（此前同步握手靠 socket SO_RCVTIMEO 兜底——read-timeout
        // 默认 900s，慢服务器/代理场景握手挂 900s；H2 路径已套
        // connect_timeout），完成后恢复原超时。
        let handshake_result = if let Some(ct) = config.connect_timeout {
            if let Some(s) = tls.stream.as_ref() {
                let saved_read = s.read_timeout().ok().flatten();
                let saved_write = s.write_timeout().ok().flatten();
                s.set_read_timeout(Some(ct)).ok();
                s.set_write_timeout(Some(ct)).ok();
                let r = tls.complete_handshake();
                if let Some(s) = tls.stream.as_ref() {
                    s.set_read_timeout(saved_read).ok();
                    s.set_write_timeout(saved_write).ok();
                }
                r
            } else {
                tls.complete_handshake()
            }
        } else {
            tls.complete_handshake()
        };
        handshake_result?;

        Ok(Box::new(tls))
    }
}

/// Internal TLS transport implementation.
///
/// Wraps a TCP stream and rustls connection to provide a `Transport`
/// implementation for TLS connections.
struct TlsTransport {
    /// The underlying TCP stream.
    stream: Option<TcpStream>,
    /// The rustls client connection state.
    conn: Option<ClientConnection>,
    /// Buffer for peeked data.
    peek_buf: Vec<u8>,
    /// Whether the connection is still alive.
    alive: bool,
}

impl TlsTransport {
    /// Completes the TLS handshake.
    ///
    /// This method drives the handshake process by reading and writing
    /// TLS records until the handshake is complete.
    ///
    /// # Returns
    ///
    /// `Ok(())` on successful handshake, or a `TlsError` on failure.
    fn complete_handshake(&mut self) -> Result<(), TlsError> {
        let stream = self.stream.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: stream not available")
        })?;
        let conn = self.conn.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: connection not available")
        })?;

        loop {
            // Always flush any pending TLS records rustls wants to write (this
            // covers the ClientHello up front and the client Finished once the
            // server flight has been processed).
            if conn.wants_write() {
                let _ = conn.write_tls(&mut *stream)?;
                continue;
            }

            // Only read while the handshake is still in progress. Once rustls
            // reports `is_handshaking() == false` the handshake is complete; at
            // that point `wants_read()` may still be true (e.g. a TLS 1.3
            // NewSessionTicket or application data is pending on the socket),
            // but blocking here to drain it would deadlock — the server is now
            // waiting for our HTTP request, not sending more handshake data.
            // Any such leftover bytes are left for `TlsTransport::read` to
            // consume on demand.
            if conn.is_handshaking() && conn.wants_read() {
                match conn.read_tls(&mut *stream) {
                    Ok(0) => {
                        return Err(TlsError::HandshakeFailed(
                            "connection closed during TLS handshake".into(),
                        ))
                    }
                    Ok(_) => {}
                    Err(e) => return Err(TlsError::Io(e)),
                }
                conn.process_new_packets()
                    .map_err(|e| TlsError::HandshakeFailed(e.to_string()))?;
                continue;
            }

            break;
        }

        Ok(())
    }
}

impl Transport for TlsTransport {
    /// Reads decrypted application data from the TLS connection.
    ///
    /// If there's data in the peek buffer, it's returned first. Otherwise the
    /// implementation loops over `read_tls` / `process_new_packets` until either
    /// decrypted application data is available to return, or the underlying TCP
    /// connection reaches a clean end (returning `Ok(0)` only in that case).
    ///
    /// This is required because a single TLS record may carry non-application
    /// data (handshake/ alert fragments) and `ClientConnection::reader()` yields
    /// `0` when no plaintext is currently buffered *without* meaning EOF. Returning
    /// `0` prematurely would be misread by callers as end-of-stream, truncating
    /// responses. The loop guarantees we only report `0` on a real TCP close.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to read data into.
    ///
    /// # Returns
    ///
    /// The number of bytes read on success, or a `TlsError` on failure.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.peek_buf.is_empty() {
            let n = self.peek_buf.len().min(buf.len());
            buf[..n].copy_from_slice(&self.peek_buf[..n]);
            self.peek_buf.drain(..n);
            return Ok(n);
        }

        let stream = self.stream.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: stream not available")
        })?;
        let conn = self.conn.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: connection not available")
        })?;

        loop {
            // Deliver any already-decrypted application data. rustls reports
            // "no plaintext currently buffered, connection still open" either as
            // `Ok(0)` or as an `UnexpectedEof`/`WouldBlock` error depending on
            // version — neither is a real EOF here, so we treat both as "need to
            // pull more TLS records" and only propagate genuine I/O errors.
            let n = {
                let mut reader = conn.reader();
                match reader.read(buf) {
                    Ok(n) => n,
                    Err(e)
                        if e.kind() == io::ErrorKind::UnexpectedEof
                            || e.kind() == io::ErrorKind::WouldBlock =>
                    {
                        0
                    }
                    Err(e) => return Err(e),
                }
            };
            if n > 0 {
                return Ok(n);
            }

            // No plaintext ready: pull more TLS records off the wire. A return of
            // 0 here means the TCP side is closed, which is the only legitimate
            // EOF condition (covers clean close_notify as well, since rustls
            // surfaces that as 0 from the reader only after draining).
            match conn.read_tls(&mut *stream) {
                Ok(0) => return Ok(0),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
            conn.process_new_packets()
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
    }

    /// Writes data to the TLS connection.
    ///
    /// Data is encrypted and written to the underlying TCP stream.
    ///
    /// # Arguments
    ///
    /// * `buf` - The data to write.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a `TlsError` on failure.
    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let stream = self.stream.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: stream not available")
        })?;
        let conn = self.conn.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: connection not available")
        })?;

        {
            let mut writer = conn.writer();
            writer.write_all(buf)?;
            writer.flush()?;
        }

        // NOTE: this method has write-all semantics by contract (the doc on
        // the Transport trait says "writes all data, blocking if necessary")
        // — callers like retriever.rs request serialization rely on it.
        // Plaintext is fully absorbed by write_all above; this loop then
        // drains every pending TLS record. A partial TCP write is fine:
        // rustls keeps the unsent tail in its buffer and `wants_write()`
        // stays true, so the next write_tls flushes the remainder.
        loop {
            if conn.wants_write() {
                // write_tls returns the number of bytes handed to the socket.
                // Ok(0) with records still pending means the peer closed the
                // connection (a blocking write would otherwise either accept
                // ≥1 byte or return an error) — bail out instead of spinning
                // forever on a closed socket.
                let n = conn.write_tls(&mut *stream)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "peer closed connection during TLS record flush",
                    ));
                }
            } else {
                break;
            }
        }

        Ok(())
    }

    /// Polls the connection for readiness.
    ///
    /// Checks whether the underlying TCP stream is ready for
    /// reading or writing.
    ///
    /// # Arguments
    ///
    /// * `interest` - What operations to check for.
    /// * `timeout` - Maximum time to wait.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if ready, `Ok(false)` if timeout, or an error.
    fn poll_ready(&mut self, interest: Interest, timeout: Duration) -> io::Result<bool> {
        let stream = self.stream.as_mut().ok_or_else(|| {
            io::Error::other("TLS transport invariant violated: stream not available")
        })?;

        #[cfg(unix)]
        {
            let fd = stream.as_raw_fd();
            stream.set_nonblocking(true)?;
            let result = crate::transport::poll_fd(fd, interest, timeout);
            let _ = stream.set_nonblocking(false);
            result
        }

        #[cfg(not(unix))]
        {
            // 审查 §4.2：非 unix 的 writable 探测此前直接 break Ok(true)
            //（伪成就绪，超时语义完全失效）——与 poll_fd 一致改为显式
            // Unsupported，静默破坏不如明确失败。
            let _ = (stream, interest, timeout);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "poll_ready is only implemented on unix platforms",
            ))
        }
    }

    /// Peeks data from the TLS connection without consuming it.
    ///
    /// This is implemented by reading data into an internal buffer
    /// and returning it on subsequent reads.
    ///
    /// # Arguments
    ///
    /// * `buf` - The buffer to peek data into.
    ///
    /// # Returns
    ///
    /// The number of bytes peeked on success, or a `TlsError` on failure.
    fn peek(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.peek_buf.is_empty() {
            let n = self.peek_buf.len().min(buf.len());
            buf[..n].copy_from_slice(&self.peek_buf[..n]);
            return Ok(n);
        }

        let mut temp_buf = vec![0u8; buf.len()];
        let n = self.read(&mut temp_buf)?;
        self.peek_buf.extend_from_slice(&temp_buf[..n]);
        buf[..n].copy_from_slice(&temp_buf[..n]);
        Ok(n)
    }

    /// Closes the TLS connection.
    ///
    /// Sends a close notify alert and shuts down the underlying stream.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a `TlsError` on failure.
    fn close(&mut self) -> io::Result<()> {
        if let Some(mut conn) = self.conn.take() {
            conn.send_close_notify();
            if conn.wants_write() {
                if let Some(stream) = self.stream.as_mut() {
                    if let Err(e) = conn.write_tls(&mut *stream) {
                        log::debug!("TLS write_tls during close failed: {}", e);
                    }
                    if let Err(e) = stream.shutdown(std::net::Shutdown::Both) {
                        log::debug!("TLS stream shutdown failed: {}", e);
                    }
                }
            }
        } else if let Some(stream) = self.stream.take() {
            if let Err(e) = stream.shutdown(std::net::Shutdown::Both) {
                log::debug!("TLS stream shutdown failed: {}", e);
            }
        }
        self.alive = false;
        Ok(())
    }

    /// Checks if the connection is still alive.
    ///
    /// # Returns
    ///
    /// `true` if the connection is alive, `false` otherwise.
    fn is_alive(&self) -> bool {
        if !self.alive || self.conn.is_none() || self.stream.is_none() {
            return false;
        }
        // Probe the underlying TCP socket via the shared helper
        // （审查 §4.2：三处 MSG_PEEK 探测收敛于 probe_socket_alive）。
        use std::os::unix::io::AsRawFd;
        match self.stream.as_ref() {
            Some(s) => crate::transport::probe_socket_alive(s.as_raw_fd()),
            None => false,
        }
    }

    fn probe_over_send(&self) -> Option<crate::transport::OverSendProbe> {
        use std::os::unix::io::AsRawFd;
        self.stream
            .as_ref()
            .map(|s| crate::transport::probe_socket_over_send(s.as_raw_fd()))
    }
}

impl std::fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsTransport")
            .field("alive", &self.alive)
            .field("has_conn", &self.conn.is_some())
            .finish()
    }
}

/// On drop, attempt a graceful TLS close_notify so the server sees a
/// clean shutdown rather than a TCP RST.  This matches `close()` but is
/// best-effort (errors are logged at debug level, never propagated).
impl Drop for TlsTransport {
    fn drop(&mut self) {
        if self.alive {
            let _ = self.close();
        }
    }
}

/// Loads certificates from a PEM file.
///
/// # Arguments
///
/// * `path` - Path to the PEM file containing certificates.
///
/// # Returns
///
/// A vector of certificates on success, or a `TlsError` on failure.
fn load_certs_from_file(
    path: &std::path::Path,
    cert_type: KeyFileType,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    // Soft warning when client certificate file is world/group readable.
    // Certificates are public material; we still load it but warn the user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                log::warn!(
                    "certificate file {} has permissive permissions (mode {:o}); \
                     recommend 0644 or stricter",
                    path.display(),
                    mode & 0o777,
                );
            }
        }
    }

    let data = std::fs::read(path).map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?;

    if cert_type == KeyFileType::Der || cert_type == KeyFileType::Asn1 {
        return Ok(vec![CertificateDer::from(data)]);
    }

    let certs = rustls_pemfile::certs(&mut data.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?;

    if certs.is_empty() {
        return Err(TlsError::InvalidCertFile(path.to_path_buf()));
    }

    Ok(certs.into_iter().map(|c| c.to_owned()).collect())
}

/// Loads certificates from a directory.
///
/// Scans the directory for `.pem`, `.crt`, and `.cer` files and
/// adds them to the root certificate store.
///
/// # Arguments
///
/// * `dir` - Path to the directory containing certificate files.
/// * `root_store` - The root certificate store to add certificates to.
///
/// # Returns
///
/// `Ok(())` on success, or a `TlsError` on failure.
fn load_certs_from_dir(
    dir: &std::path::Path,
    root_store: &mut RootCertStore,
) -> Result<(), TlsError> {
    if !dir.is_dir() {
        return Err(TlsError::InvalidCertFile(dir.to_path_buf()));
    }

    for entry in std::fs::read_dir(dir).map_err(|_| TlsError::InvalidCertFile(dir.to_path_buf()))? {
        let entry = entry.map_err(|_| TlsError::InvalidCertFile(dir.to_path_buf()))?;
        let path = entry.path();

        // Load EVERY regular file, not just .pem/.crt/.cer: GnuTLS/OpenSSL
        // CA-directory handling (SSL_CTX_load_verify_locations) reads all
        // entries, and c_rehash-style directories (the default layout of
        // /etc/ssl/certs) consist of `<hash>.0` symlinks with no
        // recognizable extension — filtering by extension silently loaded
        // ZERO certificates there and fell back to the system roots,
        // ignoring the user's private CA directory entirely (P1-18).
        // metadata() follows symlinks, so hash.0 links are read.
        let is_file = std::fs::metadata(&path)
            .map(|m| m.is_file())
            .unwrap_or(false);
        if !is_file {
            continue;
        }

        match load_certs_from_file(&path, KeyFileType::Pem) {
            Ok(certs) => {
                for cert in certs {
                    if let Err(e) = root_store.add(cert) {
                        log::warn!("Failed to add certificate from {}: {}", path.display(), e);
                    }
                }
            }
            Err(e) => {
                log::warn!("Failed to load certificates from {}: {}", path.display(), e);
            }
        }
    }

    Ok(())
}

/// Loads a private key from a file.
///
/// Tries to load the key in the following formats:
/// 1. PKCS#8 (recommended)
/// 2. RSA (PKCS#1)
/// 3. EC (SEC1)
///
/// # Arguments
///
/// * `path` - Path to the private key file.
///
/// # Returns
///
/// The private key on success, or a `TlsError` on failure.
fn load_private_key_from_file(
    path: &std::path::Path,
    key_type: KeyFileType,
) -> Result<PrivateKeyDer<'static>, TlsError> {
    // Loose-permission check: GNU wget accepts private keys regardless of
    // file mode (it never checks); the previous SSH-style hard reject made
    // utwget refuse keys wget accepts (M21). Keep a warning — mTLS with a
    // 0644 key is a real risk worth surfacing — but do not fail the
    // connection.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode();
            if mode & 0o077 != 0 {
                log::warn!(
                    "private key {} is readable by group/other (mode {:o});                      consider chmod 600 (GNU wget does not enforce this)",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }

    let data = std::fs::read(path).map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?;

    if key_type == KeyFileType::Der || key_type == KeyFileType::Asn1 {
        if data.is_empty() {
            return Err(TlsError::InvalidCertFile(path.to_path_buf()));
        }
        return Ok(PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(data),
        ));
    }

    if let Some(key) = rustls_pemfile::private_key(&mut data.as_slice())
        .map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?
    {
        return Ok(key);
    }

    let rsa_keys: Vec<_> = rustls_pemfile::rsa_private_keys(&mut data.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?;

    if let Some(key) = rsa_keys.into_iter().next() {
        return Ok(PrivateKeyDer::Pkcs1(key));
    }

    let ec_keys: Vec<_> = rustls_pemfile::ec_private_keys(&mut data.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::InvalidCertFile(path.to_path_buf()))?;

    if let Some(key) = ec_keys.into_iter().next() {
        return Ok(PrivateKeyDer::Sec1(key));
    }

    Err(TlsError::InvalidCertFile(path.to_path_buf()))
}

/// A certificate verifier that skips all verification.
///
/// **WARNING**: This is insecure and should only be used for testing.
/// It accepts any server certificate without verification.
#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    /// Verifies the server certificate (always succeeds).
    ///
    /// **WARNING**: This implementation always returns success,
    /// effectively skipping all certificate verification.
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    /// Verifies a TLS 1.2 signature (always succeeds).
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    /// Verifies a TLS 1.3 signature (always succeeds).
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    /// Returns the supported signature schemes.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod config_signature_tests {
    use super::*;

    fn base_config() -> TlsConfig {
        TlsConfig::from_core(&ut_core::Config::default().tls)
    }

    /// 回归（审查 §3.4-A3）：cert_type / private_key_type 决定证书与
    /// 私钥的解析格式（PEM vs DER），此前遗漏于缓存键——两个仅密钥
    /// 格式不同的 TlsConfig 命中同一条缓存，mTLS 静默错配。
    #[test]
    fn cert_and_key_format_changes_invalidate_cache_key() {
        let mut pem = base_config();
        pem.cert_file = Some(std::path::PathBuf::from("/tmp/cert"));
        pem.private_key = Some(std::path::PathBuf::from("/tmp/key"));

        let mut der = pem.clone();
        der.cert_type = ut_core::types::KeyFileType::Der;
        der.private_key_type = ut_core::types::KeyFileType::Der;

        assert_ne!(
            RustlsConnector::config_signature(&pem),
            RustlsConnector::config_signature(&der),
            "PEM 与 DER 格式必须产生不同的缓存键"
        );
    }

    #[test]
    fn identical_configs_share_cache_key() {
        let a = base_config();
        let b = base_config();
        assert_eq!(
            RustlsConnector::config_signature(&a),
            RustlsConnector::config_signature(&b)
        );
    }
}
