//! File retrieval and download logic for utwget.
//!
//! This crate provides the core download functionality including:
//! - Single file retrieval with retry support
//! - Recursive downloading with URL filtering
//! - Spider mode for checking URLs without downloading
//! - Extended file attributes (xattr) support
//! - Download registry for tracking downloaded files
//! - HTTP/2 support (with `http2` feature)
//! - TLS connection pooling for connection reuse

pub mod dns;
pub mod download_registry;
pub mod ftp;
pub mod progress_port;
pub mod protocol;
pub mod recursive;
pub mod response;
pub mod retriever;
pub mod spider;
pub mod stop;
pub mod throttle;
pub mod tls_pool;
pub mod types;
pub mod url_queue;
pub mod utils;
pub mod xattr;

#[cfg(feature = "http2")]
pub mod h2_integration;

pub use download_registry::DownloadRegistry;
pub use progress_port::{FinishStatus, ProgressDisplay};
pub use recursive::{RecursiveExitStatus, RecursiveRetriever};
pub use retriever::{EngineContext, Retriever};
pub use spider::Spider;
pub use throttle::RetrievalThrottle;
pub use tls_pool::TlsConnectionPool;
pub use types::{
    BodyResult, DocumentFlags, ProtocolState, RequestOptions, ResponseMeta, RetrieveError,
    RetrieveOutcome,
};
pub use url_queue::{QueueEntry, UrlQueue};
pub use utils::{no_proxy_matches, redact_set_cookie_value};
pub use xattr::{apply_permissions, get_xattr, set_xattr, FileMetadata, RemotePermissions};

#[cfg(feature = "http2")]
pub use h2_integration::{should_use_http2, H2Retriever};

/// Reset the process-wide caches and flags so that independent runs within a
/// single process do not share state: the DNS cache, the TLS ClientConfig
/// cache, the HTTP/2 connection pool, the WARC writer registry and the stop
/// flag. Call this between embedded runs (the CLI, running once, need not).
pub fn reset_process_state() {
    dns::clear_cache();
    stop::reset();
    ut_net::tls::clear_config_cache();
    #[cfg(feature = "http2")]
    h2_integration::h2_pool().clear();
    #[cfg(feature = "warc")]
    retriever::clear_warc_writers();
}
