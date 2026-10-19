//! WARC record assembly for the retriever.
//!
//! [`WarcSink`] owns the per-run WARC writer handle and the request id linking
//! a request record to its response record, so the `Retriever` no longer
//! carries those fields. The shared download-registry accessors stay on
//! `Retriever` (they are not WARC-specific).

#[cfg(feature = "warc")]
use super::split_request_wire;
use super::Retriever;
use crate::download_registry::DownloadRegistry;
#[cfg(feature = "warc")]
use crate::types::ResponseMeta;
#[cfg(feature = "warc")]
use crate::utils::serialize_headers;
#[cfg(feature = "warc")]
use chrono::Utc;
#[cfg(feature = "warc")]
use log::warn;
#[cfg(feature = "warc")]
use std::sync::Arc;
#[cfg(feature = "warc")]
use ut_core::url::ParsedUrl;
#[cfg(feature = "warc")]
use ut_http::request::HttpRequest;
#[cfg(feature = "warc")]
use ut_http::response::HttpResponse;
#[cfg(feature = "warc")]
use ut_warc::WarcWriterImpl;

/// Per-run WARC writing state.
#[cfg(feature = "warc")]
pub(crate) struct WarcSink {
    writer: Option<Arc<std::sync::Mutex<WarcWriterImpl>>>,
    last_request_id: Option<String>,
}

#[cfg(feature = "warc")]
impl WarcSink {
    /// An inactive sink (no writer bound yet).
    pub(crate) fn new() -> Self {
        Self {
            writer: None,
            last_request_id: None,
        }
    }

    /// Bind (or clear) the shared WARC writer.
    pub(crate) fn set_writer(&mut self, writer: Option<Arc<std::sync::Mutex<WarcWriterImpl>>>) {
        self.writer = writer;
    }

    /// Write a WARC Request record for the outgoing HTTP/1.1 exchange.
    pub(crate) fn write_request_record(&mut self, request: &HttpRequest, url: &ParsedUrl) {
        if self.writer.is_none() {
            return;
        }
        let wire = match request.serialize() {
            Ok(w) => w,
            Err(e) => {
                warn!("WARC: failed to serialize request: {}", e);
                return;
            }
        };
        let (header_bytes, body) = split_request_wire(&wire);
        if let Some(warc) = &self.writer {
            // H2 桥接未来写入 request 记录时传 HTTP/2.0 即可）。
            let mut warc = warc.lock().unwrap_or_else(|e| e.into_inner());
            match warc.write_request(
                &url.display(),
                &request.method.to_string(),
                header_bytes,
                body,
                Utc::now(),
                "HTTP/1.1",
            ) {
                Ok(id) => {
                    self.last_request_id = Some(id);
                }
                Err(e) => {
                    warn!("WARC request write failed: {}", e);
                }
            }
        }
    }

    /// Write a WARC Response record for a downloaded response.
    pub(crate) fn write_response_record(
        &mut self,
        url: &str,
        response: &HttpResponse,
        meta: &ResponseMeta,
        output_path: &std::path::Path,
        digests: bool,
        server_ip: Option<String>,
    ) {
        if let Some(warc) = &self.writer {
            let date = Utc::now();
            let header_bytes = serialize_headers(&response.headers);
            let ct = meta
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            let http_version = meta.http_version.as_deref().unwrap_or("HTTP/1.1");
            let concurrent_to = self.last_request_id.take();
            if output_path.exists() {
                match std::fs::File::open(output_path) {
                    Ok(mut body_file) => {
                        // The digest pass reads the body file and runs OUTSIDE
                        // the shared-writer lock, so parallel workers are only
                        // serialized on the actual append.
                        match WarcWriterImpl::compute_response_digests(
                            digests,
                            http_version,
                            response.status_code,
                            &header_bytes,
                            &mut body_file,
                        ) {
                            Ok((payload_digest, block_digest, body_len)) => {
                                let mut warc = warc.lock().unwrap_or_else(|e| e.into_inner());
                                if let Err(e) = warc.write_response_streaming_prepared(
                                    url,
                                    http_version,
                                    response.status_code,
                                    &header_bytes,
                                    &mut body_file,
                                    ct,
                                    date,
                                    server_ip.as_deref(),
                                    concurrent_to,
                                    payload_digest,
                                    block_digest,
                                    body_len,
                                ) {
                                    warn!("WARC write failed: {}", e);
                                }
                            }
                            Err(e) => warn!("WARC digest computation failed: {}", e),
                        }
                    }
                    Err(e) => {
                        warn!("WARC: failed to open body {}: {}", output_path.display(), e);
                    }
                }
            } else {
                let mut warc = warc.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = warc.write_response_linked(
                    url,
                    http_version,
                    response.status_code,
                    &header_bytes,
                    &[],
                    ct,
                    date,
                    server_ip.as_deref(),
                    concurrent_to,
                ) {
                    warn!("WARC write failed: {}", e);
                }
            }
        }
    }
}

impl Retriever {
    /// Returns a locked handle to the download registry.
    ///
    /// The registry lives behind `Arc<Mutex<>>` so it can be shared across
    /// parallel recursive workers (H-6); single-threaded callers use it
    /// exactly as before through this guard.
    pub(crate) fn registry(&self) -> std::sync::MutexGuard<'_, DownloadRegistry> {
        self.ctx
            .download_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Get a locked handle to the download registry.
    pub fn download_registry(&self) -> std::sync::MutexGuard<'_, DownloadRegistry> {
        self.registry()
    }

    /// Share this Retriever's registry with another Retriever.
    ///
    /// Used by parallel recursive workers: all workers observe each other's
    /// downloads, so a resource already fetched by one worker is skipped by
    /// the rest (`is_visited` is a cross-worker check, not per-worker).
    pub fn share_registry_with(&mut self, other: &Self) {
        self.ctx.download_registry = other.ctx.download_registry.clone();
    }
}
