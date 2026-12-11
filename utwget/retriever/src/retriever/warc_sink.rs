//! WARC record assembly for the retriever.
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility. Feature-gated: compiled only
//! when the `warc` feature is enabled (the methods carry their own cfg
//! gates so the module itself can be unconditional).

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
use ut_core::url::ParsedUrl;
#[cfg(feature = "warc")]
use ut_http::request::HttpRequest;
#[cfg(feature = "warc")]
use ut_http::response::HttpResponse;

impl Retriever {
    /// Write a WARC record for the downloaded response.
    ///
    /// Only active when the `warc` feature is enabled and a WARC writer
    /// has been initialized.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL string.
    /// * `response` - The HTTP response.
    /// * `meta` - The response metadata.
    ///
    /// Write a WARC Request record for the outgoing HTTP/1.1 exchange
    /// (see module docs and the review's feature-completeness item).
    #[cfg(feature = "warc")]
    pub(crate) fn write_warc_request_record(&mut self, request: &HttpRequest, url: &ParsedUrl) {
        if self.warc.is_none() {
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
        if let Some(warc) = &self.warc {
            // 审查 P0-1：writer 为进程级共享（Arc<Mutex>），跨 worker
            // 序列化写入；锁内不做网络/文件 I/O 之外的递归调用，无重入。
            // 审查 P2-3.17：HTTP 版本单点传递（H1 请求恒为 HTTP/1.1；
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
                    // 审查 §4.7-M2：缓存 Request UUID，response 记录写
                    // WARC-Concurrent-To 关联请求/响应对。
                    self.last_request_id = Some(id);
                }
                Err(e) => {
                    warn!("WARC request write failed: {}", e);
                }
            }
        }
    }

    #[cfg(feature = "warc")]
    pub(crate) fn write_warc_record(
        &mut self,
        url: &str,
        response: &HttpResponse,
        meta: &ResponseMeta,
        output_path: &std::path::Path,
    ) {
        if let Some(warc) = &self.warc {
            // 审查 P0-1：共享 writer 互斥锁——跨 worker 序列化写入。
            let mut warc = warc.lock().unwrap_or_else(|e| e.into_inner());
            let date = Utc::now();
            let header_bytes = serialize_headers(&response.headers);
            // 审查 §4.6-M11：body 流式写入——此前 `fs::read(output_path)`
            // 把整个已下载文件读进内存（--warc + 大文件 OOM）。改为
            // write_response_streaming：digest 在流过时计算，gzipmember
            // 直写。空文件/读不了的退化路径保持 write_response。
            let ct = meta
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            let server_ip = self.last_server_ip.replace(None);
            let http_version = meta.http_version.as_deref().unwrap_or("HTTP/1.1");
            let concurrent_to = self.last_request_id.take();
            if output_path.exists() {
                match std::fs::File::open(output_path) {
                    Ok(mut body_file) => {
                        if let Err(e) = warc.write_response_streaming(
                            url,
                            http_version,
                            response.status_code,
                            &header_bytes,
                            &mut body_file,
                            ct,
                            date,
                            server_ip.as_deref(),
                            concurrent_to,
                        ) {
                            warn!("WARC write failed: {}", e);
                        }
                    }
                    Err(e) => {
                        warn!("WARC: failed to open body {}: {}", output_path.display(), e);
                    }
                }
            } else if let Err(e) = warc.write_response_linked(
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

    /// Returns a locked handle to the download registry.
    ///
    /// The registry lives behind `Arc<Mutex<>>` so it can be shared across
    /// parallel recursive workers (H-6); single-threaded callers use it
    /// exactly as before through this guard.
    pub(crate) fn registry(&self) -> std::sync::MutexGuard<'_, DownloadRegistry> {
        self.download_registry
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
        self.download_registry = other.download_registry.clone();
    }
}
