//! WARC record writers: request, response, revisit, resource, metadata and
//! warcinfo records, plus the temp-file / dedup helpers they use.

use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::digest::{base32_encode, compute_sha1};
use crate::format::{request_content_type, response_content_type, WarcRecordType};
use crate::{format_date, format_record_id, generate_uuid_v4, Result, WarcError};

use super::{create_restricted_file, redact_arguments, WarcWriterImpl};

impl WarcWriterImpl {
    /// Writes a WARC request record.
    ///
    /// Records an HTTP request with the given method, URL, headers, and body.
    /// The request is formatted as a standard HTTP request line followed by
    /// headers and body.
    ///
    /// # Arguments
    ///
    /// * `url` - The request URL
    /// * `method` - The HTTP method (GET, POST, etc.)
    /// * `headers` - The HTTP request headers as bytes
    /// * `body` - The request body bytes
    /// * `date` - The timestamp for the record
    ///   此前硬编码 "HTTP/1.1"——H2 路径未来写入 request 记录时会失真）
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    pub fn write_request(
        &mut self,
        url: &str,
        method: &str,
        headers: &[u8],
        body: &[u8],
        date: chrono::DateTime<Utc>,
        version: &str,
    ) -> Result<String> {
        let crlf: &[u8] = b"\r\n";
        let mut payload = Vec::new();
        payload.extend_from_slice(method.as_bytes());
        payload.extend_from_slice(b" ");
        payload.extend_from_slice(url.as_bytes());
        payload.extend_from_slice(b" ");
        payload.extend_from_slice(version.as_bytes());
        payload.extend_from_slice(crlf);
        if !headers.is_empty() {
            payload.extend_from_slice(headers);
        }
        payload.extend_from_slice(crlf);
        payload.extend_from_slice(body);

        // application/http;msgtype=request regardless of compression
        // compressed as a whole at the write_record level.
        let header = self.make_header(
            WarcRecordType::Request,
            url,
            request_content_type(),
            payload.len() as u64,
            format_date(date),
            None,
            self.block_digest_for(&payload),
        )?;

        self.write_record(&header, &payload)?;

        Ok(header.record_id)
    }

    /// Writes a WARC response record.
    ///
    /// Records an HTTP response with the given status code, headers, and body.
    /// The response is formatted with both the request and response information.
    ///
    /// # Arguments
    ///
    /// * `url` - The request URL
    /// * `status_code` - The HTTP response status code
    /// * `headers` - The HTTP headers as bytes
    /// * `body` - The response body bytes
    /// * `content_type` - The MIME type of the content
    /// * `date` - The timestamp for the record
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn write_response(
        &mut self,
        url: &str,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body: &[u8],
        content_type: &str,
        date: chrono::DateTime<Utc>,
        server_ip: Option<&str>,
    ) -> Result<()> {
        self.write_response_linked(
            url,
            http_version,
            status_code,
            headers,
            body,
            content_type,
            date,
            server_ip,
            None,
        )
    }

    /// §4.7-M2）：response 记录指向配对 request 记录的 UUID——replay
    #[allow(clippy::too_many_arguments)]
    pub fn write_response_linked(
        &mut self,
        url: &str,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body: &[u8],
        content_type: &str,
        date: chrono::DateTime<Utc>,
        server_ip: Option<&str>,
        concurrent_to: Option<String>,
    ) -> Result<()> {
        // digest matches an entry in the dedup table (loaded from a prior
        // CDX file), write a revisit record instead of a full duplicate.
        if !self.dedup_table.is_empty() {
            let payload_digest = compute_sha1(body);
            let dedup_key = format!("{}\n{}", url, payload_digest);
            if let Some((refers_to, original_date)) = self.dedup_table.get(&dedup_key).cloned() {
                let original_uri = self
                    .dedup_urls
                    .get(&payload_digest)
                    .cloned()
                    .unwrap_or_else(|| url.to_string());
                log::info!(
                    "dedup: URL+payload digest found in CDX table; writing revisit record (refers to {})",
                    refers_to
                );
                return self.write_revisit(
                    url,
                    &original_uri,
                    &refers_to,
                    &payload_digest,
                    &original_date,
                    date,
                    http_version,
                    status_code,
                    headers,
                );
            }
        }

        let payload = Self::build_response_payload(http_version, status_code, headers, body);
        // Content-Type is always application/http;msgtype=response for
        let mut header = self.make_header(
            WarcRecordType::Response,
            url,
            response_content_type(),
            payload.len() as u64,
            format_date(date),
            // WARC-Payload-Digest covers the response BODY only
            self.payload_digest_for(body),
            self.block_digest_for(&payload),
        )?;
        header.ip_address = server_ip.map(|s| s.to_string());
        if let Some(id) = concurrent_to {
            header.concurrent_to = vec![id];
        }

        self.write_record(&header, &payload)?;

        if self.cdx_enabled {
            let redirect = Self::location_from_headers(headers);
            self.add_cdx_entry(
                &header,
                content_type,
                status_code,
                &redirect,
                &compute_sha1(body),
            );
        }

        Ok(())
    }

    /// Writes a WARC revisit record (deduplication).
    ///
    /// references the original capture via WARC-Refers-To and the
    /// identical-payload-digest profile, stores only the response headers
    /// as the block (WARC-Truncated: length), and records both block and
    /// payload digests.
    #[allow(clippy::too_many_arguments)]
    fn write_revisit(
        &mut self,
        url: &str,
        _original_uri: &str,
        refers_to: &str,
        payload_digest: &str,
        _original_date: &str,
        date: chrono::DateTime<Utc>,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
    ) -> Result<()> {
        let block = Self::build_response_payload(http_version, status_code, headers, b"");
        let mut header = self.make_header(
            WarcRecordType::Revisit,
            url,
            response_content_type(),
            block.len() as u64,
            format_date(date),
            Some(payload_digest.to_string()),
            self.block_digest_for(&block),
        )?;
        header.refers_to = Some(
            refers_to
                .trim_start_matches("<urn:uuid:")
                .trim_end_matches('>')
                .to_string(),
        );
        header.profile =
            Some("http://netpreserve.org/warc/1.0/revisit/identical-payload-digest".into());
        header.truncated = Some("length".into());

        self.write_record(&header, &block)?;

        // A revisit record is a capture too: index it in CDX so a later run
        // deduplicating against this file's CDX can match it.
        if self.cdx_enabled {
            let redirect = Self::location_from_headers(headers);
            self.add_cdx_entry(
                &header,
                response_content_type(),
                status_code,
                &redirect,
                payload_digest,
            );
        }
        Ok(())
    }

    /// Writes a WARC resource record.
    ///
    /// Records arbitrary data as a resource with the given content type.
    /// This is used for storing downloaded content without HTTP metadata.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL where the resource was retrieved from
    /// * `content_type` - The MIME type of the content
    /// * `body` - The content bytes
    /// * `date` - The timestamp for the record
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    /// 流式写 response 记录：body 从 `body_file`
    /// 分块读入，不再整份读入内存（此前 retriever 侧
    /// `fs::read(output_path)` 在 --warc + 大文件时 OOM）。
    /// gzip 语义与 [`Self::write_record`] 一致（每记录一个 gzip
    /// member，header+body+separator 一起压缩）。digest 在流过时
    /// 顺带计算；dedup 命中走 [`Self::write_revisit`]。
    #[allow(clippy::too_many_arguments)]
    pub fn write_response_streaming(
        &mut self,
        url: &str,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body_file: &mut std::fs::File,
        content_type: &str,
        date: chrono::DateTime<Utc>,
        server_ip: Option<&str>,
        concurrent_to: Option<String>,
    ) -> Result<()> {
        let (payload_digest, block_digest, body_len) = Self::compute_response_digests(
            self.digest_enabled,
            http_version,
            status_code,
            headers,
            body_file,
        )
        .map_err(WarcError::Io)?;
        self.write_response_streaming_prepared(
            url,
            http_version,
            status_code,
            headers,
            body_file,
            content_type,
            date,
            server_ip,
            concurrent_to,
            payload_digest,
            block_digest,
            body_len,
        )
    }

    /// Compute the response payload digest, block digest and body length by
    /// reading `body_file` once. Pure (no writer state), so callers can run it
    /// outside a shared-writer lock.
    pub fn compute_response_digests(
        digest_enabled: bool,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body_file: &mut std::fs::File,
    ) -> std::io::Result<(Option<String>, Option<String>, u64)> {
        use sha1::{Digest as _, Sha1};
        let payload_head = Self::build_response_payload(http_version, status_code, headers, b"");
        let mut payload_hasher = Sha1::new();
        let mut block_hasher = Sha1::new();
        block_hasher.update(&payload_head);
        let mut body_len: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];
        body_file.seek(std::io::SeekFrom::Start(0))?;
        loop {
            let n = body_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            payload_hasher.update(&buf[..n]);
            block_hasher.update(&buf[..n]);
            body_len += n as u64;
        }
        if digest_enabled {
            Ok((
                Some(format!(
                    "sha1:{}",
                    base32_encode(&payload_hasher.finalize())
                )),
                Some(format!("sha1:{}", base32_encode(&block_hasher.finalize()))),
                body_len,
            ))
        } else {
            Ok((None, None, body_len))
        }
    }

    /// Like [`Self::write_response_streaming`] but with the digests and body
    /// length precomputed via [`Self::compute_response_digests`].
    #[allow(clippy::too_many_arguments)]
    pub fn write_response_streaming_prepared(
        &mut self,
        url: &str,
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body_file: &mut std::fs::File,
        content_type: &str,
        date: chrono::DateTime<Utc>,
        server_ip: Option<&str>,
        concurrent_to: Option<String>,
        payload_digest_opt: Option<String>,
        block_digest: Option<String>,
        body_len: u64,
    ) -> Result<()> {
        let payload_head = Self::build_response_payload(http_version, status_code, headers, b"");
        let payload_digest = payload_digest_opt.clone().unwrap_or_default();

        // dedup 命中 → revisit（与 write_response 相同路径）。
        if !self.dedup_table.is_empty() {
            let dedup_key = format!("{}\n{}", url, payload_digest);
            if let Some((refers_to, original_date)) = self.dedup_table.get(&dedup_key).cloned() {
                return self.write_revisit(
                    url,
                    self.dedup_urls
                        .get(&payload_digest)
                        .cloned()
                        .unwrap_or_else(|| url.to_string())
                        .as_str(),
                    &refers_to,
                    &payload_digest,
                    &original_date,
                    date,
                    http_version,
                    status_code,
                    headers,
                );
            }
        }

        let mut header = self.make_header_with_ip(
            WarcRecordType::Response,
            url,
            response_content_type(),
            payload_head.len() as u64 + body_len,
            format_date(date),
            payload_digest_opt.clone(),
            block_digest,
            server_ip.map(|s| s.to_string()),
        )?;
        if let Some(id) = concurrent_to {
            header.concurrent_to = vec![id];
        }

        body_file.seek(std::io::SeekFrom::Start(0))?;
        self.write_record_streamed(&header, &payload_head, body_file, body_len)?;

        if self.cdx_enabled {
            let redirect = Self::location_from_headers(headers);
            self.add_cdx_entry(
                &header,
                content_type,
                status_code,
                &redirect,
                &payload_digest,
            );
        }
        Ok(())
    }

    pub fn write_resource(
        &mut self,
        url: &str,
        content_type: &str,
        body: &[u8],
        date: chrono::DateTime<Utc>,
    ) -> Result<()> {
        let header = self.make_header(
            WarcRecordType::Resource,
            url,
            content_type,
            body.len() as u64,
            format_date(date),
            self.payload_digest_for(body),
            self.block_digest_for(body),
        )?;

        self.write_record(&header, body)?;

        Ok(())
    }

    /// Writes a WARC metadata record.
    ///
    /// Records additional metadata about other records, with optional
    /// concurrent-to references to link to related records.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL the metadata relates to
    /// * `metadata` - The metadata content as a string
    /// * `concurrent_to` - List of record IDs this metadata relates to
    /// * `date` - The timestamp for the record
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    pub fn write_metadata(
        &mut self,
        url: &str,
        metadata: &str,
        concurrent_to: &[String],
        date: chrono::DateTime<Utc>,
    ) -> Result<()> {
        let meta_bytes = metadata.as_bytes();
        let mut header = self.make_header(
            WarcRecordType::Metadata,
            url,
            "application/warc-fields",
            meta_bytes.len() as u64,
            format_date(date),
            None,
            self.block_digest_for(meta_bytes),
        )?;
        header.concurrent_to = concurrent_to.to_vec();

        self.write_record(&header, meta_bytes)?;

        Ok(())
    }

    /// Enables metadata records on close (`--warc-keep-log`).
    pub fn set_keep_log(&mut self, enabled: bool) {
        self.keep_log = enabled;
    }

    /// Loads a CDX file for deduplication (`--warc-dedup=FILE`).
    ///
    /// parses each CDX line and stores `digest → (uuid, date)` so a later
    /// response with the same payload can be written as a revisit record
    /// instead of a full duplicate. Lines that fail to parse are skipped
    pub fn load_cdx_dedup_file(&mut self, path: &Path) -> Result<usize> {
        let (table, urls) = crate::cdx::parse_cdx_dedup(path)?;
        self.dedup_table = table;
        self.dedup_urls = urls;
        Ok(self.dedup_table.len())
    }

    /// Creates a temporary file for accumulating large content.
    ///
    /// Creates a file in the configured temp directory with a unique name
    /// based on a UUID. The caller can write to this file and later
    /// finalize it into a WARC record.
    ///
    /// # Returns
    ///
    /// A `Result` containing a tuple of the file handle and its path.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the file cannot be created.
    pub fn create_temp_file(&mut self) -> Result<(Box<dyn Write + Send>, PathBuf)> {
        let name = format!("warc-tmp-{}.tmp", generate_uuid_v4()?);
        let path = self.tempdir.join(name);
        let file = create_restricted_file(&path).map_err(WarcError::Io)?;
        Ok((Box::new(file), path))
    }

    /// Finalizes a temporary file into a WARC resource record.
    ///
    /// Reads the content from the temporary file, optionally computes a digest,
    /// writes it as a resource record, and deletes the temporary file.
    ///
    /// # Arguments
    ///
    /// * `temp_path` - Path to the temporary file
    /// * `url` - The URL the content was retrieved from
    /// * `content_type` - The MIME type of the content
    /// * `date` - The timestamp for the record
    /// * `digest_enabled` - Whether to compute a digest (overrides writer setting)
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if reading, writing, or deleting fails.
    // 参数面 = resource 落盘上下文。
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_temp_file(
        &mut self,
        temp_path: &Path,
        url: &str,
        content_type: &str,
        date: chrono::DateTime<Utc>,
        _digest_enabled: bool,
    ) -> Result<()> {
        // Stream the temp file into the WARC record instead of buffering
        // are computed while streaming.
        let mut data_file = fs::File::open(temp_path).map_err(WarcError::Io)?;
        let content_length = data_file.metadata().map_err(WarcError::Io)?.len();

        // For a resource record the payload digest and the block digest both
        // cover the resource content, so compute it once in a single pass.
        let (payload_digest, block_digest) = if self.digest_enabled {
            let mut hasher = crate::digest::WarcDigest::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = data_file.read(&mut buf).map_err(WarcError::Io)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let digest = Some(hasher.finalize());
            (digest.clone(), digest)
        } else {
            (None, None)
        };
        data_file.rewind().map_err(WarcError::Io)?;

        let header = self.make_header(
            WarcRecordType::Resource,
            url,
            content_type,
            content_length,
            format_date(date),
            payload_digest,
            block_digest,
        )?;

        self.write_record_streamed(&header, b"", &mut data_file, content_length)?;

        let _ = fs::remove_file(temp_path);
        Ok(())
    }

    /// Generates a new unique record ID.
    ///
    /// # Returns
    ///
    /// A URN UUID string in the format `<urn:uuid:...>`.
    pub fn uuid(&self) -> Result<String> {
        format_record_id()
    }

    /// Generates a timestamp for the current time.
    ///
    /// # Returns
    ///
    /// An ISO 8601 formatted timestamp string.
    pub fn timestamp(&self) -> String {
        format_date(Utc::now())
    }

    /// Opens a new WARC file with the given prefix.
    ///
    /// Creates a new WARC file with the specified name prefix, resetting
    /// the file counter and writing a new warcinfo record.
    ///
    /// # Arguments
    ///
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the file cannot be created.
    pub fn open(&mut self, prefix: &str) -> Result<()> {
        let stem = if prefix.is_empty() { "wget" } else { prefix };
        let ext = if self.gzip_enabled {
            ".warc.gz"
        } else {
            ".warc"
        };
        let name = format!("{}{}", stem, ext);
        let path = self
            .base_path
            .parent()
            .map(|p| p.join(&name))
            .unwrap_or_else(|| PathBuf::from(&name));

        self.filename = path.to_string_lossy().to_string();
        self.file_counter = 1;
        self.current_size = 0;
        self.produced_files.clear();

        let raw = create_restricted_file(&path).map_err(WarcError::Io)?;
        self.file = Some(Box::new(raw));
        self.cdx_entries.clear();
        self.write_warcinfo()?;

        Ok(())
    }

    /// Closes the current WARC file and writes the CDX index if enabled.
    ///
    /// Flushes and closes the current file handle. If CDX indexing is enabled
    /// and there are accumulated entries, writes them to a `.cdx` file.
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or an error.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if closing or writing the CDX file fails.
    pub fn close(&mut self) -> Result<()> {
        // Explicit flush before dropping: with --warc-compression each
        // record is already a finished gzip member (encoder.finish() with
        // checked error in write_record), so no GzEncoder Drop is involved
        // anymore — but a plain flush still catches buffered-write errors
        // that a silent Drop would swallow .
        // --warc-keep-log: write metadata records (MANIFEST + invocation
        // and is fed by the cli logger format hook.
        // MUST run BEFORE self.file is taken: write_record needs the
        // handle.
        if self.keep_log && !self.produced_files.is_empty() {
            let now = Utc::now();
            use std::fmt::Write as _;
            let mut manifest = String::new();
            for f in &self.produced_files {
                let _ = writeln!(manifest, "{}", f);
            }
            let args_line = redact_arguments(&std::env::args().collect::<Vec<_>>());
            let records: Vec<(&str, String)> = vec![
                (
                    "metadata://gnu.org/software/wget/warc/MANIFEST.txt",
                    manifest,
                ),
                (
                    "metadata://gnu.org/software/wget/warc/wget_arguments.txt",
                    format!("{}\n", args_line),
                ),
            ];
            for (uri, body) in records {
                let header = self.make_header(
                    WarcRecordType::Metadata,
                    uri,
                    "text/plain",
                    body.len() as u64,
                    format_date(now),
                    None,
                    self.block_digest_for(body.as_bytes()),
                )?;
                if let Err(e) = self.write_record(&header, body.as_bytes()) {
                    log::warn!("failed to write WARC metadata record {}: {}", uri, e);
                }
            }

            // Actual log capture : the diagnostic log teed into
            // crate::log_capture by the logger is archived here under the
            // logged — no record is written for an empty log.
            let log_contents = crate::log_capture::take();
            if !log_contents.is_empty() {
                let header = self.make_header(
                    WarcRecordType::Metadata,
                    "metadata://gnu.org/software/wget/warc/wget.log",
                    "text/plain",
                    log_contents.len() as u64,
                    format_date(now),
                    None,
                    self.block_digest_for(&log_contents),
                )?;
                if let Err(e) = self.write_record(&header, &log_contents) {
                    log::warn!("failed to write WARC log record: {}", e);
                }
            }
        }

        // Flush + close the data file AFTER metadata records.
        if let Some(mut f) = self.file.take() {
            f.flush().map_err(WarcError::Io)?;
        }
        self.file = None;

        if self.cdx_enabled && !self.cdx_entries.is_empty() {
            crate::cdx::write_cdx_file(&self.filename, &self.cdx_entries)?;
            self.cdx_entries.clear();
        }

        Ok(())
    }
}
