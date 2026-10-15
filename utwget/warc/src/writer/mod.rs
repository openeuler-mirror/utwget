use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;

use crate::digest::compute_sha1;
use crate::format::{record_separator, warcinfo_content_type, WarcHeader, WarcRecordType};
use crate::{format_date, format_record_id, generate_uuid_v4, Result, WarcError};

mod http;
mod records;
use http::http_status_text;
pub use http::redact_arguments;

/// Open a file for writing with default umask-derived permissions.
///
/// typically 0644); forcing 0600 made utwget's WARC files differ from
/// embed credentials (cookies/passwords are never written), so the
/// tighter mode is unnecessary.
pub(super) fn create_restricted_file(path: &Path) -> std::io::Result<File> {
    File::create(path)
}

/// WARC file writer implementation.
///
/// This struct manages writing WARC records to one or more WARC files,
/// handling file rotation when size limits are reached, optional gzip
/// compression, and CDX index generation.
///
/// # Features
///
/// - Automatic file rotation when `max_size` is exceeded
/// - Optional gzip compression for WARC files
/// - Optional SHA-1 digest computation for records
/// - Optional CDX index file generation
/// - Automatic `warcinfo` record at the start of each file
///
/// # Fields
///
/// * `file` - The current output file handle (may be gzip-compressed)
/// * `filename` - Path to the current WARC file
/// * `gzip_enabled` - Whether to compress output with gzip
/// * `digest_enabled` - Whether to compute block digests
/// * `tempdir` - Directory for temporary files
/// * `max_size` - Maximum file size before rotation (None = unlimited)
/// * `current_size` - Current file size in bytes
/// * `file_counter` - Counter for generating sequential file names
/// * `cdx_enabled` - Whether to generate CDX index files
/// * `cdx_entries` - Accumulated CDX index entries
/// * `base_path` - Base path for WARC file names
/// * `user_headers` - User-defined headers for warcinfo records
pub struct WarcWriterImpl {
    file: Option<Box<dyn Write + Send>>,
    filename: String,
    gzip_enabled: bool,
    digest_enabled: bool,
    tempdir: PathBuf,
    max_size: Option<u64>,
    current_size: u64,
    file_counter: u32,
    cdx_enabled: bool,
    cdx_entries: Vec<String>,
    base_path: PathBuf,
    user_headers: Vec<String>,
    use_robots: bool,
    /// The collection UUID for isPartOf (generated once per writer, reused
    /// across all warcinfo records in this WARC set, per ISO 28500).
    collection_id: String,
    /// Start offset of the most recently written record in the current file
    /// (compressed offset when gzip is enabled) — the CDX `offset` field.
    last_record_offset: u64,
    /// warc_cdx_dedup_table): payload digest (sha1:base32) → (uuid, date)
    /// of the original response record. Loaded from a prior CDX file.
    /// §4.7-M5(b)：仅 digest 匹配会让不同 URL 的相同 payload（同一
    /// 404 页/统计像素）误写 revisit。
    dedup_table: std::collections::HashMap<String, (String, String)>,
    /// payload digest → original target URI (for revisit WARC-Target-URI).
    dedup_urls: std::collections::HashMap<String, String>,
    /// UUID of the warcinfo record for the current file; written as
    warcinfo_id: Option<String>,
    /// All WARC file names produced by this writer (for the MANIFEST
    produced_files: Vec<String>,
    /// Whether to write metadata records on close (--warc-keep-log).
    keep_log: bool,
}

impl WarcWriterImpl {
    /// Creates a new WARC writer with standard options.
    ///
    /// This constructor creates a WARC writer with default settings:
    /// - System temp directory for temporary files
    /// - No user-defined headers in warcinfo records
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base path for the WARC file (extension will be added)
    /// * `gzip_enabled` - Whether to compress the WARC file with gzip
    /// * `digest_enabled` - Whether to compute SHA-1 digests for records
    /// * `max_size` - Maximum file size in bytes before rotation (None = unlimited)
    /// * `cdx_enabled` - Whether to generate CDX index files
    ///
    /// # Returns
    ///
    /// A `Result` containing the initialized `WarcWriterImpl` on success,
    /// or a `WarcError` if the file cannot be created.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the WARC file cannot be created.
    pub fn new(
        base_path: PathBuf,
        gzip_enabled: bool,
        digest_enabled: bool,
        max_size: Option<u64>,
        cdx_enabled: bool,
    ) -> Result<Self> {
        Self::with_options(
            base_path,
            gzip_enabled,
            digest_enabled,
            max_size,
            cdx_enabled,
            None,
            Vec::new(),
            true,
        )
    }

    /// Creates a new WARC writer with all options.
    ///
    /// This is the full constructor that allows specifying all configuration
    /// options including custom temp directory and user-defined headers.
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base path for the WARC file (extension will be added)
    /// * `gzip_enabled` - Whether to compress the WARC file with gzip
    /// * `digest_enabled` - Whether to compute SHA-1 digests for records
    /// * `max_size` - Maximum file size in bytes before rotation (None = unlimited)
    /// * `cdx_enabled` - Whether to generate CDX index files
    /// * `tempdir` - Custom temp directory for temporary files (None = system default)
    /// * `user_headers` - User-defined headers to include in warcinfo records
    ///
    /// # Returns
    ///
    /// A `Result` containing the initialized `WarcWriterImpl` on success,
    /// or a `WarcError` if the file cannot be created.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the WARC file cannot be created.
    // 参数面 = 全部 WARC 选项（1:1 对应 CLI），结构体化属 API 重构。
    #[allow(clippy::too_many_arguments)]
    pub fn with_options(
        base_path: PathBuf,
        gzip_enabled: bool,
        digest_enabled: bool,
        max_size: Option<u64>,
        cdx_enabled: bool,
        tempdir: Option<PathBuf>,
        user_headers: Vec<String>,
        use_robots: bool,
    ) -> Result<Self> {
        let tempdir = tempdir.unwrap_or_else(std::env::temp_dir);
        // Generate the collection UUID once per writer; reused for all
        // warcinfo records in this WARC set (ISO 28500 §5.1 isPartOf).
        let collection_id = generate_uuid_v4()?;
        let mut writer = WarcWriterImpl {
            file: None,
            filename: String::new(),
            gzip_enabled,
            digest_enabled,
            tempdir,
            max_size,
            current_size: 0,
            file_counter: 0,
            cdx_enabled,
            cdx_entries: Vec::new(),
            base_path,
            user_headers,
            use_robots,
            collection_id,
            last_record_offset: 0,
            dedup_table: std::collections::HashMap::new(),
            dedup_urls: std::collections::HashMap::new(),
            warcinfo_id: None,
            produced_files: Vec::new(),
            keep_log: false,
        };
        writer.open_file()?;
        Ok(writer)
    }

    /// Opens a new WARC file for writing.
    ///
    /// Increments the file counter and creates a new file with the appropriate
    /// name and extension. Writes a warcinfo record as the first record in
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the file cannot be created.
    fn open_file(&mut self) -> Result<()> {
        self.file_counter += 1;
        let ext = if self.gzip_enabled {
            ".warc.gz"
        } else {
            ".warc"
        };
        let stem = self
            .base_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wget");
        let parent = self
            .base_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));

        let name = if self.file_counter == 1 {
            format!("{}{}", stem, ext)
        } else {
            format!("{}-{:05}{}", stem, self.file_counter - 1, ext)
        };

        let path = parent.join(&name);
        self.filename = path.to_string_lossy().to_string();
        self.produced_files.push(self.filename.clone());

        let raw = create_restricted_file(&path).map_err(WarcError::Io)?;
        self.file = Some(Box::new(raw));
        self.current_size = 0;

        self.write_warcinfo()?;

        Ok(())
    }

    /// Writes a warcinfo record to the current WARC file.
    ///
    /// The warcinfo record contains metadata about the WARC file including
    /// software version, format specification, and any user-defined headers.
    /// Content-Type is `application/warc-fields` and the format version is
    /// response records).
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    fn write_warcinfo(&mut self) -> Result<()> {
        let now = Utc::now();
        let args_line = redact_arguments(&std::env::args().collect::<Vec<_>>());
        let body = format!(
            "software: utwget/{}\r\n\
             format: WARC File Format 1.0\r\n\
             robots: {}\r\n\
             wget-arguments: {}\r\n\
             isPartOf: <urn:uuid:{}>\r\n",
            env!("CARGO_PKG_VERSION"),
            if self.use_robots { "classic" } else { "off" },
            args_line,
            self.collection_id
        );
        let mut body_bytes = body.into_bytes();
        // Add user-defined headers
        for user_header in &self.user_headers {
            body_bytes.extend_from_slice(user_header.as_bytes());
            body_bytes.extend_from_slice(b"\r\n");
        }

        let warcinfo_id = format_record_id()?;
        let header = WarcHeader {
            record_type: WarcRecordType::Warcinfo,
            record_id: warcinfo_id.clone(),
            date: format_date(now),
            content_length: body_bytes.len() as u64,
            concurrent_to: Vec::new(),
            content_type: warcinfo_content_type().to_string(),
            target_uri: String::new(),
            gzip_compressed: self.gzip_enabled,
            truncated: None,
            refers_to: None,
            profile: None,
            wagon: None,
            payload_digest: None,
            block_digest: self.block_digest_for(body_bytes.as_slice()),
            ip_address: None,
            warcinfo_id: None,
            warc_filename: Some(self.filename.clone()),
        };

        self.write_record(&header, &body_bytes)?;

        // Subsequent records reference this warcinfo (WARC-Warcinfo-ID).
        self.warcinfo_id = Some(warcinfo_id);

        Ok(())
    }

    /// Writes a WARC record to the current file.
    ///
    /// Checks if the record would exceed the maximum file size and rotates
    /// the file if necessary. With gzip enabled the ENTIRE record (header +
    /// content block + separator) is written as a single gzip member —
    /// start a new gzip stream for each record") — so a `.warc.gz` file is a
    /// valid multi-member gzip stream and `Content-Length` counts the
    /// *uncompressed* block size. Without gzip the record is written as-is.
    ///
    /// # Arguments
    ///
    /// * `header` - The WARC header to write (`content_length` must be the
    ///   uncompressed block size)
    /// * `content` - The uncompressed content block bytes
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if writing fails.
    fn write_record(&mut self, header: &WarcHeader, content: &[u8]) -> Result<()> {
        let mut empty = std::io::empty();
        self.write_record_streamed(header, content, &mut empty, 0)
    }

    /// Writes a single WARC record whose content block is streamed from
    /// `body`, preceded by the in-memory `head` bytes.
    ///
    /// Performs the rotation check, then writes header + head + body +
    /// separator — as one gzip member when compression is enabled, plain
    /// otherwise. `body_len` must be the uncompressed length of `body`; the
    /// stream is read from its current position.
    fn write_record_streamed<R: Read>(
        &mut self,
        header: &WarcHeader,
        head: &[u8],
        body: &mut R,
        body_len: u64,
    ) -> Result<()> {
        if let Some(max) = self.max_size {
            let header_size = header.serialize().len() as u64;
            if self.current_size + header_size + head.len() as u64 + body_len + 4 > max
                && self.current_size > 0
            {
                self.rotate()?;
            }
        }

        self.last_record_offset = self.current_size;
        let header_bytes = header.serialize();

        let file = self.file.as_mut().ok_or_else(|| {
            WarcError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "no WARC file open",
            ))
        })?;

        if self.gzip_enabled {
            // One gzip member per record: header + head + body + separator.
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&header_bytes).map_err(WarcError::Io)?;
            encoder.write_all(head).map_err(WarcError::Io)?;
            std::io::copy(body, &mut encoder).map_err(WarcError::Io)?;
            encoder
                .write_all(record_separator())
                .map_err(WarcError::Io)?;
            let member = encoder.finish().map_err(WarcError::Io)?;
            file.write_all(&member).map_err(WarcError::Io)?;
            self.current_size += member.len() as u64;
        } else {
            file.write_all(&header_bytes).map_err(WarcError::Io)?;
            file.write_all(head).map_err(WarcError::Io)?;
            std::io::copy(body, file).map_err(WarcError::Io)?;
            file.write_all(record_separator()).map_err(WarcError::Io)?;
            self.current_size += header_bytes.len() as u64 + head.len() as u64 + body_len + 4;
        }

        Ok(())
    }

    /// Rotates to a new WARC file.
    ///
    /// Closes the current file and opens a new one with an incremented
    /// sequence number in the filename.
    ///
    /// # Errors
    ///
    /// Returns `WarcError::Io` if the new file cannot be created.
    fn rotate(&mut self) -> Result<()> {
        if let Some(mut f) = self.file.take() {
            f.flush().map_err(WarcError::Io)?;
        }
        if self.cdx_enabled && !self.cdx_entries.is_empty() {
            crate::cdx::write_cdx_file(&self.filename, &self.cdx_entries)?;
            self.cdx_entries.clear();
        }
        self.open_file()
    }

    /// Build the WARC response record payload.
    ///
    /// headers + body) in the response record. The request is a separate
    /// *request* record.
    fn build_response_payload(
        http_version: &str,
        status_code: u16,
        headers: &[u8],
        body: &[u8],
    ) -> Vec<u8> {
        let crlf: &[u8] = b"\r\n";
        let mut payload = Vec::new();
        // Status line: <actual protocol version> <code> [<reason>] — the
        // HTTP/1.1 falsified HTTP/1.0 captures). Unknown reason → omit it
        // entirely instead of emitting a trailing space.
        payload.extend_from_slice(http_version.as_bytes());
        payload.extend_from_slice(status_code.to_string().as_bytes());
        let reason = http_status_text(status_code);
        if !reason.is_empty() {
            payload.push(b' ');
            payload.extend_from_slice(reason.as_bytes());
        }
        payload.extend_from_slice(crlf);
        // Response headers (already include CRLF per header)
        if !headers.is_empty() {
            payload.extend_from_slice(headers);
        }
        // Blank line separating headers from body
        payload.extend_from_slice(crlf);
        // Response body
        payload.extend_from_slice(body);
        payload
    }

    /// Adds an entry to the CDX index.
    ///
    ///
    /// ```text
    /// url ts url mime response_code checksum redirect - offset filename record_uuid
    /// ```
    ///
    /// where `ts` is the 14-digit timestamp (`YYYYmmddHHMMSS`), `checksum` is
    /// and `offset` is the record's start offset in the (possibly compressed)
    ///
    /// # Arguments
    ///
    ///
    /// # Arguments
    ///
    /// * `header` - The WARC header of the response record
    /// * `mime` - The MIME type of the response body ("-" if unknown)
    /// * `response_code` - The HTTP response status code
    /// * `redirect` - The redirect Location value (empty = "-")
    /// * `payload_digest` - The `sha1:<base32>` payload digest (empty = "-")
    fn location_from_headers(headers: &[u8]) -> String {
        let text = String::from_utf8_lossy(headers);
        for line in text.split_inclusive('\n') {
            if let Some(colon) = line.find(':') {
                let name = line[..colon].trim();
                if name.eq_ignore_ascii_case("Location") {
                    return line[colon + 1..].trim().to_string();
                }
            }
        }
        String::new()
    }

    fn add_cdx_entry(
        &mut self,
        header: &WarcHeader,
        mime: &str,
        response_code: u16,
        redirect: &str,
        payload_digest: &str,
    ) {
        let url = if header.target_uri.is_empty() {
            "-".to_string()
        } else {
            header.target_uri.clone()
        };
        // 14-digit CDX timestamp: "YYYY-mm-ddTHH:MM:SSZ" → "YYYYmmddHHMMSS"
        let ts: String = header.date.chars().filter(|c| c.is_ascii_digit()).collect();
        // clippy（min/max 恒定结果）：截断到 14 位——不足时 0 填充已
        // 保证长度 >= 14。
        let ts: String = format!("{:0<14}", ts).chars().take(14).collect();
        let mime = if mime.trim().is_empty() {
            "-"
        } else {
            mime.trim()
        };
        let checksum = payload_digest
            .strip_prefix("sha1:")
            .unwrap_or("-")
            .to_string();
        let redirect = if redirect.trim().is_empty() {
            "-".to_string()
        } else {
            redirect.trim().to_string()
        };
        self.cdx_entries.push(crate::cdx::cdx_line(
            &url,
            &ts,
            mime,
            response_code,
            &checksum,
            &redirect,
            self.last_record_offset,
            &self.filename,
            &header.record_id,
        ));
    }

    /// Creates a WARC header with standard fields.
    ///
    /// Constructs a `WarcHeader` with the given parameters and automatically
    /// generated record ID.
    ///
    /// # Arguments
    ///
    /// * `record_type` - The type of WARC record
    /// * `target_uri` - The target URI for the record
    /// * `content_type` - The MIME type of the content
    /// * `content_length` - The length of the content in bytes
    /// * `date` - The ISO 8601 timestamp for the record
    ///
    /// # Returns
    ///
    /// A `WarcHeader` struct with all fields populated.
    // 参数面与 WARC 头部字段一一对应（9 项），结构体化属于 API 重构，
    // 超出 clippy 清理范围。
    #[allow(clippy::too_many_arguments)]
    fn make_header(
        &self,
        record_type: WarcRecordType,
        target_uri: &str,
        content_type: &str,
        content_length: u64,
        date: String,
        payload_digest: Option<String>,
        block_digest: Option<String>,
    ) -> Result<WarcHeader> {
        self.make_header_with_ip(
            record_type,
            target_uri,
            content_type,
            content_length,
            date,
            payload_digest,
            block_digest,
            None,
        )
    }

    /// Like [`make_header`] but with the server IP for WARC-IP-Address
    #[allow(clippy::too_many_arguments)]
    fn make_header_with_ip(
        &self,
        record_type: WarcRecordType,
        target_uri: &str,
        content_type: &str,
        content_length: u64,
        date: String,
        payload_digest: Option<String>,
        block_digest: Option<String>,
        ip_address: Option<String>,
    ) -> Result<WarcHeader> {
        Ok(WarcHeader {
            record_type,
            record_id: format_record_id()?,
            date,
            content_length,
            concurrent_to: Vec::new(),
            content_type: content_type.to_string(),
            target_uri: target_uri.to_string(),
            gzip_compressed: self.gzip_enabled,
            truncated: None,
            refers_to: None,
            profile: None,
            wagon: None,
            payload_digest,
            // WARC-Block-Digest: computed over the block content (the bytes
            // as stored, possibly compressed). Required by ISO 28500 §5.10.
            block_digest,
            ip_address,
            warcinfo_id: self.warcinfo_id.clone(),
            warc_filename: None,
        })
    }
    /// Compute the `WARC-Payload-Digest` header value for a payload.
    ///
    /// Returns `Some("sha1:<base32>")` when digest computation is enabled, or
    /// `None` otherwise. The digest is computed over the *uncompressed*
    /// payload (the original content), matching WARC §5.10.
    fn payload_digest_for(&self, payload: &[u8]) -> Option<String> {
        if self.digest_enabled {
            Some(compute_sha1(payload))
        } else {
            None
        }
    }

    /// Compute the `WARC-Block-Digest` header value for the block content.
    ///
    /// Returns `Some("sha1:<base32>")` when digest computation is enabled.
    /// The block digest is computed over the block content as stored
    /// (the bytes that form the WARC record's content block).
    fn block_digest_for(&self, block: &[u8]) -> Option<String> {
        if self.digest_enabled {
            Some(compute_sha1(block))
        } else {
            None
        }
    }
}

impl Drop for WarcWriterImpl {
    /// Ensures the WARC file is properly closed when the writer is dropped.
    ///
    /// This implementation guarantees that the CDX index is written even
    /// if the writer goes out of scope without an explicit call to `close()`.
    fn drop(&mut self) {
        let _ = self.close();
    }
}
