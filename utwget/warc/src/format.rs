use std::fmt;

/// WARC record types as defined in the WARC 1.0 specification (ISO 28500),
/// the version written by GNU wget 1.21.
///
/// Each record type serves a specific purpose in web archiving:
/// - `Warcinfo`: Metadata about the WARC file itself
/// - `Response`: Captured HTTP response data
/// - `Resource`: Arbitrary data resources
/// - `Request`: Captured HTTP request data
/// - `Metadata`: Additional metadata about other records
/// - `Conversion`: Transformed versions of other records
/// - `Continuation`: Segments of records split across files
#[derive(Debug, Clone, PartialEq)]
pub enum WarcRecordType {
    /// WARC file metadata record.
    Warcinfo,
    /// HTTP response record.
    Response,
    /// Arbitrary resource record.
    Resource,
    /// HTTP request record.
    Request,
    /// Metadata record for additional information.
    Metadata,
    /// Revisit record (deduplication): references a prior record's payload.
    Revisit,
    /// Converted/transformed record.
    Conversion,
    /// Continuation of a record split across files.
    Continuation,
}

impl fmt::Display for WarcRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WarcRecordType::Warcinfo => write!(f, "warcinfo"),
            WarcRecordType::Response => write!(f, "response"),
            WarcRecordType::Resource => write!(f, "resource"),
            WarcRecordType::Request => write!(f, "request"),
            WarcRecordType::Metadata => write!(f, "metadata"),
            WarcRecordType::Revisit => write!(f, "revisit"),
            WarcRecordType::Conversion => write!(f, "conversion"),
            WarcRecordType::Continuation => write!(f, "continuation"),
        }
    }
}

/// WARC record header containing all mandatory and optional fields.
///
/// This struct represents the header portion of a WARC record, following
/// the WARC 1.0 specification format (as written by GNU wget). Headers are
/// serialized to the WARC format with CRLF line endings.
///
/// # Fields
///
/// * `record_type` - The type of WARC record (warcinfo, response, etc.)
/// * `record_id` - Unique identifier for this record (URN UUID format)
/// * `date` - ISO 8601 timestamp of record creation
/// * `content_length` - Length of the record body in bytes
/// * `concurrent_to` - List of related record IDs
/// * `content_type` - MIME type of the record content
/// * `target_uri` - Original URI of the captured resource
/// * `gzip_compressed` - Whether the content is gzip compressed
/// * `truncated` - Reason for truncation if record was truncated
/// * `wagon` - Optional wagon metadata
pub struct WarcHeader {
    /// The type of WARC record.
    pub record_type: WarcRecordType,
    /// Unique record identifier in URN UUID format.
    pub record_id: String,
    /// ISO 8601 formatted timestamp.
    pub date: String,
    /// Length of the content block in bytes.
    pub content_length: u64,
    /// List of related record IDs (WARC-Concurrent-To).
    pub concurrent_to: Vec<String>,
    /// MIME type of the content block.
    pub content_type: String,
    /// Original URI of the captured resource.
    pub target_uri: String,
    /// Whether the content block is gzip compressed.
    pub gzip_compressed: bool,
    /// Reason for truncation if the record was truncated.
    pub truncated: Option<String>,
    /// WARC-Refers-To（revisit 记录引用的原记录 UUID，审查 §4.7-M3）。
    pub refers_to: Option<String>,
    /// WARC-Profile（revisit profile URI，审查 §4.7-M3）。
    pub profile: Option<String>,
    /// Optional wagon metadata.
    pub wagon: Option<String>,
    /// Payload digest (e.g., "sha1:abc123...") for integrity verification.
    pub payload_digest: Option<String>,
    /// Block digest (WARC-Block-Digest) over the block content (the
    /// possibly-compressed record content). Required by ISO 28500 §5.10.
    pub block_digest: Option<String>,
    /// IP address of the contacted server (WARC-IP-Address, ISO 28500
    /// §5.4 / GNU wget warc.c:448-455).
    pub ip_address: Option<String>,
    /// ID of the warcinfo record of this file (WARC-Warcinfo-ID, wget
    /// writes it on every record).
    pub warcinfo_id: Option<String>,
    /// Filename this record is stored in (warcinfo WARC-Filename field,
    /// wget warc.c:793).
    pub warc_filename: Option<String>,
}

impl WarcHeader {
    /// Serializes the header to WARC format bytes.
    ///
    /// Converts the header fields to the WARC 1.0 format with CRLF line endings.
    /// The output includes the WARC version line followed by all header fields
    /// in the standard format, ending with two CRLF sequences to separate
    /// the header from the content block.
    ///
    /// # Returns
    ///
    /// A byte vector containing the serialized WARC header.
    ///
    /// # Format
    ///
    /// The output format is:
    /// ```text
    /// WARC/1.0\r\n
    /// WARC-Type: <type>\r\n
    /// WARC-Date: <date>\r\n
    /// WARC-Record-ID: <id>\r\n
    /// Content-Type: <content-type>\r\n
    /// Content-Length: <length>\r\n
    /// [WARC-Target-URI: <uri>\r\n]
    /// [WARC-Concurrent-To: <id>\r\n]*
    /// [WARC-Payload-Digest: sha1:\r\n]
    /// [WARC-Truncated: <reason>\r\n]
    /// [WARC-Wagon: <wagon>\r\n]
    /// \r\n
    /// ```
    pub fn serialize(&self) -> Vec<u8> {
        // WARC header values must not contain raw CR/LF, otherwise a
        // malicious value (e.g. a target URI carrying a raw CR from a
        // crafted command line / wgetrc) could inject extra header lines
        // and forge records. Strip CR/LF from every interpolated value.
        let sanitize = |v: &str| -> String {
            v.chars().filter(|&c| c != '\r' && c != '\n').collect()
        };

        let mut lines: Vec<String> = Vec::new();

        lines.push(WARC_VERSION.to_string());
        lines.push(format!("WARC-Type: {}", self.record_type));
        lines.push(format!("WARC-Date: {}", sanitize(&self.date)));
        lines.push(format!("WARC-Record-ID: {}", sanitize(&self.record_id)));
        lines.push(format!("Content-Type: {}", sanitize(&self.content_type)));
        lines.push(format!("Content-Length: {}", self.content_length));

        if !self.target_uri.is_empty() {
            lines.push(format!("WARC-Target-URI: {}", sanitize(&self.target_uri)));
        }

        for ct in &self.concurrent_to {
            lines.push(format!("WARC-Concurrent-To: {}", sanitize(ct)));
        }

        if let Some(ref digest) = self.payload_digest {
            lines.push(format!("WARC-Payload-Digest: {}", sanitize(digest)));
        }

        if let Some(ref digest) = self.block_digest {
            lines.push(format!("WARC-Block-Digest: {}", sanitize(digest)));
        }

        if let Some(ref ip) = self.ip_address {
            lines.push(format!("WARC-IP-Address: {}", sanitize(ip)));
        }

        if let Some(ref wid) = self.warcinfo_id {
            lines.push(format!("WARC-Warcinfo-ID: {}", sanitize(wid)));
        }

        if let Some(ref wf) = self.warc_filename {
            lines.push(format!("WARC-Filename: {}", sanitize(wf)));
        }

        if let Some(ref t) = self.truncated {
            lines.push(format!("WARC-Truncated: {}", sanitize(t)));
        }

        if let Some(ref rt) = self.refers_to {
            // WARC-Refers-To: ISO 28500 UUID 引用格式
            // <urn:uuid:...>（revisit 记录）。
            let uuid = rt.trim_start_matches("<urn:uuid:").trim_end_matches('>');
            lines.push(format!("WARC-Refers-To: <urn:uuid:{}>", sanitize(uuid)));
        }

        if let Some(ref pf) = self.profile {
            lines.push(format!("WARC-Profile: {}", sanitize(pf)));
        }

        if let Some(ref w) = self.wagon {
            lines.push(format!("WARC-Wagon: {}", sanitize(w)));
        }

        let header_block: String = lines.into_iter().collect::<Vec<_>>().join("\r\n");
        let mut out = header_block.into_bytes();
        out.extend_from_slice(b"\r\n\r\n");
        out
    }
}

/// WARC format version string.
///
/// This constant defines the WARC specification version used in the
/// version line of each WARC record header.
pub const WARC_VERSION: &str = "WARC/1.0";

/// Returns the content type for WARC warcinfo records.
///
/// Per ISO 28500 §5.6 and GNU wget (warc.c:796), warcinfo records use
/// `application/warc-fields` regardless of file compression — with
/// `--warc-compression` the whole record (header + block) becomes one gzip
/// member, so the block itself is not individually compressed.
pub fn warcinfo_content_type() -> &'static str {
    "application/warc-fields"
}

/// Returns the content type for WARC Response records.
///
/// Per ISO 28500 §5.7 and GNU wget (warc.c:1556), response records use
/// `application/http;msgtype=response` regardless of file compression.
pub fn response_content_type() -> &'static str {
    "application/http;msgtype=response"
}

/// Returns the content type for WARC Request records.
///
/// Per ISO 28500 §5.10 and GNU wget, request records use
/// `application/http;msgtype=request` (not `msgtype=response`).
pub fn request_content_type() -> &'static str {
    "application/http;msgtype=request"
}

/// Returns the WARC record separator sequence.
///
/// The separator is two CRLF sequences (`\r\n\r\n`) used to mark
/// the end of a WARC record and separate records in a WARC file.
///
/// # Returns
///
/// A static byte slice containing `\r\n\r\n`.
pub fn record_separator() -> &'static [u8] {
    b"\r\n\r\n"
}
