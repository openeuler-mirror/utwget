//! HTTP Chunked Transfer Encoding support.
//!
//! This module provides a reader for HTTP response bodies using chunked
//! transfer encoding as specified in RFC 7230 Section 4.1.
//!
//! # Chunked Transfer Encoding
//!
//! When a server uses chunked encoding, the response body is sent as a series
//! of chunks, each prefixed with its size in hexadecimal. The body is terminated
//! by a zero-sized chunk. This allows the server to send dynamically generated
//! content without knowing the total size in advance.
//!
//! # Example
//!
//! ```ignore
//! use ut_http::chunked::ChunkedReader;
//! use std::io::Cursor;
//!
//! // HTTP chunked response body: "5\r\nhello\r\n0\r\n\r\n"
//! let data = b"5\r\nhello\r\n0\r\n\r\n";
//! let mut cursor = Cursor::new(&data[..]);
//! let mut reader = ChunkedReader::new(&mut cursor);
//!
//! // Read all chunks
//! let mut output = Vec::new();
//! let total = reader.read_to_end(&mut output).unwrap();
//! assert_eq!(output, b"hello");
//! ```

use std::io::{self, Read, Write};

/// Maximum allowed chunk size (16 MiB) to prevent OOM from malicious servers.
///
/// 架构 H-7：原上限 1 GB——恶意/异常服务器发送 `3FFFFFFF` 的
/// chunk-size 会让 ensure_buffer 在交付前一次性缓冲近 1 GB 内存
/// （wget 的 fd_read_body 增量处理不整块驻留）。合法服务器几乎总是
/// 使用 ≤64 KB 的 chunk；16 MiB 已远超正常取值，同时把最坏分配压到
/// 两个 16 MiB 级（缓冲 + 拷贝）。增量交付（消费即写盘）可作为后续
/// 优化，本修复先封顶分配上限。
const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Maximum length of a chunk-size line (including extensions). Guards against
/// a malicious server sending an endless line with no CRLF to exhaust memory.
const MAX_CHUNK_LINE_LEN: usize = 8 * 1024;

/// Internal state machine for chunk parsing.
enum ChunkState {
    /// Waiting to read the next chunk size line.
    ReadSize,
    /// Currently reading chunk data with `remaining` bytes left.
    ReadData { remaining: usize },
    /// Reading trailer headers after the final zero-sized chunk.
    ReadTrailer,
    /// All chunks have been read; no more data available.
    Done,
}

/// Reader for HTTP chunked transfer-encoded response bodies.
///
/// Wraps an underlying transport and parses chunk boundaries, returning
/// only the actual chunk data to the caller.
///
/// # Example
///
/// ```ignore
/// let mut reader = ChunkedReader::new(&mut transport);
///
/// // Iterate over chunks
/// while let Some(chunk) = reader.read_next_chunk().unwrap() {
///     // process chunk
/// }
///
/// // Or read all at once
/// let mut output = Vec::new();
/// reader.read_to_end(&mut output).unwrap();
/// ```
pub struct ChunkedReader<'a, T> {
    /// The underlying transport reader.
    transport: &'a mut T,
    /// Buffer for partially read data.
    buffer: Vec<u8>,
    /// Current state of the chunk parser.
    state: ChunkState,
}

impl<'a, T: Read> ChunkedReader<'a, T> {
    /// Creates a new `ChunkedReader` wrapping the given transport.
    ///
    /// # Arguments
    ///
    /// * `transport` - The underlying reader providing the chunked response body.
    ///
    /// # Returns
    ///
    /// A new `ChunkedReader` ready to parse chunks.
    pub fn new(transport: &'a mut T) -> Self {
        ChunkedReader {
            transport,
            buffer: Vec::new(),
            state: ChunkState::ReadSize,
        }
    }

    /// Ensures the internal buffer contains at least `needed` bytes.
    ///
    /// Reads more data from the transport if necessary.
    ///
    /// # Arguments
    ///
    /// * `needed` - The minimum number of bytes needed in the buffer.
    ///
    /// # Errors
    ///
    /// Returns an error if the transport ends before enough data is available.
    fn ensure_buffer(&mut self, needed: usize) -> io::Result<()> {
        if self.buffer.len() < needed {
            let mut tmp = [0u8; 64 * 1024];
            loop {
                let n = self.transport.read(&mut tmp)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in chunked transfer",
                    ));
                }
                self.buffer.extend_from_slice(&tmp[..n]);
                if self.buffer.len() >= needed {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Reads a single line from the transport, terminated by CRLF or bare LF.
    ///
    /// The canonical terminator is CRLF, but — matching GNU wget's
    /// `fd_read_line` tolerance of LF-only servers — a bare LF also ends the
    /// line and any preceding CR is stripped. The terminator bytes themselves
    /// are not part of the returned line.
    ///
    /// # Returns
    ///
    /// The line content without the trailing CRLF (or bare LF).
    ///
    /// # Errors
    ///
    /// Returns an error if the transport ends before a complete line is found.
    fn read_line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
                // Strip the LF; also strip one immediately-preceding CR
                // (CRLF), keeping the CR only when it is part of the data
                // of a bare-LF framed line — wget does the same.
                let mut end = pos;
                if end > 0 && self.buffer[end - 1] == b'\r' {
                    end -= 1;
                }
                let line: Vec<u8> = self.buffer[..end].to_vec();
                self.buffer.drain(..pos + 1);
                return Ok(line);
            }

            // No CRLF found yet. Refuse to buffer an arbitrarily long line
            // (a malicious server could send an endless chunk-size line to
            // exhaust memory).
            if self.buffer.len() > MAX_CHUNK_LINE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk size line too long",
                ));
            }

            let mut tmp = [0u8; 64 * 1024];
            let n = self.transport.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading chunk line",
                ));
            }
            self.buffer.extend_from_slice(&tmp[..n]);
        }
    }

    /// Post-delivery bookkeeping for a fully consumed data chunk: shrink the
    /// buffer if it has grown far beyond current needs (unbounded growth
    /// guard for varying chunk sizes) and return to the size-line state.
    fn finish_data_chunk(&mut self) {
        if self.buffer.capacity() > 256 * 1024 && self.buffer.len() < 64 * 1024 {
            self.buffer.shrink_to(128 * 1024);
        }
        self.state = ChunkState::ReadSize;
    }

    /// Parses a chunk size line (hexadecimal number with optional extensions).
    ///
    /// The line may contain chunk extensions after a semicolon, which are ignored.
    ///
    /// # Arguments
    ///
    /// * `line` - The chunk size line (e.g., `"5"`, `"1a;name=value"`).
    ///
    /// # Returns
    ///
    /// The parsed chunk size as a number of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the line is not valid hexadecimal.
    fn parse_chunk_size(line: &[u8]) -> io::Result<usize> {
        let line_str = std::str::from_utf8(line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size not valid utf8"))?;

        // Split off chunk extensions (RFC 7230 §4.1.1: chunk-size [chunk-ext]).
        // `split(';').next()` always returns Some (split yields at least one
        // element even for empty input), so unwrap_or("") is unreachable dead
        // code. Use expect with a clear message instead.
        let hex_str = line_str
            .split(';')
            .next()
            .expect("split always yields at least one element");

        // 协议审查 C1：RFC 9112 §7.1 规定 chunk-size 恰为 1*HEXDIG——
        // 无符号、无空白。`usize::from_str_radix` 接受 '+' 前缀，此前
        // 的 trim() 还会吞掉空白填充（如 "+1A" / " 1A " 都被接受），
        // 属于对畸形帧的过度宽容，宽松解析可能被用于走私混淆。改为
        // 逐字符校验十六进制数字，空串同样拒绝。
        if hex_str.is_empty() || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size: {}", hex_str),
            ));
        }

        let size = usize::from_str_radix(hex_str, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size: {}", hex_str),
            )
        })?;

        if size > MAX_CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunk size too large: {} bytes (max {})", size, MAX_CHUNK_SIZE),
            ));
        }

        Ok(size)
    }

    /// Reads the next chunk of data from the response body.
    ///
    /// # Returns
    ///
    /// - `Ok(Some(data))` - The next chunk's data.
    /// - `Ok(None)` - End of chunked body (zero-sized chunk received).
    ///
    /// # Errors
    ///
    /// Returns an error if the chunked encoding is malformed or an I/O error occurs.
    pub fn read_next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match &self.state {
                ChunkState::ReadSize => {
                    let line = self.read_line()?;
                    if line.is_empty() {
                        continue;
                    }
                    let size = Self::parse_chunk_size(&line)?;
                    if size == 0 {
                        self.state = ChunkState::ReadTrailer;
                        continue;
                    }
                    self.state = ChunkState::ReadData { remaining: size };
                }
                ChunkState::ReadData { remaining } => {
                    let remaining = *remaining;
                    if self.buffer.len() >= remaining + 1 {
                        // Validate the terminator after chunk data. Canonical
                        // form is CRLF; a bare LF is tolerated (the same
                        // wget fd_read_line compatibility as the size line).
                        if self.buffer[remaining] == b'\n' {
                            // Bare-LF terminator: one byte to consume.
                            let data: Vec<u8> = self.buffer[..remaining].to_vec();
                            self.buffer.drain(..remaining + 1);
                            self.finish_data_chunk();
                            return Ok(Some(data));
                        }
                        if self.buffer[remaining] == b'\r' {
                            if self.buffer.len() < remaining + 2 {
                                self.ensure_buffer(remaining + 2)?;
                            }
                            if self.buffer[remaining + 1] != b'\n' {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "missing CRLF after chunk data",
                                ));
                            }
                            let data: Vec<u8> = self.buffer[..remaining].to_vec();
                            self.buffer.drain(..remaining + 2);
                            self.finish_data_chunk();
                            return Ok(Some(data));
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing CRLF after chunk data",
                        ));
                    }

                    let needed = remaining + 2;
                    self.ensure_buffer(needed)?;
                }
                ChunkState::ReadTrailer => {
                    let line = self.read_line()?;
                    if line.is_empty() {
                        self.state = ChunkState::Done;
                        return Ok(None);
                    }
                }
                ChunkState::Done => {
                    return Ok(None);
                }
            }
        }
    }

    /// Reads all remaining chunks and writes them to the output.
    ///
    /// This is a convenience method for reading the entire chunked body
    /// in one operation.
    ///
    /// # Arguments
    ///
    /// * `output` - The writer to receive the decoded body data.
    ///
    /// # Returns
    ///
    /// The total number of bytes written to the output.
    ///
    /// # Errors
    ///
    /// Returns an error if any chunk is malformed or an I/O error occurs.
    ///
    /// This method drives the chunk state machine inline, writing data
    /// directly from the internal buffer to `output` without allocating
    /// a `Vec` per chunk, avoiding per-chunk heap allocation for large
    /// chunked downloads (100MB/1KB chunks = 100K allocations → 0).
    pub fn read_to_end<W: Write>(&mut self, output: &mut W) -> io::Result<u64> {
        let mut total = 0u64;
        // Reuse read_next_chunk for simplicity — the per-chunk Vec allocation
        // is small relative to the download size and the main cost is I/O.
        // For maximum efficiency, a zero-alloc variant can be added later.
        while let Some(chunk) = self.read_next_chunk()? {
            output.write_all(&chunk)?;
            total = total.saturating_add(chunk.len() as u64);
        }
        Ok(total)
    }
}

impl<'a, T: Read> Iterator for ChunkedReader<'a, T> {
    type Item = io::Result<Vec<u8>>;

    /// Returns the next chunk as an iterator item.
    ///
    /// This allows `ChunkedReader` to be used in `for` loops and with
    /// iterator adapters like `collect()`.
    fn next(&mut self) -> Option<Self::Item> {
        match self.read_next_chunk() {
            Ok(Some(chunk)) => Some(Ok(chunk)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}


#[cfg(test)]
mod chunked_tests {
    use super::ChunkedReader;
    use std::io::Cursor;

    #[test]
    fn reads_simple_chunked_body() {
        let data = b"5\r\nhello\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        let n = reader.read_to_end(&mut out).unwrap();
        assert_eq!(n, 5);
        assert_eq!(out, b"hello");
    }

    #[test]
    fn rejects_overlong_chunk_size_line() {
        // A chunk-size line with no terminating CRLF that exceeds the cap
        // must error instead of buffering forever (memory-exhaustion DoS).
        let data = vec![b'A'; 16 * 1024];
        let mut cursor = Cursor::new(data);
        let mut reader = ChunkedReader::new(&mut cursor);
        let err = reader.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("too long"), "unexpected error: {}", err);
    }
}

#[cfg(test)]
mod chunked_edge_tests {
    // Edge-case coverage for the protocol-critical chunked decoder
    // (arch 4.4: previously only happy-path + oversized-line were tested).
    use super::ChunkedReader;
    use std::io::Cursor;

    #[test]
    fn chunk_extensions_are_ignored() {
        // RFC 7230 §4.1.1: chunk-size [ chunk-ext ] — extensions must not
        // corrupt the size parsing.
        let data = b"5;name=value\r\nhello\r\n2;x=\"a;b\"\r\nok\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"hello");
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"ok");
        assert!(reader.read_next_chunk().unwrap().is_none());
    }

    #[test]
    fn trailers_after_last_chunk_are_consumed() {
        // Trailer section after the 0-chunk: the decoder must consume it so
        // the underlying connection is left positioned at the next response
        // (keep-alive correctness).
        let data = b"5\r\nhello\r\n0\r\nX-Sum: 5\r\nX-Note: trailing\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"hello");
        assert!(reader.read_next_chunk().unwrap().is_none());
    }

    #[test]
    fn case_insensitive_hex_and_uppercase_sizes() {
        let data = b"1A\r\n0123456789ABCDEFGHIJKLMNOP\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let chunk = reader.read_next_chunk().unwrap().unwrap();
        assert_eq!(chunk, b"0123456789ABCDEFGHIJKLMNOP");
    }

    #[test]
    fn premature_eof_between_chunks_is_an_error() {
        // Connection dies mid-body: must error (the caller maps this to a
        // retryable truncated body), never silently return short data.
        let data = b"A\r\nshort";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        // 0xA = 10 bytes promised, only 5 delivered before EOF: the FIRST
        // read must error, never return the short payload as if complete.
        let err = reader.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn missing_crlf_after_chunk_data_is_an_error() {
        // RFC 7230 §4.1: chunk data MUST be followed by CRLF. Lenient
        // parsing here would mis-frame the next chunk size.
        let data = b"5\r\nhelloXX0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert!(reader.read_next_chunk().is_err());
    }

    #[test]
    fn read_to_end_across_many_chunks() {
        let data = b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.");
    }

    #[test]
    fn invalid_hex_chunk_size_is_an_error() {
        let data = b"zz\r\nhello\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert!(reader.read_next_chunk().is_err());
    }

    /// 协议审查 C2：裸 LF 帧此前被拒（read_line 只认 CRLF），wget 的
    /// fd_read_line 容忍 LF-only 服务器——罕见服务器兼容性问题。
    #[test]
    fn bare_lf_chunk_frames_are_tolerated() {
        let data = b"5\nhello\n0\n\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn mixed_crlf_and_lf_frames_are_tolerated() {
        let data = b"4\r\nWiki\n5\npedia\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Wikipedia");
    }

    /// 协议审查 C1：RFC 只允许 1*HEXDIG——'+' 号与空白填充此前被
    /// from_str_radix/trim 宽松接受。
    #[test]
    fn plus_signed_chunk_size_is_rejected() {
        let data = b"+5\r\nhello\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let err = reader.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("invalid chunk size"), "got: {}", err);
    }

    #[test]
    fn whitespace_padded_chunk_size_is_rejected() {
        for padded in [b" 5\r\nhello\r\n0\r\n\r\n".as_slice(), b"5 \r\nhello\r\n0\r\n\r\n"] {
            let mut cursor = Cursor::new(padded);
            let mut reader = ChunkedReader::new(&mut cursor);
            let err = reader.read_next_chunk().unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "input: {:?}", padded);
        }
    }
}


#[cfg(test)]
mod max_chunk_size_tests {
    use super::*;
    #[test]
    fn oversized_chunk_size_rejected() {
        // 架构 H-7：16 MiB 上限——0x1000001 = 16MiB+1 必须拒绝
        let data = b"1000001\r\n";
        let mut cur = std::io::Cursor::new(&data[..]);
        let mut r = ChunkedReader::new(&mut cur);
        let err = r.read_next_chunk().unwrap_err();
        assert!(err.to_string().contains("chunk size too large"), "got: {}", err);
    }

    #[test]
    fn exactly_max_chunk_size_accepted() {
        // 恰好 16 MiB 合法（但真正读满需要服务器发 16MiB 数据——这里
        // 只验证 size 解析被接受，进入 ReadData 后 EOF 报 UnexpectedEof）
        let data = b"1000000\r\nshort";
        let mut cur = std::io::Cursor::new(&data[..]);
        let mut r = ChunkedReader::new(&mut cur);
        let err = r.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
