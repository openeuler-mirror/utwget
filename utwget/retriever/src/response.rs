//! HTTP response head/body parsing and streaming utilities.
//!
//! This module encapsulates the low-level HTTP response reading logic:
//! - Reading and parsing the response head (status line + headers)
//! - Streaming the response body to disk (chunked, content-length, or EOF-delimited)
//! - Handling informational (1xx) interim responses
//!
//! These functions were extracted from the monolithic `retriever.rs` to improve
//! readability and testability .

use std::io::{Read, Write};

use crate::ProgressDisplay;
use log::debug;
use ut_core::WgetError;
use ut_http::response::HttpResponse;

use crate::types::RetrieveError;

/// I/O buffer size for streaming response bodies (64KB).
///
/// Larger buffers reduce the number of system calls for read/write operations,
/// significantly improving throughput for large file downloads.
/// 64KB is a good balance between memory usage and syscall reduction.
pub(crate) const IO_BUFFER_SIZE: usize = 64 * 1024;

/// Classify a socket read error into a semantic `WgetError`.
///
/// A read timeout surfaces as `WouldBlock` (EAGAIN from SO_RCVTIMEO on
/// Linux) or `TimedOut`; these must NOT be reported as a raw "os error 11"
/// retryable per `-t` and exits NETWORK_FAIL (4). Everything else remains
/// a `ProtocolIo` carrying the context.
pub(crate) fn classify_read_error(e: &std::io::Error, context: &str) -> WgetError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        WgetError::ReadTimeout
    } else {
        WgetError::ProtocolIo(format!("{}: {}", context, e))
    }
}

/// Returns an error if a stop was requested (SIGINT/SIGTERM), so long body
/// transfers stop promptly instead of running to completion or until the
/// read timeout fires.
fn check_stopped(stop: &crate::stop::StopToken) -> Result<(), RetrieveError> {
    if stop.is_requested() {
        Err(RetrieveError::Interrupted)
    } else {
        Ok(())
    }
}

/// Result of streaming a response body to disk.
#[doc(hidden)]
pub struct BodyReadResult {
    /// Number of bytes written (after de-chunking / decompression where applicable).
    pub bytes: u64,
    /// CL 分支置 true：连接按 CL 定界读满但未做超发探测（探测需
    /// socket 访问，见 BodySource::probe_over_send）。其余分支 false。
    pub over_send_unverified: bool,
    /// Whether the connection was fully drained and is safe to reuse.
    ///
    /// This is `false` for close-delimited bodies (EOF terminated), where the
    /// server has already closed the connection, and for truncated bodies.
    pub connection_reusable: bool,
}

/// Stream the HTTP response body to a writer.
///
/// Handles three body transfer modes:
/// 1. **Chunked transfer encoding** (`Transfer-Encoding: chunked`)
/// 2. **Content-Length delimited** (known body size)
/// 3. **Close-delimited** (read until EOF; connection not reusable)
///
/// When `ignore_length` is `true` (set by `--ignore-length`), the
/// Content-Length header is ignored and the body is read until EOF.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_response_body<R: Read, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    response: &HttpResponse,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
    ignore_length: bool,
    quota_check: Option<&dyn Fn(u64) -> Result<(), RetrieveError>>,
    stop: &crate::stop::StopToken,
) -> Result<BodyReadResult, RetrieveError> {
    let start = std::time::Instant::now();

    // 204 No Content, 205 Reset Content and 304 Not Modified have no body
    // by definition (RFC 9110 §9.3.3/§15.4: "A 304 response cannot contain
    // special case the code below falls through to read_until_eof on a
    // keep-alive connection — the server sends nothing, so the download
    // stalls until --read-timeout (default 900s) fires (P0-4).
    //
    if response.status_code == 204 || response.status_code == 205 || response.status_code == 304 {
        return Ok(BodyReadResult {
            bytes: 0,
            connection_reusable: true,
            over_send_unverified: false,
        });
    }

    if response.is_chunked() {
        let mut received = 0u64;
        let mut chunked = ut_http::chunked::ChunkedReader::new(reader);
        while let Some(chunk) = chunked.read_next_chunk().map_err(|e| {
            RetrieveError::Protocol(classify_read_error(&e, "chunked body read error"))
        })? {
            check_stopped(stop)?;
            writer.write_all(&chunk).map_err(RetrieveError::Io)?;
            received += chunk.len() as u64;
            progress.update(resume_from + received, start.elapsed());
            if let Some(q) = quota_check {
                q(received)?;
            }
        }
        // Chunked bodies are terminated by a 0-length chunk (and optional
        // trailers), so the connection is fully drained and reusable.
        Ok(BodyReadResult {
            bytes: received,
            connection_reusable: true,
            over_send_unverified: false,
        })
    } else if !ignore_length {
        if let Some(len) = response.content_length() {
            let mut received = 0u64;
            let mut tmp = [0u8; IO_BUFFER_SIZE];
            while received < len {
                check_stopped(stop)?;
                let want = ((len - received) as usize).min(tmp.len());
                let n = reader.read(&mut tmp[..want]).map_err(|e| {
                    RetrieveError::Protocol(classify_read_error(&e, "body read error"))
                })?;
                if n == 0 {
                    // Truncated body: the server closed the connection before
                    // delivering all promised bytes. Return an error so the caller
                    // discards the connection (never returns it to the pool) and
                    return Err(RetrieveError::Protocol(WgetError::BodyTruncated {
                        received,
                        expected: len,
                    }));
                }
                writer.write_all(&tmp[..n]).map_err(RetrieveError::Io)?;
                received += n as u64;
                progress.update(resume_from + received, start.elapsed());
                if let Some(q) = quota_check {
                    q(received)?;
                }
            }
            // 超发探测移出本函数（H1）：此前的"非阻塞多读一字节"实际
            // 是阻塞 read——reader 落在 SO_RCVTIMEO（默认 900s）的
            // socket 上，keep-alive 服务器发完恰好 CL 字节后不再发送
            // → 每次下载尾部挂起至 read-timeout。现标记
            // `over_send_unverified`，由持有 BodySource 的调用方以
            // socket 级 MSG_PEEK 非阻塞探测（不消费数据，S4）。
            Ok(BodyReadResult {
                bytes: received,
                connection_reusable: true,
                over_send_unverified: true,
            })
        } else {
            read_until_eof(reader, writer, progress, resume_from, quota_check, stop)
        }
    } else {
        read_until_eof(reader, writer, progress, resume_from, quota_check, stop)
    }
}

/// Read the response body until EOF, writing each chunk to `writer`.
///
/// The body is terminated by the connection closing (close-delimited body),
/// so the connection can never be reused afterwards.
#[doc(hidden)]
pub fn read_until_eof<R: Read, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
    quota_check: Option<&dyn Fn(u64) -> Result<(), RetrieveError>>,
    stop: &crate::stop::StopToken,
) -> Result<BodyReadResult, RetrieveError> {
    let start = std::time::Instant::now();
    let mut received = 0u64;
    let mut tmp = [0u8; IO_BUFFER_SIZE];
    loop {
        check_stopped(stop)?;
        let n = reader
            .read(&mut tmp)
            .map_err(|e| RetrieveError::Protocol(classify_read_error(&e, "body read error")))?;
        if n == 0 {
            break;
        }
        writer.write_all(&tmp[..n]).map_err(RetrieveError::Io)?;
        received += n as u64;
        progress.update(resume_from + received, start.elapsed());
        if let Some(q) = quota_check {
            q(received)?;
        }
    }
    Ok(BodyReadResult {
        bytes: received,
        // EOF-terminated bodies mean the server closed the connection.
        connection_reusable: false,
        over_send_unverified: false,
    })
}

/// Maximum number of informational (1xx) interim responses tolerated
/// before the final response.
///
const MAX_INTERIM_RESPONSES: usize = 10;

/// Reads only the HTTP response head (status line + headers), returning any
/// leftover body bytes that were read together with the headers.
///
/// Informational (1xx) interim responses such as `100 Continue` are skipped,
pub fn read_response_head<R: Read>(
    reader: &mut R,
) -> Result<(HttpResponse, Vec<u8>), RetrieveError> {
    let mut leftover: Vec<u8> = Vec::new();
    let mut interim_count: usize = 0;
    loop {
        // Prepend any leftover bytes from the previous 1xx response so they
        // are not lost. If the server sent `100 Continue\r\n\r\n` and the final
        // response in the same TCP segment, the final response bytes are in
        // `leftover` and must be parsed before reading more from the socket.
        let buf_to_parse = if leftover.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut leftover))
        };

        let (response, new_leftover) = if let Some(buf) = buf_to_parse {
            // Try to parse the leftover bytes first; if they contain a complete
            // response, use it; otherwise prepend to the next read.
            match try_parse_from_buf(&buf) {
                Some(result) => result,
                None => {
                    // Not enough bytes in leftover; need to read more.
                    leftover = buf;
                    read_one_response_head_with_prefix(reader, &mut leftover)?
                }
            }
        } else {
            read_one_response_head(reader)?
        };

        if response.is_informational() {
            if response.status_code == 101 {
                return Err(RetrieveError::Protocol(WgetError::MalformedResponse(
                    "unexpected 101 Switching Protocols (client did not request an upgrade)".into(),
                )));
            }
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(RetrieveError::Protocol(WgetError::MalformedResponse(
                    format!(
                    "server sent more than {} interim (1xx) responses before the final response",
                    MAX_INTERIM_RESPONSES
                ),
                )));
            }
            debug!(
                "skipping informational response: {} {}",
                response.status_code, response.reason
            );
            leftover = new_leftover;
            continue;
        }
        return Ok((response, new_leftover));
    }
}

/// Try to parse a complete response head from a buffer, returning the
/// response and any leftover body bytes.
fn try_parse_from_buf(buf: &[u8]) -> Option<(HttpResponse, Vec<u8>)> {
    let body_start = ut_http::response::find_header_end(buf)?;
    let response = ut_http::response::parse_response_head(&buf[..body_start])?;
    let leftover: Vec<u8> = buf[body_start..].to_vec();
    Some((response, leftover))
}

/// Reads a single response head, using `prefix` as pre-existing bytes
/// before reading from the reader.
fn read_one_response_head_with_prefix<R: Read>(
    reader: &mut R,
    prefix: &mut Vec<u8>,
) -> Result<(HttpResponse, Vec<u8>), RetrieveError> {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(body_start) = ut_http::response::find_header_end(prefix) {
            let response = ut_http::response::parse_response_head(&prefix[..body_start])
                .ok_or_else(|| {
                    RetrieveError::Protocol(WgetError::MalformedResponse(
                        "unparseable response head".into(),
                    ))
                })?;
            let leftover: Vec<u8> = prefix[body_start..].to_vec();
            return Ok((response, leftover));
        }
        if prefix.len() > 64 * 1024 {
            return Err(RetrieveError::Protocol(WgetError::Other(
                "HTTP response headers too large (>64KB)".into(),
            )));
        }
        let n = reader
            .read(&mut tmp)
            .map_err(|e| RetrieveError::Protocol(classify_read_error(&e, "read response head")))?;
        if n == 0 {
            // Pooled keep-alive connection was closed by the peer before any
            // response bytes arrived. Mapped to StaleConnection (retryable):
            // silent retry on stale persistent connections.
            return Err(RetrieveError::Protocol(WgetError::StaleConnection));
        }
        prefix.extend_from_slice(&tmp[..n]);
    }
}

/// Reads a single response head (status line + headers), returning any
/// leftover body bytes that were read together with the headers.
fn read_one_response_head<R: Read>(
    reader: &mut R,
) -> Result<(HttpResponse, Vec<u8>), RetrieveError> {
    // The no-prefix variant is the prefix variant with an empty buffer
    // .
    let mut buf = Vec::new();
    read_one_response_head_with_prefix(reader, &mut buf)
}

/// spider 模式的内存写入器：流式写入 `Vec<u8>` 并在
/// 防御上限处报错——配合 stream_response_body 的 CL/chunked 定界，
/// spider body 读不再读至 EOF（keep-alive 上阻塞至 read-timeout），
/// chunked 响应也正确去块（旧循环读原始 wire 字节）。
pub(crate) struct CappedBodyWriter<'a> {
    buf: &'a mut Vec<u8>,
    cap: usize,
    hit_cap: bool,
}

impl<'a> CappedBodyWriter<'a> {
    pub(crate) fn new(buf: &'a mut Vec<u8>, cap: usize) -> Self {
        CappedBodyWriter {
            buf,
            cap,
            hit_cap: false,
        }
    }

    pub(crate) fn hit_cap(&self) -> bool {
        self.hit_cap
    }
}

impl std::io::Write for CappedBodyWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let remaining = self.cap.saturating_sub(self.buf.len());
        if remaining == 0 {
            self.hit_cap = true;
            // 丢弃超出上限的字节（防御行为：解析已有内容），按全部
            // 消费返回避免上层误判 EOF/错误。
            return Ok(data.len());
        }
        let take = data.len().min(remaining);
        self.buf.extend_from_slice(&data[..take]);
        if take < data.len() {
            self.hit_cap = true;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
