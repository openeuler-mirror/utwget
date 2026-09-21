//! HTTP response head/body parsing and streaming utilities.
//!
//! This module encapsulates the low-level HTTP response reading logic:
//! - Reading and parsing the response head (status line + headers)
//! - Streaming the response body to disk (chunked, content-length, or EOF-delimited)
//! - Handling informational (1xx) interim responses
//!
//! These functions were extracted from the monolithic `retriever.rs` to improve
//! readability and testability (代码审查 P0 #1.3, second step).

use std::io::{Read, Write};

use log::debug;
use ut_core::WgetError;
use ut_http::response::HttpResponse;
use ut_progress::ProgressDisplay;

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
/// protocol error — GNU wget treats them as TIMEOUT (retr.c), which is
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

/// Result of streaming a response body to disk.
pub(crate) struct BodyReadResult {
    /// Number of bytes written (after de-chunking / decompression where applicable).
    pub bytes: u64,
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
pub(crate) fn stream_response_body<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    response: &HttpResponse,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
    ignore_length: bool,
) -> Result<BodyReadResult, RetrieveError> {
    let start = std::time::Instant::now();

    // 204 No Content, 205 Reset Content and 304 Not Modified have no body
    // by definition (RFC 9110 §9.3.3/§15.4: "A 304 response cannot contain
    // content"; RFC 7230 §3.3.3 / RFC 2616 §4.3; wget skips the body for
    // 204 at http.c:3831-3835 and treats 304 as header-only). Without this
    // special case the code below falls through to read_until_eof on a
    // keep-alive connection — the server sends nothing, so the download
    // stalls until --read-timeout (default 900s) fires (P0-4).
    //
    // 协议审查 H2：304 对此尤其致命——CDN 惯于在 304 中回显原资源的
    // Content-Length（RFC 允许 304 携带 CL 表示缓存实体尺寸，但 body
    // 仍然为空）。此前 CL≤64KB 时 discard_pending_body 会按 CL 尝试
    // 排空不存在的 body，每个条件请求（-N/--mirror）都阻塞至
    // --read-timeout 后断连。304 与 204/205 一样按纯头处理。
    if response.status_code == 204
        || response.status_code == 205
        || response.status_code == 304
    {
        return Ok(BodyReadResult {
            bytes: 0,
            connection_reusable: true,
        });
    }

    if response.is_chunked() {
        let mut received = 0u64;
        let mut chunked = ut_http::chunked::ChunkedReader::new(reader);
        while let Some(chunk) = chunked
            .read_next_chunk()
            .map_err(|e| RetrieveError::Protocol(classify_read_error(&e, "chunked body read error")))?
        {
            writer.write_all(&chunk).map_err(RetrieveError::Io)?;
            received += chunk.len() as u64;
            progress.update(resume_from + received, start.elapsed());
        }
        // Chunked bodies are terminated by a 0-length chunk (and optional
        // trailers), so the connection is fully drained and reusable.
        Ok(BodyReadResult {
            bytes: received,
            connection_reusable: true,
        })
    } else if !ignore_length {
        if let Some(len) = response.content_length() {
            let mut received = 0u64;
            let mut tmp = [0u8; IO_BUFFER_SIZE];
            while received < len {
                let want = ((len - received) as usize).min(tmp.len());
                let n = reader
                    .read(&mut tmp[..want])
                    .map_err(|e| RetrieveError::Protocol(classify_read_error(&e, "body read error")))?;
                if n == 0 {
                    // Truncated body: the server closed the connection before
                    // delivering all promised bytes. Return an error so the caller
                    // discards the connection (never returns it to the pool) and
                    // may retry with a Range request, matching wget's behavior.
                    return Err(RetrieveError::Protocol(WgetError::BodyTruncated {
                        received,
                        expected: len,
                    }));
                }
                writer.write_all(&tmp[..n]).map_err(RetrieveError::Io)?;
                received += n as u64;
                progress.update(resume_from + received, start.elapsed());
            }
            Ok(BodyReadResult {
                bytes: received,
                connection_reusable: true,
            })
        } else {
            read_until_eof(reader, writer, progress, resume_from)
        }
    } else {
        read_until_eof(reader, writer, progress, resume_from)
    }
}

/// Read the response body until EOF, writing each chunk to `writer`.
///
/// The body is terminated by the connection closing (close-delimited body),
/// so the connection can never be reused afterwards.
fn read_until_eof<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
) -> Result<BodyReadResult, RetrieveError> {
    let start = std::time::Instant::now();
    let mut received = 0u64;
    let mut tmp = [0u8; IO_BUFFER_SIZE];
    loop {
        let n = reader
            .read(&mut tmp)
            .map_err(|e| RetrieveError::Protocol(classify_read_error(&e, "body read error")))?;
        if n == 0 {
            break;
        }
        writer.write_all(&tmp[..n]).map_err(RetrieveError::Io)?;
        received += n as u64;
        progress.update(resume_from + received, start.elapsed());
    }
    Ok(BodyReadResult {
        bytes: received,
        // EOF-terminated bodies mean the server closed the connection.
        connection_reusable: false,
    })
}

/// Maximum number of informational (1xx) interim responses tolerated
/// before the final response.
///
/// 协议审查 H3：`read_response_head` 对 1xx 中间响应此前无数量上限——
/// 恶意服务器可以无限滴灌 `100 Continue`（仅受滴速 vs 读超时限制），
/// 让一次请求解析挂起任意久。RFC 9110 §15.2 允许任意多个 1xx，但
/// 正常交互（100 Continue、103 Early Hints、101 Switching Protocols 之前
/// 的协商）个位数封顶；超过上限视为服务器协议滥用，fail-closed。
const MAX_INTERIM_RESPONSES: usize = 10;

/// Reads only the HTTP response head (status line + headers), returning any
/// leftover body bytes that were read together with the headers.
///
/// Informational (1xx) interim responses such as `100 Continue` are skipped,
/// matching wget's behavior, so the caller only ever sees a final response.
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
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(RetrieveError::Protocol(WgetError::MalformedResponse(format!(
                    "server sent more than {} interim (1xx) responses before the final response",
                    MAX_INTERIM_RESPONSES
                ))));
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
                .ok_or_else(|| RetrieveError::Protocol(WgetError::MalformedResponse("unparseable response head".into())))?;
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
            // the retry loop opens a fresh connection, matching GNU wget's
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
    // (arch 3.3.4: the two were near-identical copies).
    let mut buf = Vec::new();
    read_one_response_head_with_prefix(reader, &mut buf)
}

#[cfg(test)]
mod header_only_status_tests {
    use super::*;
    use std::io::Cursor;
    use ut_http::response::parse_response_head;
    use ut_progress::SilentProgress;

    fn head(status: u16, extra: &str) -> ut_http::response::HttpResponse {
        let raw = format!("HTTP/1.1 {}\r\n{}\r\n", status, extra);
        parse_response_head(raw.as_bytes()).unwrap()
    }

    /// 协议审查 H2：304 即便回显 Content-Length 也必须按纯头处理——
    /// RFC 9110 规定 304 无 body；不特判时 keep-alive 下每个条件
    /// 请求（-N/--mirror）阻塞至 --read-timeout（默认 900s）。
    #[test]
    fn not_modified_with_content_length_is_header_only() {
        let resp = head(304, "Content-Length: 100\r\nETag: \"abc\"\r\n");
        // body 端无任何字节：若未特判，CL 分支会一直读到 read-timeout。
        let mut src = Cursor::new(Vec::<u8>::new());
        let mut sink = Vec::new();
        let result = stream_response_body(
            &mut src, &mut sink, &resp, &mut SilentProgress, 0, false,
        )
        .unwrap();
        assert_eq!(result.bytes, 0);
        assert!(result.connection_reusable);
        assert!(sink.is_empty());
    }

    #[test]
    fn no_content_with_content_length_is_header_only() {
        let resp = head(204, "Content-Length: 42\r\n");
        let mut src = Cursor::new(Vec::<u8>::new());
        let mut sink = Vec::new();
        let result = stream_response_body(
            &mut src, &mut sink, &resp, &mut SilentProgress, 0, false,
        )
        .unwrap();
        assert_eq!(result.bytes, 0);
        assert!(result.connection_reusable);
    }

    #[test]
    fn chunked_304_is_header_only() {
        // 服务器异常地在 304 上带 Transfer-Encoding: chunked：同样不
        // 进入 chunked 读取，连接按"头后即边界"复用。
        let resp = head(304, "Transfer-Encoding: chunked\r\n");
        let mut src = Cursor::new(b"0\r\n\r\n".to_vec());
        let mut sink = Vec::new();
        let result = stream_response_body(
            &mut src, &mut sink, &resp, &mut SilentProgress, 0, false,
        )
        .unwrap();
        assert_eq!(result.bytes, 0);
        assert!(result.connection_reusable);
    }
}

#[cfg(test)]
mod interim_response_limit_tests {
    use super::*;
    use std::io::Cursor;

    /// 协议审查 H3：1xx 中间响应超过上限必须报错——恶意服务器可以
    /// 无限滴灌 100 Continue 拖住解析（此前无跳数限制）。
    #[test]
    fn flood_of_interim_responses_is_rejected() {
        let mut wire = String::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            wire.push_str("HTTP/1.1 100 Continue\r\nX-Interim: drip\r\n\r\n");
        }
        wire.push_str("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut reader = Cursor::new(wire.into_bytes());
        let err = read_response_head(&mut reader).unwrap_err();
        match err {
            RetrieveError::Protocol(WgetError::MalformedResponse(msg)) => {
                assert!(msg.contains("interim"), "unexpected message: {}", msg);
            }
            other => panic!("expected MalformedResponse, got: {}", other),
        }
    }

    #[test]
    fn bounded_interim_responses_still_skipped() {
        let mut wire = String::new();
        for _ in 0..MAX_INTERIM_RESPONSES {
            wire.push_str("HTTP/1.1 100 Continue\r\n\r\n");
        }
        wire.push_str("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut reader = Cursor::new(wire.into_bytes());
        let (resp, leftover) = read_response_head(&mut reader).unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(leftover.is_empty());
    }
}
