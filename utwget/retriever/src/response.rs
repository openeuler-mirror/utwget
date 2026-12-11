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
pub(crate) fn stream_response_body<R: Read, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    response: &HttpResponse,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
    ignore_length: bool,
    // 审查 P2-3.4：传输中的配额检查闭包（每次写入后调用，参数为本次
    // 传输已接收字节）——GNU wget 在读循环中中止配额超限；此前只在
    // 传输完成后检查，单个超大下载可整体超出 --quota（文件已落盘）。
    quota_check: Option<&dyn Fn(u64) -> Result<(), RetrieveError>>,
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
                let want = ((len - received) as usize).min(tmp.len());
                let n = reader.read(&mut tmp[..want]).map_err(|e| {
                    RetrieveError::Protocol(classify_read_error(&e, "body read error"))
                })?;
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
                if let Some(q) = quota_check {
                    q(received)?;
                }
            }
            // 审查 §4.6-L22 + §4.2-H1：读满即回池——服务器超发（多写
            // 的尾部字节）滞留 socket，连接带脏数据回池污染下一次请求。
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
            read_until_eof(reader, writer, progress, resume_from, quota_check)
        }
    } else {
        read_until_eof(reader, writer, progress, resume_from, quota_check)
    }
}

/// Read the response body until EOF, writing each chunk to `writer`.
///
/// The body is terminated by the connection closing (close-delimited body),
/// so the connection can never be reused afterwards.
fn read_until_eof<R: Read, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    progress: &mut dyn ProgressDisplay,
    resume_from: u64,
    // 审查 P2-3.4：同 stream_response_body——传输中配额检查。
    quota_check: Option<&dyn Fn(u64) -> Result<(), RetrieveError>>,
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
            // 审查 §4.6-S2：101 Switching Protocols 只在客户端主动请求
            // 协议升级时合法（RFC 9110 §15.2.2）——utwget 从不请求升级，
            // 收到 101 属协议违规，后续字节是另一协议的流（Websocket
            // 等），当作 informational 跳过会把它们当 HTTP 响应头解析。
            // wget 按错误处理。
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

/// spider 模式的内存写入器（审查 §4.2-H1）：流式写入 `Vec<u8>` 并在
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

#[cfg(test)]
mod quota_mid_transfer_tests {
    use super::read_until_eof;
    use crate::progress_port::NoopProgress;
    use crate::types::RetrieveError;

    /// 回归（审查 P2-3.4）：配额闭包在读循环中中止（GNU wget 语义）
    /// ——此前配额只在传输完成后检查，单个超大下载可整体超出
    /// --quota（文件已落盘）。
    #[test]
    fn quota_check_aborts_mid_transfer() {
        let data = vec![0x41u8; 3 * 64 * 1024]; // 3 个 IO_BUFFER 块
        let mut reader = std::io::Cursor::new(data);
        let mut writer: Vec<u8> = Vec::new();
        let mut progress = NoopProgress;
        // 会话配额 100KB：首个 64KB 块后即超限中止。
        let quota = |received: u64| -> Result<(), RetrieveError> {
            if received >= 100 * 1024 {
                Err(RetrieveError::Quota)
            } else {
                Ok(())
            }
        };
        let err = match read_until_eof(&mut reader, &mut writer, &mut progress, 0, Some(&quota)) {
            Err(RetrieveError::Quota) => true,
            _ => panic!("must abort mid-transfer with Quota, got a different outcome"),
        };
        assert!(err);
        assert!(
            writer.len() < 3 * 64 * 1024,
            "transfer must stop before the full body: {}",
            writer.len()
        );
    }

    #[test]
    fn quota_check_none_completes() {
        let data = vec![0x41u8; 64 * 1024];
        let mut reader = std::io::Cursor::new(data.clone());
        let mut writer: Vec<u8> = Vec::new();
        let mut progress = NoopProgress;
        let result = read_until_eof(&mut reader, &mut writer, &mut progress, 0, None).unwrap();
        assert_eq!(result.bytes as usize, data.len());
        assert_eq!(writer, data);
    }
}
