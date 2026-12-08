//! In-flight HTTP response state: single ownership of the wire state that
//! travels from "response head received" to "body consumed / discarded".
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.
//!
//! 审查 §3.1：此前 4 个独立字段（pending_body_reader /
//! pending_return_info / pending_keep_alive / pending_method）构成一条
//! `send_request` → `retrieve_http` 正文消费之间的隐式状态通道——任何
//! early-return 路径都可能让上一次响应的 leftover 污染下一次请求。
//! 收敛为单一 `Option<InFlightResponse>` 后：send 侧整体构造（Some），
//! 消费侧整体 `take()`（move 语义），不存在"半新半旧"的组合状态。

use std::io::{self, Read};
use ut_http::response::{HttpResponse};
#[cfg(feature = "http2")]
use ut_http::h2::H2BodyStream;
use crate::tls_pool::TlsConnectionPool;
use super::connect::{BodySource, ReturnInfo};
use super::Retriever;


/// Wire state of the response whose body has not yet been consumed.
///
/// Created atomically when a response head is read (by `send_request` or
/// the authenticated-retry path), consumed atomically by the body phase in
/// `retrieve_http` or by `discard_pending_body`.
pub(crate) struct InFlightResponse {
    /// Buffered leftover bytes + body source from the response head read.
    pub(crate) body: Option<(Vec<u8>, BodySource)>,
    /// Connection return info, used to hand the connection back to the TLS
    /// pool after the body is fully consumed (Keep-Alive).
    pub(crate) return_info: Option<ReturnInfo>,
    /// Whether the pending response allows keep-alive connection reuse.
    pub(crate) keep_alive: bool,
    /// Method of the request that produced this response: HEAD responses
    /// have no body (RFC 7230 §3.3) and skip the body read entirely.
    pub(crate) method: ut_core::types::HttpMethod,
}

impl InFlightResponse {
    /// Build from an HTTP/1.1 response head read (`do_http_request`).
    pub(crate) fn from_head(
        response: &HttpResponse,
        leftover: Vec<u8>,
        source: BodySource,
        return_info: Option<ReturnInfo>,
        method: ut_core::types::HttpMethod,
    ) -> Self {
        let keep_alive = response.keep_alive() && return_info.is_some();
        InFlightResponse {
            body: Some((leftover, source)),
            return_info,
            keep_alive,
            method,
        }
    }

    /// Build for an HTTP/2 streaming response: the body streams from the
    /// h2 RecvStream — no buffering, no pooled connection to return.
    #[cfg(feature = "http2")]
    pub(crate) fn h2_streaming(
        reader: H2BodyStream,
        method: ut_core::types::HttpMethod,
    ) -> Self {
        InFlightResponse {
            body: Some((Vec::new(), BodySource::Plain(Box::new(reader)))),
            return_info: None,
            keep_alive: false,
            method,
        }
    }

    /// Return the underlying connection to the pool when the response
    /// permits keep-alive reuse. Shared by the body-consume phase and
    /// `discard_pending_body` (the two call sites previously duplicated
    /// this match).
    pub(crate) fn return_connection(mut self, pool: &mut TlsConnectionPool) {
        if !self.keep_alive {
            return;
        }
        if let Some((host, port)) = self.return_info.take() {
            if let Some((_, source)) = self.body.take() {
                match source {
                    BodySource::Tls(mut t) => {
                        if let Some(conn) = t.take_inner() {
                            pool.put_tls(&host, port, conn);
                        }
                    }
                    BodySource::Tcp(tcp) => {
                        pool.put_tcp(&host, port, tcp);
                    }
                    _ => {}
                }
            }
        }
    }
}

impl Retriever {
    /// Discard the pending response body, returning the connection to the
    /// pool when possible.
    ///
    /// Used before an authenticated retry after a 401: the challenge body is
    /// dead weight, but the underlying connection can be reused if the body
    /// is fully consumed. Only bodies with a known Content-Length within
    /// `max` are drained (the typical small HTML challenge page); chunked,
    /// EOF-delimited, or oversized bodies drop the connection (previous
    /// behavior). Mirrors GNU wget's skip_short_body (http.c).
    pub(crate) fn discard_pending_body(&mut self, response: &HttpResponse, max: u64) {
        let Some(mut inflight) = self.inflight.take() else {
            return;
        };
        let Some((leftover, mut source)) = inflight.body.take() else {
            return;
        };
        let content_length = response.headers.content_length();
        let is_chunked = response.is_chunked();

        // 连接可复用的判定与归还。
        let mut reusable = inflight.keep_alive;

        // 协议审查 H2：204/205/304 按定义无 body（RFC 9110）——即使
        // 服务器在 304 中回显 Content-Length 也不排空，否则 keep-alive
        // 下每个条件请求阻塞至 --read-timeout。与 stream_response_body
        // 的纯头处理（response.rs）保持一致：连接头部位留空即可复用。
        if response.status_code == 204
            || response.status_code == 205
            || response.status_code == 304
        {
            // fall through to the pool-return block below; nothing to drain
        } else if let Some(len) = content_length {
            // 架构 H-13（CL 路径，原行为）：已知且 ≤max 的 body 直接
            // 排空到 EOF 期望字节数。
            if len <= max {
                let mut remaining = len.saturating_sub(leftover.len() as u64);
                let mut tmp = [0u8; 8192];
                while remaining > 0 {
                    let want = (remaining as usize).min(tmp.len());
                    match source.read(&mut tmp[..want]) {
                        Ok(0) => break,
                        Ok(n) => remaining -= n as u64,
                        Err(_) => {
                            reusable = false;
                            break;
                        }
                    }
                }
                if remaining > 0 {
                    reusable = false;
                }
            } else {
                reusable = false;
            }
        } else if is_chunked {
            // 架构 H-13：chunked 的 401/304/416 响应此前一律弃连——
            // wget 的 skip_short_body 支持 chunked 跳过（http.c）。现在
            // chunked body 在预算内逐块排空到终止块，连接可复用；超
            // 预算或解析失败仍弃连。
            let mut reader = io::Cursor::new(leftover).chain(&mut source);
            let mut chunked = ut_http::chunked::ChunkedReader::new(&mut reader);
            let mut budget: u64 = max;
            let mut terminated = false;
            loop {
                match chunked.read_next_chunk() {
                    Ok(Some(chunk)) => {
                        if chunk.len() as u64 > budget {
                            break; // 超预算：放弃排空
                        }
                        budget -= chunk.len() as u64;
                    }
                    Ok(None) => {
                        terminated = true; // 终止块已到，连接干净
                        break;
                    }
                    Err(_) => break, // 解析失败：放弃
                }
            }
            if !terminated {
                reusable = false;
            }
        } else {
            // EOF-delimited body：只能读到对端关闭，连接不可复用。
            reusable = false;
        }

        if reusable {
            // 归还后 inflight 丢弃（return_info 已被取走，不会二次归还）。
            inflight.return_connection(&mut self.connection_pool);
        }
    }
}
