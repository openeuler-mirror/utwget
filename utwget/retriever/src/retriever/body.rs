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

// Inherit the parent module's imports and items (child sees private items).
#[allow(unused_imports)]
use super::*;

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
