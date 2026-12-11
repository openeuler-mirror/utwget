//! 线路层：请求构造（build_request_options / prepare_request）、
//! 响应头读取与发送（send_request / do_http_request，含 H2 协商与
//! 认证重试的重发）。
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

use super::basic_auth_host_key;
use super::body::InFlightResponse;
use super::connect::{BodySource, OwnedTransportRead, ReturnInfo, TransportRead};
use super::Retriever;
use crate::response::read_response_head;
use crate::types::{RequestOptions, RetrieveError};
use crate::utils::{base64_encode, build_proxy_request, is_url_proxied, resolve_proxy};
use log::debug;
#[cfg(feature = "http2")]
use log::info;
use std::fs;
use std::io::Write;
use ut_core::url::ParsedUrl;
use ut_core::WgetError;
#[cfg(feature = "http2")]
use ut_http::h2::H2BodyStream;
use ut_http::request::{build_request, HttpRequest};
use ut_http::response::HttpResponse;
use ut_net::TlsConnector;

/// 审查 §4.6-S5：请求写出失败按幂等性归类——幂等方法（GET/HEAD）
/// 映射 StaleConnection（可重试，GNU http.c:4433 WRITEFAILED 属非
/// 致命可重试）；非幂等方法维持 RequestWriteFailed 终态（重放可能
/// 已到达服务器的请求）。
fn classify_write_failure(method: &str, detail: String) -> WgetError {
    match method {
        "GET" | "HEAD" => WgetError::StaleConnection,
        _ => WgetError::RequestWriteFailed(detail),
    }
}

impl Retriever {
    /// Build the set of request options for a given URL.
    ///
    /// Configures method, proxy usage, authentication, headers, range start,
    /// and If-Modified-Since based on the current configuration and state.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed target URL.
    /// * `referer` - Optional referer URL.
    /// * `resume_pos` - Optional byte position for resume.
    ///
    /// # Returns
    ///
    /// A populated `RequestOptions` struct, or an error when a
    /// `--post-file`/`--body-file` cannot be read.
    ///
    /// # Errors
    ///
    /// 审查 P0-5：body 文件读取失败是 **fatal**（GNU wget
    /// http.c:1999-2008 "BODY data file missing" → FILEBADFILE 终态，
    /// 不发请求）——此前仅 warn 后以无 body 发请求，POST 变 0 长度
    /// 提交、静默丢数据且退出码可能为 0。
    pub(crate) fn build_request_options(
        &self,
        url: &ParsedUrl,
        referer: Option<&str>,
        resume_pos: Option<u64>,
    ) -> Result<RequestOptions, RetrieveError> {
        let mut opts = RequestOptions {
            method: self
                .config
                .http
                .method
                .unwrap_or(ut_core::types::HttpMethod::Get),
            ..Default::default()
        };
        // --spider: GNU wget issues HEAD instead of GET to check existence
        // without downloading the body (http.c:1861). Only override when
        // the user hasn't explicitly set --method.
        if self.config.recursive.spider && self.config.http.method.is_none() {
            opts.method = ut_core::types::HttpMethod::Head;
        }
        // RFC 9110: after a 301/302/303 redirect of a POST (or other unsafe
        // method), the client must follow up with GET and no body. Such target
        // URLs are recorded in redirect_get_method_urls when the redirect is
        // processed, and enforced here for the follow-up request. The
        // session-level flag additionally covers the case where HSTS rewrote
        // the scheme between hops (the URL-keyed check would miss).
        if self.redirect_method_suspended || self.redirect_get_method_urls.contains(&url.display())
        {
            opts.method = ut_core::types::HttpMethod::Get;
            opts.post_data = None;
            opts.body_data = None;
        }
        opts.use_proxy = self.config.proxy.use_proxy;
        opts.auth_without_challenge = self.config.auth_without_challenge;
        opts.save_headers = self.config.http.save_headers;
        opts.content_on_error = self.config.http.content_on_error;

        if let Some(r) = referer.or(self.config.http.referer.as_deref()) {
            opts.referer = Some(r.to_string());
        }

        // Only set range_start if resume_pos > 0 (actual resume, not initial download)
        if let Some(pos) = resume_pos {
            if pos > 0 {
                opts.range_start = Some(pos);
            }
        }

        // GNU wget sends If-Modified-Since only when BOTH timestamping (-N)
        // AND if_modified_since are true (http.c:4319-4323). Without -N,
        // timestamping is false so no conditional GET is sent — the default
        // "always re-download" behavior is preserved.
        if self.config.timestamping && self.config.if_modified_since {
            // 审查 §4.6-L20：条件请求的 mtime 应来自**实际**输出路径
            //（重定向链首记录的 chain_output_path），重算
            // determine_output_path 出错时会静默丢条件请求。
            let target = self
                .chain_output_path
                .clone()
                .or_else(|| self.determine_output_path(url).ok());
            if let Some(path) = target {
                if let Ok(metadata) = fs::metadata(&path) {
                    if let Ok(mtime) = metadata.modified() {
                        opts.if_modified_since = Some(mtime.into());
                    }
                }
            }
        }

        // Populate request body from config.
        // --post-data/--post-file auto-set method=POST in the CLI layer
        // (see app.rs); --body-data/--body-file require --method.
        // Both feed into opts.post_data/opts.body_data which build_request
        // passes to the wire (see http/src/request.rs).
        if let Some(ref data) = self.config.http.post_data {
            opts.post_data = Some(data.clone());
        } else if let Some(ref path) = self.config.http.post_file {
            match fs::read(path) {
                Ok(data) => opts.post_data = Some(data),
                Err(e) => {
                    return Err(RetrieveError::Protocol(WgetError::Other(format!(
                        "POST data file '{}' missing: {}",
                        path.display(),
                        e
                    ))));
                }
            }
        }

        if let Some(ref data) = self.config.http.body_data {
            opts.body_data = Some(data.clone());
        } else if let Some(ref path) = self.config.http.body_file {
            match fs::read(path) {
                Ok(data) => opts.body_data = Some(data.clone()),
                Err(e) => {
                    return Err(RetrieveError::Protocol(WgetError::Other(format!(
                        "BODY data file '{}' missing: {}",
                        path.display(),
                        e
                    ))));
                }
            }
        }

        Ok(opts)
    }

    /// 准备初始请求：清理过期 Cookie、解析凭据、构建抢先式认证头
    /// （--auth-no-challenge 或本会话已 401 过的 host，wget
    /// maybe_send_basic_creds，http.c:421-460）并构建 HTTP 请求。
    pub(crate) fn prepare_request(
        &mut self,
        url: &ParsedUrl,
        opts: &RequestOptions,
    ) -> (
        Option<String>,
        Option<ut_core::types::Credentials>,
        HttpRequest,
    ) {
        // Remove expired cookies before each request
        let cookie_str = {
            let mut jar = self
                .session
                .cookie_jar
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            jar.remove_expired();
            jar.serialize_for_header(&url.host, &url.path, url.scheme)
        };
        let creds = self.resolve_credentials(url);
        let auth_header = if opts.auth_without_challenge {
            if let Some(ref c) = creds {
                let method = opts.method.as_str();
                self.auth_dispatcher
                    .preemptive_auth(c, &url.full_path(), method)
            } else {
                None
            }
        } else if self
            .basic_authed_hosts
            .contains(&basic_auth_host_key(&url.host, url.port))
        {
            // Preemptive Basic for a host that already completed a 401
            // exchange in this session (wget maybe_send_basic_creds,
            // http.c:421-460) — saves the repeated challenge round-trip.
            creds.as_ref().map(|c| {
                format!(
                    "Basic {}",
                    base64_encode(&format!("{}:{}", c.username, c.password.as_str()))
                )
            })
        } else {
            None
        };

        let req = build_request(
            url,
            &self.config,
            &opts.headers,
            Some(opts.method),
            opts.post_data.clone().or(opts.body_data.clone()),
            opts.range_start,
            opts.if_modified_since.as_ref(),
            opts.if_none_match.as_deref(),
            cookie_str.as_deref(),
            auth_header.as_deref(),
            // 审查 §4.3-M5：递归爬取的父页面 Referer（此前在
            // build_request_options 填充后从未传入，静默丢失）。
            opts.referer.as_deref(),
            opts.use_proxy,
        );
        (cookie_str, creds, req)
    }

    /// 发送请求：优先 HTTP/2（feature 门控，连接失败回退 HTTP/1.1；
    /// 请求已发出后的错误是终态——静默重试会双重执行非幂等方法）。
    /// 副作用：整体构造 inflight（InFlightResponse），供正文读取
    /// 阶段 take() 消费（审查 §3.1）。
    pub(crate) fn send_request(
        &mut self,
        url: &ParsedUrl,
        req: &HttpRequest,
    ) -> Result<HttpResponse, RetrieveError> {
        #[cfg(feature = "http2")]
        {
            let mut h2_response: Option<(HttpResponse, H2BodyStream)> = None;
            // HTTP/2 streaming (arch item 2): bodies stream to disk through
            // H2BodyStream — no in-memory cap, so EVERY method (GET/HEAD/
            // POST/PUT/DELETE) is eligible. The fallback boundary is exactly
            // "request not yet sent" (connect errors → HTTP/1.1) vs "sent"
            // (send errors → terminal): transparently re-running after the
            // request went out would double-execute non-idempotent methods.
            if crate::h2_integration::should_use_http2(url, &self.config) {
                debug!("attempting HTTP/2 for {}", url.display());
                match crate::h2_integration::H2Retriever::connect(url, &self.config) {
                    Ok(mut h2_retriever) => match h2_retriever.send_request_streaming(req) {
                        Ok((r, reader)) => {
                            info!("HTTP/2 response {} for {}", r.status_code, url.display());
                            h2_response = Some((r, reader));
                        }
                        // The request went out; a silent HTTP/1.1 retry
                        // here would double-execute it. Terminal.
                        Err(e) => {
                            return Err(e);
                        }
                    },
                    Err(e) => {
                        debug!("HTTP/2 connection failed, falling back to HTTP/1.1: {}", e);
                    }
                }
            }
            match h2_response {
                Some((r, reader)) => {
                    // The body streams from the h2 RecvStream — no buffering.
                    self.inflight = Some(InFlightResponse::h2_streaming(reader, req.method));
                    Ok(r)
                }
                None => {
                    let (r, leftover, source, return_info) = self.do_http_request(req, url)?;
                    self.inflight = Some(InFlightResponse::from_head(
                        &r,
                        leftover,
                        source,
                        return_info,
                        req.method,
                    ));
                    Ok(r)
                }
            }
        }
        #[cfg(not(feature = "http2"))]
        {
            let (r, leftover, source, return_info) = self.do_http_request(req, url)?;
            self.inflight = Some(InFlightResponse::from_head(
                &r,
                leftover,
                source,
                return_info,
                req.method,
            ));
            Ok(r)
        }
    }

    /// Send an HTTP request and receive the response.
    ///
    /// Handles direct connections and proxy connections (including CONNECT tunneling
    /// for HTTPS over proxy). Wraps connections with TLS when the URL scheme is HTTPS.
    ///
    /// # Arguments
    ///
    /// * `request` - The constructed HTTP request to send.
    /// * `url` - The target URL (used to determine scheme, host, and port).
    ///
    /// # Returns
    ///
    /// An `HttpResponse` containing the server's response.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if connection, TLS handshake, or request/response I/O fails.
    pub(crate) fn do_http_request(
        &mut self,
        request: &HttpRequest,
        url: &ParsedUrl,
    ) -> Result<(HttpResponse, Vec<u8>, BodySource, Option<ReturnInfo>), RetrieveError> {
        let host = &url.host;
        let port = url.port;

        // WARC Request record (审查功能5：write_request 此前从未在生产
        // 路径调用)。每个 HTTP/1.1 交换各写一条，先于对应 Response——
        // 对 WARC 语义（请求在前）且覆盖重定向跳。H2 无 HTTP/1.1 线上
        // 格式，不记录。
        #[cfg(feature = "warc")]
        self.write_warc_request_record(request, url);

        let use_proxy = self.config.proxy.use_proxy && is_url_proxied(url, &self.config);

        if use_proxy {
            // 审查 P1-2.3：SOCKS 代理在此显式报错（不再静默 CONNECT）。
            let proxy = resolve_proxy(url, &self.config)?;
            let proxy_host = proxy.host.clone();
            let proxy_port = proxy.port;
            // Use URL-embedded credentials as fallback for --proxy-user/--proxy-password
            let proxy_user = self
                .config
                .proxy
                .proxy_user
                .as_deref()
                .or(proxy.user.as_ref().map(|s| s.as_str()));
            let proxy_pass = self
                .config
                .proxy
                .proxy_password
                .as_ref()
                .map(|p| p.as_str())
                .or(proxy.password.as_ref().map(|s| s.as_str()));
            debug!("connecting via proxy {}:{}", proxy_host, proxy_port);

            let mut stream = self.create_tcp_stream(&proxy_host, proxy_port)?;

            if url.scheme.is_secure() {
                // Use HTTP CONNECT method to establish tunnel for HTTPS
                let (tunneled_stream, leftover) =
                    self.establish_connect_tunnel(&mut stream, host, port, proxy_user, proxy_pass)?;
                debug!(
                    "CONNECT tunnel established for {}:{} ({} leftover bytes)",
                    host,
                    port,
                    leftover.len()
                );

                // Now wrap with TLS, injecting leftover bytes so the TLS layer sees them first
                let tls_config = ut_net::tls::TlsConfig::from_core(&self.config.tls);
                let tls_connector = ut_net::tls::RustlsConnector::new();
                let mut tls_stream = tls_connector
                    .connect(
                        Box::new(ut_net::transport::TcpTransport::with_prefix(
                            tunneled_stream,
                            leftover,
                        )),
                        host,
                        port,
                        &tls_config,
                    )
                    .map_err(|e| {
                        RetrieveError::Protocol(WgetError::Tls(
                            ut_core::error::TlsError::HandshakeFailed(e.to_string()),
                        ))
                    })?;

                // Send request over TLS
                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!(
                    "HTTPS request over proxy tunnel:\n{}",
                    crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized))
                );
                // Transport::write has write-all semantics by contract:
                // rustls_impl.rs absorbs the whole buffer via
                // writer().write_all() and then drains every pending TLS
                // record (looping on partial TCP writes). Do NOT "fix" this
                // to io::Write::write_all — Box<dyn Transport> is not
                // std::io::Write.
                // 协议审查 Y2 + §4.6-S5：写出失败按幂等性区分——GET/
                // HEAD（幂等）映射 StaleConnection 可重试（GNU
                // http.c:4433 WRITEFAILED 属非致命可重试；池化 keep-
                // alive 在 is_alive 探测与写出之间被服务器关闭的竞态
                // 窗口内，幂等请求在新连接重试安全）；非幂等方法维持
                // 终态（重试会重放可能已到达服务器的请求）。
                tls_stream.write(&serialized).map_err(|e| {
                    RetrieveError::Protocol(classify_write_failure(
                        request.method.as_str(),
                        e.to_string(),
                    ))
                })?;

                let (response, leftover) = {
                    let mut reader = TransportRead::new(&mut tls_stream);
                    read_response_head(&mut reader)?
                };
                // Proxy tunnel: not returned to the direct-host TLS pool.
                let source = BodySource::Tls(OwnedTransportRead::new(tls_stream));
                Ok((response, leftover, source, None))
            } else {
                // Plain HTTP over proxy
                let proxy_req =
                    build_proxy_request(request, &url.host, url.port, proxy_user, proxy_pass);
                let serialized = proxy_req.serialize().map_err(RetrieveError::Io)?;
                stream.write_all(&serialized).map_err(RetrieveError::Io)?;
                stream.flush().map_err(RetrieveError::Io)?;

                let (response, leftover) = read_response_head(&mut stream)?;
                let source = BodySource::Plain(Box::new(stream));
                Ok((response, leftover, source, None))
            }
        } else {
            debug!("connecting to {}:{}", host, port);

            if url.scheme.is_secure() {
                // Try to reuse a pooled TLS connection (Keep-Alive)
                let mut tls_stream = if let Some(pooled) = self.connection_pool.get_tls(host, port)
                {
                    debug!("reusing pooled TLS connection to {}:{}", host, port);
                    pooled
                } else {
                    let stream = self.create_tcp_stream(host, port)?;
                    let tls_config = ut_net::tls::TlsConfig::from_core(&self.config.tls);
                    let tls_connector = ut_net::tls::RustlsConnector::new();
                    tls_connector
                        .connect(
                            Box::new(ut_net::transport::TcpTransport::new(stream)),
                            host,
                            port,
                            &tls_config,
                        )
                        .map_err(|e| {
                            RetrieveError::Protocol(WgetError::Tls(
                                ut_core::error::TlsError::HandshakeFailed(e.to_string()),
                            ))
                        })?
                };

                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!(
                    "HTTPS request:\n{}",
                    crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized))
                );
                // write-all semantics: see the proxy-tunnel call site above.
                // 协议审查 Y2 + §4.6-S5：同上——按幂等性区分。
                tls_stream.write(&serialized).map_err(|e| {
                    RetrieveError::Protocol(classify_write_failure(
                        request.method.as_str(),
                        e.to_string(),
                    ))
                })?;

                let (response, leftover) = {
                    let mut reader = TransportRead::new(&mut tls_stream);
                    read_response_head(&mut reader)?
                };
                // Direct HTTPS: connection can be returned to the (host, port) TLS pool
                // after the body is consumed, if the server allows keep-alive.
                let source = BodySource::Tls(OwnedTransportRead::new(tls_stream));
                Ok((response, leftover, source, Some((host.clone(), port))))
            } else {
                let mut stream = self.create_tcp_stream(host, port)?;
                let serialized = request.serialize().map_err(RetrieveError::Io)?;
                debug!(
                    "HTTP request:\n{}",
                    crate::utils::redact_sensitive_headers(&String::from_utf8_lossy(&serialized))
                );
                stream.write_all(&serialized).map_err(RetrieveError::Io)?;
                stream.flush().map_err(RetrieveError::Io)?;

                let (response, leftover) = read_response_head(&mut stream)?;
                let source = BodySource::Tcp(stream);
                // Direct HTTP: connection can be returned to the TCP pool
                // after the body is consumed, if the server allows keep-alive.
                Ok((response, leftover, source, Some((host.clone(), port))))
            }
        }
    }
}

#[cfg(test)]
mod body_file_tests {
    use super::Retriever;
    use std::sync::Arc;
    use ut_core::url::ParsedUrl;

    fn retriever_with(
        post_file: Option<std::path::PathBuf>,
        body_file: Option<std::path::PathBuf>,
    ) -> Retriever {
        let mut config = ut_core::Config::default();
        config.http.post_file = post_file;
        config.http.body_file = body_file;
        let progress = Box::new(crate::progress_port::NoopProgress);
        Retriever::new(Arc::new(config), progress)
    }

    /// 回归（审查 P0-5）：--post-file/--body-file 读取失败必须 fatal
    /// （GNU http.c:1999-2008 "BODY data file missing" → FILEBADFILE
    /// 终态）——此前仅 warn 后以无 body 发请求，POST 变 0 长度提交、
    /// 静默丢数据且退出码可能为 0。
    #[test]
    fn post_file_read_failure_is_fatal() {
        let r = retriever_with(Some("/nonexistent/utwget-p0-5-post.bin".into()), None);
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        let err = r
            .build_request_options(&url, None, None)
            .expect_err("post-file read failure must be fatal");
        let msg = err.to_string();
        assert!(
            msg.contains("POST data file"),
            "error must name the post file: {}",
            msg
        );
        assert!(
            msg.contains("missing"),
            "error must follow GNU wording: {}",
            msg
        );
    }

    #[test]
    fn body_file_read_failure_is_fatal() {
        let r = retriever_with(None, Some("/nonexistent/utwget-p0-5-body.bin".into()));
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        let err = r
            .build_request_options(&url, None, None)
            .expect_err("body-file read failure must be fatal");
        let msg = err.to_string();
        assert!(
            msg.contains("BODY data file"),
            "error must name the body file: {}",
            msg
        );
    }

    #[test]
    fn missing_body_file_ok_without_option() {
        // 未配置 body 文件时请求构造正常（回归防误伤）。
        let r = retriever_with(None, None);
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        assert!(r.build_request_options(&url, None, None).is_ok());
    }
}
