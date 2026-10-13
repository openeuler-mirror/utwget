//! HTTP 下载流程编排：retrieve_inner 主循环、retrieve_http 各阶段
//! （输出路径 → 存在检查 → 续传 → 请求 → 认证协商/重定向 → 正文消费
//! → finalize）、会话状态更新（cookie/HSTS/凭据解析）。
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility. 上游：wire.rs（请求发送）、
//! fs_sink.rs（落盘）、ui.rs（日志/输出）、body.rs（InFlightResponse）。

use super::basic_auth_host_key;
use super::body::InFlightResponse;
use super::connect::BodySource;
use super::Retriever;
use crate::dns::is_private_ip;
use crate::protocol::apply_rate_limit;
use crate::response::{read_response_head, stream_response_body, IO_BUFFER_SIZE};
use crate::types::{
    content_type_is_css, content_type_is_html, determine_document_flags, parse_http_date,
    BodyResult, DocumentFlags, HeadProbe, ProtocolState, RequestOptions, ResponseMeta,
    RetrieveError, RetrieveOutcome,
};
use crate::utils::resolve_proxy;
use crate::FinishStatus;

/// 审查 4.2b 的处置枚举：见 [`Self::validate_range_response`]。
#[allow(dead_code)]
enum RangeDisposition {
    /// 继续正文流式（pos = 校准后的续传位置）。
    Proceed(u64),
    /// 本地文件已完整（416 / 200 完整）。
    Complete(RetrieveOutcome),
    /// Content-Range 失配（本地文件不动）。
    Mismatch(RetrieveError),
}

use log::{debug, info, warn};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Instant;
use ut_core::url::ParsedUrl;
#[cfg(feature = "hsts")]
use ut_core::Scheme;
use ut_core::WgetError;
use ut_http::auth::{AuthChallenge, AuthScheme};
use ut_http::request::{build_request, HttpRequest};
use ut_http::response::{HeaderMap, HttpResponse};

impl Retriever {
    /// Retrieve a URL that has already been parsed, with an optional referer.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL to download.
    /// * `referer` - Optional referer URL string.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` on success.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the download fails.
    pub(crate) fn retrieve_parsed(
        &mut self,
        url: &ParsedUrl,
        referer: Option<&str>,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let mut state = ProtocolState::default();
        self.retrieve_inner(url, &mut state, referer)
    }

    /// Retrieve an FTP URL through an HTTP proxy.
    ///
    /// Mirrors GNU wget's `ftp_retr_http_loop` (ftp.c): the proxy is sent
    /// `GET ftp://[user[:pass]@]host[:port]/path HTTP/1.1` with an absolute
    /// request URI, and the proxy performs the FTP transfer itself. Proxy
    /// credentials are sent as Basic auth (http.c:1962-1970). Resume is
    /// impossible through the proxy (no REST support), so the file is
    /// always fetched whole. `Connection: close` keeps the exchange
    /// one-shot — FTP proxying is rare enough that pooling adds no value.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` on connection, protocol, or file errors.
    pub(crate) fn retrieve_ftp_via_http_proxy(
        &mut self,
        url: &ParsedUrl,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let start = Instant::now();
        let proxy = resolve_proxy(url, &self.config)?;
        info!("using FTP-over-HTTP proxy {}:{}", proxy.host, proxy.port);

        // Absolute ftp:// URI for the proxy. wget includes the URL's
        // userinfo in the request target (ftp.c:452-470).
        let mut target = "ftp://".to_string();
        if let Some(ref user) = url.user {
            target.push_str(user);
            if let Some(ref pass) = url.password {
                target.push(':');
                target.push_str(pass);
            }
            target.push('@');
        }
        target.push_str(&url.host);
        target.push(':');
        target.push_str(&url.port.to_string());
        target.push_str(&url.full_path());

        let mut req = HttpRequest::new(ut_core::types::HttpMethod::Get, target);
        let user_agent = self
            .config
            .http
            .user_agent
            .as_deref()
            .unwrap_or(ut_core::config::DEFAULT_USER_AGENT);
        req.header("User-Agent", user_agent);
        req.header("Accept", "*/*");
        req.header("Connection", "close");
        // Proxy authentication (Basic), distinct from the FTP target's creds.
        // 协议审查 X2：仅有用户名时也发 Basic（密码按空处理），此前
        // 缺密码即静默不发。
        if let Some(ref user) = proxy.user {
            let pass = proxy.password.as_ref().map(|p| p.as_str()).unwrap_or("");
            let creds = crate::utils::base64_encode(&format!("{}:{}", user.as_str(), pass));
            req.header("Proxy-Authorization", format!("Basic {}", creds));
        }

        let mut stream = self.create_tcp_stream(&proxy.host, proxy.port)?;
        stream
            .write_all(&req.serialize().map_err(RetrieveError::Io)?)
            .map_err(RetrieveError::Io)?;
        stream.flush().map_err(RetrieveError::Io)?;

        let (response, leftover) = read_response_head(&mut stream)?;
        if response.status_code != 200 {
            // A proxy that cannot reach the FTP server typically answers
            // 404/502/504; surface the status like an HTTP error.
            return Err(RetrieveError::Protocol(WgetError::Http {
                status: response.status_code,
                message: format!("FTP proxy error for {}", url.display()),
            }));
        }

        // Open the output file (full download; no resume through a proxy).
        let file = crate::utils::open_output_file(output_path, true, false)
            .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, output_path)))?;
        let mut rate_writer = apply_rate_limit(file, self.config.limit_rate);

        let total_size = if self.config.ignore_length {
            None
        } else {
            response.content_length()
        };
        self.progress.reset();
        self.progress.begin_with_output_path(
            &url.display(),
            &output_path.to_string_lossy(),
            total_size,
            Some(0),
        );

        // The response head reader may have consumed body bytes that
        // arrived in the same TCP segment as the head — feed them back
        // before reading from the socket, or the body appears truncated.
        let body_reader: Box<dyn Read + Send> = if leftover.is_empty() {
            Box::new(stream)
        } else {
            Box::new(std::io::Cursor::new(leftover).chain(stream))
        };
        let mut source = BodySource::Plain(body_reader);
        let body_result = stream_response_body(
            &mut source,
            &mut rate_writer,
            &response,
            self.progress.as_mut(),
            0,
            self.config.ignore_length,
            None,
        )?;

        let elapsed = start.elapsed();
        self.progress.finish(FinishStatus::Success {
            downloaded: body_result.bytes,
            elapsed,
        });

        let result = BodyResult {
            bytes_read: body_result.bytes,
            link_headers: Vec::new(),
            digest_headers: Vec::new(),
            elapsed: start.elapsed(),
            local_file: if self.config.delete_after {
                None
            } else {
                Some(output_path.to_path_buf())
            },
            content_type: response.headers.content_type().map(|s| s.to_string()),
            body_mem: None,
        };
        Ok(RetrieveOutcome::Success(result))
    }

    /// Perform an HTTP or HTTPS download.
    pub(crate) fn retrieve_http(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let start = Instant::now();
        let (cookie_str, creds, req) = self.prepare_request(url, opts);

        debug!("HTTP request: {} {}", req.method, req.path);
        self.log_request_phase(url, &req);

        // Try HTTP/2 if enabled and applicable. On success the real response
        // (status/headers/body) flows into the same handling as HTTP/1.1 below
        // (server-response, cookies, redirects, auth, file writing). Any failure
        // falls back to HTTP/1.1.
        let response = self.send_request(url, &req)?;

        self.log_response_phase(&response);

        // Cookie + HSTS processing runs for EVERY response, including
        // spider/HEAD ones — wget handles Set-Cookie (http.c:3535-3561)
        // and Strict-Transport-Security (http.c:3676-3690) in gethttp
        // regardless of --spider. The previous spider early-return below
        // skipped both.
        self.update_session_state(url, &response);

        // 304 Not Modified：无论 spider 与否都是"文件未变"（wget 的
        // 304 处理先于 spider 分支；架构 H-4 后 304 不再被 is_redirect
        // 吞掉，需在此显式处理）。304 body 实际为 header-only，按
        // keep-alive 纪律小 body 排空后连接可复用。
        if response.not_modified() {
            self.discard_pending_body(&response, 64 * 1024);
            self.progress.finish(FinishStatus::NotModified(None));
            return Ok(RetrieveOutcome::NotModified);
        }

        // 审查 4.2b：spider 二段式拆为阶段函数（可独立测试）。
        if let Some(outcome) = self.handle_spider_phase(url, opts, state, &response, start) {
            return outcome;
        }

        // Authentication retry loop (up to 3 rounds for NTLM's extra
        // round trip) — see handle_auth_retry.
        let response = self.handle_auth_retry(
            url,
            opts,
            state,
            response,
            cookie_str.as_deref(),
            creds.as_ref(),
        )?;

        let ct = response.headers.content_type().map(|s| s.to_string());
        let resp_meta = self.http_response_to_meta(&response, ct.as_deref());

        // 架构 H-4：仅在有 Location 时才进入重定向处理——wget 对无
        // Location 的 3xx 按普通响应继续（http.c），原实现会构造
        // Redirected(原 URL) 触发同一 URL 循环重取直至 max-redirect。
        if response.is_redirect() && response.location().is_some() {
            return self.handle_redirect(url, opts, state, &response);
        }

        // -N fallback: the server may have IGNORED If-Modified-Since and
        // answered 200 with the full entity. GNU wget compares the remote
        // Last-Modified against the local timestamp and (when known) the
        // local size: remote not newer + sizes match → nothing to retrieve
        // (http.c:4003-4026 "Server file has not changed on remote server
        // since last download."). The previous behavior unconditionally
        // re-downloaded and overwrote the local file. `if_modified_since`
        // being set implies the local file existed when the request was
        // built (build_request_options derives it from its mtime).
        if self.config.timestamping && self.config.if_modified_since {
            if let (Some(local_t), Some(remote_lm)) =
                (opts.if_modified_since, resp_meta.last_modified)
            {
                if remote_lm <= local_t {
                    let local_len = fs::metadata(output_path).map(|m| m.len()).ok();
                    let remote_len = response.content_length();
                    // wget: (contlen == -1 || contlen == orig_file_size)
                    let size_ok = match (remote_len, local_len) {
                        (Some(r), Some(l)) => r == l,
                        (None, _) => true,
                        (Some(_), None) => false,
                    };
                    if size_ok {
                        info!(
                            "Server file not newer than local file {} -- not retrieving.",
                            output_path.display()
                        );
                        self.discard_pending_body(&response, 64 * 1024);
                        // 架构 #11：-N 跳过用 wget 专属文案（含本地路径）
                        self.progress.finish(FinishStatus::NotModified(Some(
                            crate::progress_port::timestamp_skip_line(output_path),
                        )));
                        return Ok(RetrieveOutcome::NotModified);
                    }
                }
            }
        }

        // 审查 4.2b：错误响应检查拆为阶段函数。
        self.check_error_response(&response, opts)?;

        // 架构 #4（功能实测）：长度/保存行移到错误与重定向分流**之后**——
        // 404 等错误响应不会先打印"长度/正在保存至"再报错（输出流
        // 自相矛盾）；wget 仅在真正要保存时打印（http.c）。
        self.log_transfer_plan(&response, output_path, state.resume_position);

        // 审查 4.2b + P0-3：输出路径与续传位置解析拆为阶段函数
        // （CD 改名 + start-pos + 按最终文件重算）。
        let (output_path, effective_resume_pos) =
            self.resolve_output_and_resume(&response, output_path, state)?;
        state.resume_position = effective_resume_pos;
        // 审查 4.2b：续传偏移校验（416/200-忽略-Range/206）拆为阶段
        // 函数，返回处置（继续/已完整/失配）。
        let disposition = self.validate_range_response(
            &response,
            state,
            &output_path,
            start,
            &resp_meta,
            effective_resume_pos,
        )?;
        let effective_resume_pos = match disposition {
            RangeDisposition::Proceed(pos) => pos,
            RangeDisposition::Complete(outcome) => return Ok(outcome),
            RangeDisposition::Mismatch(err) => return Err(err),
        };
        let resume_for_open = effective_resume_pos;

        // GNU wget treats -O - as "write to stdout". When output_document
        // is "-", we write the body to stdout instead of opening a file.
        let write_to_stdout = output_path.as_path() == std::path::Path::new("-");

        let mut file: Box<dyn io::Write> = if write_to_stdout {
            Box::new(io::BufWriter::with_capacity(IO_BUFFER_SIZE, io::stdout()))
        } else {
            Box::new(io::BufWriter::with_capacity(
                IO_BUFFER_SIZE,
                crate::utils::open_output_file(
                    &output_path,
                    resume_for_open == 0,
                    resume_for_open > 0,
                )
                .map_err(|e| {
                    RetrieveError::Io(crate::utils::map_nofollow_error(e, &output_path))
                })?,
            ))
        };

        // Use Content-Length for progress, unless ignore_length is set
        let total_size = if self.config.ignore_length {
            None
        } else {
            resp_meta
                .content_length
                .and_then(|cl| cl.checked_add(effective_resume_pos))
        };

        self.progress.reset();
        self.transfer_resume_for_bar = Some(effective_resume_pos);
        self.progress.begin_with_output_path(
            &url.display(),
            &output_path.to_string_lossy(),
            total_size,
            Some(effective_resume_pos),
        );

        // --save-headers: prepend the raw response head to the OUTPUT file
        // ahead of the body (GNU wget http.c:1709-1712 writes `head` into
        // fp when restval == 0), not a `.headers` sidecar file. Only for
        // fresh downloads — a resumed file must not grow a second head.
        if self.config.http.save_headers && resume_for_open == 0 {
            let mut head = format!(
                "{} {} {}\r\n",
                response.version, response.status_code, response.reason
            );
            for (k, v) in response.headers.iter() {
                head.push_str(&format!("{}: {}\r\n", k, v));
            }
            head.push_str("\r\n");
            file.write_all(head.as_bytes()).map_err(RetrieveError::Io)?;
        }

        let mut body_bytes_read = 0u64;
        // 审查 §3.1：整体 take() InFlightResponse——move 语义保证本阶段
        // 之后不会残留半消费的 wire 状态。
        if let Some(mut inflight) = self.inflight.take() {
            let Some((leftover, mut source)) = inflight.body.take() else {
                return self.finalize_success(
                    url,
                    &response,
                    &resp_meta,
                    &output_path,
                    body_bytes_read,
                    start.elapsed(),
                    state,
                );
            };
            // HEAD responses have no body (RFC 7230 §3.3). Skip body
            // reading entirely to avoid hanging on a non-existent body
            // when the server sends Content-Length but no data.
            if inflight.method == ut_core::types::HttpMethod::Head {
                debug!("HEAD response: skipping body read");
                // Drain any leftover bytes (should be empty for HEAD).
                body_bytes_read = 0;
                // Connection is reusable (no body to drain).
                inflight.return_connection(&mut self.connection_pool);
            } else {
                // Determine if the response body is compressed (Content-Encoding).
                // If so, wrap the writer in a flate2 decompressor so that compressed
                // bytes read from the transport are decompressed before hitting disk.
                // This must happen AFTER de-chunking (handled inside stream_response_body),
                // since Content-Encoding applies to the entity body, not the transfer.
                // 决策三重门控见 should_decompress_gzip（架构 H-5）。
                // 审查 §4.2-H2：sink 收敛为枚举持有（原 Box<dyn Write> 无法
                // 回调 GzDecoder::finish——CRC/ISIZE 尾部校验只在 finish 时
                // 发生，截断/损坏的 gzip 正文此前静默落盘被当成功下载）。
                enum BodySink {
                    Plain(Box<dyn io::Write>),
                    #[cfg(feature = "compression")]
                    Gzip(flate2::write::GzDecoder<Box<dyn io::Write>>),
                }
                let encoding = response.headers.get("Content-Encoding");
                // 审查 §4.3-M1：记录本次传输是否解压（重试续传的门控）。
                #[cfg(feature = "compression")]
                {
                    self.transfer_was_decompressed = matches!(encoding, Some(e)
                    if crate::utils::should_decompress_gzip(
                        Some(e),
                        self.config.compression,
                        &url.file,
                    ));
                }
                #[cfg(not(feature = "compression"))]
                {
                    self.transfer_was_decompressed = false;
                }
                let mut sink = match encoding {
                    #[cfg(feature = "compression")]
                    Some(e)
                        if crate::utils::should_decompress_gzip(
                            Some(e),
                            self.config.compression,
                            &url.file,
                        ) =>
                    {
                        debug!("decompressing gzip response body");
                        BodySink::Gzip(flate2::write::GzDecoder::new(file))
                    }
                    _ => BodySink::Plain(file),
                };
                let writer: &mut dyn io::Write = match &mut sink {
                    BodySink::Plain(f) => f,
                    #[cfg(feature = "compression")]
                    BodySink::Gzip(d) => d,
                };

                // 限速（审查 §4.6-M15）：包在**读侧**（socket/source 外），
                // 限制网络字节；写侧解压后限速的旧实现限制的是解压后
                // 字节，gzip 时网络侧实际不限。
                let mut chained = io::Cursor::new(leftover).chain(&mut source);
                let mut rate_reader =
                    crate::protocol::RateLimitedReader::new(&mut chained, self.config.limit_rate);

                // 审查 P2-3.4：传输中的配额检查闭包——会话总量实时读
                // 共享计数（其他 worker 随时累加）+ 本次传输已接收字节；
                // 超限在读循环中中止（GNU wget 语义），部分文件保留，
                // 此前单个超大下载可整体超出 --quota（完成后才检查）。
                let quota = self.config.quota;
                let session_counter = self.session_counter();
                let quota_check = move |received: u64| -> Result<(), RetrieveError> {
                    if let Some(q) = quota {
                        if session_counter.load(std::sync::atomic::Ordering::Relaxed) + received
                            >= q
                        {
                            return Err(RetrieveError::Quota);
                        }
                    }
                    Ok(())
                };

                let stream_result = stream_response_body(
                    &mut rate_reader,
                    writer,
                    &response,
                    &mut *self.progress,
                    state.resume_position,
                    self.config.ignore_length,
                    Some(&quota_check),
                );
                // Flush the (possibly decompressing) writer before dropping, so all
                // pending decompressed bytes are written to the underlying file.
                // A flush failure (e.g. disk full) means the file on disk is
                // truncated. Propagate this as an error so the caller doesn't
                // report a "successful" download with a truncated file.
                if let Err(e) = writer.flush() {
                    log::warn!("flush error after body write: {}", e);
                    // 取走的 inflight 直接丢弃：连接不回池（状态不可信）。
                    return Err(RetrieveError::Io(e));
                }
                // 审查 §4.2-H2：gzip 终态校验——flate2 GzDecoder 的 CRC/ISIZE
                // 尾部校验只在 finish() 时发生，drop 时忽略；不调用 finish
                // 会让截断/损坏的 gzip 正文静默落盘被当成功下载。
                #[cfg(feature = "compression")]
                if let BodySink::Gzip(d) = sink {
                    if let Err(e) = d.finish() {
                        log::warn!("gzip trailer validation failed: {}", e);
                        return Err(RetrieveError::Io(e));
                    }
                }
                // On success, try to return the connection to the pool for Keep-Alive.
                // On error, drop the connection (do not reuse potentially-broken connections).
                match stream_result {
                    Ok(result) => {
                        body_bytes_read = result.bytes;
                        // Only reuse the connection if the body was fully drained
                        // (Content-Length complete or chunked terminator). EOF-delimited
                        // or truncated bodies mean the server closed the connection;
                        // attempting to reuse it would yield stale bytes or immediate EOF.
                        if result.connection_reusable {
                            // 审查 §4.2-H1/S4：CL 分支的超发探测移到这里——
                            // socket 级 MSG_PEEK 非阻塞（旧实现是阻塞 read，
                            // keep-alive 下载尾部挂起至 read-timeout）。
                            let clean = if result.over_send_unverified {
                                match source.probe_over_send() {
                                    Some(true) => true,
                                    Some(false) => false,
                                    None => true,
                                }
                            } else {
                                true
                            };
                            if clean {
                                inflight.return_connection(&mut self.connection_pool);
                            }
                        }
                    }
                    Err(err) => {
                        // Body read failed: connection may be in an inconsistent state.
                        // Discard it (do not return to pool — the taken inflight
                        // simply drops) and propagate the error.
                        return Err(err);
                    }
                }
            } // end else (non-HEAD)
        }
        // Note: file (wrapped in BufWriter, possibly in a decompressor) was
        // flushed and dropped inside the if-let above. If inflight was None,
        // file is dropped at end of function with no data to write.

        let elapsed = start.elapsed();
        self.finalize_success(
            url,
            &response,
            &resp_meta,
            &output_path,
            body_bytes_read,
            elapsed,
            state,
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// 审查 4.2b：续传偏移与实际响应的校验（416/200-忽略-Range/206）
    /// ——原 ~500 行 `retrieve_http` 的阶段函数拆分（可独立测试）。
    ///
    /// 返回处置：
    /// - `Proceed(pos)`：继续正文流式（pos 为校准后的续传位置，200
    ///   忽略 Range 重启时为 0；`state.resume_position` 同步）；
    /// - `Complete(outcome)`：本地文件已完整（416 / 200 完整）；
    /// - `Mismatch(err)`：Content-Range 失配（本地文件不动）。
    fn validate_range_response(
        &mut self,
        response: &HttpResponse,
        state: &mut ProtocolState,
        output_path: &Path,
        start: Instant,
        resp_meta: &ResponseMeta,
        mut effective_resume_pos: u64,
    ) -> Result<RangeDisposition, RetrieveError> {
        // Validate the resume offset against the actual response.
        //
        // - 416 Range Not Satisfiable: the local file already covers the
        //   requested range (wget treats this as "file already fully
        //   retrieved; nothing to do"). Never write the 416 body to the file.
        if response.status_code == 416 {
            // 416: the local file already covers the requested range —
            // drain the (small) body and keep the connection alive.
            self.discard_pending_body(response, 64 * 1024);
            self.progress.finish(FinishStatus::NotModified(None));
            let result = BodyResult {
                bytes_read: 0,
                link_headers: Vec::new(),
                digest_headers: Vec::new(),
                elapsed: start.elapsed(),
                local_file: (!self.config.delete_after).then(|| output_path.to_path_buf()),
                content_type: response.headers.content_type().map(|s| s.to_string()),
                body_mem: None,
            };
            return Ok(RangeDisposition::Complete(RetrieveOutcome::Success(result)));
        }
        // - 200 (server ignored our Range): the response is the full entity.
        //   If the local file already has that many bytes it is complete;
        //   otherwise restart from scratch instead of appending the full
        //   body to the partial file (which would corrupt it).
        //   架构 H-12：完整性判定用 wget 的 `restval >= contlen` 语义
        //   （http.c:4030——本地文件不小于远端即视为已完整）；此前用
        //   严格相等，本地文件比远端大时（远端文件被截断/替换为更小
        //   版本）会重启下载而非判定完整。
        else if effective_resume_pos > 0 && response.status_code == 200 {
            let remote_len = response.content_length();
            let complete = remote_len
                .map(|len| effective_resume_pos >= len)
                .unwrap_or(false);
            if !complete {
                warn!(
                    "server ignored Range request, restarting download of {} from scratch",
                    output_path.display()
                );
                effective_resume_pos = 0;
                state.resume_position = 0;
            } else {
                self.progress.finish(FinishStatus::AlreadyExists);
                let result = BodyResult {
                    bytes_read: 0,
                    link_headers: Vec::new(),
                    digest_headers: Vec::new(),
                    elapsed: start.elapsed(),
                    local_file: if self.config.delete_after {
                        None
                    } else {
                        Some(output_path.to_path_buf())
                    },
                    content_type: resp_meta.content_type.clone(),
                    body_mem: None,
                };
                return Ok(RangeDisposition::Complete(RetrieveOutcome::Success(result)));
            }
        }
        // - 206 (Partial Content): verify the server honored our exact offset.
        //   If Content-Range does not start where we asked, bail out: the
        //   response body is only the tail fragment the server chose to send,
        //   and falling through to the truncated open below would destroy the
        //   existing file and replace it with that fragment (P0-5). GNU wget
        //   quits with RANGEERR and leaves the local file untouched
        //   (http.c:4056-4063).
        //   审查 P0-3：校验不再以 effective_resume_pos > 0 为前提——
        //   CD 改名后重算的续传位置可为 0（新文件不存在），此时收到的
        //   旧 Range 部分体若被整体写入新文件则内容残缺；任何
        //   server_start 与落盘偏移的失配一律 RangeMismatch。
        else if response.status_code == 206 {
            let server_start = response.content_range_start();
            if server_start != Some(effective_resume_pos) {
                warn!(
                    "server returned Content-Range {:?}, requested resume from {}; \
                     the Range request was misunderstood by the server, quitting \
                     (local file left untouched)",
                    server_start, effective_resume_pos
                );
                return Ok(RangeDisposition::Mismatch(RetrieveError::Response(
                    WgetError::RangeMismatch,
                )));
            }
        }

        Ok(RangeDisposition::Proceed(effective_resume_pos))
    }

    /// 审查 4.2b：4xx/5xx 错误响应检查（错误 body 不落盘，GNU 语义；
    /// --content-on-error 保留错误 body）——命中返回 Err。
    fn check_error_response(
        &mut self,
        response: &HttpResponse,
        opts: &RequestOptions,
    ) -> Result<(), RetrieveError> {
        // For 4xx errors (except 416 Range Not Satisfiable), never save the body
        // to match wget behavior: error responses are not written to disk.
        // --content-on-error overrides this and keeps the error body.
        if response.is_client_error() && response.status_code != 416 && !opts.content_on_error {
            self.progress.finish(FinishStatus::Error(format!(
                "错误 {}：{}。",
                response.status_code, response.reason
            )));
            return Err(RetrieveError::Response(WgetError::Http {
                status: response.status_code,
                message: response.reason.clone(),
            }));
        }

        if response.is_server_error() && !opts.content_on_error {
            return Err(RetrieveError::Response(WgetError::Http {
                status: response.status_code,
                message: response.reason.clone(),
            }));
        }
        Ok(())
    }

    /// 审查 4.2b + P0-3：输出路径与续传位置解析——Content-Disposition
    /// 文件名、目录创建、--unlink、--start-pos 与 CD 改名后按最终文件
    /// 重算（原 ~500 行 `retrieve_http` 的阶段函数拆分）。
    fn resolve_output_and_resume(
        &mut self,
        response: &HttpResponse,
        output_path: &Path,
        state: &mut ProtocolState,
    ) -> Result<(PathBuf, u64), RetrieveError> {
        // Content-Disposition 文件名、目录创建（--no/--force-directories）
        // 与 --unlink：见 resolve_output_location（架构 M3）。
        let url_derived_path = output_path.to_path_buf();
        let output_path = self.resolve_output_location(response, output_path)?;

        // Handle --start-pos: use configured start position or computed resume position
        let mut effective_resume_pos = self.config.start_position.unwrap_or(state.resume_position);

        // 审查 P0-3：--content-disposition 改名发生在 resume 位置计算
        // （retrieve_inner 的 compute_resume_position / 重试续传均按
        // URL 派生的旧路径大小）**之后**——Range 头按旧文件偏移发出、
        // 落盘却是 CD 新文件，按旧偏移 append 会损坏新文件内容。GNU
        // 在发送 Range GET 前即确定文件名（CD + -c 走 preliminary
        // HEAD，http.c:4304-4308），restval 按最终文件计算
        // （http.c:4383-4400）。此处对齐"最终文件"语义：改名后按新
        // 路径重算续传位置，并把链级输出路径同步为新文件（GNU
        // hstat.local_file 跨重试循环复用；重试续传 retry.rs 按
        // chain_output_path 大小计算，随之对齐）。已发出的旧 Range 与
        // 重算偏移失配时，由下方 206 Content-Range 校验兜底——
        // RangeMismatch 退出且本地文件不动，绝不 append。
        if output_path != url_derived_path
            && effective_resume_pos > 0
            && self.config.start_position.is_none()
        {
            effective_resume_pos = if self.config.continue_download {
                self.compute_resume_position(&output_path)?
            } else {
                0
            };
            self.chain_output_path = Some(output_path.to_path_buf());
        }

        Ok((output_path, effective_resume_pos))
    }

    /// 审查 4.2b：spider 二段式（HEAD 探测 + HTML/CSS 文档再 GET）——
    /// 原 ~500 行 `retrieve_http` 的阶段函数拆分（可独立测试）。
    /// 返回 `None` = 非 spider 模式（继续主流程）。
    fn handle_spider_phase(
        &mut self,
        url: &ParsedUrl,
        opts: &RequestOptions,
        state: &mut ProtocolState,
        response: &HttpResponse,
        start: Instant,
    ) -> Option<Result<RetrieveOutcome, RetrieveError>> {
        if !self.config.recursive.spider || response.is_redirect() {
            return None;
        }
        // Spider mode: check the remote file, AND fetch the document body
        // into memory (never to disk) so the recursive layer can parse
        // links and check children — wget --spider retrieves each page
        // into memory, follows links, and discards content. The previous
        // header-only early return made recursive spider traversal
        // impossible (children were never discovered).
        if !(response.status_code >= 200 && response.status_code < 300) {
            return Some(Err(RetrieveError::Response(WgetError::Http {
                status: response.status_code,
                message: response.reason.clone(),
            })));
        }
        // wget-compatible spider output via i18n (GNU wget http.c:
        // "Remote file exists.").
        eprintln!("{}", ut_core::i18n::translate("utwget.spider_exists"));

        // 审查 §4.1（P0）：RFC 9110 服务器对 HEAD 不返回 body——
        // 此前直接从 HEAD 响应读 body，符合 RFC 的服务器上恒为空
        // → 递归 spider 提取 0 链接、止步于种子 URL。GNU wget 的
        // 递归 spider 在文档可能含链接（TEXTHTML/TEXTCSS）时落到
        // 完整 GET 检索（http.c:4665-4680 "Remote file exists and
        // could contain links to other resources -- retrieving"）。
        let ct = response.headers.content_type().map(|s| s.to_string());
        let doc_may_contain_links =
            content_type_is_html(ct.as_deref()) || content_type_is_css(ct.as_deref());
        if doc_may_contain_links {
            // 按 keep-alive 纪律排空 HEAD 响应（RFC 下 header-only），
            // 连接归还池后由后续 GET 复用。
            self.discard_pending_body(response, 64 * 1024);
            // 二段式：对 HTML/CSS 资源再发 GET 取回 body。
            let mut get_opts = opts.clone();
            get_opts.method = ut_core::types::HttpMethod::Get;
            get_opts.range_start = None;
            let (cookie_str, creds, get_req) = self.prepare_request(url, &get_opts);
            debug!("spider: document may contain links, re-retrieving with GET");
            let get_response = match self.send_request(url, &get_req) {
                Ok(r) => r,
                Err(e) => return Some(Err(e)),
            };
            self.log_response_phase(&get_response);
            // GET 响应同样经鉴权重试（401 challenge → NTLM/Digest/Basic）。
            let get_response = match self.handle_auth_retry(
                url,
                &mut get_opts,
                state,
                get_response,
                cookie_str.as_deref(),
                creds.as_ref(),
            ) {
                Ok(r) => r,
                Err(e) => return Some(Err(e)),
            };
            self.update_session_state(url, &get_response);
            if !(get_response.status_code >= 200 && get_response.status_code < 300) {
                return Some(Err(RetrieveError::Response(WgetError::Http {
                    status: get_response.status_code,
                    message: get_response.reason.clone(),
                })));
            }
            let body_mem = match self.read_spider_body(&get_response) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            return Some(Ok(RetrieveOutcome::Success(BodyResult {
                bytes_read: body_mem.len() as u64,
                link_headers: Vec::new(),
                digest_headers: Vec::new(),
                elapsed: start.elapsed(),
                local_file: None,
                content_type: get_response.headers.content_type().map(|s| s.to_string()),
                body_mem: Some(body_mem),
            })));
        }

        // 非 HTML/CSS（或非 RFC 服务器的 HEAD 回 body）：从当前
        // 响应读 body（GNU 对不含链接的资源直接 RETROK）。
        let body_mem = match self.read_spider_body(response) {
            Ok(b) => b,
            Err(e) => return Some(Err(e)),
        };

        Some(Ok(RetrieveOutcome::Success(BodyResult {
            bytes_read: body_mem.len() as u64,
            link_headers: Vec::new(),
            digest_headers: Vec::new(),
            elapsed: start.elapsed(),
            local_file: None,
            content_type: ct,
            body_mem: Some(body_mem),
        })))
    }

    pub(crate) fn handle_auth_retry(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        mut response: HttpResponse,
        cookie_str: Option<&str>,
        creds: Option<&ut_core::types::Credentials>,
    ) -> Result<HttpResponse, RetrieveError> {
        let mut auth_round = 0u32;
        const MAX_AUTH_ROUNDS: u32 = 3;
        while response.status_code == 401 && creds.is_some() && auth_round < MAX_AUTH_ROUNDS {
            auth_round += 1;
            // Drain the 401 response body so the connection can go back to
            // the pool for the authenticated retry, instead of being
            // discarded by the inflight overwrite below (GNU
            // wget skip_short_body, http.c). Only bodies with a known,
            // bounded Content-Length are drained; anything else (chunked,
            // EOF-delimited, huge) drops the connection as before.
            self.discard_pending_body(&response, 64 * 1024);
            let www_auth = response.headers.www_authenticate();
            if www_auth.is_empty() {
                break;
            }
            // 架构 H-8：逐头解析——拼接会破坏 quoted-string 内含逗号的
            // realm（`Basic realm="a, b"`）。
            let mut challenges = AuthChallenge::from_www_authenticate_headers(&www_auth);
            // Try the strongest challenge first: NTLM > Digest > Basic
            // (GNU wget http.c:2407-2445 stops scanning at NTLM as "the
            // most secure" challenge). The previous header-order iteration
            // sent Basic credentials to a server advertising
            // `Basic, Digest` — a security downgrade. Stable sort keeps
            // the relative order of equal-strength challenges.
            challenges.sort_by_key(|c| match c.scheme {
                AuthScheme::Ntlm => 0,
                AuthScheme::Digest => 1,
                AuthScheme::Bearer => 2,
                AuthScheme::Basic => 3,
            });
            let mut auth_succeeded = false;
            for challenge in &challenges {
                // Log stale nonce — server says credentials are fine but nonce expired
                if challenge.stale == Some(true) {
                    debug!(
                        "nonce is stale for {}, retrying with new nonce",
                        url.display()
                    );
                }
                if let Some(c) = creds {
                    if let Ok(Some(auth_val)) = self.auth_dispatcher.authenticate(
                        challenge,
                        c,
                        opts.method.as_str(),
                        &url.full_path(),
                        opts.post_data.as_deref(),
                    ) {
                        let retry_req = build_request(
                            url,
                            &self.config,
                            &opts.headers,
                            Some(opts.method),
                            opts.post_data.clone().or(opts.body_data.clone()),
                            opts.range_start,
                            opts.if_modified_since.as_ref(),
                            opts.if_none_match.as_deref(),
                            cookie_str,
                            Some(&auth_val),
                            opts.referer.as_deref(),
                            opts.use_proxy,
                        );
                        response = {
                            let (r, leftover, source, return_info) =
                                self.do_http_request(&retry_req, url)?;
                            self.inflight = Some(InFlightResponse::from_head(
                                &r,
                                leftover,
                                source,
                                return_info,
                                opts.method,
                            ));
                            r
                        };
                        state.auth_finished = true;
                        self.update_session_state(url, &response);
                        auth_succeeded = true;
                        // Register Basic-authenticated hosts so later
                        // requests to the same host:port send credentials
                        // preemptively (wget register_basic_auth_host
                        // http.c:2500) — without the memory every request
                        // in a session/recursive crawl repeats the 401
                        // round-trip.
                        if challenge.scheme == AuthScheme::Basic {
                            self.basic_authed_hosts
                                .insert(basic_auth_host_key(&url.host, url.port));
                        }
                        break; // try next auth round (may be another 401 for NTLM)
                    }
                }
            }
            if !auth_succeeded {
                break; // no challenge succeeded, give up
            }
        }
        Ok(response)
    }

    /// 重定向处理（调用方保证 response.is_redirect()）。
    /// 链级计数（--max-redirect）、POST/303 方法降级（RFC 9110，
    /// wget http.c:3912-3933）、--https-only 降级阻断、跨主机/跨
    /// scheme 告警、私有 IP SSRF 告警与 --block-private-redirects
    /// 阻断、小 body 排空后连接复用。返回 Redirected(原始目标)。
    pub(crate) fn handle_redirect(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        response: &HttpResponse,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        state.redirect_count += 1;
        // Arch 6.6-8: also track the hop at SESSION level. The per-hop
        // ProtocolState dies between CLI-level follow-ups, so the check
        // below previously never accumulated; chain_redirect_count
        // survives across retrieve_with_retry calls within one chain
        // (reset only at chain start in retrieve()).
        self.chain_redirect_count += 1;
        if self.chain_redirect_count > self.config.max_redirect {
            self.chain_redirect_count = 0; // next independent download starts clean
            return Err(RetrieveError::Response(WgetError::TooManyRedirects {
                max: self.config.max_redirect,
            }));
        }
        if let Some(location) = response.location() {
            let redirect_url = url.merge(location).map_err(RetrieveError::Protocol)?;

            // RFC 9110: when a POST is redirected with 301/302/303, the
            // follow-up request must be a GET without a body.  GNU wget
            // (http.c:3912-3933) only downgrades POST to GET for 301/302;
            // other custom methods (PUT, DELETE, etc.) are preserved.
            // 303 always downgrades to GET; 307/308 always preserve.
            let method_is_post = opts.method == ut_core::types::HttpMethod::Post;
            if method_is_post
                && (response.status_code == 301
                    || response.status_code == 302
                    || response.status_code == 303)
            {
                debug!(
                    "{} redirect for POST: follow-up will use GET without body",
                    response.status_code
                );
                self.redirect_get_method_urls.insert(redirect_url.display());
                // Chain-level suspension (wget SUSPEND_METHOD): also set
                // the session flag so the downgrade survives an HSTS
                // scheme rewrite of the target URL between hops.
                self.redirect_method_suspended = true;
            }
            // For non-POST methods with 303, also downgrade to GET.
            if opts.method != ut_core::types::HttpMethod::Get
                && opts.method != ut_core::types::HttpMethod::Head
                && response.status_code == 303
            {
                self.redirect_get_method_urls.insert(redirect_url.display());
                self.redirect_method_suspended = true;
            }

            // Security: block HTTPS -> HTTP downgrade when --https-only is set
            if self.config.http.https_only && !redirect_url.scheme.is_secure() {
                warn!(
                    "blocking HTTPS->HTTP downgrade (https_only): {} -> {}",
                    url.display(),
                    redirect_url.display()
                );
                return Err(RetrieveError::Protocol(WgetError::Other(format!(
                    "HTTPS->HTTP redirect blocked (--https-only): {}",
                    redirect_url.display()
                ))));
            }

            // Warn about cross-scheme or cross-host redirects for security awareness
            if url.scheme != redirect_url.scheme {
                warn!(
                    "Cross-scheme redirect: {} -> {}",
                    url.scheme, redirect_url.scheme
                );
            }
            if url.host != redirect_url.host {
                debug!("Cross-host redirect: {} -> {}", url.host, redirect_url.host);
            }

            // SSRF awareness: warn if redirect targets a private/loopback address.
            // GNU wget 默认跟随所有重定向（包括私有 IP），保持兼容性不阻断。
            // 但通过 eprintln! 直接打到 stderr 让用户立即看到 —— 这是一个
            // 重要的安全信号：如果该 URL 来自不可信来源（如用户输入或上游
            // 重定向链），SSRF 攻击者可能借此触达云元数据端点（169.254.169.254）、
            // 内网服务、loopback 上的管理端口。
            //
            // --block-private-redirects 启用时阻断而非仅警告。
            // is_private_ip 覆盖 loopback（V4/V6）、IPv4-mapped IPv6
            // （::ffff:127.0.0.1 等已归一化为内嵌 IPv4 再分类）与
            // ULA/link-local，无需再单独检查 is_loopback。
            if let Ok(ref ip) = std::net::IpAddr::from_str(&redirect_url.host) {
                if is_private_ip(ip) {
                    // 同时打 log 和 stderr，因为 warn! 在 -q 模式下被静音，
                    // 而 SSRF 是用户应该始终看到的安全信号。
                    warn!(
                        "SSRF risk: redirect targets private/loopback IP {}: {}",
                        ip,
                        redirect_url.display()
                    );
                    eprintln!(
                        "utwget: WARNING: redirect to private/loopback IP {} (potential SSRF): {}",
                        ip,
                        redirect_url.display()
                    );

                    // --block-private-redirects: 阻断重定向到私有 IP
                    if self.config.block_private_redirects {
                        return Err(RetrieveError::Protocol(WgetError::Other(
                            format!("redirect to private/loopback IP {} blocked (--block-private-redirects): {}",
                                ip, redirect_url.display())
                        )));
                    }
                }
            }

            self.registry()
                .register_redirection(&url.display(), &redirect_url.display());
            self.progress.set_redirected(&redirect_url.display());
            info!("redirected to {}", redirect_url.display());
            // Drain the (usually tiny) redirect body so the keep-alive
            // connection returns to the pool for the next hop — wget
            // skip_short_body's exactly this before following
            // (http.c:3866-3875). Without it every redirect hop opened
            // a fresh TCP/TLS connection.
            self.discard_pending_body(response, 64 * 1024);
            // The outcome carries the RAW target (wget passes mynewloc
            // unmasked internally, retr.c:1000-1013): the caller
            // re-fetches it, and a masked string would turn embedded
            // credentials into literal "***:***" userinfo that
            // resolve_credentials would then treat as real ones
            // (P2-5). Logging above stays masked for safety.
            return Ok(RetrieveOutcome::Redirected(
                redirect_url.display_with_credentials(),
            ));
        }
        // 协议审查 R2：3xx 但无 Location——此前返回 Redirected(原
        // URL)，一旦未来调用点漏掉 location().is_some() 前置检查就会
        // 同 URL 循环重取直至 max-redirect（潜在死循环）。wget 的行为
        // 是报 "ERROR: Redirection (%d) without location." 并按
        // WRONGCODE 终态处理（http.c:4502-4505，exit 8）。对齐：
        // 返回带状态码的 Http 错误，不再构造自引用重定向。
        Err(RetrieveError::Response(WgetError::Http {
            status: response.status_code,
            message: format!("redirection ({}) without location", response.status_code),
        }))
    }

    /// 会话状态更新：Set-Cookie 入 jar + HSTS 策略记录。
    /// 对每个响应执行（包括 spider/HEAD），wget 在 gethttp 中同样
    /// 不因 --spider 跳过（http.c:3535-3561 / 3676-3690）。
    pub(crate) fn update_session_state(&mut self, url: &ParsedUrl, response: &HttpResponse) {
        self.process_cookies(url, &response.headers);

        // Process HSTS policy from the Strict-Transport-Security header.
        // Only HTTPS responses can establish HSTS policy (RFC 6797 §8.1).
        #[cfg(feature = "hsts")]
        {
            if self.config.hsts.enabled && url.scheme == Scheme::Https {
                if let Some(sts) = response.headers.get("strict-transport-security") {
                    self.session
                        .hsts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .add_from_header(&url.host, url.port, sts);
                }
            }
        }
    }

    /// Process Set-Cookie headers from an HTTP response and update the cookie jar.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL that returned the response.
    /// * `headers` - The HTTP response headers.
    pub(crate) fn process_cookies(&mut self, url: &ParsedUrl, headers: &HeaderMap) {
        if !self.config.cookie.enabled {
            return;
        }
        for cookie_header in headers.set_cookies() {
            // RFC 6265bis §5.5：非安全连接收到的 cookie 不得覆写 Secure cookie
            self.session
                .cookie_jar
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .parse_set_cookie(cookie_header, &url.host, &url.path, url.scheme.is_secure());
        }
    }

    /// Resolve authentication credentials for the given URL.
    ///
    /// Checks, in order: `--http-user`/`--http-password`, URL-embedded credentials,
    /// and the `.netrc` database.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL.
    ///
    /// # Returns
    ///
    /// `Some(Credentials)` if credentials are found, `None` otherwise.
    pub(crate) fn resolve_credentials(
        &self,
        url: &ParsedUrl,
    ) -> Option<ut_core::types::Credentials> {
        // GNU wget precedence (http.c:1946-1958): URL-embedded user:pass
        // wins over --http-user/--http-password, then .netrc. The previous
        // order preferred the config over the URL, so the two tools picked
        // different credentials when both were supplied.
        if let (Some(ref u), Some(ref p)) = (&url.user, &url.password) {
            return Some(ut_core::types::Credentials::new(u.clone(), p.as_str()));
        }
        if let (Some(ref u), Some(ref p)) = (&self.config.http.user, &self.config.http.password) {
            return Some(ut_core::types::Credentials::new(u.clone(), p.as_str()));
        }
        self.session
            .netrc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(&url.host)
    }

    /// Convert an HTTP response into a `ResponseMeta` struct for further processing.
    ///
    /// Extracts status code, content length, content type, timestamps,
    /// etag, location, server, accept-ranges, and document flags.
    ///
    /// # Arguments
    ///
    /// * `response` - The HTTP response.
    /// * `ct` - Optional content-type string.
    ///
    /// # Returns
    ///
    /// A `ResponseMeta` with parsed metadata.
    /// 审查 P2-3.9：`--metalink-over-http` 的 HEAD 元数据探测（GNU
    /// texi:524-527 "Issues HTTP HEAD request instead of GET"、http.c
    /// send_head_first + METALINK_METADATA）——此前全量 GET 后才嗅探，
    /// 存在元数据时白白下载整个文件。HEAD 响应头即元数据（无 body
    /// 下载）；Cookie/HSTS 处理与主路径一致。重定向/非 2xx 响应的
    /// 头部原样返回，由调用方判定（重定向场景回退普通 GET，其重定向
    /// 处理与主路径一致）。
    ///
    /// # Errors
    ///
    /// 连接/协议错误经 `WgetError` 返回（调用方回退普通 GET）。
    pub fn retrieve_head_probe(&mut self, url: &str) -> Result<HeadProbe, WgetError> {
        let parsed = ParsedUrl::parse(url).map_err(RetrieveError::Protocol)?;
        let opts = RequestOptions {
            method: ut_core::types::HttpMethod::Head,
            ..Default::default()
        };
        let (_cookie_str, _creds, req) = self.prepare_request(&parsed, &opts);
        let response = self.send_request(&parsed, &req).map_err(WgetError::from)?;
        // HEAD 响应 body 为空（RFC 9110 §9.3.2）——排空后连接回池。
        self.discard_pending_body(&response, 64 * 1024);
        self.update_session_state(&parsed, &response);
        Ok(HeadProbe {
            status: response.status_code,
            content_type: response.headers.content_type().map(|s| s.to_string()),
            link_headers: response
                .headers
                .get_all("Link")
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
            digest_headers: response
                .headers
                .get_all("Digest")
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
        })
    }

    pub(crate) fn http_response_to_meta(
        &self,
        response: &HttpResponse,
        ct: Option<&str>,
    ) -> ResponseMeta {
        // 审查 §5.2-a：RFC 6249/3230 信号头采集。
        let link_headers: Vec<String> = response
            .headers
            .get_all("Link")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let digest_headers: Vec<String> = response
            .headers
            .get_all("Digest")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let mut flags = determine_document_flags(ct, response.status_code);

        if response.headers.accept_ranges() {
            flags |= DocumentFlags::ACCEPT_RANGES;
        }

        let last_modified = response.headers.last_modified().and_then(parse_http_date);

        let etag = response.headers.etag().map(|s| s.to_string());

        let location = response.location().map(|s| s.to_string());

        let server = response.headers.server().map(|s| s.to_string());

        let content_length = response.content_length();

        ResponseMeta {
            status_code: response.status_code,
            http_version: Some(response.version.clone()),
            content_length,
            content_type: ct.map(|s| s.to_string()),
            last_modified,
            accept_ranges: response.headers.accept_ranges(),
            location,
            etag,
            server,
            document_flags: flags,
            keep_alive: response.keep_alive(),
            link_headers,
            digest_headers,
        }
    }

    /// Check whether the download quota has been exceeded.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError::Quota` if `--quota` is set and the total
    /// downloaded bytes meets or exceeds the quota.
    pub(crate) fn check_quota(&self) -> Result<(), RetrieveError> {
        if let Some(quota) = self.config.quota {
            if self.session_downloaded() >= quota {
                return Err(RetrieveError::Quota);
            }
        }
        Ok(())
    }

    /// Resolve the effective URL by following any previously registered redirects.
    ///
    /// # Arguments
    ///
    /// * `url` - The original parsed URL.
    ///
    /// # Returns
    ///
    /// `Some(ParsedUrl)` if a redirect target is found, `None` otherwise.
    pub(crate) fn resolve_effective_url(&self, url: &ParsedUrl) -> Option<ParsedUrl> {
        self.registry()
            .resolve_redirect(&url.display())
            .and_then(|s| ParsedUrl::parse(&s).ok())
    }
}

impl Retriever {
    /// 审查 §4.1：spider 模式把响应 body 读入内存（上限 32MB 防御
    /// 异常大页面），读完按 keep-alive 纪律归还连接。
    ///
    /// 审查 §4.2-H1：改走 stream_response_body 的定界管线——旧的手写
    /// 循环读至 EOF/n==0，keep-alive 的 CL 响应读满后下一次 read 阻塞
    /// 至 read-timeout（与主路径 H1 同类）；chunked 响应也未经去块
    /// （spider 解析到的是原始分块 wire 字节）。CappedBodyWriter 在
    /// 32MB 防御上限处静默截断（保留旧语义：解析已有内容）。
    fn read_spider_body(&mut self, response: &HttpResponse) -> Result<Vec<u8>, RetrieveError> {
        const MAX_SPIDER_BODY: usize = 32 * 1024 * 1024;
        let mut body_mem: Vec<u8> = Vec::new();
        if let Some(mut inflight) = self.inflight.take() {
            if let Some((leftover, mut source)) = inflight.body.take() {
                let mut reader = io::Cursor::new(leftover).chain(&mut source);
                let mut capped =
                    crate::response::CappedBodyWriter::new(&mut body_mem, MAX_SPIDER_BODY);
                match stream_response_body(
                    &mut reader,
                    &mut capped,
                    response,
                    &mut *self.progress,
                    0,
                    false,
                    None,
                ) {
                    Ok(result) => {
                        if result.connection_reusable {
                            // 审查 §4.2-H1/S4：超发探测 socket 级非阻塞。
                            let clean = if result.over_send_unverified {
                                matches!(source.probe_over_send(), Some(true) | None)
                            } else {
                                true
                            };
                            if clean {
                                inflight.return_connection(&mut self.connection_pool);
                            }
                        }
                    }
                    Err(e) => {
                        if !capped.hit_cap() {
                            return Err(e);
                        }
                        // 32MB 上限触发：连接状态不可信，丢弃（inflight
                        // drop 即弃连）。
                    }
                }
            }
        }
        Ok(body_mem)
    }
}
