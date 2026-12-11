//! 用户可见输出阶段：请求/响应日志（--debug / --server-response）、
//! 传输计划打印与成功收尾输出（"已保存" 行 / 统计）。
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

use super::Retriever;
use crate::types::{BodyResult, ProtocolState, ResponseMeta, RetrieveError, RetrieveOutcome};
use crate::utils::adjust_file_extension;
use crate::FinishStatus;
use chrono::Local;
use log::warn;
use std::fs;
use std::path::Path;
use ut_core::url::ParsedUrl;
use ut_core::WgetError;
use ut_http::request::HttpRequest;
use ut_http::response::HttpResponse;

impl Retriever {
    /// 请求阶段 UI：时间戳行、--debug 请求头打印（脱敏）、DNS 解析与
    /// 连接显示。纯显示，无状态修改。
    pub(crate) fn log_request_phase(&self, url: &ParsedUrl, req: &HttpRequest) {
        // 架构 #2（功能实测）：-nv（verbose==0）时抑制横幅/DNS/连接
        // 显示——wget -nv 仅保留每 URL 一行结果（wget 文案 gate:
        // opt.verbose）。此前这些行只 gate --quiet，-nv 无效。
        if !self.config.quiet && self.config.verbose > 0 {
            let now = Local::now();
            let display_url = url.display().trim_end_matches('#').to_string();
            eprintln!("--{}--  {}", now.format("%Y-%m-%d %H:%M:%S"), display_url);
        }

        // Debug: show request headers (mask sensitive values)
        if self.config.debug {
            eprintln!("---请求头---");
            eprintln!("{} {} HTTP/1.1", req.method, req.path);
            eprintln!("Host: {}", url.host);
            for (key, value) in req.headers.iter() {
                let display_value = if key.eq_ignore_ascii_case("Authorization")
                    || key.eq_ignore_ascii_case("Proxy-Authorization")
                {
                    // Mask credentials: show scheme but hide the actual token
                    let parts: Vec<&str> = value.splitn(2, ' ').collect();
                    if parts.len() == 2 {
                        format!("{} ****", parts[0])
                    } else {
                        "****".to_string()
                    }
                } else if key.eq_ignore_ascii_case("Cookie")
                    || key.eq_ignore_ascii_case("Set-Cookie")
                {
                    // Session cookies are credentials too — mask the value
                    // (M-security: the previous code echoed them verbatim,
                    // leaking sessions into pasted debug logs).
                    "****".to_string()
                } else {
                    value.clone()
                };
                eprintln!("{}: {}", key, display_value);
            }
            eprintln!("---请求头结束---");
        }

        // 架构 #2：DNS/连接显示同样受 -nv 抑制
        if !self.config.quiet && self.config.verbose > 0 {
            let host = &url.host;
            let port = url.port;
            // 架构 #10（功能实测）：IP 字面量无 DNS 解析——wget 跳过
            // "正在解析主机"步骤直接显示连接行。
            if url.host.parse::<std::net::IpAddr>().is_ok() {
                eprintln!("正在连接 {}|{}|:{}... ", host, host, port);
                eprintln!("已连接。");
                return;
            }
            eprint!("正在解析主机 {} ({})... ", host, host);
            // Resolve through the shared DNS cache (M24): the display path
            // previously called to_socket_addrs() directly, doubling every
            // download's DNS traffic (the connect path caches; this one
            // didn't).
            let resolved = if self.config.no_dns_cache {
                crate::dns::resolve_with_timeout(
                    host,
                    port,
                    self.config.dns_timeout.or(self.config.timeout),
                )
            } else {
                match crate::dns::cache_lookup(host, port) {
                    Some(addrs) => Ok(addrs),
                    None => {
                        let result = crate::dns::resolve_with_timeout(
                            host,
                            port,
                            self.config.dns_timeout.or(self.config.timeout),
                        );
                        if let Ok(ref addrs) = result {
                            if !addrs.is_empty() {
                                crate::dns::cache_insert(host, port, addrs.clone());
                            }
                        }
                        result
                    }
                }
            };
            let first_ip = match resolved {
                Ok(addrs) => {
                    let ip_list: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
                    let first = ip_list.first().cloned().unwrap_or_default();
                    eprintln!("{}", ip_list.join(", "));
                    first
                }
                Err(_) => {
                    eprintln!("（解析失败）");
                    String::new()
                }
            };

            eprint!("正在连接 {} ({})|{}|:{}... ", host, host, first_ip, port);
            eprintln!("已连接。");
        }
    }

    /// 响应阶段 UI：--debug 响应头打印与 --server-response 头打印
    /// （LOG_ALWAYS 语义，绕过 --quiet；http.c:881/3491）。
    ///
    /// 审查（安全详评）：Set-Cookie 的值是会话令牌，-S/--debug 输出常被
    /// 粘贴进 issue/日志系统——只掩码值，保留 cookie 名与属性以便排障
    /// （请求侧早已掩码，此处对齐）。
    pub(crate) fn log_response_phase(&self, response: &HttpResponse) {
        if self.config.debug {
            eprintln!("---响应头---");
            eprintln!(
                "{} {} {}",
                response.version, response.status_code, response.reason
            );
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                eprintln!("{}: {}", key, display);
            }
            eprintln!("---响应头结束---");
        }

        // Show server response headers if --server-response is enabled.
        // This must come BEFORE the spider early-return so that
        // `wget -S --spider` prints the headers (matching GNU wget).
        //
        // GNU wget prints the response via LOG_ALWAYS (http.c:881
        // print_response_line), so --server-response bypasses --quiet:
        // `wget -q -S` still shows the headers. All lines, including the
        // status line, are prefixed with two spaces (http.c:3491 passes
        // "  " as the prefix to print_server_response).
        if self.config.server_response {
            eprintln!(
                "  {} {} {}",
                response.version, response.status_code, response.reason
            );
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                eprintln!("  {}: {}", key, display);
            }
        }
    }

    /// 传输计划显示：Content-Length 摘要与"正在保存至"行。
    pub(crate) fn log_transfer_plan(
        &self,
        response: &HttpResponse,
        output_path: &Path,
        resume_from: u64,
    ) {
        // 架构 #2：-nv（verbose==0）抑制长度/保存行。
        if !self.config.quiet && self.config.verbose > 0 {
            if let Some(len) = response.content_length() {
                let human = crate::progress_port::format_size(len);
                let ct = response.headers.content_type().unwrap_or("unknown");
                // 架构 #12（功能实测）：-c 续传时显示"剩余 Y"
                //（wget http.c: "Length: 102400 (100K), 62400 remaining"）。
                let remaining = resume_from;
                if remaining > 0 && len > remaining {
                    eprintln!(
                        "长度：{} ({})，剩余 {} [{}]",
                        len,
                        human,
                        len - remaining,
                        ct
                    );
                } else {
                    eprintln!("长度：{} ({}) [{}]", len, human, ct);
                }
            }

            // 保存目标显示完整路径——-O /dev/null 此前显示为 "null"
            //（file_name 截断）。
            // 架构 #13（功能实测）：-O - 写 stdout 时 wget 显示
            // "STDOUT"。
            let display_target = if output_path == std::path::Path::new("-") {
                "STDOUT".to_string()
            } else {
                format!("\"{}\"", output_path.display())
            };
            eprintln!("正在保存至: {}", display_target);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_success(
        &mut self,
        url: &ParsedUrl,
        response: &HttpResponse,
        resp_meta: &ResponseMeta,
        output_path: &Path,
        body_bytes_read: u64,
        elapsed: std::time::Duration,
        state: &mut ProtocolState,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        // 架构 #2（功能实测）：-nv 的 wget 一行式结果
        // （retr.c:1068: "TIMESTAMP URL:size [..] -> "file" [1]"）。
        // Silent 进度条不打印 finish 行，这里补上单行摘要。
        if !self.config.quiet && self.config.verbose == 0 {
            let total_shown = resp_meta.content_length.unwrap_or(body_bytes_read);
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            eprintln!(
                "{} URL:{} [{}/{}] -> \"{}\" [1]",
                ts,
                url.display(),
                body_bytes_read,
                total_shown,
                output_path.display()
            );
        }
        // 架构 #12：finish 的 downloaded 含续传起点（wget 显示
        // [102400/102400] 全量计数）。
        self.progress.finish(FinishStatus::Success {
            downloaded: body_bytes_read + self.transfer_resume_for_bar.take().unwrap_or(0),
            elapsed,
        });

        self.add_downloaded(body_bytes_read);
        if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
            // 架构 F7：配额超限中止（wget QUOTEXC），此前仅 warn。
            return Err(RetrieveError::Protocol(WgetError::QuotaExceeded {
                downloaded: self.session_downloaded(),
                quota: self.config.quota.unwrap_or(0),
            }));
        }
        state.last_content_length = Some(body_bytes_read);
        state.head_done = true;

        self.apply_server_timestamp(output_path, resp_meta);

        #[cfg(feature = "warc")]
        self.write_warc_record(&url.display(), response, resp_meta, output_path);

        // Set extended attributes if enabled
        if self.config.xattr {
            let metadata = crate::xattr::FileMetadata {
                url: url.display(),
                content_type: resp_meta.content_type.clone(),
                last_modified: resp_meta.last_modified.as_ref().map(|dt| dt.to_rfc2822()),
                etag: resp_meta.etag.clone(),
            };
            if let Err(e) = crate::xattr::set_xattr(output_path, &metadata) {
                log::warn!("failed to set xattr on {}: {}", output_path.display(), e);
            }
        }

        // Adjust file extension based on Content-Type if --adjust-extension is set.
        // This renames the file on disk, so it must happen before the registry
        // records the local path (used later by --convert-links).
        let final_output_path = if self.config.adjust_extension {
            adjust_file_extension(output_path, resp_meta.content_type.as_deref())
        } else {
            output_path.to_path_buf()
        };

        // Register the *final* local path so link conversion resolves to it.
        self.registry()
            .register_download(&url.display(), &final_output_path);
        // Track Content-Type-classified documents for --convert-links
        // (wget's downloaded_html_set / downloaded_css_set, convert.c:197-198):
        // a page served as `index.php` or extensionless must still be
        // converted. The conversion loop falls back to extension checks for
        // non-HTTP sources (e.g. FTP).
        if let Some(ct) = resp_meta.content_type.as_deref() {
            let ct_lc = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if ct_lc == "text/html" || ct_lc == "application/xhtml+xml" {
                self.registry().mark_html(&final_output_path);
            } else if ct_lc == "text/css" {
                self.registry().mark_css(&final_output_path);
            }
        }

        // Preserve permissions if enabled（审查 §4.6-M16）：HTTP 响应
        // 没有权限元数据，此前无条件 set_permissions(0644)——umask 077
        // 建出的 0600 文件被静默放宽，且 wget 该选项只对 FTP 生效。
        // HTTP 路径跳过 apply_permissions。
        if self.config.preserve_permissions {
            log::debug!(
                "HTTP responses carry no permission metadata; skipping apply_permissions for {}",
                final_output_path.display()
            );
        }

        // Delete file after download if --delete-after is set
        if self.config.delete_after {
            if let Err(e) = fs::remove_file(&final_output_path) {
                warn!("failed to delete file after download: {}", e);
            }
        }

        let result = BodyResult {
            bytes_read: body_bytes_read,
            link_headers: resp_meta.link_headers.clone(),
            digest_headers: resp_meta.digest_headers.clone(),
            elapsed,
            local_file: if self.config.delete_after {
                None
            } else {
                Some(final_output_path)
            },
            content_type: resp_meta.content_type.clone(),
            body_mem: None,
        };

        Ok(RetrieveOutcome::Success(result))
    }
}
