//! 用户可见输出阶段：请求/响应日志（--debug / --server-response）、
//! 传输计划打印与成功收尾输出（"已保存" 行 / 统计）。
//!
//! Split from the monolithic `retriever.rs` . Declared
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

/// Writes to stderr, ignoring errors such as a broken pipe, so that piping
/// output into a consumer that closes early (e.g. `| head`) does not abort
/// the process with a panic.
fn write_status(args: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let mut stderr = std::io::stderr();
    let _ = stderr.write_fmt(args);
    let _ = stderr.flush();
}

impl Retriever {
    /// 请求阶段 UI：时间戳行、--debug 请求头打印（脱敏）、DNS 解析与
    /// 连接显示。纯显示，无状态修改。
    pub(crate) fn log_request_phase(&self, url: &ParsedUrl, req: &HttpRequest) {
        if !self.config.quiet && self.config.verbose > 0 {
            let now = Local::now();
            let display_url = url.display().trim_end_matches('#').to_string();
            write_status(format_args!(
                "--{}--  {}\n",
                now.format("%Y-%m-%d %H:%M:%S"),
                display_url
            ));
        }

        // Debug: show request headers (mask sensitive values)
        if self.config.debug {
            write_status(format_args!("---请求头---\n"));
            write_status(format_args!("{} {} HTTP/1.1\n", req.method, req.path));
            write_status(format_args!("Host: {}\n", url.host));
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
                write_status(format_args!("{}: {}\n", key, display_value));
            }
            write_status(format_args!("---请求头结束---\n"));
        }

        if !self.config.quiet && self.config.verbose > 0 {
            let host = &url.host;
            let port = url.port;
            if url.host.parse::<std::net::IpAddr>().is_ok() {
                write_status(format_args!("正在连接 {}|{}|:{}... \n", host, host, port));
                write_status(format_args!("已连接。\n"));
                return;
            }
            write_status(format_args!("正在解析主机 {} ({})... ", host, host));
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
                    write_status(format_args!("{}\n", ip_list.join(", ")));
                    first
                }
                Err(_) => {
                    write_status(format_args!("（解析失败）\n"));
                    String::new()
                }
            };

            write_status(format_args!(
                "正在连接 {} ({})|{}|:{}... ",
                host, host, first_ip, port
            ));
            write_status(format_args!("已连接。\n"));
        }
    }

    /// 响应阶段 UI：--debug 响应头打印与 --server-response 头打印
    ///
    pub(crate) fn log_response_phase(&self, response: &HttpResponse) {
        if self.config.debug {
            write_status(format_args!("---响应头---\n"));
            write_status(format_args!(
                "{} {} {}\n",
                response.version, response.status_code, response.reason
            ));
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                write_status(format_args!("{}: {}\n", key, display));
            }
            write_status(format_args!("---响应头结束---\n"));
        }

        // Show server response headers if --server-response is enabled.
        // This must come BEFORE the spider early-return so that
        //
        // print_response_line), so --server-response bypasses --quiet:
        // "  " as the prefix to print_server_response).
        if self.config.server_response {
            write_status(format_args!(
                "  {} {} {}\n",
                response.version, response.status_code, response.reason
            ));
            for (key, value) in response.headers.iter() {
                let display = if key.eq_ignore_ascii_case("set-cookie") {
                    crate::utils::redact_set_cookie_value(value)
                } else {
                    value.clone()
                };
                write_status(format_args!("  {}: {}\n", key, display));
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
        if !self.config.quiet && self.config.verbose > 0 {
            if let Some(len) = response.content_length() {
                let human = crate::progress_port::format_size(len);
                let ct = response.headers.content_type().unwrap_or("unknown");
                let remaining = resume_from;
                if remaining > 0 && len > remaining {
                    write_status(format_args!(
                        "长度：{} ({})，剩余 {} [{}]\n",
                        len,
                        human,
                        len - remaining,
                        ct
                    ));
                } else {
                    write_status(format_args!("长度：{} ({}) [{}]\n", len, human, ct));
                }
            }

            // 保存目标显示完整路径——-O /dev/null 此前显示为 "null"
            //（file_name 截断）。
            let display_target = if output_path == std::path::Path::new("-") {
                "STDOUT".to_string()
            } else {
                format!("\"{}\"", output_path.display())
            };
            write_status(format_args!("正在保存至: {}\n", display_target));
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
        // Silent 进度条不打印 finish 行，这里补上单行摘要。
        if !self.config.quiet && self.config.verbose == 0 {
            let total_shown = resp_meta.content_length.unwrap_or(body_bytes_read);
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            write_status(format_args!(
                "{} URL:{} [{}/{}] -> \"{}\" [1]\n",
                ts,
                url.display(),
                body_bytes_read,
                total_shown,
                output_path.display()
            ));
        }
        self.progress.finish(FinishStatus::Success {
            downloaded: body_bytes_read + self.transfer.transfer_resume_for_bar.take().unwrap_or(0),
            elapsed,
        });

        self.add_downloaded(body_bytes_read);
        if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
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

        // Preserve permissions if enabled：HTTP 响应
        // 没有权限元数据，此前无条件 set_permissions(0644)——umask 077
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
