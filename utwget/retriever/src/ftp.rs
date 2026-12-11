//! FTP/FTPS download implementation for [`Retriever`].
//!
//! Extracted from the monolithic `retriever.rs` (arch 6.3-12): the FTP
//! paths (plain FTP + FTPS, glob expansion) are self-contained protocol
//! logic using only the Retriever's config/progress/registry surface.
//! Provided as an inherent `impl Retriever` block so call sites are
//! unchanged; `retriever.rs` keeps the HTTP engine.

use crate::FinishStatus;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

use log::{debug, info, warn};
use ut_core::regex_filter::UrlFilter;
use ut_core::types::Scheme;
use ut_core::url::ParsedUrl;
use ut_core::WgetError;

use crate::protocol::apply_rate_limit;
use crate::retriever::{filter_glob_entries, Retriever};
use crate::types::{BodyResult, ProtocolState, RequestOptions, RetrieveError, RetrieveOutcome};
use crate::utils::{apply_file_timestamp, enforce_connect_ssrf, ssrf_pinned_host};

/// 审查 P2-3.5：FTP 控制连接会话缓存（GNU ccon 复用语义）——递归
/// FTP 下载此前每条目新建控制连接（connect+login+type），大目录下
/// 慢且对服务器不友好；wget 亦逐文件但复用连接。按
/// (ftps, host, port, user, password) 键匹配复用；`noop` 探活失败
/// → 丢弃重建；任何检索错误路径的客户端 drop 后缓存自然失效
/// （保守重建）。
#[allow(clippy::large_enum_variant)]
pub(crate) enum FtpSession {
    Plain {
        client: ut_ftp::FtpClient,
        host: String,
        port: u16,
        user: String,
        password: String,
    },
    Tls {
        client: ut_ftp::FtpsClient,
        host: String,
        port: u16,
        user: String,
        password: String,
    },
}

impl FtpSession {
    fn matches(&self, ftps: bool, host: &str, port: u16, user: &str, password: &str) -> bool {
        match self {
            FtpSession::Plain {
                host: h,
                port: p,
                user: u,
                password: pwd,
                ..
            } => !ftps && h == host && *p == port && u == user && pwd == password,
            FtpSession::Tls {
                host: h,
                port: p,
                user: u,
                password: pwd,
                ..
            } => ftps && h == host && *p == port && u == user && pwd == password,
        }
    }

    fn is_alive(&mut self) -> bool {
        match self {
            FtpSession::Plain { client, .. } => client.noop().is_ok(),
            FtpSession::Tls { client, .. } => client.noop().is_ok(),
        }
    }
}

impl Retriever {
    /// 审查 P2-3.5：取走匹配的缓存会话（NOOP 探活失败 → 丢弃返回
    /// None，调用方新建）。`take` 语义：取走后缓存为空，调用方在
    /// 检索成功路径存回、错误路径任其 drop（保守重建）。
    pub(crate) fn take_ftp_session(
        &mut self,
        ftps: bool,
        host: &str,
        port: u16,
        user: &str,
        password: &str,
    ) -> Option<crate::ftp::FtpSession> {
        let mut cached = self.ftp_session.take()?;
        if cached.matches(ftps, host, port, user, password) && cached.is_alive() {
            Some(cached)
        } else {
            None
        }
    }

    /// 审查 P2-3.5：存回缓存会话（连接保持打开，GNU ccon 语义）。
    pub(crate) fn store_ftp_session(&mut self, session: crate::ftp::FtpSession) {
        self.ftp_session = Some(session);
    }
}

impl Retriever {
    /// Download an FTP directory: write the listing to `.listing`, then
    /// retrieve every entry — files directly, subdirectories recursively
    /// (GNU wget ftp_get_listing + ftp_retrieve_list/ftp_retrieve_dirs).
    ///
    /// Cycle protection: each directory URL is registered as visited (via
    /// the .listing path) before its entries are processed, so symlink
    /// loops terminate. Absolute depth is additionally capped at 128.
    ///
    /// The `.listing` file is removed after processing unless
    /// `--no-remove-listing` is set.
    fn download_ftp_listing(
        &mut self,
        url: &ParsedUrl,
        entries: &[ut_ftp::FtpEntry],
        raw_listing: &str,
        local_dir: &Path,
    ) -> Result<u64, RetrieveError> {
        let listing_path = local_dir.join(".listing");
        {
            // 架构 F11：.listing 写原始 LIST 输出（wget ftp_get_listing
            // 写 LIST 原文）——条目名拼接丢失权限/时间戳/链接目标信息，
            // 与 wget 的存档格式不兼容。
            // 审查安全5：.listing 经 O_NOFOLLOW 打开——预埋的
            // `.listing -> ~/.bashrc` 符号链接直接 fail-closed，不再
            // 跟随写穿（与 HTTP 输出路径的加固语义对齐）。
            let mut f =
                crate::utils::open_output_file(&listing_path, true, false).map_err(|e| {
                    RetrieveError::Io(crate::utils::map_nofollow_error(e, &listing_path))
                })?;
            std::io::Write::write_all(&mut f, raw_listing.as_bytes()).map_err(RetrieveError::Io)?;
        }
        // Mark this directory visited BEFORE descending — breaks cycles.
        self.registry()
            .register_download(&url.display(), &listing_path);

        let mut total = 0u64;
        let mut worst: Option<RetrieveError> = None;
        let depth = self.ftp_dir_depth.get();
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child_path = if url.path.ends_with('/') {
                format!("{}{}", url.path, e.name)
            } else {
                format!("{}/{}", url.path.trim_end_matches('/'), e.name)
            };
            // Percent-encode the entry name so URL parsing survives spaces
            // and other raw bytes (M15). Directories get a trailing slash
            // so the child retrieval takes the listing path.
            let encoded = ut_core::url::encode_request_target(&child_path);
            // 架构 F3：子 URL 保留父 URL 内嵌凭据（ftp_child_authority）
            let child_url = format!(
                "{}{}{}",
                ftp_child_authority(url),
                encoded,
                if e.is_dir { "/" } else { "" }
            );
            let outcome: Result<(u64, Option<std::path::PathBuf>), RetrieveError> =
                if e.is_symlink && !self.config.ftp.retrieve_symlinks {
                    // 架构 F1：--retr-symlinks 此前从未被读取（no-op）。默认
                    // 行为对齐 wget ftp.c:2319-2338——在本地创建指向目标的
                    // 符号链接（不下载目标内容）；显式 --retr-symlinks 时
                    // 落入下方分支按普通文件下载。
                    match &e.linkto {
                        Some(linkto) => {
                            // 审查 P1：LIST 条目名是服务器控制的，直接 join
                            // 会路径穿越（如条目名 "../../foo" 可在输出树外
                            // 创建符号链接）。与文件下载分支一致（URL 解析后
                            // 逐组件 safe_filename），先净化再落盘：
                            // "/" "\" → "_"，控制字符转义，"." ".." → "_"。
                            let safe_name = ut_core::utils::safe_filename(&e.name);
                            let link_path = local_dir.join(&safe_name);
                            let _ = fs::remove_file(&link_path);
                            #[cfg(unix)]
                            {
                                std::os::unix::fs::symlink(linkto, &link_path).map_err(|err| {
                                    warn!(
                                        "failed to create symlink {} -> {}: {}",
                                        link_path.display(),
                                        linkto,
                                        err
                                    );
                                    RetrieveError::Io(err)
                                })?;
                                debug!(
                                    "created local symlink {} -> {}",
                                    link_path.display(),
                                    linkto
                                );
                            }
                        }
                        None => debug!("skipping dangling FTP symlink {}", e.name),
                    }
                    Ok((0, None))
                } else if e.is_dir {
                    // 架构 F2：子目录下钻前应用 --include-directories /
                    // --exclude-directories（wget 的 accdir 过滤，
                    // ftp_retrieve_list 经 download_child 检查）。
                    {
                        let inc = ut_core::regex_filter::IncludeDirectoryFilter::new(
                            self.config.recursive.include_directories.clone(),
                        );
                        let exc = ut_core::regex_filter::ExcludeDirectoryFilter::new(
                            self.config.recursive.exclude_directories.clone(),
                        );
                        if !inc.is_accepted(&child_url, "") || !exc.is_accepted(&child_url, "") {
                            debug!("FTP directory {} excluded by -I/-X", child_url);
                            continue;
                        }
                    }
                    if depth >= 128 {
                        warn!(
                            "FTP directory recursion deeper than 128 levels; stopping at {}",
                            child_url
                        );
                        Ok((0, None))
                    } else {
                        self.retrieve_new_chain_with_retry(&child_url)
                            .map(|o| match o {
                                RetrieveOutcome::Success(b) => (b.bytes_read, b.local_file.clone()),
                                _ => (0, None),
                            })
                    }
                } else {
                    self.retrieve_new_chain_with_retry(&child_url)
                        .map(|o| match o {
                            RetrieveOutcome::Success(b) => (b.bytes_read, b.local_file.clone()),
                            _ => (0, None),
                        })
                };
            match outcome {
                Ok((bytes, local_file)) => {
                    total += bytes;
                    // 架构 F12：--preserve-permissions 使用 LIST 解析出的
                    // 权限串（wget ftp.c:2441-2450 用 f->perms chmod），
                    // 此前用 default 权限。
                    if self.config.preserve_permissions {
                        if let (Some(lf), Some(perms_str)) =
                            (local_file.as_ref(), e.perms.as_deref())
                        {
                            if let Some(mode) = ut_ftp::listing::parse_permission_string(perms_str)
                            {
                                let rp = crate::xattr::RemotePermissions {
                                    mode,
                                    is_dir: false,
                                    is_symlink: false,
                                };
                                if let Err(err) = crate::xattr::apply_permissions(lf, &rp) {
                                    log::warn!(
                                        "failed to set permissions on {}: {}",
                                        lf.display(),
                                        err
                                    );
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    warn!("FTP entry '{}' failed: {}", e.name, err);
                    if worst.is_none() {
                        worst = Some(err);
                    }
                }
            }
        }

        // --no-remove-listing keeps the .listing file (wget default removes).
        if self.config.ftp.remove_listing {
            let _ = fs::remove_file(&listing_path);
        }
        match worst {
            Some(e) => Err(e),
            None => Ok(total),
        }
    }

    /// Perform an FTP or FTPS download.
    ///
    /// Handles both plain FTP and FTPS (explicit and implicit) connections,
    /// including login, binary transfer mode, directory navigation, file retrieval,
    /// and post-download processing such as timestamps, extended attributes,
    /// permissions, and cleanup.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed FTP/FTPS URL.
    /// * `_opts` - Request options (currently unused for FTP).
    /// * `state` - Mutable protocol state.
    /// * `output_path` - Local filesystem path for the downloaded file.
    ///
    /// # Returns
    ///
    /// A `RetrieveOutcome` on success.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if connection, login, transfer, or post-processing fails.
    /// --ftps-fallback-to-ftp（架构 F5）：FTPS 控制通道建立/登录失败时，
    /// 将整次检索以 plain ftp:// 重试（端口 990→21，凭据保留）。
    /// 仅覆盖建立阶段——传输中途失败不回退（wget 语义一致）。
    fn ftps_fallback_to_plain(
        &mut self,
        cause: RetrieveError,
        url: &ParsedUrl,
        opts: &RequestOptions,
        state: &mut ProtocolState,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        if !self.config.ftp.ftps_fallback {
            return Err(cause);
        }
        warn!(
            "FTPS failed ({}); falling back to plain FTP (--ftps-fallback-to-ftp)",
            cause
        );
        let mut plain = url.clone();
        plain.scheme = Scheme::Ftp;
        if url.port == 990 {
            plain.port = 21;
        }
        let mut opts = opts.clone();
        self.retrieve_ftp(&plain, &mut opts, state, output_path)
    }

    pub(crate) fn retrieve_ftp(
        &mut self,
        url: &ParsedUrl,
        opts: &mut RequestOptions,
        state: &mut ProtocolState,
        output_path: &Path,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let start = Instant::now();

        let user = url
            .user
            .clone()
            .or(self.config.ftp.user.clone())
            .unwrap_or_else(|| "anonymous".to_string());
        let password: String = url
            .password
            .as_ref()
            .map(|p| p.as_str())
            .or(self.config.ftp.password.as_ref().map(|p| p.as_str()))
            .unwrap_or("-wget@")
            .to_string();

        // Determine if we should use FTPS
        let use_ftps = url.scheme == Scheme::Ftps || self.config.ftp.ftps_implicit;

        // Determine the port
        let port = if url.scheme == Scheme::Ftps && url.port == 21 {
            // Default FTPS port is 990 for implicit, 21 for explicit
            if self.config.ftp.ftps_implicit {
                990
            } else {
                21
            }
        } else {
            url.port
        };

        if use_ftps {
            // Use FTPS client. Propagate --secure-protocol and --no-check-certificate
            // from the TLS config so FTPS honors them like the HTTPS path.
            let verify = self.config.tls.check_certificate != ut_core::types::CheckCertMode::Off;
            if !verify {
                // 代码审查 P1 #2.4：FTPS 路径也打 warning（之前只 HTTPS 路径 build_config 有）
                warn!(
                    "FTPS certificate verification is DISABLED (--no-check-certificate). \
                       This makes the FTPS connection vulnerable to MITM attacks."
                );
            }
            // Connect-time SSRF enforcement (架构 SS-1)：FTPS 控制连接
            // 不经过 create_tcp_stream，需在连接前补检查。
            // 协议审查 F6：此前仅隐式 FTPS 分支有此检查——显式 FTPS
            // （AUTH TLS）与 glob 路径绕过连接期 SSRF 检查。
            enforce_connect_ssrf(&self.config, &url.host, port)?;

            // 审查 P2-3.5：控制连接复用（GNU ccon）——匹配缓存会话
            // 复用（NOOP 探活），否则新建并缓存。
            let pinned_host = ssrf_pinned_host(&self.config, &url.host, port)?;
            let mut ftps_client =
                match self.take_ftp_session(true, &pinned_host, port, &user, &password) {
                    Some(FtpSession::Tls { client, .. }) => {
                        debug!("reusing cached FTPS control connection to {}", url.host);
                        client
                    }
                    _ => {
                        // 审查 P2-3.5：ftps_cfg 仅在新建时构造（复用路径
                        // 不需要 TLS 配置）。
                        let ftps_cfg = ut_ftp::FtpsConfig {
                            verify_certificate: verify,
                            ca_cert: self.config.tls.ca_cert.clone(),
                            client_cert: self.config.tls.cert_file.clone(),
                            client_key: self.config.tls.private_key.clone(),
                            require_data_tls: !self.config.ftp.ftps_clear_data,
                            secure_protocol: self.config.tls.secure_protocol,
                            clear_data_connection: self.config.ftp.ftps_clear_data,
                            resume_ssl: self.config.ftp.ftps_resume_ssl,
                            active_mode: !self.config.ftp.passive,
                            // M20: FTPS now honors the same TLS policy as HTTPS.
                            crl_file: self.config.tls.crl_file.clone(),
                            pinned_pubkey: self.config.tls.pinned_pubkey.clone(),
                            ciphers: self.config.tls.ciphers.clone(),
                        };
                        let mut c = ut_ftp::FtpsClient::with_config(ftps_cfg)
                            .with_timeout(
                                self.config
                                    .read_timeout
                                    .or(self.config.timeout)
                                    .unwrap_or(std::time::Duration::from_secs(60)),
                            )
                            .with_tcp_connector(build_ftps_connector(&self.config));
                        if self.config.ftp.ftps_implicit {
                            // Implicit FTPS: connect with TLS from the start
                            if let Err(e) = c.connect_implicit(&url.host, port) {
                                let err = RetrieveError::Protocol(WgetError::FtpIo(format!(
                                    "FTPS connect error: {}",
                                    e
                                )));
                                return self.ftps_fallback_to_plain(
                                    err,
                                    url,
                                    opts,
                                    state,
                                    output_path,
                                );
                            }
                        } else {
                            // Explicit FTPS: connect plain, then upgrade with AUTH TLS
                            if let Err(e) = c.connect_explicit(&url.host, port) {
                                let err = RetrieveError::Protocol(WgetError::FtpIo(format!(
                                    "FTPS connect error: {}",
                                    e
                                )));
                                return self.ftps_fallback_to_plain(
                                    err,
                                    url,
                                    opts,
                                    state,
                                    output_path,
                                );
                            }
                        }
                        if c.login(&user, &password).is_err() {
                            let err = RetrieveError::Protocol(WgetError::FtpLoginRefused);
                            return self.ftps_fallback_to_plain(err, url, opts, state, output_path);
                        }
                        c
                    }
                };
            ftps_client.type_binary().map_err(|e| {
                RetrieveError::Protocol(WgetError::FtpIo(format!("FTP type error: {}", e)))
            })?;

            // Percent-escapes must be decoded before FTP commands: wget uses
            // the decoded u->dir/u->file for CWD/RETR (url.c); ParsedUrl keeps
            // the encoded form for HTTP, so `my%20file.txt` must become
            // `my file.txt` or servers return 550. Decoded control characters
            // are still rejected by the FTP client's command-injection guard.
            let path_segments: Vec<String> = url
                .path
                .trim_start_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .map(ut_core::url::decode_iri)
                .collect();
            if path_segments.len() > 1 {
                // 审查 P2-3.5：CWD 绝对路径——复用会话的登录目录未知
                // （此前相对 CWD 依赖登录目录为 /）；绝对 CWD 对新建与
                // 复用连接都正确（导航失败致命语义不变）。
                let dir = format!("/{}", path_segments[..path_segments.len() - 1].join("/"));
                if let Err(e) = ftps_client.cwd(&dir) {
                    return Err(RetrieveError::Ftp(e));
                }
            }

            let filename = path_segments
                .last()
                .map(|s| s.as_str())
                .unwrap_or("index.html");

            // Directory URL (trailing slash / empty file part): LIST it,
            // save `.listing`, and download all entries (GNU wget
            // ftp_retrieve_list) — not a bare RETR, which servers answer
            // with 550. CWD into the FINAL segment too: the earlier loop
            // only navigated to the parent.
            if url.file.is_empty() || url.path.ends_with('/') {
                // 架构 F2：非递归模式跳过目录（wget ftp.c "Skipping
                // directory"，仅记录不下载）；递归时继续 LIST+下钻。
                // 审查 P1-2.7：GNU ftp.c:2780-2830——非递归裸目录 URL
                // 抓取 LIST 并由 ftp_index 写 HTML 索引（htmlify 默认
                // true，init.c:412；spider 跳过）。此前静默跳过，
                // htmlify 字段无消费者，离线浏览 FTP 目录树断档。
                if !self.config.recursive.enabled {
                    if self.config.ftp.htmlify && !self.config.recursive.spider {
                        let (_raw_listing, entries) = ftps_client.list_raw(None).map_err(|e| {
                            RetrieveError::Protocol(WgetError::FtpIo(format!(
                                "FTP LIST error: {}",
                                e
                            )))
                        })?;
                        let _ = ftps_client.quit();
                        let local_dir = output_path
                            .parent()
                            .map(|p| p.to_path_buf())
                            .unwrap_or_else(|| std::path::PathBuf::from("."));
                        crate::utils::create_dir_all_nofollow(&local_dir)
                            .map_err(RetrieveError::Io)?;
                        write_ftp_index(output_path, url, &entries)?;
                        info!("Wrote HTML-ized index to {}", output_path.display());
                        return Ok(RetrieveOutcome::Success(BodyResult {
                            bytes_read: 0,
                            link_headers: Vec::new(),
                            digest_headers: Vec::new(),
                            elapsed: start.elapsed(),
                            local_file: Some(output_path.to_path_buf()),
                            content_type: Some("text/html".to_string()),
                            body_mem: None,
                        }));
                    }
                    let _ = ftps_client.quit();
                    info!("Skipping directory {} (not recursive)", url.display());
                    return Ok(RetrieveOutcome::Success(BodyResult {
                        bytes_read: 0,
                        link_headers: Vec::new(),
                        digest_headers: Vec::new(),
                        elapsed: start.elapsed(),
                        local_file: None,
                        content_type: None,
                        body_mem: None,
                    }));
                }
                if let Some(last) = path_segments.last() {
                    ftps_client.cwd(last).map_err(RetrieveError::Ftp)?;
                }
                // 架构 F11：保留原始 LIST 输出供 .listing 写入。
                let (raw_listing, entries) = ftps_client.list_raw(None).map_err(|e| {
                    RetrieveError::Protocol(WgetError::FtpIo(format!("FTP LIST error: {}", e)))
                })?;
                let _ = ftps_client.quit();
                let local_dir = output_path
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                crate::utils::create_dir_all_nofollow(&local_dir).map_err(RetrieveError::Io)?;
                self.ftp_dir_depth.set(self.ftp_dir_depth.get() + 1);
                let result = self.download_ftp_listing(url, &entries, &raw_listing, &local_dir);
                self.ftp_dir_depth.set(self.ftp_dir_depth.get() - 1);
                let total = result?;
                return Ok(RetrieveOutcome::Success(BodyResult {
                    bytes_read: total,
                    link_headers: Vec::new(),
                    digest_headers: Vec::new(),
                    elapsed: start.elapsed(),
                    local_file: None,
                    content_type: None,
                    body_mem: None,
                }));
            }

            let file_size = ftps_client.size(filename).ok().flatten();

            // Handle directory creation
            if let Some(parent) = output_path.parent() {
                if !parent.as_os_str().is_empty() {
                    if self.config.no_directories {
                        if !parent.exists() {
                            return Err(RetrieveError::Io(io::Error::new(
                                io::ErrorKind::NotFound,
                                format!(
                                    "directory {} does not exist (--no-directories)",
                                    parent.display()
                                ),
                            )));
                        }
                    } else {
                        crate::utils::create_dir_all_nofollow(parent).map_err(RetrieveError::Io)?;
                    }
                }
            }

            // Remove existing file if --unlink is set
            if self.config.unlink && output_path.exists() {
                fs::remove_file(output_path).map_err(RetrieveError::Io)?;
            }

            let file = crate::utils::open_output_file(
                output_path,
                state.resume_position == 0,
                state.resume_position > 0,
            )
            .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, output_path)))?;

            // Review bug#8: reset BEFORE begin — the previous order wiped
            // the filename/total_size begin() had just set, degrading every
            // FTP/FTPS download to unknown-size rendering (no percentage/
            // ETA) in bar mode. Mirrors the HTTP path (retriever.rs).
            self.progress.reset();
            self.progress.begin_with_output_path(
                &url.display(),
                &output_path.to_string_lossy(),
                file_size,
                Some(state.resume_position),
            );

            // 架构 F6（补 FTPS，审查架构1）：-N/--timestamping 的 MDTM
            // 比较此前只在 plain FTP 分支实现，FTPS 缺失 → --mirror over
            // FTPS 全量重下。逻辑与 plain FTP 分支一致（MDTM 不新于本地
            // 则跳过）。
            if self.config.timestamping
                && self.config.if_modified_since
                && state.resume_position == 0
            {
                let remote_lm = ftps_client.mdtm(filename).ok().flatten();
                if let Some(lm) = remote_lm {
                    let local_newer = fs::metadata(output_path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| {
                            chrono::DateTime::<chrono::Utc>::from_timestamp(
                                d.as_secs() as i64,
                                d.subsec_nanos(),
                            )
                            .unwrap_or_default()
                        });
                    if let Some(local_t) = local_newer {
                        if lm <= local_t {
                            info!(
                                "remote file {} is not newer than local copy; not retrieving",
                                url.display()
                            );
                            ftps_client.quit().ok();
                            self.progress.finish(FinishStatus::NotModified(None));
                            return Ok(RetrieveOutcome::NotModified);
                        }
                    }
                }
            }

            let rate_writer = apply_rate_limit(file, self.config.limit_rate);
            // 架构 F8：FTPS 传输中途更新进度条（同 plain FTP）。
            let mut progress_writer = crate::protocol::FtpProgressWriter::new(
                rate_writer,
                &mut *self.progress,
                state.resume_position,
                start,
            );
            // GNU wget sends REST only when resuming (restval > 0, ftp.c);
            // "REST 0" is a wasted round trip and some servers reject it (M13).
            let resume_arg = if state.resume_position > 0 {
                Some(state.resume_position)
            } else {
                None
            };
            let total_bytes = ftps_client
                .retr(filename, &mut progress_writer, resume_arg)
                .map_err(|e| {
                    RetrieveError::Protocol(WgetError::FtpIo(format!("FTPS transfer error: {}", e)))
                })?;

            // Apply server timestamp (MDTM) before closing the connection
            if let Some(mdtm) = ftps_client.mdtm(filename).ok().flatten() {
                apply_file_timestamp(output_path, mdtm);
            }

            // 审查 P2-3.5：连接不关闭，存回会话缓存（GNU ccon 语义）；
            // 此前 quit 的错误还会把成功传输变成失败。
            self.store_ftp_session(FtpSession::Tls {
                client: ftps_client,
                host: pinned_host,
                port,
                user,
                password,
            });

            let elapsed = start.elapsed();
            self.progress.finish(FinishStatus::Success {
                downloaded: total_bytes,
                elapsed,
            });

            self.add_downloaded(total_bytes);
            if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
                // 架构 F7：同上——中止而非仅告警。
                return Err(RetrieveError::Protocol(WgetError::QuotaExceeded {
                    downloaded: self.session_downloaded(),
                    quota: self.config.quota.unwrap_or(0),
                }));
            }

            self.registry()
                .register_download(&url.display(), output_path);

            let result = BodyResult {
                bytes_read: total_bytes,
                link_headers: Vec::new(),
                digest_headers: Vec::new(),
                elapsed,
                local_file: Some(output_path.to_path_buf()),
                content_type: None,
                body_mem: None,
            };

            return Ok(RetrieveOutcome::Success(result));
        }

        // Regular FTP
        log::debug!("FTP passive mode: {}", self.config.ftp.passive);
        let ftp_timeout = self
            .config
            .read_timeout
            .or(self.config.timeout)
            .unwrap_or(std::time::Duration::from_secs(30));
        // 审查 P2-3.5：控制连接复用（GNU ccon）——匹配缓存会话复用
        // （NOOP 探活），否则新建并缓存；递归 FTP 每条目不再新建
        // 控制连接。会话先 take 出来避免与 self 的后续读借用冲突。
        let pinned_host = ssrf_pinned_host(&self.config, &url.host, url.port)?;
        let mut ftp_client =
            match self.take_ftp_session(false, &pinned_host, url.port, &user, &password) {
                Some(FtpSession::Plain { client, .. }) => {
                    debug!("reusing cached FTP control connection to {}", url.host);
                    client
                }
                _ => {
                    let mut c = ut_ftp::FtpClient::new()
                        .with_passive(self.config.ftp.passive)
                        .with_timeout(ftp_timeout);
                    c.connect(&pinned_host, url.port).map_err(|e| {
                        RetrieveError::Protocol(WgetError::FtpIo(format!(
                            "FTP connect error: {}",
                            e
                        )))
                    })?;
                    c.login(&user, &password).map_err(RetrieveError::Ftp)?;
                    c
                }
            };
        ftp_client.type_binary().map_err(|e| {
            RetrieveError::Protocol(WgetError::FtpIo(format!("FTP type error: {}", e)))
        })?;

        // Percent-escapes decoded before FTP commands (see the FTPS branch
        // above; wget uses decoded u->dir/u->file for CWD/RETR).
        let path_segments: Vec<String> = url
            .path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ut_core::url::decode_iri)
            .collect();
        if path_segments.len() > 1 {
            // 审查 P2-3.5：CWD 绝对路径——复用会话的登录目录未知
            // （此前相对 CWD 依赖登录目录为 /）；绝对 CWD 对新建与
            // 复用连接都正确（GNU ftp.c:880-940 导航失败致命语义不变）。
            let dir = format!("/{}", path_segments[..path_segments.len() - 1].join("/"));
            if let Err(e) = ftp_client.cwd(&dir) {
                return Err(RetrieveError::Ftp(e));
            }
        }

        let filename = path_segments
            .last()
            .map(|s| s.as_str())
            .unwrap_or("index.html");

        // Directory URL: LIST + .listing + download entries (see the FTPS
        // branch above; GNU wget ftp_retrieve_list). CWD into the FINAL
        // segment too — the earlier loop only navigated to the parent.
        if url.file.is_empty() || url.path.ends_with('/') {
            // 架构 F2：非递归跳过目录（同 FTPS 分支）。
            // 审查 P1-2.7：htmlify 索引（同 FTPS 分支）。
            if !self.config.recursive.enabled {
                if self.config.ftp.htmlify && !self.config.recursive.spider {
                    let (_raw_listing, entries) =
                        ftp_client.list_raw(None).map_err(RetrieveError::Ftp)?;
                    let _ = ftp_client.quit();
                    let local_dir = output_path
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    crate::utils::create_dir_all_nofollow(&local_dir).map_err(RetrieveError::Io)?;
                    write_ftp_index(output_path, url, &entries)?;
                    info!("Wrote HTML-ized index to {}", output_path.display());
                    return Ok(RetrieveOutcome::Success(BodyResult {
                        bytes_read: 0,
                        link_headers: Vec::new(),
                        digest_headers: Vec::new(),
                        elapsed: start.elapsed(),
                        local_file: Some(output_path.to_path_buf()),
                        content_type: Some("text/html".to_string()),
                        body_mem: None,
                    }));
                }
                let _ = ftp_client.quit();
                info!("Skipping directory {} (not recursive)", url.display());
                return Ok(RetrieveOutcome::Success(BodyResult {
                    bytes_read: 0,
                    link_headers: Vec::new(),
                    digest_headers: Vec::new(),
                    elapsed: start.elapsed(),
                    local_file: None,
                    content_type: None,
                    body_mem: None,
                }));
            }
            if let Some(last) = path_segments.last() {
                ftp_client.cwd(last).map_err(RetrieveError::Ftp)?;
            }
            // 架构 F11：同上。
            let (raw_listing, entries) = ftp_client.list_raw(None).map_err(RetrieveError::Ftp)?;
            let _ = ftp_client.quit();
            let local_dir = output_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            crate::utils::create_dir_all_nofollow(&local_dir).map_err(RetrieveError::Io)?;
            self.ftp_dir_depth.set(self.ftp_dir_depth.get() + 1);
            let result = self.download_ftp_listing(url, &entries, &raw_listing, &local_dir);
            self.ftp_dir_depth.set(self.ftp_dir_depth.get() - 1);
            let total = result?;
            return Ok(RetrieveOutcome::Success(BodyResult {
                bytes_read: total,
                link_headers: Vec::new(),
                digest_headers: Vec::new(),
                elapsed: start.elapsed(),
                local_file: None,
                content_type: None,
                body_mem: None,
            }));
        }

        let file_size = ftp_client.size(filename).ok().flatten();

        // Handle directory creation based on --no-directories / --force-directories
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                if self.config.no_directories {
                    if !parent.exists() {
                        return Err(RetrieveError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "directory {} does not exist (--no-directories)",
                                parent.display()
                            ),
                        )));
                    }
                } else {
                    crate::utils::create_dir_all_nofollow(parent).map_err(RetrieveError::Io)?;
                }
            }
        }

        // Remove existing file if --unlink is set
        if self.config.unlink && output_path.exists() {
            fs::remove_file(output_path).map_err(RetrieveError::Io)?;
        }

        let file = crate::utils::open_output_file(
            output_path,
            state.resume_position == 0,
            state.resume_position > 0,
        )
        .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, output_path)))?;

        // Review bug#8: reset BEFORE begin（同上，plain FTP 分支）。
        self.progress.reset();
        self.progress.begin_with_output_path(
            &url.display(),
            &output_path.to_string_lossy(),
            file_size,
            Some(state.resume_position),
        );

        // 架构 F6：FTP 的 -N/--timestamping（wget ftp.c 用 MDTM 比较
        // 远端修改时间——不新于本地则跳过）。此前 FTP 完全不支持 -N，
        // --mirror 隐含 -N 导致 FTP 镜像每次全量重下。
        if self.config.timestamping && self.config.if_modified_since && state.resume_position == 0 {
            let remote_lm = ftp_client.mdtm(filename).ok().flatten();
            if let Some(lm) = remote_lm {
                let local_newer = fs::metadata(output_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| {
                        chrono::DateTime::<chrono::Utc>::from_timestamp(
                            d.as_secs() as i64,
                            d.subsec_nanos(),
                        )
                        .unwrap_or_default()
                    });
                if let Some(local_t) = local_newer {
                    if lm <= local_t {
                        info!(
                            "remote file {} is not newer than local copy; not retrieving",
                            url.display()
                        );
                        ftp_client.quit().ok();
                        self.progress.finish(FinishStatus::NotModified(None));
                        return Ok(RetrieveOutcome::NotModified);
                    }
                }
            }
        }

        let rate_writer = apply_rate_limit(file, self.config.limit_rate);
        // 架构 F8：传输中途更新进度条（对齐 HTTP 路径）。
        let mut progress_writer = crate::protocol::FtpProgressWriter::new(
            rate_writer,
            &mut *self.progress,
            state.resume_position,
            start,
        );
        let resume_arg = if state.resume_position > 0 {
            Some(state.resume_position)
        } else {
            None
        };
        // From<FtpError> preserves FileNotFound/CommandFailed/ServerError
        // variants (arch 6.3-10) instead of collapsing into FtpIo("...").
        let total_bytes = ftp_client
            .retr(filename, &mut progress_writer, resume_arg)
            .map_err(RetrieveError::Ftp)?;

        // Get server timestamp before closing connection
        let mdtm = ftp_client.mdtm(filename).ok().flatten();

        // 审查 P2-3.5：连接不关闭，存回会话缓存（GNU ccon 语义）——
        // 递归 FTP 的下一条目复用；此前 quit 的错误还会把成功传输
        // 变成失败（quit 失败随会话关闭自然处理）。
        self.store_ftp_session(FtpSession::Plain {
            client: ftp_client,
            host: pinned_host,
            port: url.port,
            user,
            password,
        });

        let elapsed = start.elapsed();
        self.progress.finish(FinishStatus::Success {
            downloaded: total_bytes,
            elapsed,
        });

        self.add_downloaded(total_bytes);
        if self.session_downloaded() > self.config.quota.unwrap_or(u64::MAX) {
            // 架构 F7：配额超限中止并返回 QuotaExceeded（wget QUOTEXC
            // → exit 1），此前仅 warn 后继续。
            return Err(RetrieveError::Protocol(WgetError::QuotaExceeded {
                downloaded: self.session_downloaded(),
                quota: self.config.quota.unwrap_or(0),
            }));
        }

        if let Some(mdtm) = mdtm {
            apply_file_timestamp(output_path, mdtm);
        }

        self.registry()
            .register_download(&url.display(), output_path);

        // Set extended attributes if enabled
        if self.config.xattr {
            let metadata = crate::xattr::FileMetadata {
                url: url.display(),
                content_type: None, // FTP doesn't provide content-type
                last_modified: None,
                etag: None,
            };
            if let Err(e) = crate::xattr::set_xattr(output_path, &metadata) {
                log::warn!("failed to set xattr on {}: {}", output_path.display(), e);
            }
        }

        // Preserve permissions if enabled（审查 §4.4 低危）：单文件
        // RETR 路径没有 LIST 权限串，此前写死 RemotePermissions::default()
        //（0644）——umask 077 建出的 0600 文件被静默放宽。默认模式
        // 没有信息量，应用（放宽）只会破坏用户 umask；目录递归路径
        // 已用 LIST 权限串（F12）。
        if self.config.preserve_permissions {
            log::debug!(
                "single-file FTP RETR has no permission metadata; skipping apply_permissions for {}",
                output_path.display()
            );
        }

        // Delete file after download if --delete-after is set
        if self.config.delete_after {
            if let Err(e) = fs::remove_file(output_path) {
                warn!("failed to delete file after download: {}", e);
            }
        }

        let result = BodyResult {
            bytes_read: total_bytes,
            link_headers: Vec::new(),
            digest_headers: Vec::new(),
            elapsed,
            local_file: if self.config.delete_after {
                None
            } else {
                Some(output_path.to_path_buf())
            },
            content_type: None,
            body_mem: None,
        };

        Ok(RetrieveOutcome::Success(result))
    }

    /// Download every file matching an FTP glob pattern.
    ///
    /// Connects (optionally via FTPS), CWDs to the directory portion of the
    /// URL, lists it, and downloads each entry whose name matches the glob
    /// pattern in the URL's filename component. `--no-glob` disables this.
    pub(crate) fn retrieve_ftp_glob(
        &mut self,
        url: &ParsedUrl,
        _referer: Option<&str>,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        let user = url
            .user
            .clone()
            .or(self.config.ftp.user.clone())
            .unwrap_or_else(|| "anonymous".to_string());
        let password: String = url
            .password
            .as_ref()
            .map(|p| p.as_str())
            .or(self.config.ftp.password.as_ref().map(|p| p.as_str()))
            .unwrap_or("-wget@")
            .to_string();

        let use_ftps = url.scheme == Scheme::Ftps || self.config.ftp.ftps_implicit;
        let port = if url.scheme == Scheme::Ftps && url.port == 21 {
            if self.config.ftp.ftps_implicit {
                990
            } else {
                21
            }
        } else {
            url.port
        };

        // Directory components (everything except the last segment, which is
        // the glob pattern). CWD into each in turn. Percent-escapes decoded
        // before commands (wget semantics) and so the decoded pattern can
        // match raw NLST entry names.
        let path_segments: Vec<String> = url
            .path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ut_core::url::decode_iri)
            .collect();
        let glob_pattern = path_segments.last().map(|s| s.as_str()).unwrap_or("*");

        // Collect matching filenames via a directory listing.
        let matches: Vec<ut_ftp::FtpEntry> = if use_ftps {
            let ftps_cfg = ut_ftp::FtpsConfig {
                verify_certificate: self.config.tls.check_certificate
                    != ut_core::types::CheckCertMode::Off,
                ca_cert: self.config.tls.ca_cert.clone(),
                client_cert: self.config.tls.cert_file.clone(),
                client_key: self.config.tls.private_key.clone(),
                require_data_tls: !self.config.ftp.ftps_clear_data,
                secure_protocol: self.config.tls.secure_protocol,
                clear_data_connection: self.config.ftp.ftps_clear_data,
                resume_ssl: self.config.ftp.ftps_resume_ssl,
                active_mode: !self.config.ftp.passive,
                // M20: FTPS now honors the same TLS policy as HTTPS.
                crl_file: self.config.tls.crl_file.clone(),
                pinned_pubkey: self.config.tls.pinned_pubkey.clone(),
                ciphers: self.config.tls.ciphers.clone(),
            };
            let mut ftps = ut_ftp::FtpsClient::with_config(ftps_cfg)
                .with_timeout(
                    self.config
                        .read_timeout
                        .or(self.config.timeout)
                        .unwrap_or(std::time::Duration::from_secs(60)),
                )
                // 审查 §4.4-F3：控制通道超时（--timeout/--read-timeout
                // 覆盖此前硬编码的 30s）。
                .with_control_timeout(
                    self.config
                        .read_timeout
                        .or(self.config.timeout)
                        .unwrap_or(std::time::Duration::from_secs(30)),
                )
                .with_tcp_connector(build_ftps_connector(&self.config));
            // 协议审查 F6：glob 的 FTPS 分支此前完全绕过连接期 SSRF
            // 检查（明文分支有 ssrf_pinned_host），此处补齐。
            enforce_connect_ssrf(&self.config, &url.host, port)?;
            if self.config.ftp.ftps_implicit {
                ftps.connect_implicit(&url.host, port).map_err(|e| {
                    RetrieveError::Protocol(WgetError::FtpIo(format!("FTPS connect error: {}", e)))
                })?;
            } else {
                ftps.connect_explicit(&url.host, port).map_err(|e| {
                    RetrieveError::Protocol(WgetError::FtpIo(format!("FTPS connect error: {}", e)))
                })?;
            }
            ftps.login(&user, &password)
                .map_err(|_| RetrieveError::Protocol(WgetError::FtpLoginRefused))?;
            ftps.type_binary().map_err(|e| {
                RetrieveError::Protocol(WgetError::FtpIo(format!("FTP type error: {}", e)))
            })?;
            for dir in &path_segments[..path_segments.len().saturating_sub(1)] {
                ftps.cwd(dir).map_err(RetrieveError::Ftp)?;
            }
            // LIST (not NLST) so entry types are known: directories can be
            // descended into and symlinks skipped (wget ftp_retrieve_glob).
            let listing = ftps.list(None).map_err(|e| {
                RetrieveError::Protocol(WgetError::FtpIo(format!("FTP LIST error: {}", e)))
            })?;
            let _ = ftps.quit();
            filter_glob_entries(&listing, glob_pattern, self.config.ignore_case)
        } else {
            // 架构 F10：glob 路径此前漏掉 with_timeout——固定 30s，
            // 不随 --timeout/--read-timeout 变化（单文件路径一致）。
            let glob_ftp_timeout = self
                .config
                .read_timeout
                .or(self.config.timeout)
                .unwrap_or(std::time::Duration::from_secs(30));
            let mut ftp = ut_ftp::FtpClient::new()
                .with_passive(self.config.ftp.passive)
                .with_timeout(glob_ftp_timeout);
            let pinned_host = ssrf_pinned_host(&self.config, &url.host, url.port)?;
            ftp.connect(&pinned_host, url.port).map_err(|e| {
                RetrieveError::Protocol(WgetError::FtpIo(format!("FTP connect error: {}", e)))
            })?;
            ftp.login(&user, &password)
                .map_err(|_| RetrieveError::Protocol(WgetError::FtpLoginRefused))?;
            ftp.type_binary().map_err(|e| {
                RetrieveError::Protocol(WgetError::FtpIo(format!("FTP type error: {}", e)))
            })?;
            for dir in &path_segments[..path_segments.len().saturating_sub(1)] {
                ftp.cwd(dir).map_err(RetrieveError::Ftp)?;
            }
            let listing = ftp.list(None).map_err(RetrieveError::Ftp)?;
            let _ = ftp.quit();
            filter_glob_entries(&listing, glob_pattern, self.config.ignore_case)
        };

        if matches.is_empty() {
            warn!("no files matched FTP glob pattern '{}'", glob_pattern);
            return Ok(RetrieveOutcome::SpiderOnly);
        }

        info!(
            "FTP glob '{}' matched {} file(s)",
            glob_pattern,
            matches.len()
        );

        // Download each matched file by re-running the single-file retrieval
        // path with a concrete URL (no glob characters). Matched
        // directories descend through the directory-listing path (trailing
        // slash) when recursion is enabled.
        // dir_part keeps its trailing slash: "/pub/docs" + "report.txt"
        // would otherwise concatenate into "/pub/docsreport.txt".
        let dir_part = if path_segments.len() > 1 {
            format!("/{}/", path_segments[..path_segments.len() - 1].join("/"))
        } else {
            String::new()
        };
        let mut worst: Option<RetrieveError> = None;
        let mut last_outcome = RetrieveOutcome::SpiderOnly;
        for entry in matches {
            if entry.is_symlink && !self.config.ftp.retrieve_symlinks {
                // Symlink targets are untrustworthy; wget follows only with
                // --retr-symlinks. 协议审查 F5：显式 --retr-symlinks 时与
                // download_ftp_listing（条目下载分支）保持一致——按普通
                // 文件下载链接目标，而不是无视该选项一律跳过。
                debug!("skipping FTP symlink {} (no --retr-symlinks)", entry.name);
                continue;
            }
            if entry.is_dir && !self.config.recursive.enabled {
                debug!("skipping FTP directory {} (not recursive)", entry.name);
                continue;
            }
            // Percent-encode the expanded filename: LIST entries may contain
            // spaces or other characters that would break URL parsing
            // (M15: previously a file "a b.txt" failed ParsedUrl::parse and
            // was silently skipped). encode_request_target escapes
            // control/space/high bytes while keeping '/' and '?' intact.
            let encoded_name = ut_core::url::encode_request_target(&entry.name);
            // 架构 F3：glob 展开的子 URL 同样保留内嵌凭据
            let concrete = format!(
                "{}{}{}{}",
                ftp_child_authority(url),
                dir_part,
                encoded_name,
                if entry.is_dir { "/" } else { "" }
            );
            match self.retrieve_new_chain_with_retry(&concrete) {
                Ok(o) => last_outcome = o,
                Err(e) => {
                    warn!("failed to download '{}': {}", entry.name, e);
                    worst = worst.or(Some(e));
                }
            }
        }
        match worst {
            Some(e) => Err(e),
            None => Ok(last_outcome),
        }
    }
}

/// Builds the `scheme://[user[:password]@]host:port` prefix for child
/// FTP URLs, preserving URL-embedded credentials (架构 F3)：此前子
/// URL 只拼 host:port，父 URL 内嵌凭据在递归/glob 的每个子项上丢失，
/// 子项重新匿名登录导致 530。凭据经 percent-encoding 处理特殊字符
/// （与原始 URL 中的转义形态一致——ParsedUrl 保存的是解码值，此处
/// 重新编码）。
fn ftp_child_authority(url: &ParsedUrl) -> String {
    let mut auth = String::from(url.scheme.as_str());
    auth.push_str("://");
    if let Some(ref user) = url.user {
        // 协议审查 U2 配套：ParsedUrl 保存的是解码后的凭据，重建 URL
        // 必须用 userinfo 级转义（'@' ':' '/' 等定界字符转 %HH）——
        // 此前的 encode_request_target 不转 '@'，密码含 '@' 的解码值
        // 会撑破 userinfo/host 边界。
        auth.push_str(&ut_core::url::encode_userinfo(user));
        if let Some(ref pass) = url.password {
            auth.push(':');
            auth.push_str(&ut_core::url::encode_userinfo(pass.as_str()));
        }
        auth.push('@');
    }
    auth.push_str(&url.host);
    auth.push_str(&format!(":{}", url.port));
    auth
}

/// 审查 P1-2.7：FTP 目录 HTML 索引（GNU ftp_index，ftp-ls.c:1057-1183）。
///
/// `htmlify` 默认 true（GNU init.c:412）；非递归裸目录 URL 抓取 LIST
/// 后写 HTML 索引（此前静默跳过，wgetrc/CLI 的 htmlify 值无消费者）。
/// 条目名 HTML 转义、href 的路径部分 URL 转义；链接指向 FTP URL（与
/// 子 URL 同源的 authority，含凭据转义）。-O 覆盖与 spider 跳过由
/// 调用方判定。
fn write_ftp_index(
    path: &Path,
    url: &ParsedUrl,
    entries: &[ut_ftp::FtpEntry],
) -> Result<(), RetrieveError> {
    use std::io::Write as _;

    // GNU html_quote_string：转义 & < > 引号（HTML 文本/属性安全）。
    fn html_quote(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                _ => out.push(c),
            }
        }
        out
    }

    // O_NOFOLLOW 打开（与 .listing 同型，审查安全5）。
    let mut f = crate::utils::open_output_file(path, true, false)
        .map_err(|e| RetrieveError::Io(crate::utils::map_nofollow_error(e, path)))?;

    // GNU u->dir 不含前导/尾随斜杠（title 为 "Index of /{dir} on ..."，
    // href 为 ftp://host:port/{dir}/{file}）。
    let dir = url.path.trim_matches('/');
    let title = format!(
        "Index of /{} on {}:{}",
        html_quote(dir),
        html_quote(&url.host),
        url.port
    );
    writeln!(f, "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">")?;
    writeln!(f, "<html>")?;
    writeln!(f, "<head>")?;
    writeln!(f, "<title>{}</title>", title)?;
    writeln!(f, "</head>")?;
    writeln!(f, "<body>")?;
    writeln!(f, "<h1>{}</h1>", title)?;
    writeln!(f, "<hr>")?;
    writeln!(f, "<pre>")?;

    let authority = ftp_child_authority(url);
    for e in entries {
        if e.name == "." || e.name == ".." {
            continue;
        }
        // 日期（GNU "YYYY Mon DD" 格式；未知 → "time unknown"）。
        let date_str = match e.date {
            Some(d) => d.format("%Y %b %d").to_string(),
            None => "time unknown".to_string(),
        };
        // 类型标签（GNU padding："File        " / "Directory   " / "Link        "）。
        let type_label = if e.is_dir {
            "Directory   "
        } else if e.is_symlink {
            "Link        "
        } else {
            "File        "
        };
        // <a href="ftp://[user:pass@]host:port/{dir}/{name}[/]">
        let child_path = if dir.is_empty() {
            e.name.clone()
        } else {
            format!("{}/{}", dir, e.name)
        };
        let encoded = ut_core::url::encode_request_target(&child_path);
        // authority 已含 "ftp://" 前缀。
        let href = format!(
            "{}{}{}{}",
            authority,
            if dir.is_empty() { "" } else { "/" },
            encoded,
            if e.is_dir { "/" } else { "" }
        );
        write!(
            f,
            "  {} {} <a href=\"{}\">{}</a> ",
            date_str,
            type_label,
            html_quote(&href),
            html_quote(&e.name)
        )?;
        if e.is_dir {
            write!(f, "/")?;
        } else if e.is_symlink {
            write!(
                f,
                "-> {}",
                html_quote(e.linkto.as_deref().unwrap_or("(nil)"))
            )?;
        } else if let Some(size) = e.size {
            write!(f, " ({} bytes)", size)?;
        }
        writeln!(f)?;
    }

    writeln!(f, "</pre>")?;
    writeln!(f, "</body>")?;
    writeln!(f, "</html>")?;
    Ok(())
}

/// Injected TCP connector for FtpsClient direct connections (审查架构1).
///
/// FtpsClient 直连此前走裸 `TcpStream::connect`，绕过 DNS 缓存、
/// --force-ipv4v6 / prefer-family、连接期 SSRF 检查与 connect 超时。
/// 这里用 crate::dns 的共享解析器 + 缓存（单一 DNS 实现）重建与
/// `create_tcp_stream` 相同的管线；连接池刻意不参与（FTPS 控制连接
/// 从不入池，也不得复用 HTTP keep-alive 连接）。
fn build_ftps_connector(config: &std::sync::Arc<ut_core::Config>) -> ut_ftp::TcpConnector {
    let config = config.clone();
    std::sync::Arc::new(move |host, port| {
        // 1. Shared DNS cache + resolver (single DNS implementation).
        let mut addrs = match crate::dns::cache_lookup(host, port) {
            Some(a) if !a.is_empty() => a,
            _ => {
                let resolved = crate::dns::resolve_with_timeout(
                    host,
                    port,
                    config.dns_timeout.or(config.timeout),
                )
                .map_err(|e| std::io::Error::other(format!("DNS: {}", e)))?;
                if !resolved.is_empty() {
                    crate::dns::cache_insert(host, port, resolved.clone());
                }
                resolved
            }
        };

        // 2. Address-family filter + prefer-family ordering (same policy as
        // create_tcp_stream).
        addrs.retain(|a| {
            if config.force_ipv4 {
                a.is_ipv4()
            } else if config.force_ipv6 {
                a.is_ipv6()
            } else {
                true
            }
        });
        match config.prefer_family {
            ut_core::AddressFamily::Ipv4 | ut_core::AddressFamily::PreferIpv4 => {
                addrs.sort_by_key(|a| !a.is_ipv4());
            }
            ut_core::AddressFamily::Ipv6 | ut_core::AddressFamily::PreferIpv6 => {
                addrs.sort_by_key(|a| !a.is_ipv6());
            }
            ut_core::AddressFamily::Unspecified => {}
        }

        // 3. Connect-time SSRF (same semantics as create_tcp_stream).
        if config.block_private_redirects {
            use crate::dns::is_private_ip;
            for a in &addrs {
                if is_private_ip(&a.ip()) {
                    return Err(std::io::Error::other(format!(
                        "connection to private/loopback address {} (host {}) blocked (--block-private-redirects)",
                        a.ip(),
                        host
                    )));
                }
            }
        }

        // 4. Connect honoring --connect-timeout / --timeout (FTPS direct
        // branch previously ignored timeouts entirely).
        let connect_timeout = config.connect_timeout.or(config.timeout);
        let mut last: Option<std::io::Error> = None;
        for addr in addrs {
            let attempt = match connect_timeout {
                Some(t) => std::net::TcpStream::connect_timeout(&addr, t),
                None => std::net::TcpStream::connect(addr),
            };
            match attempt {
                Ok(s) => {
                    if let Some(t) = config.read_timeout.or(config.timeout) {
                        s.set_read_timeout(Some(t)).ok();
                    }
                    if let Some(t) = config.timeout {
                        s.set_write_timeout(Some(t)).ok();
                    }
                    return Ok(s);
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection failed")
        }))
    })
}

#[cfg(test)]
mod child_url_tests {
    use super::*;
    use ut_core::url::ParsedUrl;

    #[test]
    fn child_authority_preserves_embedded_credentials() {
        // 架构 F3：URL 内嵌凭据必须出现在子 URL 中（ParsedUrl 保存
        // 解码值，输出重新编码）
        let url = ParsedUrl::parse("ftp://u:p%40ss@ftp.example.com:2121/pub/").unwrap();
        let auth = ftp_child_authority(&url);
        assert_eq!(auth, "ftp://u:p%40ss@ftp.example.com:2121");
    }

    #[test]
    fn ftp_index_html_matches_gnu_shape() {
        // 审查 P1-2.7：GNU ftp_index（ftp-ls.c:1057-1183）格式——标题
        // "Index of /{dir} on {host}:{port}"、条目 <a href> 链接、
        // 目录尾斜杠、符号链接目标、HTML 转义。
        let url = ParsedUrl::parse("ftp://ftp.example.com:2121/pub/").unwrap();
        let entries = vec![
            ut_ftp::FtpEntry {
                name: "file.txt".into(),
                is_dir: false,
                is_symlink: false,
                linkto: None,
                size: Some(123),
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
            ut_ftp::FtpEntry {
                name: "sub dir".into(),
                is_dir: true,
                is_symlink: false,
                linkto: None,
                size: None,
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
            ut_ftp::FtpEntry {
                name: "link<b>".into(),
                is_dir: false,
                is_symlink: true,
                linkto: Some("real/file.txt".into()),
                size: None,
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
        ];
        let dir = std::env::temp_dir().join(format!(
            "utwget_ftp_index_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("index.html");
        write_ftp_index(&out, &url, &entries).expect("index write");
        let html = std::fs::read_to_string(&out).unwrap();

        assert!(
            html.contains("Index of /pub on ftp.example.com:2121"),
            "title: {}",
            &html[..html.len().min(600)]
        );
        // 文件条目：href 指向编码后的 FTP URL + 大小（GNU </a> 后
        // 双空格："</a> " + " (N bytes)"）。
        assert!(
            html.contains(
                "href=\"ftp://ftp.example.com:2121/pub/file.txt\">file.txt</a>  (123 bytes)"
            ),
            "file entry: {}",
            html
        );
        // 目录条目：href 与显示名均带尾斜杠；空格经 URL 转义。
        assert!(
            html.contains("href=\"ftp://ftp.example.com:2121/pub/sub%20dir/\">sub dir</a> /"),
            "dir entry: {}",
            html
        );
        // 符号链接条目：-> 目标；名称 HTML 转义（<b> 不出现在链接文本中）。
        assert!(
            html.contains("href=\"ftp://ftp.example.com:2121/pub/link&lt;b&gt;\">link&lt;b&gt;</a> -> real/file.txt"),
            "link entry: {}",
            html
        );
        // "."/".." 不出现在索引中。
        assert!(!html.contains(">../<") && !html.contains(">./<"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_authority_anonymous_has_no_userinfo() {
        let url = ParsedUrl::parse("ftp://ftp.example.com/pub/").unwrap();
        assert_eq!(ftp_child_authority(&url), "ftp://ftp.example.com:21");
    }
}
