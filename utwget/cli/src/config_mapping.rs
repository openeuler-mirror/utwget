//! CLI → Config 映射（审查 §3.3：从 app.rs 上帝模块拆出的第二种职责）。
//!
//! 本模块把命令行参数（与部分 `--execute` 命令）映射到 `ut_core::Config`。
//! 与 app.rs 的关系：app.rs 只保留 App 下载编排与链接改写；配置映射的
//! 全部职责在此。调用方（entry.rs / 测试）经由 `crate::app::…` 的
//! re-export 路径访问，路径保持稳定。
//!
//! 错误处理（审查 §3.3）：非法取值一律返回 `Err(String)`，由 cli_main
//! 统一打印并 exit(2)——库层不再散布 `std::process::exit`（exit 跳过
//! Drop，Zeroizing 密码不清零，且不可测试）。

use std::io::{self, IsTerminal};
use std::time::Duration;

use ut_core::error::WgetError;

use crate::args::Args;
use crate::askpass::{prompt_password, resolve_askpass, run_askpass};

/// Build a fully-resolved `ut_core::Config` from the parsed command-line arguments.
///
/// Maps every CLI flag, option, and sub-option to the corresponding field on the
/// configuration object. This includes HTTP, FTP, TLS, proxy, recursive, WARC,
/// Metalink, progress, and miscellaneous settings.
///
/// # Arguments
/// Safely converts an f64 seconds value to Duration.
/// Returns None for negative, NaN, or infinite values instead of panicking.
fn safe_duration_f64(secs: f64) -> Option<Duration> {
    if secs.is_finite() && secs >= 0.0 {
        Some(Duration::from_secs_f64(secs))
    } else {
        eprintln!("warning: ignoring invalid duration value: {}", secs);
        None
    }
}

/// Shared parser（审查 §3.2）：单源 `value_parsers::parse_warc_maxsize`，
/// re-export 保持 `crate::config_mapping::parse_warc_maxsize` 调用路径稳定。
pub use crate::value_parsers::parse_warc_maxsize;

/// * `args` — The parsed command-line arguments.
///
/// # Returns
/// A `ut_core::Config` populated with all user-specified options and defaults.
///
/// Used by integration tests in `tests/integration_tests/`; the library
/// itself builds configs via `main.rs`, so this is allowed-dead externally.
#[allow(dead_code)]
pub fn build_config(args: &Args) -> ut_core::Config {
    let mut config = ut_core::Config::default();
    // 测试辅助：CLI 参数由测试代码构造，非法取值属于测试 bug，
    // panic 是正确的失败方式。
    apply_args(&mut config, args).expect("build_config: invalid CLI arguments");
    config
}

/// Apply command-line arguments to an existing configuration.
///
/// This function overrides config values with command-line arguments.
/// It should be called AFTER loading wgetrc files, so that command-line
/// arguments take precedence over wgetrc settings.
/// Validates `--regex-type` values.
///
/// "posix" (the `regex` crate) is the only supported engine; "pcre"
/// errors out instead of being silently ignored (report 9.1-2).
pub fn validate_regex_type(config: &ut_core::Config) -> Result<(), WgetError> {
    match config.recursive.regex_type.as_deref() {
        None | Some("posix") => Ok(()),
        Some("pcre") | Some("pcre2") => Err(WgetError::Other(
            "--regex-type=pcre is not supported (only posix)".into(),
        )),
        Some(other) => Err(WgetError::Other(format!(
            "invalid --regex-type '{}' (expected posix or pcre)",
            other
        ))),
    }
}

/// Parse a `--restrict-file-names` value (comma-separated list) into
/// `config.filename_restrictions` — the SINGLE truth for this setting.
///
/// 审查 §3.4-A6/M4：此前 CLI 路径解析进结构体、wgetrc 路径只存原始
/// 字符串（`config.restrict_file_names`），retriever 以字符串
/// `is_some()` 判定激活却使用默认值结构体——wgetrc 的
/// `restrict_file_names = windows` 实际按默认（Unix）模式过滤。
/// 双份真相源已移除（字段删除，两路共用本函数）。
pub fn parse_restrict_file_names(value: &str, config: &mut ut_core::Config) -> Result<(), String> {
    for part in value.split(',') {
        let part = part.trim();
        match part.to_ascii_lowercase().as_str() {
            "unix" => config.filename_restrictions.restrict_os = ut_core::types::RestrictOs::Unix,
            "windows" => {
                config.filename_restrictions.restrict_os = ut_core::types::RestrictOs::Windows
            }
            "lowercase" => {
                config.filename_restrictions.case_restriction =
                    ut_core::types::CaseRestriction::Lowercase
            }
            "uppercase" => {
                config.filename_restrictions.case_restriction =
                    ut_core::types::CaseRestriction::Uppercase
            }
            "nocontrol" => config.filename_restrictions.restrict_ctrl_chars = false,
            "ascii" => config.filename_restrictions.restrict_nonascii = true,
            _ => {
                return Err(format!("invalid restrict-file-names value '{}'", part));
            }
        }
    }
    Ok(())
}

pub fn apply_args(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // 主题化子步骤（审查架构3：apply_args 原为 702 行单函数）。
    // 各子函数按切片顺序调用，切片间为语句边界，语义与拆分前逐行等价。
    apply_basic_download_options(config, args)?;
    apply_http_and_iri_options(config, args)?;
    apply_tls_and_ftp_options(config, args)?;
    apply_recursive_options(config, args)?;
    apply_network_options(config, args)?;
    apply_warc_options(config, args)?;
    apply_metalink_options(config, args)?;
    apply_no_foo_negations(config, args)?;
    Ok(())
}
/// 输出/日志、重试、下载控制（-c/-nc/--backups）、配额与限速、
/// 凭据与 --askpass/--use-askpass、请求头/UA/Referer。
fn apply_basic_download_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    if args.quiet {
        config.quiet = true;
        config.verbose = 0;
    } else if args.verbose {
        config.verbose = 1;
    } else if args.no_verbose {
        config.verbose = 0;
    }

    // GNU wget main.c:1630-1631: if verbose is still the sentinel -1
    // (neither --verbose nor --quiet nor --no-verbose was given on the
    // CLI, and wgetrc didn't set it), resolve to !quiet (default verbose).
    if config.verbose == -1 {
        config.verbose = if config.quiet { 0 } else { 1 };
    }

    // Only override wgetrc when the CLI flag is explicitly true.
    // For clap bool fields with ArgAction::SetTrue (default), false means
    // the flag was not given → preserve wgetrc value. --no-FOO flags
    // are handled separately below.
    if args.debug {
        config.debug = true;
    }
    if args.server_response {
        config.server_response = true;
    }
    if args.background {
        config.background = true;
    }
    // Only override wgetrc values when the CLI explicitly provides a value;
    // otherwise preserve the value loaded from wgetrc (GNU wget init.c
    // semantics: command-line overrides wgetrc, but absent CLI flags leave
    // wgetrc intact). For Option<T> fields, args.* is None when the flag
    // was not given, so we use .or() to keep the existing config value.
    if args.output_file.is_some() {
        config.output_file = args.output_file.clone();
    }
    if args.append_output.is_some() {
        config.append_output = args.append_output.clone();
    }
    // 审查 §4.2-H4：仅当 CLI 显式给值时覆盖——此前 clap 默认值
    // 无条件冲掉 wgetrc 的对应设置。
    if let Some(t) = args.tries {
        config.tries = t;
    }
    if args.retry_connrefused {
        config.retry_connrefused = true;
    }
    if args.retry_on_host_error {
        config.retry_on_host_error = true;
    }
    if !args.retry_on_http_error.is_empty() {
        config.retry_on_http_error = args.retry_on_http_error.clone();
    }

    if args.output_document.is_some() {
        config.output_document = args.output_document.clone();
    }
    if args.input_file.is_some() {
        config.input_filename = args.input_file.clone();
    }
    if args.force_html {
        config.force_html = true;
    }
    if args.directory_prefix.is_some() {
        config.dir_prefix = args.directory_prefix.clone();
    }
    if args.no_clobber {
        config.noclobber = true;
    }
    if args.unlink {
        config.unlink = true;
    }
    if args.backups.is_some() {
        config.backups = args.backups;
    }
    if args.continue_download {
        config.continue_download = true;
    }
    if args.start_pos.is_some() {
        config.start_position = args.start_pos;
        // GNU wget main.c:1773-1780: 同时指定 --start-pos 与 --continue
        // 时打印警告并禁用 --continue（start-pos 优先）。
        if args.continue_download {
            eprintln!(
                "{}",
                crate::i18n::translate("utwget.warning_start_pos_continue")
            );
            config.continue_download = false;
        }
    }
    if args.timestamping {
        config.timestamping = true;
    }

    if args.no_if_modified_since {
        config.if_modified_since = false;
    }
    if args.no_use_server_timestamps {
        config.use_server_timestamps = false;
    }

    if let Some(s) = &args.quota {
        // 审查 §3.4-A6/M7：非法值此前静默当"无限制"——wget 对非法
        // quota 报错退出（exit 2）。"inf"/0 显式表示无限制。
        if s.eq_ignore_ascii_case("inf") {
            config.quota = None;
        } else {
            config.quota = Some(
                ut_core::utils::parse_size_string(s)
                    .filter(|&q| q > 0)
                    .ok_or_else(|| format!("invalid quota value '{}'", s))?,
            );
        }
    }
    if let Some(s) = &args.limit_rate {
        if s.eq_ignore_ascii_case("inf") {
            config.limit_rate = None;
        } else {
            config.limit_rate = Some(
                ut_core::utils::parse_size_string(s)
                    .filter(|&r| r > 0)
                    .ok_or_else(|| format!("invalid limit-rate value '{}'", s))?,
            );
        }
    }

    if let Some(d) = args.wait {
        config.wait = safe_duration_f64(d);
    }
    if let Some(d) = args.wait_retry {
        config.wait_retry = safe_duration_f64(d);
    }
    if args.random_wait {
        config.random_wait = true;
    }
    if args.delete_after {
        config.delete_after = true;
    }
    if args.content_disposition {
        config.content_disposition = true;
    }
    if args.auth_no_challenge {
        config.auth_without_challenge = true;
    }
    config.concurrent_downloads = args.concurrency;

    if args.no_netrc {
        config.use_netrc = false;
    }

    config.http.user = args
        .http_user
        .clone()
        .or(args.user.clone())
        .or(config.http.user.take());
    let http_password = args
        .http_password
        .clone()
        .or(args.password.clone())
        .or_else(|| config.http.password.take().map(|p| p.as_str().to_string()))
        .map(ut_core::types::Secret::new);
    config.http.password = http_password;

    // Handle --ask-password: prompt for password interactively
    if args.ask_password && config.http.password.is_none() {
        if let Some(ref user) = config.http.user {
            config.http.password = prompt_password(&format!("Password for {}: ", user))
                .map(ut_core::types::Secret::new);
        } else {
            config.http.password = prompt_password("Password: ").map(ut_core::types::Secret::new);
        }
        // 审查 §4.3-M12：GNU main.c:1920-1922——提示后仍无密码 → 报错。
        if config.http.password.is_none() {
            return Err("cannot get password (empty response)".into());
        }
    }

    // Handle --use-askpass: use an external program to obtain credentials.
    // The askpass facility is only engaged when the user passes --use-askpass
    // (optionally with an explicit command). GNU wget does NOT consult the
    // WGET_ASKPASS/SSH_ASKPASS environment variables unless --use-askpass is
    // given, so we gate the whole path on the flag's presence.
    //
    // 审查 §4.3-M12：GNU use_askpass（main.c:1162-1188）用户名与密码
    // 都问（缺谁问谁）；程序失败/无输出 → 报错（main.c:1146-1152
    // "Error reading response from command" exit 1），此前静默继续无
    // 凭据裸跑。FTP 凭据同样填充（此前只覆盖 HTTP 密码）。
    if config.http.password.is_none() && args.use_askpass.is_some() {
        let program = resolve_askpass(args.use_askpass.as_deref())
            .ok_or_else(|| "no askpass program available".to_string())?;
        // 先问用户名（GNU use_askpass 顺序）。
        if config.http.user.is_none() {
            let name = run_askpass(&program, "Username: ")
                .ok_or_else(|| "Error reading response from askpass command".to_string())?;
            if !name.is_empty() {
                config.ftp.user = Some(name.clone());
                config.http.user = Some(name);
            }
        }
        let prompt = match config.http.user {
            Some(ref user) => format!("Password for {}: ", user),
            None => "Password: ".to_string(),
        };
        let pass = run_askpass(&program, &prompt)
            .ok_or_else(|| "Error reading response from askpass command".to_string())?;
        if !pass.is_empty() {
            config.ftp.password = Some(ut_core::types::Secret::new(pass.clone()));
            config.http.password = Some(ut_core::types::Secret::new(pass));
        }
    }

    // Only override wgetrc-loaded headers when the CLI explicitly passes
    // --header; otherwise keep the headers configured via wgetrc.
    if !args.header.is_empty() {
        // wget init.c cmd_spec_header / check_user_specified_header：
        // 空值重置头部列表；合法头部必须含 ':' 且冒号前有非空白字符、
        // 不含空白续行。非法头部报错并 exit 2（WGET_EXIT_PARSE_ERROR，
        // 实测 wget --header=InvalidNoColon exit 2）。
        let mut headers: Vec<String> = Vec::new();
        for h in &args.header {
            if h.is_empty() {
                headers.clear();
                continue;
            }
            if !crate::wgetrc::check_user_specified_header(h) {
                return Err(crate::i18n::translate_with_args(
                    "utwget.error_invalid_header",
                    &[("header", h.clone())],
                ));
            }
            headers.push(h.clone());
        }
        config.http.headers = headers;
    }
    // Only override user_agent/referer when the CLI flag is present.
    if args.user_agent.is_some() {
        config.http.user_agent = args.user_agent.clone();
    }
    if args.referer.is_some() {
        config.http.referer = args.referer.clone();
    }
    if args.save_headers {
        config.http.save_headers = true;
    }

    Ok(())
}
/// IRI、HTTP 头/方法/body、keep-alive 与缓存等 HTTP 语义选项。
fn apply_http_and_iri_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // IRI configuration
    if args.no_iri {
        config.iri.enabled = false;
    }
    if let Some(ref enc) = args.local_encoding {
        config.iri.locale = Some(enc.clone());
    }
    if let Some(ref enc) = args.remote_encoding {
        config.iri.remote_encoding = Some(enc.clone());
    }

    if args.save_headers {
        config.http.save_headers = true;
    }
    if args.content_on_error {
        config.http.content_on_error = true;
    }
    if args.https_only {
        config.http.https_only = true;
    }
    if args.http2 {
        config.http.force_http2 = true;
    }
    if args.http1_1 {
        config.http.force_http1_1 = true;
    }

    if args.no_http_keep_alive || args.http_keep_alive {
        if args.no_http_keep_alive {
            config.http.keep_alive = false;
        }
        if args.http_keep_alive {
            config.http.keep_alive = true;
        }
    }

    // --no-cache: send Cache-Control: no-cache + Pragma: no-cache
    // Positive forms of default-on flags (--cache etc.) are no-ops vs the
    // default but are wired for explicitness and future-proofing
    // (report 9.1-6: declared-but-unread fields).
    if args.cache {
        config.http.no_cache = false;
    }
    if args.no_cache {
        config.http.no_cache = true;
    }

    if let Some(ref method) = args.method {
        // 审查 §4.3-M9：非法方法报错（此前 if let Ok 静默丢弃 → 按
        // GET 发出；wgetrc 路径同一选项却报错）。
        let m = method.parse().map_err(|_| {
            format!(
                "Invalid method '{}' (expected GET, POST, PUT, PATCH, DELETE or HEAD)",
                method
            )
        })?;
        config.http.method = Some(m);
    }

    // --post-data / --post-file and --body-data / --body-file validation
    // and auto-method-setting, mirroring GNU wget main.c:1833-1893.
    //
    // post_data/post_file are mutually exclusive with each other and with
    // --method. They auto-set method=POST and feed the body.
    // body_data/body_file are mutually exclusive with each other and require
    // --method to be set explicitly.
    let has_post = args.post_data.is_some() || args.post_file.is_some();
    let has_body = args.body_data.is_some() || args.body_file.is_some();

    if has_post {
        if args.post_data.is_some() && args.post_file.is_some() {
            return Err(crate::i18n::translate("utwget.error_post_data_and_file"));
        }
        if config.http.method.is_some() {
            return Err(crate::i18n::translate("utwget.error_post_and_method"));
        }
        // Auto-set method=POST (main.c:1879)
        config.http.method = Some(ut_core::types::HttpMethod::Post);
    }

    if has_body {
        if config.http.method.is_none() {
            return Err(crate::i18n::translate("utwget.error_body_requires_method"));
        }
        if args.body_data.is_some() && args.body_file.is_some() {
            return Err(crate::i18n::translate("utwget.error_body_data_and_file"));
        }
    }

    if let Some(ref post_data) = args.post_data {
        config.http.post_data = Some(post_data.as_bytes().to_vec());
    }
    if let Some(ref post_file) = args.post_file {
        config.http.post_file = Some(post_file.clone());
    }
    if let Some(ref body_data) = args.body_data {
        config.http.body_data = Some(body_data.as_bytes().to_vec());
    }
    if let Some(ref body_file) = args.body_file {
        config.http.body_file = Some(body_file.clone());
    }

    if let Some(ref page) = args.default_page {
        config.http.default_page = page.clone();
    }

    config.ftp.user = args
        .ftp_user
        .clone()
        .or(args.user.clone())
        .or(config.ftp.user.take());
    let ftp_password = args
        .ftp_password
        .clone()
        .or(args.password.clone())
        .or_else(|| config.ftp.password.take().map(|p| p.as_str().to_string()))
        .map(ut_core::types::Secret::new);
    config.ftp.password = ftp_password;

    if args.no_passive_ftp {
        config.ftp.passive = false;
    }
    if args.no_glob {
        config.ftp.glob = false;
    }
    if args.retr_symlinks {
        config.ftp.retrieve_symlinks = true;
    }
    if args.no_remove_listing {
        config.ftp.remove_listing = false;
    }
    if args.follow_ftp {
        config.ftp.follow_ftp = true;
    }

    Ok(())
}
/// TLS（证书/协议版本/pinnedpubkey/CRL）与 FTP/FTPS 选项。
fn apply_tls_and_ftp_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // FTPS options
    if args.ftps_implicit {
        config.ftp.ftps_implicit = true;
    }
    if args.ftps_resume_ssl {
        config.ftp.ftps_resume_ssl = true;
    }
    if args.ftps_clear_data_connection {
        config.ftp.ftps_clear_data = true;
    }
    if args.ftps_fallback_to_ftp {
        config.ftp.ftps_fallback = true;
    }
    // --htmlify（GNU main.c:342）：显式 on/off 前的形式——置 false
    // 即关闭（htmlify 默认 true）。
    if args.htmlify {
        config.ftp.htmlify = true;
    }

    if args.no_check_certificate {
        config.tls.check_certificate = ut_core::CheckCertMode::Off;
        // 代码审查 P1 #2.4：在 CLI 设置点也加 stderr warning（log::warn! 在 -q 模式下被静音，
        // 但 --no-check-certificate 是用户应该始终意识到后果的安全开关）
        eprintln!(
            "utwget: WARNING: TLS certificate verification disabled (--no-check-certificate). \
                   The connection will be vulnerable to man-in-the-middle attacks."
        );
    }
    if args.certificate.is_some() {
        config.tls.cert_file = args.certificate.clone();
    }
    if args.private_key.is_some() {
        config.tls.private_key = args.private_key.clone();
    }
    if args.ca_certificate.is_some() {
        config.tls.ca_cert = args.ca_certificate.clone();
    }
    if args.ca_directory.is_some() {
        config.tls.ca_directory = args.ca_directory.clone();
    }
    if args.crl_file.is_some() {
        config.tls.crl_file = args.crl_file.clone();
    }
    if args.pinnedpubkey.is_some() {
        config.tls.pinned_pubkey = args.pinnedpubkey.clone();
    }
    if args.ciphers.is_some() {
        config.tls.ciphers = args.ciphers.clone();
    }

    // Apply certificate/private-key type options
    if let Some(ref ct) = args.certificate_type {
        // 审查 §4.3-M9：非法取值报错（此前静默回落 Pem）。
        config.tls.cert_type = match ct.to_ascii_lowercase().as_str() {
            "pem" => ut_core::types::KeyFileType::Pem,
            "asn1" => ut_core::types::KeyFileType::Asn1,
            "der" => ut_core::types::KeyFileType::Der,
            _ => {
                return Err(format!(
                    "Invalid certificate type '{}' (expected pem, asn1 or der)",
                    ct
                ))
            }
        };
    }
    if let Some(ref pt) = args.private_key_type {
        // 审查 §4.3-M9：非法取值报错（此前静默回落 Pem）。
        config.tls.private_key_type = match pt.to_ascii_lowercase().as_str() {
            "pem" => ut_core::types::KeyFileType::Pem,
            "asn1" => ut_core::types::KeyFileType::Asn1,
            "der" => ut_core::types::KeyFileType::Der,
            _ => {
                return Err(format!(
                    "Invalid private-key type '{}' (expected pem, asn1 or der)",
                    pt
                ))
            }
        };
    }

    if let Some(ref sp) = args.secure_protocol {
        if let Ok(p) = crate::value_parsers::parse_secure_protocol(sp) {
            config.tls.secure_protocol = p;
        } else {
            // wget accepts the legacy values at the CLI and fails at
            // handshake with "The given SSL/TLS method is not supported"
            // (gnutls.c). Surface the same message instead of a bare
            // "invalid value" so users understand the method is gone,
            // not mistyped. TLS 1.0/1.1 在 rustls 中不受支持，此前被
            // 静默映射为 TLS 1.2——对显式请求的静默改写（审查安全2），
            // 现在与 sslv2/v3 一样硬报错。
            return Err(format!(
                "The given SSL/TLS method is not supported: --secure-protocol={} \
                 (minimum supported is TLS 1.2; use auto, pfs, tlsv1_2 or tlsv1_3)",
                sp
            ));
        }
    }

    if args.recursive {
        config.recursive.enabled = true;
    }
    // -l 0 means unlimited depth (like original wget), so set to None.
    // clap's default_value is "5" (wget's own default), so args.level is
    // always populated and needs no default-detection guard — the previous
    // `if args.level != 1` guard silently discarded an explicit `-l 1`.
    if let Some(l) = args.level {
        config.recursive.max_level = if l == 0 { None } else { Some(l) };
    }
    if args.page_requisites {
        config.page_requisites = true;
    }

    Ok(())
}
/// 递归下载：-r/-l/-p/-np/-H/-I/-X/accept-reject 等。
fn apply_recursive_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // GNU wget (main.c:1620-1626): when -p is given without -r, set
    // reclevel=0 (only download the starting page and its inline
    // requisites).  The recursive flag itself is NOT set (to avoid
    // confusing the FTP code), but retrieve_tree is still called.
    // We handle this by checking page_requisites in the run dispatch.
    if args.page_requisites && !args.recursive {
        config.recursive.max_level = Some(0);
    }

    if args.span_hosts {
        config.recursive.span_hosts = true;
    }
    if args.no_parent {
        config.recursive.no_parent = true;
    }
    if args.relative {
        config.recursive.relative_only = true;
    }
    if args.spider {
        config.recursive.spider = true;
    }

    if args.ignore_length {
        config.ignore_length = true;
    }
    if args.ignore_case {
        config.ignore_case = true;
    }

    if args.xattr {
        config.xattr = true;
    }
    if args.preserve_permissions {
        config.preserve_permissions = true;
    }

    if let Some(ref tags) = args.follow_tags {
        config.recursive.follow_tags = tags.split(',').map(String::from).collect();
    }
    if let Some(ref tags) = args.ignore_tags {
        config.recursive.ignore_tags = tags.split(',').map(String::from).collect();
    }
    if let Some(ref tags) = args.reject_tags {
        let reject: Vec<String> = tags.split(',').map(String::from).collect();
        config.recursive.ignore_tags.extend(reject);
    }
    if let Some(ref patterns) = args.accept {
        config.recursive.accept_patterns = patterns.split(',').map(String::from).collect();
    }
    if let Some(ref patterns) = args.reject {
        config.recursive.reject_patterns = patterns.split(',').map(String::from).collect();
    }
    // --regex-type: store the flavor. Validation happens in
    // validate_regex_type (called from main) since apply_args cannot
    // fail (report 9.1-2).
    if let Some(ref rt) = args.regex_type {
        config.recursive.regex_type = Some(rt.clone());
    }
    if let Some(ref r) = args.accept_regex {
        config.recursive.accept_regex = Some(r.clone());
    }
    if let Some(ref r) = args.reject_regex {
        config.recursive.reject_regex = Some(r.clone());
    }
    if let Some(ref domains) = args.domains {
        config.recursive.domains = domains.split(',').map(String::from).collect();
    }
    if let Some(ref domains) = args.exclude_domains {
        config.recursive.exclude_domains = domains.split(',').map(String::from).collect();
    }
    if let Some(ref dirs) = args.include_directories {
        config.recursive.include_directories = dirs.split(',').map(String::from).collect();
    }
    if let Some(ref dirs) = args.exclude_directories {
        config.recursive.exclude_directories = dirs.split(',').map(String::from).collect();
    }

    if args.use_robots == Some(false) {
        config.recursive.use_robots = false;
    }
    // 审查 P2-3.7：--robots 死选项接线——此前 args.robots 声明后全库
    // 无消费者，帮助文本宣称 "on, off, or server-specific"。GNU 的
    // robots 变量是布尔（init.c "robots" → opt.use_robots）。
    if let Some(ref robots) = args.robots {
        match robots.to_ascii_lowercase().as_str() {
            "on" | "yes" | "1" => config.recursive.use_robots = true,
            "off" | "no" | "0" => config.recursive.use_robots = false,
            other => {
                return Err(format!(
                "invalid --robots value '{}'; expected on or off (the robots variable is boolean)",
                other
            ))
            }
        }
    }

    if args.convert_links {
        config.convert_links = true;
    }
    if args.convert_file_only {
        config.convert_file_only = true;
    }
    if args.backup_converted {
        config.backup_converted = true;
    }
    if args.adjust_extension {
        config.adjust_extension = true;
    }
    if args.html_extension {
        config.adjust_extension = true;
    }

    if args.mirror {
        // --mirror is equivalent to -N -r -l inf --no-remove-listing in GNU wget
        // (see init.c: cmd_spec_mirror). Do NOT add -k, -p, -c, or change
        // use_robots here — those are independent options in GNU wget.
        config.recursive.enabled = true;
        config.timestamping = true;
        config.recursive.max_level = None; // Infinite recursion (-l inf)
        config.ftp.remove_listing = false; // --no-remove-listing
    }
    Ok(())
}
/// 网络层：超时族、DNS 缓存、绑定地址、并发、重定向上限等。
fn apply_network_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    if let Some(m) = args.max_redirect {
        config.max_redirect = m;
    }

    if let Some(s) = args.timeout {
        if let Some(t) = safe_duration_f64(s) {
            // GNU wget cmd_spec_timeout (init.c:1771-1780): --timeout sets
            // ALL three timeouts at once. Without this, the default
            // read_timeout=900 (init.c:423) would swallow -T entirely —
            // the .or() fallbacks never fire because read_timeout is
            // always Some. The individual --connect-timeout/
            // --read-timeout/--dns-timeout options applied just below
            // override their own dimension.
            config.timeout = Some(t);
            config.connect_timeout = Some(t);
            config.read_timeout = Some(t);
            config.dns_timeout = Some(t);
        }
    }
    if let Some(s) = args.connect_timeout {
        config.connect_timeout = safe_duration_f64(s);
        // 审查 §4.5-A5：同步 TLS 握手同样以 --connect-timeout 兜底。
        config.tls.connect_timeout = config.connect_timeout;
    }
    if let Some(s) = args.read_timeout {
        config.read_timeout = safe_duration_f64(s);
    }
    if let Some(s) = args.dns_timeout {
        config.dns_timeout = safe_duration_f64(s);
    }
    if args.no_dns_cache {
        config.no_dns_cache = true;
    }

    if args.no_cookies {
        config.cookie.enabled = false;
    }
    if args.load_cookies.is_some() {
        config.cookie.input_file = args.load_cookies.clone();
    }
    if args.save_cookies.is_some() {
        config.cookie.output_file = args.save_cookies.clone();
    }
    if args.keep_session_cookies {
        config.cookie.keep_session_cookies = true;
    }

    #[cfg(feature = "hsts")]
    {
        if args.no_hsts {
            config.hsts.enabled = false;
        }
        if args.hsts_file.is_some() {
            config.hsts.file = args.hsts_file.clone();
        }
    }

    // 审查 §5.8：-Y on/off（GNU proxy__compat 的 deprecated 短选项）。
    if let Some(ref compat) = args.proxy_compat {
        config.proxy.use_proxy = !compat.eq_ignore_ascii_case("off")
            && !compat.eq_ignore_ascii_case("no")
            && compat != "0";
    }
    if args.use_proxy == Some(false) || args.no_proxy {
        config.proxy.use_proxy = false;
    }
    // Precedence (GNU wget semantics): CLI flag > wgetrc value > environment
    // variable. The wgetrc loader may have set proxy_* from the `http_proxy`
    // / `https_proxy` / `ftp_proxy` wgetrc commands; we preserve that value
    // when neither a CLI flag nor an environment variable is present.
    config.proxy.http_proxy = args
        .http_proxy
        .clone()
        .or(config.proxy.http_proxy.take())
        .or_else(|| std::env::var("http_proxy").ok())
        .or_else(|| std::env::var("HTTP_PROXY").ok());
    config.proxy.https_proxy = args
        .https_proxy
        .clone()
        .or(config.proxy.https_proxy.take())
        .or_else(|| std::env::var("https_proxy").ok())
        .or_else(|| std::env::var("HTTPS_PROXY").ok());
    config.proxy.ftp_proxy = args
        .ftp_proxy
        .clone()
        .or(config.proxy.ftp_proxy.take())
        .or_else(|| std::env::var("ftp_proxy").ok())
        .or_else(|| std::env::var("FTP_PROXY").ok());
    if args.proxy_user.is_some() {
        config.proxy.proxy_user = args.proxy_user.clone();
    }
    if args.proxy_password.is_some() {
        config.proxy.proxy_password = args.proxy_password.clone().map(ut_core::types::Secret::new);
    }

    // Read the no_proxy environment variable (comma-separated list of hosts
    // to bypass proxy), matching GNU wget init.c:416-418.
    if config.proxy.no_proxy.is_empty() {
        if let Ok(np) = std::env::var("no_proxy") {
            if !np.is_empty() && np != "*" {
                config.proxy.no_proxy = np
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }

    if args.no_host_directories {
        config.no_host_directories = true;
    }
    if args.protocol_directories {
        config.protocol_directories = true;
    }
    if args.no_directories {
        config.no_directories = true;
    }
    if args.force_directories {
        config.force_directories = true;
    }
    if let Some(c) = args.cut_dirs {
        config.cut_dirs = c;
    }

    if args.bind_address.is_some() {
        config.bind_address = args.bind_address.clone();
    }
    if args.inet4_only {
        config.force_ipv4 = true;
    }
    if args.inet6_only {
        config.force_ipv6 = true;
    }

    // Handle compression options
    #[cfg(feature = "compression")]
    {
        if args.no_compression {
            config.compression = ut_core::types::CompressionMode::None;
        } else if let Some(ref mode) = args.compression {
            config.compression = match mode.to_ascii_lowercase().as_str() {
                "auto" => ut_core::types::CompressionMode::Auto,
                "gzip" => ut_core::types::CompressionMode::Gzip,
                "none" => ut_core::types::CompressionMode::None,
                _ => {
                    return Err(format!("unrecognized compression type '{}'", mode));
                }
            };
        }
    }

    if let Some(ref family) = args.prefer_family {
        // Shared parser（审查 §3.2）；审查 §4.3-M9：非法取值报错
        // （此前 unwrap_or 静默回落 Unspecified，用户以为偏好生效）。
        config.prefer_family = crate::value_parsers::parse_address_family(family)?;
    }

    // --base: base URL for relative links in -i/-F input files (GNU wget
    // init.c: base is applied to input-file URL resolution). Report 9.1-1:
    // previously defined but never consumed.
    if let Some(ref base) = args.base {
        config.base_url = Some(base.clone());
    }

    Ok(())
}
/// WARC 记录选项。
fn apply_warc_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // WARC configuration
    if args.warc_file.is_some()
        || args.warc_cdx
        || args.warc_dedup.is_some()
        || args.warc_compression
        || args.warc_digests
    {
        config.warc.enabled = true;
        if args.warc_file.is_some() {
            config.warc.filename = args.warc_file.clone();
        }
        if args.warc_maxsize.is_some() {
            config.warc.max_size = args.warc_maxsize.as_deref().and_then(parse_warc_maxsize);
        }
        config.warc.cdx = args.warc_cdx;
        config.warc.keep_log = args.warc_keep_log;
        config.warc.compression = args.warc_compression;
        config.warc.digests = args.warc_digests;
        if args.warc_temp_dir.is_some() {
            config.warc.tempdir = args.warc_temp_dir.clone();
        }
        if !args.warc_header.is_empty() {
            config.warc.user_headers = args.warc_header.clone();
        }
        // --warc-dedup=FILE: load the CDX file for revisit deduplication.
        if let Some(ref dedup_file) = args.warc_dedup {
            config.warc.cdx_dedup_filename = Some(dedup_file.clone());
        }
    }
    // WARC negation options
    if args.no_warc_compression {
        config.warc.compression = false;
    }
    if args.no_warc_digests {
        config.warc.digests = false;
    }
    if args.no_warc_keep_log {
        config.warc.keep_log = false;
    }

    Ok(())
}
/// Metalink 选项。
fn apply_metalink_options(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // Metalink configuration
    if args.metalink || args.metalink_over_http || args.input_metalink.is_some() {
        config.metalink.enabled = true;
        config.metalink.over_http = args.metalink_over_http;
        if args.input_metalink.is_some() {
            config.metalink.input_file = args.input_metalink.clone();
        }
        config.metalink.preferred_location = args.preferred_location.clone();
        config.metalink.preferred_protocols = args.preferred_protocols.clone();
        // 审查 §5.2-a：--metalink-index 消费（此前缺失）。
        config.metalink.index = args.metalink_index;
    }

    // --progress may carry colon params (bar:force, dot:bytes=N...); the
    // force_noscroll override applies on top of the tty detection (8.3-4).
    // 审查 §4.2-H4：--progress 未给出时不覆盖 wgetrc 的 progress
    // 样式（此前默认 "bar" 无条件冲掉）。force_noscroll 的默认计算
    // （--show-progress 与 tty 状态）不受影响。
    let force_override = args
        .progress
        .as_ref()
        .and_then(|p| parse_progress_style_full(p).ok().and_then(|r| r.1));
    if let Some(ref p) = args.progress {
        config.progress.style = parse_progress_style_full(p)?.0;
    }
    // 8.3-4: `bar:force` 等显式 force 参数优先于 tty 探测；未给出时
    // 默认按 --show-progress 与 tty 状态决定。
    config.progress.force_noscroll =
        force_override.unwrap_or(!args.show_progress || !io::stderr().is_terminal());

    // Apply --restrict-file-names (comma-separated list of restrictions)
    if let Some(ref rfn) = args.restrict_file_names {
        parse_restrict_file_names(rfn, config)?;
    }

    // Apply --report-speed
    if let Some(ref rs) = args.report_speed {
        // GNU cmd_spec_report_speed（init.c）：只接受 bits，其余报错
        // （此前任意非 bits 值静默按 bytes）。
        if !rs.eq_ignore_ascii_case("bits") {
            return Err(format!(
                "Invalid report-speed value '{}' (expected bits)",
                rs
            ));
        }
        config.report_bps = true;
    }

    // 审查 §5.8：GNU 已知但 utwget 未实现/过时的 CLI 选项——接受并
    // 告警忽略（不按未知选项 fatal），与 wgetrc 的 KEY_ACCEPT_IGNORE
    // 同型。
    // 审查 P1-2.6：--keep-badhash 接线（此前 no-op）——校验失败的
    // metalink 下载保留为 <name>.badhash（GNU badhash_suffix）。
    if args.keep_badhash {
        config.metalink.keep_badhash = true;
    }
    if args.egd_file.is_some() {
        eprintln!("utwget: warning: --egd-file is obsolete (modern OpenSSL removed EGD support); ignoring.");
    }
    if args.random_file.is_some() {
        eprintln!("utwget: warning: --random-file is obsolete; ignoring.");
    }
    if let Some(ref ds) = args.dot_style {
        eprintln!(
            "utwget: warning: --dot-style is deprecated (use --progress=dot:STYLE); ignoring."
        );
        let _ = ds;
    }
    if args.bind_dns_address.is_some() {
        eprintln!("utwget: warning: --bind-dns-address is recognized but not supported (c-ares resolver not compiled in); ignoring.");
    }
    if args.dns_servers.is_some() {
        eprintln!("utwget: warning: --dns-servers is recognized but not supported (c-ares resolver not compiled in); ignoring.");
    }

    // Apply --trust-server-names
    if args.trust_server_names {
        config.trust_server_names = true;
    }

    // Apply --block-private-redirects (SSRF protection, utwget extension)
    if args.block_private_redirects {
        config.block_private_redirects = true;
    }

    if args.reject_log.is_some() {
        config.reject_log = args.reject_log.clone();
    }

    Ok(())
}
/// --no-FOO 取反旗标（由 rearrange_args 预处理生成），必须在
/// 所有正向旗标之后应用以保持 wget 语义。
fn apply_no_foo_negations(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // ---- Handle --no-FOO negation flags (preprocessed from --no-foo) ----
    // GNU wget auto-generates --no-FOO for every boolean option. These hidden
    // flags are produced by rearrange_args and set the corresponding config
    // field to false, overriding both the default and any wgetrc value.
    // Field paths must match the struct hierarchy in core/src/config.rs.
    if args._no_recursive {
        config.recursive.enabled = false;
    }
    if args._no_quiet {
        config.quiet = false;
        config.verbose = 1;
    }
    if args._no_debug {
        config.debug = false;
    }
    if args._no_background {
        config.background = false;
    }
    if args._no_timestamping {
        config.timestamping = false;
    }
    if args._no_continue {
        config.continue_download = false;
    }
    if args._no_page_requisites {
        config.page_requisites = false;
    }
    if args._no_convert_links {
        config.convert_links = false;
    }
    if args._no_backup_converted {
        config.backup_converted = false;
    }
    if args._no_convert_file_only {
        config.convert_file_only = false;
    }
    if args._no_delete_after {
        config.delete_after = false;
    }
    if args._no_content_disposition {
        config.content_disposition = false;
    }
    if args._no_auth_no_challenge {
        config.auth_without_challenge = false;
    }
    if args._no_content_on_error {
        config.http.content_on_error = false;
    }
    if args._no_save_headers {
        config.http.save_headers = false;
    }
    if args._no_https_only {
        config.http.https_only = false;
    }
    if args._no_span_hosts {
        config.recursive.span_hosts = false;
    }
    if args._no_relative {
        config.recursive.relative_only = false;
    }
    if args._no_protocol_directories {
        config.protocol_directories = false;
    }
    if args._no_force_directories {
        config.force_directories = false;
    }
    if args._no_retr_symlinks {
        config.ftp.retrieve_symlinks = false;
    }
    if args._no_retry_connrefused {
        config.retry_connrefused = false;
    }
    if args._no_retry_on_host_error {
        config.retry_on_host_error = false;
    }
    if args._no_spider {
        config.recursive.spider = false;
    }
    if args.strict_comments {
        // 审查 §5.1-中3：--strict-comments 静默 no-op 告警——lol_html
        // 只支持浏览器宽松规则（C 版 MHT_STRICT_COMMENTS 真实改变
        // 解析行为）；至少显式告知用户该开关不生效。
        eprintln!("utwget: WARNING: --strict-comments is not effective: the HTML rewriter (lol_html) only implements browser-lenient comment rules.");
        config.recursive.strict_comments = true;
    }
    if args._no_strict_comments {
        config.recursive.strict_comments = false;
    }
    if args._no_trust_server_names {
        config.trust_server_names = false;
    }
    if args._no_unlink {
        config.unlink = false;
    }
    if args._no_xattr {
        config.xattr = false;
    }
    if args._no_preserve_permissions {
        config.preserve_permissions = false;
    }
    if args._no_backups {
        config.backups = None;
    }
    if args._no_follow_ftp {
        config.ftp.follow_ftp = false;
    }
    // show_progress maps to progress.force_noscroll logic; skip for now.
    let _ = args._no_show_progress;
    if args._no_keep_session_cookies {
        config.cookie.keep_session_cookies = false;
    }
    if args._no_parent {
        config.recursive.no_parent = false;
    }
    if args._no_clobber {
        config.noclobber = false;
    }
    if args._no_directories {
        config.no_directories = false;
    }
    if args._no_host_directories {
        config.no_host_directories = false;
    }
    if args._no_remove_listing {
        config.ftp.remove_listing = true;
    }
    if args._no_glob {
        config.ftp.glob = true;
    }
    if args._no_passive_ftp {
        config.ftp.passive = false;
    }
    if args._no_check_certificate {
        config.tls.check_certificate = ut_core::types::CheckCertMode::On;
    }
    if args._no_iri {
        config.iri.enabled = false;
    }
    if args._no_netrc {
        config.use_netrc = false;
    }
    if args.netrc {
        config.use_netrc = true;
    }
    let _ = args.glob; // glob=true is the default; --no-glob handled above

    if args._no_cache {
        config.http.no_cache = true;
    }
    if args._no_use_server_timestamps {
        config.use_server_timestamps = true;
    }
    if args._no_if_modified_since {
        config.if_modified_since = true;
    }
    if args._no_cookies {
        config.cookie.enabled = true;
    }
    if args._no_hsts {
        config.hsts.enabled = true;
    }
    if args.hsts {
        config.hsts.enabled = true;
    }

    // ── 审查 §3.4-A7/M19：正向旗标显式消费 ──
    // 这些 default-on 选项的正向形式此前从未被读取（编译器静默、
    // 未来改默认值即成 bug）。全部映射到对应的 config 字段。
    // 审查 P2-3.16：--clobber/--parent 为 optional_argument——
    // None = 未给出，Some(true) = --clobber（on），Some(false) =
    // --clobber=off（≡ --no-clobber）。
    if args.clobber == Some(true) {
        config.noclobber = false;
    }
    if args.clobber == Some(false) {
        config.noclobber = true;
    }
    if args.parent == Some(true) {
        config.recursive.no_parent = false;
    }
    if args.parent == Some(false) {
        config.recursive.no_parent = true;
    }
    if args.host_directories {
        config.no_host_directories = false;
    }
    if args.directories {
        config.no_directories = false;
    }
    if args.passive_ftp {
        config.ftp.passive = true;
    }
    if args.cookies {
        config.cookie.enabled = true;
    }
    if args.dns_cache {
        config.no_dns_cache = false;
    }
    if args.if_modified_since {
        config.if_modified_since = true;
    }
    if args.use_server_timestamps {
        config.use_server_timestamps = true;
    }
    if args.iri {
        config.iri.enabled = true;
    }
    if args.check_certificate {
        config.tls.check_certificate = ut_core::types::CheckCertMode::On;
    }
    if args.remove_listing {
        config.ftp.remove_listing = true;
    }
    if args.proxy {
        config.proxy.use_proxy = true;
    }
    Ok(())
}

/// Parse `--progress` values including the colon-parameter forms GNU wget
/// supports (report 8.3-4):
///
/// - `bar[:[force|noscroll]]`
/// - `dot[:default|binary|mega|bytes=N[,spacing[,lines]]]`
///
/// Returns the style plus a `force_noscroll` override (`None` = leave the
/// tty-based default).
///
/// 审查 §4.3-M9：非法类型报错（GNU cmd_spec_progress init.c:1628
/// "Invalid progress type" → exit 2）——此前未知值静默回落 Bar。
pub fn parse_progress_style_full(
    s: &str,
) -> Result<(ut_core::ProgressStyle, Option<bool>), String> {
    let lowered = s.to_ascii_lowercase();
    let (kind, params) = match lowered.split_once(':') {
        Some((k, p)) => (k, Some(p)),
        None => (lowered.as_str(), None),
    };

    match kind {
        "bar" => {
            // bar:force → draw even on non-tty (override = Some(false):
            // force_noscroll cleared); bar:noscroll → Some(true).
            let force = params.map(|p| !p.split(',').any(|t| t.trim() == "force"));
            Ok((ut_core::ProgressStyle::Bar, force))
        }
        "dot" | "d" => {
            let mut style = ut_core::ProgressStyle::Dot {
                bytes_per_dot: 1024,
                dots_per_line: 50,
                spacing: 10,
            };
            if let Some(p) = params {
                // dot:default | dot:binary | dot:mega | dot:bytes=N[,spacing[,lines]]
                if let Some(rest) = p.strip_prefix("bytes=") {
                    let mut it = rest.split(',');
                    if let Some(n) = it.next().and_then(|v| v.parse::<usize>().ok()) {
                        let spacing = it.next().and_then(|v| v.parse::<usize>().ok());
                        let lines = it.next().and_then(|v| v.parse::<usize>().ok());
                        style = ut_core::ProgressStyle::Dot {
                            bytes_per_dot: n,
                            dots_per_line: lines.unwrap_or(50),
                            spacing: spacing.unwrap_or(10),
                        };
                    }
                } else if p.contains("binary") {
                    // 审查 §5.4-高1：GNU progress.c:516-522——8192/16/48。
                    style = ut_core::ProgressStyle::Dot {
                        bytes_per_dot: 8192,
                        dots_per_line: 48,
                        spacing: 16,
                    };
                } else if p.contains("mega") {
                    // GNU progress.c:524-530——65536/8/48。
                    style = ut_core::ProgressStyle::Dot {
                        bytes_per_dot: 65536,
                        dots_per_line: 48,
                        spacing: 8,
                    };
                } else if p.contains("giga") {
                    // 审查 §5.4-高1：dot:giga 此前完全未实现——GNU
                    // progress.c:532-537——1M/8/32。
                    style = ut_core::ProgressStyle::Dot {
                        bytes_per_dot: 1 << 20,
                        dots_per_line: 32,
                        spacing: 8,
                    };
                }
                // dot:default and anything else keep the defaults.
            }
            Ok((style, None))
        }
        "none" | "silent" => Ok((ut_core::ProgressStyle::Silent, None)),
        "verbose" | "v" => Ok((ut_core::ProgressStyle::Verbose, None)),
        other => Err(format!("Invalid progress type: {}", other)),
    }
}

/// Apply `--execute` commands to a configuration object.
///
/// Each command in the slice is expected to be a `key=value` pair. If the value
/// is `"on"` or `"off"` it is treated as a boolean toggle; otherwise it is
/// treated as a string assignment. Delegates to `WgetrcParser` for the actual
/// application logic.
///
/// # Arguments
/// * `config` — The mutable configuration to modify.
/// * `commands` — The list of `key=value` command strings from `--execute`.
pub fn apply_execute_commands(
    config: &mut ut_core::Config,
    commands: &[String],
) -> Result<(), String> {
    for cmd in commands {
        let parts: Vec<&str> = cmd.splitn(2, '=').collect();
        if parts.len() != 2 {
            // GNU wget: invalid --execute command (no '=') → exit 2
            return Err(format!(
                "invalid --execute command \"{}\" (expected key=value)",
                cmd
            ));
        }
        let key = parts[0].trim();
        let value = parts[1].trim();
        // GNU wget accepts on/yes/1 → true, off/no/0 → false
        let v = value.trim();
        let is_true = v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("yes") || v == "1";
        let is_false = v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("no") || v == "0";
        let result = if is_true || is_false {
            crate::wgetrc::WgetrcParser::apply_onoff(key, is_true, config)
        } else {
            crate::wgetrc::WgetrcParser::apply_set(key, value, config)
        };
        if let Err(e) = result {
            // GNU wget exits with WGET_EXIT_PARSE_ERROR (2) on unknown
            // --execute commands. Propagate the error instead of silently
            // discarding it.
            return Err(format!("--execute \"{}\": {}", cmd, e));
        }
    }
    Ok(())
}

/// 审查 §4.2-H6：互斥/组合 sanity check（GNU wget main.c:1600-1930）。
///
/// 在全部选项（wgetrc + CLI + -e）应用后运行；致命冲突返回 `Err`
/// （GNU exit WGET_EXIT_GENERIC_ERROR，即 main.c 各 check 的
/// print_usage + exit 1），可调和的组合打警告并按 GNU 语义禁用其一。
///
/// 此前 utwget 全部缺失（唯一 clap 冲突是 -q/-v）。
pub fn sanity_checks(config: &mut ut_core::Config, args: &Args) -> Result<(), String> {
    // 审查 P1-2.3：SOCKS 代理 scheme（socks4/socks5）不被支持——
    // 在全部选项应用后（CLI/wgetrc/env/-e）检查最终配置值，任何
    // socks 前缀的代理设置即报错（此前检索期剥掉前缀静默按 HTTP
    // CONNECT 处理，用户得到完全错误且无解释的行为）。
    for (label, proxy) in [
        ("http-proxy", config.proxy.http_proxy.as_deref()),
        ("https-proxy", config.proxy.https_proxy.as_deref()),
        ("ftp-proxy", config.proxy.ftp_proxy.as_deref()),
    ] {
        let Some(p) = proxy else { continue };
        let pl = p.to_ascii_lowercase();
        if [
            "socks4://",
            "socks4a://",
            "socks5://",
            "socks5h://",
            "socks://",
        ]
        .iter()
        .any(|s| pl.starts_with(s))
        {
            return Err(format!(
                "utwget: {} '{}' uses a SOCKS scheme (socks4/socks5), which is not supported; \
                 configure an HTTP proxy instead (http://host:port)",
                label, p
            ));
        }
    }

    // main.c:1603-1612: -nc 与 -k/--convert-file-only → 警告并禁用 -nc。
    if config.noclobber && (config.convert_links || config.convert_file_only) {
        let which = if config.convert_links {
            "--convert-links"
        } else {
            "--convert-file-only"
        };
        eprintln!(
            "utwget: Both --no-clobber and {} were specified, only {} will be used.",
            which, which
        );
        config.noclobber = false;
    }

    // main.c:1617-1618: --spider/--delete-after → 强制 no-dirstruct。
    if config.recursive.spider || args.delete_after {
        config.no_directories = true;
    }

    // main.c:1620-1628: -p 无 -r → reclevel=0 + dirstruct=1。
    if args.page_requisites && !args.recursive {
        config.recursive.max_level = Some(0);
        if !config.no_directories {
            config.force_directories = true;
        }
    }

    // main.c:1646-1652: -N + -nc → exit。
    if config.timestamping && config.noclobber {
        return Err("Can't timestamp and not clobber old files at the same time.".to_string());
    }

    // main.c:1653-1661: -4 + -6 → exit。
    if args.inet4_only && args.inet6_only {
        return Err("Cannot specify both --inet4-only and --inet6-only.".to_string());
    }

    // main.c:1662-1694 + 2007-2018: -O 组合族。
    if let Some(ref doc) = config.output_document {
        if (config.convert_links || config.convert_file_only)
            && (args.urls.len() > 1 || args.page_requisites || args.recursive)
        {
            return Err(
                "Cannot specify both -k or --convert-file-only and -O if multiple URLs are given, or in combination with -p or -r. See the manual for details."
                    .to_string(),
            );
        }
        if args.page_requisites || args.recursive {
            eprintln!(
                "utwget: WARNING: combining -O with -r or -p will mean that all downloaded content\nwill be placed in the single file you specified.\n"
            );
        }
        if config.timestamping {
            eprintln!(
                "utwget: WARNING: timestamping does nothing in combination with -O. See the manual\nfor details.\n"
            );
            config.timestamping = false;
        }
        if config.noclobber && std::path::Path::new(doc).exists() {
            return Err(format!(
                "File {} already there; not retrieving.",
                doc.display()
            ));
        }
        if doc.as_os_str() == "-"
            && (config.convert_links
                || config.convert_file_only
                || args.recursive
                || args.page_requisites)
        {
            return Err(
                "-O - is not compatible with -k, -r, or -p. See the manual for details."
                    .to_string(),
            );
        }
    }

    // main.c:1697-1737: WARC 组合族。
    if config.warc.enabled {
        if config.noclobber {
            eprintln!("utwget: WARC output does not work with --no-clobber, --no-clobber will be disabled.");
            config.noclobber = false;
        }
        if config.timestamping {
            eprintln!("utwget: WARC output does not work with timestamping, timestamping will be disabled.");
            config.timestamping = false;
        }
        if config.recursive.spider {
            return Err("WARC output does not work with --spider.".to_string());
        }
        if config.continue_download || config.start_position.is_some() {
            eprintln!("utwget: WARC output does not work with --continue or --start-pos, they will be disabled.");
            config.continue_download = false;
            config.start_position = None;
        }
        if config.warc.cdx_dedup_filename.is_some() && !config.warc.digests {
            eprintln!(
                "utwget: Digests are disabled; WARC deduplication will not find duplicate records."
            );
        }
    }

    // main.c:1739-1757: compression 与 -c/--start-pos。
    #[cfg(feature = "compression")]
    if config.continue_download || config.start_position.is_some() {
        match config.compression {
            // 未显式设置（auto 来自默认）→ 静默禁用压缩。
            ut_core::types::CompressionMode::Auto => {
                config.compression = ut_core::types::CompressionMode::None;
            }
            ut_core::types::CompressionMode::None => {}
            ut_core::types::CompressionMode::Gzip => {
                eprintln!("utwget: Compression does not work with --continue or --start-pos, they will be disabled.");
                config.continue_download = false;
                config.start_position = None;
            }
        }
    }

    // main.c:1759-1765: --ask-password 与 --password → exit。
    if args.ask_password && (args.password.is_some() || config.http.password.is_some()) {
        return Err("Cannot specify both --ask-password and --password.".to_string());
    }
    // main.c:1767-1771: --ask-password 无用户名 → warning。
    if args.ask_password
        && args.http_user.is_none()
        && args.ftp_user.is_none()
        && args.user.is_none()
    {
        eprintln!(
            "utwget: WARNING: No username set with --ask-password. This is usually not what you want."
        );
    }

    // main.c:1866-1868: --method=HEAD → spider 模式。
    if config.http.method == Some(ut_core::types::HttpMethod::Head) {
        config.recursive.spider = true;
    }

    // main.c:1821-1826: 非法 accept/reject regex → exit（GNU regcomp
    // 失败即退出；utwget 此前在 Retriever 构造时静默忽略编译失败）。
    if let Some(ref re) = config.recursive.accept_regex {
        if ut_core::regex_filter::RegexAcceptFilter::new(re).is_err() {
            return Err(format!("invalid --accept-regex: {}", re));
        }
    }
    if let Some(ref re) = config.recursive.reject_regex {
        if ut_core::regex_filter::RegexRejectFilter::new(re).is_err() {
            return Err(format!("invalid --reject-regex: {}", re));
        }
    }

    Ok(())
}
