//! Unit tests for CLI argument application (apply_args).
//!
//! Verifies that command-line options are correctly mapped onto the
//! `Config` structure, including TLS-related flags.

use clap::Parser as _;
use ut_core::Config;
use utwget_cli::app::apply_args;
use utwget_cli::args::Args;

// ============================================================================
// TLS options
// ============================================================================

#[test]
fn apply_args_no_check_certificate_disables_verification() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "--no-check-certificate"]).unwrap();
    let _ = apply_args(&mut config, &args);
    assert_eq!(
        config.tls.check_certificate,
        ut_core::CheckCertMode::Off,
        "--no-check-certificate must set CheckCertMode::Off"
    );
}

#[test]
fn apply_args_default_keeps_certificate_verification() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "http://example.com/file"]).unwrap();
    let _ = apply_args(&mut config, &args);
    assert_eq!(config.tls.check_certificate, ut_core::CheckCertMode::On);
}

#[test]
fn apply_args_check_certificate_enables_verification() {
    let mut config = Config::default();
    // Explicit positive flag (no-op vs default, but must not disable).
    let args =
        Args::try_parse_from(["utwget", "--check-certificate", "http://example.com/"]).unwrap();
    let _ = apply_args(&mut config, &args);
    assert_eq!(config.tls.check_certificate, ut_core::CheckCertMode::On);
}

#[test]
fn apply_args_ca_certificate_sets_path() {
    let mut config = Config::default();
    let args = Args::try_parse_from([
        "utwget",
        "--ca-certificate",
        "/tmp/opencode/ca.pem",
        "http://example.com/",
    ])
    .unwrap();
    let _ = apply_args(&mut config, &args);
    assert_eq!(
        config.tls.ca_cert,
        Some(std::path::PathBuf::from("/tmp/opencode/ca.pem"))
    );
}

#[test]
fn apply_args_no_check_certificate_survives_wgetrc_overrides() {
    // Regression: wgetrc may set check_certificate=on, but CLI must win
    // (apply_args runs after wgetrc application, see cli/main.rs).
    let mut config = Config::default();
    config.tls.check_certificate = ut_core::CheckCertMode::On;
    let args =
        Args::try_parse_from(["utwget", "--no-check-certificate", "http://example.com/"]).unwrap();
    let _ = apply_args(&mut config, &args);
    assert_eq!(config.tls.check_certificate, ut_core::CheckCertMode::Off);
}

// ============================================================================
// Exit-code mapping: structured DNS errors (arch 6.3-1)
// ============================================================================

#[test]
fn dns_errors_map_to_network_fail_without_string_matching() {
    use ut_core::WgetError;
    use utwget_cli::app::ExitStatus;

    // Previously: WgetError::Other("DNS resolution error: ...") was classified
    // by msg.contains("DNS") — a wording change silently flipped the exit
    // code between 1 (generic error) and 4 (network failure). The structured
    // variants map deterministically.
    assert_eq!(
        ExitStatus::from_error(&WgetError::DnsResolution("x".into())),
        ExitStatus::NetworkFail
    );
    assert_eq!(
        ExitStatus::from_error(&WgetError::DnsTimeout),
        ExitStatus::NetworkFail
    );
    assert_eq!(
        ExitStatus::from_error(&WgetError::HostNotFound("h".into())),
        ExitStatus::NetworkFail
    );
    // A generic Other must stay a generic error (never network) regardless
    // of its message content.
    assert_eq!(
        ExitStatus::from_error(&WgetError::Other("DNS-something-unrelated".into())),
        ExitStatus::Error
    );
    assert_eq!(
        ExitStatus::from_error(&WgetError::TlsInitFailed),
        ExitStatus::SslAuthFail
    );
}

// ============================================================================
// Option introspection single-source-of-truth (arch 6.3-11)
// ============================================================================

#[test]
fn short_options_with_value_includes_j_and_common_wget_shorts() {
    // Regression: the hardcoded list omitted 'j', so `utwget -j 2` failed
    // with "a value is required for '--concurrency'"; the value '2' was
    // treated as a URL.
    let shorts = utwget_cli::args::short_options_with_value();
    for expected in ['o', 'O', 'P', 'l', 'j', 'T', 'U', 'e'] {
        assert!(
            shorts.contains(&expected),
            "short -{} must be recognized as value-taking, got {:?}",
            expected,
            shorts
        );
    }
}

#[test]
fn long_options_with_value_includes_core_wget_options() {
    let longs = utwget_cli::args::long_options_with_value();
    for expected in [
        "level",
        "output-document",
        "directory-prefix",
        "timeout",
        "user-agent",
    ] {
        assert!(
            longs.iter().any(|l| l == expected),
            "--{} must be recognized as value-taking, got {:?}",
            expected,
            longs
        );
    }
    // Boolean options must NOT be in the value-taking list.
    assert!(!longs.iter().any(|l| l == "spider"));
}

#[test]
fn boolean_option_names_cover_the_former_hardcoded_list() {
    let bools = utwget_cli::args::boolean_option_names();
    // Spot-check the former hardcoded list (the one that drifted).
    for expected in ["recursive", "spider", "timestamping", "check-certificate"] {
        assert!(
            bools.iter().any(|b| b == expected),
            "--{} is boolean, got {:?}",
            expected,
            bools
        );
    }
    // NOTE: --compression takes a value in utwget (--compression=gzip), so
    // it must NOT appear here — the old hardcoded list wrongly listed it,
    // which would have rewritten --no-compression into --_no-compression
    // (correct) but also misclassified bare `--compression gzip` handling.
    assert!(
        utwget_cli::args::long_options_with_value()
            .iter()
            .any(|l| l == "compression"),
        "--compression takes a value"
    );
    // No --no-* forms leak in.
    assert!(!bools.iter().any(|b| b.starts_with("no-")));
}

#[test]
fn declared_long_options_include_no_forms() {
    let declared = utwget_cli::args::declared_long_options();
    // --no-check-certificate is a declared clap arg (not a hidden rewrite).
    assert!(declared.iter().any(|d| d == "no-check-certificate"));
    assert!(declared.iter().any(|d| d == "spider"));
}

// ============================================================================
// --progress colon parameter forms (report 8.3-4)
// ============================================================================

#[test]
fn progress_dot_default_form_accepted() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "--progress=dot:default", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config, &args);
    assert!(
        matches!(config.progress.style, ut_core::ProgressStyle::Dot { .. }),
        "dot:default must select Dot style"
    );
}

#[test]
fn progress_dot_bytes_form_customizes_geometry() {
    let mut config = Config::default();
    let args =
        Args::try_parse_from(["utwget", "--progress=dot:bytes=2048,5,40", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config, &args);
    match config.progress.style {
        ut_core::ProgressStyle::Dot {
            bytes_per_dot,
            dots_per_line,
            spacing,
        } => {
            assert_eq!(bytes_per_dot, 2048);
            assert_eq!(spacing, 5);
            assert_eq!(dots_per_line, 40);
        }
        other => panic!("expected Dot style, got {:?}", other),
    }
}

#[test]
fn progress_bar_force_overrides_noscroll() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "--progress=bar:force", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config, &args);
    // 测试进程的 stdout 不是 tty：无 force 时 force_noscroll 应为 true，
    // bar:force 必须显式覆盖为 false（非 tty 也绘制进度条）。
    assert!(
        !config.progress.force_noscroll,
        "bar:force must override non-tty noscroll detection"
    );

    let mut config2 = Config::default();
    let args2 = Args::try_parse_from(["utwget", "--progress=bar", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config2, &args2);
    assert!(
        config2.progress.force_noscroll,
        "non-tty default should keep noscroll"
    );
    let Ok((style, force)) = utwget_cli::app::parse_progress_style_full("bar:force") else {
        panic!("bar:force must parse");
    };
    assert!(matches!(style, ut_core::ProgressStyle::Bar));
    assert_eq!(force, Some(false));
}

// ============================================================================
// --strict-comments config wiring (report 8.4-3)
// ============================================================================

#[test]
fn strict_comments_flag_wired_into_config() {
    // Previously accepted but explicitly skipped (app.rs: "CLI-only field,
    // not in Config — skip"). Now it must flow into config.recursive.
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "--strict-comments", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config, &args);
    assert!(
        config.recursive.strict_comments,
        "--strict-comments must set the flag"
    );
}

#[test]
fn strict_comments_default_is_off() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "http://x/"]).unwrap();
    let _ = utwget_cli::app::apply_args(&mut config, &args);
    assert!(
        !config.recursive.strict_comments,
        "default must be lenient (wget default)"
    );
}

// ============================================================================
// rearrange_args: `--` end-of-options separator (审查 P0-1)
// ============================================================================

use utwget_cli::entry::rearrange_args_from;

fn argv(args: &[&str]) -> Vec<String> {
    std::iter::once("utwget".to_string())
        .chain(args.iter().map(|s| s.to_string()))
        .collect()
}

#[test]
fn rearrange_moves_options_before_urls() {
    let out = rearrange_args_from(&argv(&["http://a.com", "-O", "out.txt"])).unwrap();
    assert_eq!(out, argv(&["-O", "out.txt", "http://a.com"]));
}

#[test]
fn rearrange_double_dash_keeps_lookalike_option_as_url() {
    // A URL that looks like an option must stay a URL after `--`.
    let out =
        rearrange_args_from(&argv(&["-O", "out.txt", "--", "--use-askpass=/tmp/evil"])).unwrap();
    assert_eq!(
        out,
        argv(&["-O", "out.txt", "--", "--use-askpass=/tmp/evil"])
    );
}

#[test]
fn rearrange_double_dash_mixed_with_normal_urls() {
    let out = rearrange_args_from(&argv(&[
        "http://a.com",
        "--",
        "-O",
        "out.txt",
        "http://b.com",
    ]))
    .unwrap();
    assert_eq!(
        out,
        argv(&["http://a.com", "--", "-O", "out.txt", "http://b.com"])
    );
}

#[test]
fn rearrange_no_foo_rewrite_skipped_after_double_dash() {
    // `timestamping` is a boolean option and `--no-timestamping` is not a
    // declared clap flag, so before `--` it is rewritten to the hidden
    // `--_no-timestamping` form; after `--` the identical token is a URL
    // and must be left untouched.
    let out =
        rearrange_args_from(&argv(&["--no-timestamping", "--", "--no-timestamping"])).unwrap();
    assert_eq!(
        out,
        argv(&["--_no-timestamping", "--", "--no-timestamping"])
    );
}

// ============================================================================
// rearrange_args 取值对称化 + 正向旗标消费（审查 §3.4-A7）
// ============================================================================

#[test]
fn rearrange_missing_option_value_errors() {
    // 回归（M8）：长/短选项在末尾缺值此前静默通过（长）或吞掉 URL
    // 语义（短），现在统一报错。
    assert!(rearrange_args_from(&argv(&["--output-file"])).is_err());
    assert!(rearrange_args_from(&argv(&["-O"])).is_err());
    assert!(rearrange_args_from(&argv(&["-O", "out.txt"])).is_ok());
}

#[test]
fn rearrange_short_option_takes_dash_prefixed_value() {
    // 回归（M8）：`-O http://x` 此前把 URL 当 URL（拒绝 '-' 开头的
    // 值），与 getopt/wget 相反——下一参数即值。
    let out = rearrange_args_from(&argv(&["-O", "-weird-name.txt"])).unwrap();
    assert_eq!(out, argv(&["-O", "-weird-name.txt"]));
}

#[test]
fn positive_flags_are_consumed_into_config() {
    // 回归（M19）：13 个 default-on 正向旗标此前声明了但从未消费。
    use utwget_cli::app::apply_args;
    use utwget_cli::args::Args;

    let args = Args::try_parse_from([
        "utwget",
        "--cookies",
        "--passive-ftp",
        "--proxy",
        "--if-modified-since",
        "--use-server-timestamps",
        "--iri",
        "--check-certificate",
        "--dns-cache",
        "--parent",
        "--host-directories",
        "--directories",
        "--clobber",
        "--remove-listing",
    ])
    .expect("parse");
    let mut config = ut_core::Config {
        cookie: ut_core::config::CookieConfig {
            enabled: false,
            ..Default::default()
        },
        proxy: ut_core::config::ProxyConfig {
            use_proxy: false,
            ..Default::default()
        },
        recursive: ut_core::config::RecursiveConfig {
            no_parent: true,
            ..Default::default()
        },
        no_host_directories: true,
        no_directories: true,
        noclobber: true,
        ftp: ut_core::config::FtpConfig {
            passive: false,
            remove_listing: false,
            ..Default::default()
        },
        ..Default::default()
    };
    apply_args(&mut config, &args).unwrap();

    assert!(config.cookie.enabled);
    assert!(config.proxy.use_proxy);
    assert!(!config.recursive.no_parent);
    assert!(!config.no_host_directories);
    assert!(!config.no_directories);
    assert!(!config.noclobber);
    assert!(config.ftp.passive);
    assert!(config.ftp.remove_listing);
    assert!(config.if_modified_since);
    assert!(config.use_server_timestamps);
    assert!(config.iri.enabled);
    assert_eq!(
        config.tls.check_certificate,
        ut_core::types::CheckCertMode::On
    );
    assert!(!config.no_dns_cache);
}

// ============================================================================
// 审查 §4.2-H6：互斥/组合 sanity check（GNU main.c:1600-1930）
// ============================================================================

#[test]
fn sanity_timestamping_with_noclobber_is_fatal() {
    let mut config = Config::default();
    let args =
        Args::try_parse_from(["utwget", "-N", "--no-clobber", "http://example.com/"]).unwrap();
    config.timestamping = true;
    config.noclobber = true;
    let err = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(err.is_err(), "-N + -nc must be rejected (GNU main.c:1646)");
}

#[test]
fn sanity_inet4_with_inet6_is_fatal() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "-4", "-6", "http://example.com/"]).unwrap();
    let err = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(err.is_err(), "-4 + -6 must be rejected (GNU main.c:1653)");
}

// 审查 P1-2.3：SOCKS 代理 scheme 不被支持——sanity check 在全部选项
// 应用后检查最终配置值，socks 前缀的代理设置即报错（此前检索期
// 剥掉前缀静默按 HTTP CONNECT 处理）。
#[test]
fn sanity_socks_proxy_is_fatal() {
    for (label, setting) in [
        ("http-proxy", "http_proxy"),
        ("https-proxy", "https_proxy"),
        ("ftp-proxy", "ftp_proxy"),
    ] {
        let mut config = Config::default();
        let args = Args::try_parse_from(["utwget", "http://example.com/"]).unwrap();
        config.proxy.use_proxy = true;
        match setting {
            "http_proxy" => config.proxy.http_proxy = Some("socks5://127.0.0.1:1080".into()),
            "https_proxy" => config.proxy.https_proxy = Some("socks5h://127.0.0.1:1080".into()),
            _ => config.proxy.ftp_proxy = Some("socks4://127.0.0.1:1080".into()),
        }
        let err = utwget_cli::app::sanity_checks(&mut config, &args);
        assert!(
            err.is_err(),
            "SOCKS {} must be rejected (审查 P1-2.3)",
            label
        );
        let msg = err.unwrap_err();
        assert!(
            msg.contains("not supported"),
            "error must say not supported: {}",
            msg
        );
    }
}

#[test]
fn sanity_http_proxy_is_accepted() {
    let mut config = Config::default();
    let args = Args::try_parse_from(["utwget", "http://example.com/"]).unwrap();
    config.proxy.use_proxy = true;
    config.proxy.https_proxy = Some("http://127.0.0.1:8080".into());
    assert!(
        utwget_cli::app::sanity_checks(&mut config, &args).is_ok(),
        "HTTP proxy must not be rejected"
    );
}

#[test]
fn sanity_noclobber_with_convert_links_disables_nc() {
    let mut config = Config {
        noclobber: true,
        convert_links: true,
        ..Default::default()
    };
    let args =
        Args::try_parse_from(["utwget", "--no-clobber", "-k", "http://example.com/"]).unwrap();
    let _ = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(
        !config.noclobber,
        "-nc + -k must disable -nc with a warning (GNU main.c:1603)"
    );
}

#[test]
fn sanity_spider_forces_no_dirstruct() {
    let mut config = Config::default();
    config.recursive.spider = true;
    let args = Args::try_parse_from(["utwget", "--spider", "http://example.com/"]).unwrap();
    let _ = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(
        config.no_directories,
        "--spider must force no-dirstruct (GNU main.c:1617)"
    );
}

#[test]
fn sanity_method_head_enables_spider() {
    let mut config = Config::default();
    config.http.method = Some(ut_core::types::HttpMethod::Head);
    let args = Args::try_parse_from(["utwget", "--method=HEAD", "http://example.com/"]).unwrap();
    let _ = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(
        config.recursive.spider,
        "--method=HEAD must enable spider mode (GNU main.c:1866)"
    );
}

#[test]
fn sanity_output_document_with_convert_and_recursive_is_fatal() {
    let mut config = Config {
        output_document: Some(std::path::PathBuf::from("out.bin")),
        convert_links: true,
        ..Default::default()
    };
    let args = Args::try_parse_from([
        "utwget",
        "-k",
        "-r",
        "-O",
        "out.bin",
        "http://a/",
        "http://b/",
    ])
    .unwrap();
    let err = utwget_cli::app::sanity_checks(&mut config, &args);
    assert!(
        err.is_err(),
        "-O + -k + -r must be rejected (GNU main.c:1662)"
    );
}

#[test]
fn retry_on_http_error_accepts_comma_list() {
    // 审查 §4.3-M8：缺 value_delimiter 时 "404,500" 整体解析失败
    // exit 2（GNU main.c:423 逗号列表语法）。
    use clap::Parser as _;
    let args = Args::try_parse_from(["utwget", "--retry-on-http-error=404,500"])
        .expect("comma list must parse");
    assert_eq!(args.retry_on_http_error, vec![404, 500]);
}

#[test]
fn execute_commands_apply_at_position() {
    // 审查 §4.3-M11：-e 按命令行位置即时生效（GNU getopt 循环内
    // case 'e' 即时应用）——先前选项 → -e → 后续选项。
    use utwget_cli::entry::apply_cli_positional;

    // `-e tries=5 --tries=1` → GNU 语义 tries=1（后续选项覆盖）。
    let argv: Vec<String> = ["utwget", "-e", "tries=5", "--tries=1"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut config = Config::default();
    let full = utwget_cli::args::Args::try_parse_from(&argv).unwrap();
    apply_cli_positional(&mut config, &argv, &full).unwrap();
    assert_eq!(config.tries, 1);

    // `--tries=1 -e tries=5` → GNU 语义 tries=5（-e 位置在后）。
    let argv: Vec<String> = ["utwget", "--tries=1", "-e", "tries=5"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut config = Config::default();
    let full = utwget_cli::args::Args::try_parse_from(&argv).unwrap();
    apply_cli_positional(&mut config, &argv, &full).unwrap();
    assert_eq!(config.tries, 5);
}
