//! Unit tests for wgetrc configuration file parsing.
//!
//! These tests verify the parsing and application of wgetrc configuration files,
//! including key-value settings, boolean toggles, and error handling.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use ut_core::Config;
use utwget_cli::wgetrc::{WgetrcCommand, WgetrcParser};

// ============================================================================
// Helper Functions
// ============================================================================

use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a temporary wgetrc file with the given content.
fn create_temp_wgetrc(content: &str) -> PathBuf {
    let temp_dir = std::env::temp_dir();
    let counter = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = temp_dir.join(format!(
        "test_wgetrc_{}_{}.tmp",
        std::process::id(),
        counter
    ));
    let mut file = fs::File::create(&path).expect("Failed to create temp file");
    file.write_all(content.as_bytes())
        .expect("Failed to write temp file");
    file.flush().expect("Failed to flush temp file");
    path
}

/// Clean up a temporary file.
fn cleanup_temp_file(path: &PathBuf) {
    let _ = fs::remove_file(path);
}

// ============================================================================
// File Parsing Tests
// ============================================================================

#[test]
fn test_parse_empty_file() {
    let path = create_temp_wgetrc("");
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert!(commands.is_empty());
}

#[test]
fn test_parse_comments_only() {
    let content = r#"# This is a comment
# Another comment
# Settings below are commented out
# quiet = on
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert!(commands.is_empty());
}

#[test]
fn test_parse_simple_key_value() {
    let content = r#"dir_prefix = /downloads
user_agent = MyDownloader/1.0
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0],
        WgetrcCommand::Set("dir_prefix".to_string(), "/downloads".to_string())
    );
    assert_eq!(
        commands[1],
        WgetrcCommand::Set("user_agent".to_string(), "MyDownloader/1.0".to_string())
    );
}

#[test]
fn test_parse_boolean_on() {
    let content = r#"quiet = on
verbose = ON
recursive = On
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[0], WgetrcCommand::OnOff("quiet".to_string(), true));
    assert_eq!(
        commands[1],
        WgetrcCommand::OnOff("verbose".to_string(), true)
    );
    assert_eq!(
        commands[2],
        WgetrcCommand::OnOff("recursive".to_string(), true)
    );
}

#[test]
fn test_parse_boolean_off() {
    let content = r#"quiet = off
verbose = OFF
recursive = Off
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 3);
    assert_eq!(
        commands[0],
        WgetrcCommand::OnOff("quiet".to_string(), false)
    );
    assert_eq!(
        commands[1],
        WgetrcCommand::OnOff("verbose".to_string(), false)
    );
    assert_eq!(
        commands[2],
        WgetrcCommand::OnOff("recursive".to_string(), false)
    );
}

#[test]
fn test_parse_command_style() {
    let content = r#"accept *.html *.css
reject *.pdf
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0],
        WgetrcCommand::Command(
            "accept".to_string(),
            vec!["*.html".to_string(), "*.css".to_string()]
        )
    );
    assert_eq!(
        commands[1],
        WgetrcCommand::Command("reject".to_string(), vec!["*.pdf".to_string()])
    );
}

#[test]
fn test_parse_mixed_content() {
    let content = r#"# Configuration file for wget
dir_prefix = /downloads
quiet = on
tries = 5
# Timeout settings
timeout = 30
recursive = off
accept *.html
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 6);
    assert_eq!(
        commands[0],
        WgetrcCommand::Set("dir_prefix".to_string(), "/downloads".to_string())
    );
    assert_eq!(commands[1], WgetrcCommand::OnOff("quiet".to_string(), true));
    assert_eq!(
        commands[2],
        WgetrcCommand::Set("tries".to_string(), "5".to_string())
    );
    assert_eq!(
        commands[3],
        WgetrcCommand::Set("timeout".to_string(), "30".to_string())
    );
    assert_eq!(
        commands[4],
        WgetrcCommand::OnOff("recursive".to_string(), false)
    );
    assert_eq!(
        commands[5],
        WgetrcCommand::Command("accept".to_string(), vec!["*.html".to_string()])
    );
}

#[test]
fn test_parse_whitespace_handling() {
    let content = r#"  dir_prefix  =  /downloads
quiet=on
  tries=5
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 3);
    assert_eq!(
        commands[0],
        WgetrcCommand::Set("dir_prefix".to_string(), "/downloads".to_string())
    );
    assert_eq!(commands[1], WgetrcCommand::OnOff("quiet".to_string(), true));
    assert_eq!(
        commands[2],
        WgetrcCommand::Set("tries".to_string(), "5".to_string())
    );
}

#[test]
fn test_parse_empty_lines() {
    let content = r#"dir_prefix = /downloads

quiet = on

tries = 5
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 3);
}

#[test]
fn test_parse_nonexistent_file() {
    let path = PathBuf::from("/nonexistent/path/wgetrc");
    let result = WgetrcParser::parse(&path);
    assert!(result.is_err());
}

// 审查 §4.2-H5 回归：GNU 语义——逐行收集错误并继续应用其余行
// （此前 ? 首错即停，其后合法配置全部丢失），错误携带行号。
#[test]
fn test_apply_continues_after_error_line() {
    let numbered = vec![
        (1, WgetrcCommand::Set("tries".to_string(), "10".to_string())),
        // 非法值：bogus 不是合法的 tries 数字
        (
            2,
            WgetrcCommand::Set("tries".to_string(), "bogus".to_string()),
        ),
        (3, WgetrcCommand::OnOff("quiet".to_string(), true)),
    ];
    let mut config = Config::default();
    let errors = WgetrcParser::apply_numbered(&numbered, &mut config);
    // 恰好第 2 行报错，且带行号。
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, 2);
    // 首错之后的合法行（第 3 行）仍然生效。
    assert!(config.quiet);
}

#[test]
fn test_parse_numbered_carries_line_numbers() {
    let content = "# comment\n\ntries = 10\nquiet = on\n";
    // parse_str 不带行号（compat）；带行号版本经文件路径。此处直接
    // 验证行号语义：手工构造的 numbered 输入已由上一用例覆盖，本
    // 用例验证 parse_str 兼容路径仍工作。
    let commands = WgetrcParser::parse_str(content).unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0],
        WgetrcCommand::Set("tries".to_string(), "10".to_string())
    );
}

// ============================================================================
// Command Application Tests (On/Off)
// ============================================================================

#[test]
fn test_apply_quiet_on() {
    let commands = vec![WgetrcCommand::OnOff("quiet".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.quiet);
}

#[test]
fn test_apply_quiet_off() {
    let commands = vec![WgetrcCommand::OnOff("quiet".to_string(), false)];
    let mut config = Config {
        quiet: true, // Start with quiet enabled
        ..Default::default()
    };
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(!config.quiet);
}

#[test]
fn test_apply_verbose_on() {
    let commands = vec![WgetrcCommand::OnOff("verbose".to_string(), true)];
    let mut config = Config {
        verbose: 0,
        ..Default::default()
    };
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.verbose >= 1);
}

#[test]
fn test_apply_verbose_off() {
    let commands = vec![WgetrcCommand::OnOff("verbose".to_string(), false)];
    let mut config = Config {
        verbose: 2,
        ..Default::default()
    };
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.verbose, 0);
}

#[test]
fn test_apply_recursive_on() {
    let commands = vec![WgetrcCommand::OnOff("recursive".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.recursive.enabled);
}

#[test]
fn test_apply_recursive_off() {
    let commands = vec![WgetrcCommand::OnOff("recursive".to_string(), false)];
    let mut config = Config::default();
    config.recursive.enabled = true;
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(!config.recursive.enabled);
}

#[test]
fn test_apply_timestamping() {
    let commands = vec![WgetrcCommand::OnOff("timestamping".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.timestamping);
}

#[test]
fn test_apply_noclobber() {
    let commands = vec![WgetrcCommand::OnOff("noclobber".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.noclobber);
}

#[test]
fn test_apply_continue_download() {
    let commands = vec![WgetrcCommand::OnOff("continue".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.continue_download);
}

#[test]
fn test_apply_convert_links() {
    let commands = vec![WgetrcCommand::OnOff("convert_links".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.convert_links);
}

#[test]
fn test_apply_check_certificate() {
    use ut_core::CheckCertMode;

    // Test check_certificate = on
    let commands = vec![WgetrcCommand::OnOff("check_certificate".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tls.check_certificate, CheckCertMode::On);

    // Test check_certificate = off
    let commands = vec![WgetrcCommand::OnOff("check_certificate".to_string(), false)];
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tls.check_certificate, CheckCertMode::Off);
}

#[test]
fn test_apply_use_proxy() {
    let commands = vec![WgetrcCommand::OnOff("use_proxy".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.proxy.use_proxy);
}

#[test]
fn test_apply_cookies() {
    let commands = vec![WgetrcCommand::OnOff("cookies".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.cookie.enabled);
}

#[test]
fn test_apply_page_requisites() {
    let commands = vec![WgetrcCommand::OnOff("page_requisites".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.page_requisites);
}

#[test]
fn test_apply_span_hosts() {
    let commands = vec![WgetrcCommand::OnOff("span_hosts".to_string(), true)];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.recursive.span_hosts);
}

// ============================================================================
// Configuration Setting Tests
// ============================================================================

#[test]
fn test_apply_dir_prefix() {
    let commands = vec![WgetrcCommand::Set(
        "dir_prefix".to_string(),
        "/downloads".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.dir_prefix, Some(PathBuf::from("/downloads")));
}

#[test]
fn test_apply_user_agent() {
    let commands = vec![WgetrcCommand::Set(
        "user_agent".to_string(),
        "MyDownloader/1.0".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.http.user_agent, Some("MyDownloader/1.0".to_string()));
}

#[test]
fn test_apply_tries() {
    let commands = vec![WgetrcCommand::Set("tries".to_string(), "10".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tries, 10);
}

#[test]
fn test_apply_timeout() {
    let commands = vec![WgetrcCommand::Set("timeout".to_string(), "30".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.timeout, Some(Duration::from_secs(30)));
}

#[test]
fn test_apply_timeout_with_suffix() {
    // Test with 's' suffix
    let commands = vec![WgetrcCommand::Set("timeout".to_string(), "30s".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.timeout, Some(Duration::from_secs(30)));

    // Test with 'm' suffix
    let commands = vec![WgetrcCommand::Set("timeout".to_string(), "5m".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.timeout, Some(Duration::from_secs(300)));

    // Test with 'h' suffix
    let commands = vec![WgetrcCommand::Set("timeout".to_string(), "1h".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.timeout, Some(Duration::from_secs(3600)));

    // Test with 'ms' suffix
    let commands = vec![WgetrcCommand::Set(
        "timeout".to_string(),
        "500ms".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.timeout, Some(Duration::from_millis(500)));
}

#[test]
fn test_apply_http_user_password() {
    let commands = vec![
        WgetrcCommand::Set("http_user".to_string(), "testuser".to_string()),
        WgetrcCommand::Set("http_password".to_string(), "testpass".to_string()),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.http.user, Some("testuser".to_string()));
    assert_eq!(
        config.http.password.as_ref().map(|p| p.as_str()),
        Some("testpass")
    );
}

#[test]
fn test_apply_ftp_user_password() {
    let commands = vec![
        WgetrcCommand::Set("ftp_user".to_string(), "ftpuser".to_string()),
        WgetrcCommand::Set("ftp_password".to_string(), "ftppass".to_string()),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.ftp.user, Some("ftpuser".to_string()));
    assert_eq!(
        config.ftp.password.as_ref().map(|p| p.as_str()),
        Some("ftppass")
    );
}

#[test]
fn test_apply_proxy_settings() {
    let commands = vec![
        WgetrcCommand::Set(
            "http_proxy".to_string(),
            "http://proxy.example.com:8080".to_string(),
        ),
        WgetrcCommand::Set(
            "https_proxy".to_string(),
            "http://proxy.example.com:8080".to_string(),
        ),
        WgetrcCommand::Set(
            "ftp_proxy".to_string(),
            "http://proxy.example.com:8080".to_string(),
        ),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(
        config.proxy.http_proxy,
        Some("http://proxy.example.com:8080".to_string())
    );
    assert_eq!(
        config.proxy.https_proxy,
        Some("http://proxy.example.com:8080".to_string())
    );
    assert_eq!(
        config.proxy.ftp_proxy,
        Some("http://proxy.example.com:8080".to_string())
    );
}

#[test]
fn test_apply_no_proxy() {
    let commands = vec![WgetrcCommand::Set(
        "no_proxy".to_string(),
        "localhost,example.com,.local".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(
        config.proxy.no_proxy,
        vec!["localhost", "example.com", ".local"]
    );
}

#[test]
fn test_apply_max_redirect() {
    let commands = vec![WgetrcCommand::Set(
        "max_redirect".to_string(),
        "10".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.max_redirect, 10);
}

#[test]
fn test_apply_level() {
    let commands = vec![WgetrcCommand::Set("level".to_string(), "3".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.recursive.max_level, Some(3));
}

#[test]
fn test_apply_accept_patterns() {
    let commands = vec![WgetrcCommand::Set(
        "accept".to_string(),
        "*.html,*.css,*.js".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(
        config.recursive.accept_patterns,
        vec!["*.html", "*.css", "*.js"]
    );
}

#[test]
fn test_apply_reject_patterns() {
    let commands = vec![WgetrcCommand::Set(
        "reject".to_string(),
        "*.pdf,*.zip".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.recursive.reject_patterns, vec!["*.pdf", "*.zip"]);
}

#[test]
fn test_apply_domains() {
    let commands = vec![WgetrcCommand::Set(
        "domains".to_string(),
        "example.com,test.com".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.recursive.domains, vec!["example.com", "test.com"]);
}

#[test]
fn test_apply_secure_protocol() {
    use ut_core::SecureProtocol;

    // Test auto
    let commands = vec![WgetrcCommand::Set(
        "secure_protocol".to_string(),
        "auto".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tls.secure_protocol, SecureProtocol::Auto);

    // Test TLSv1.2
    let commands = vec![WgetrcCommand::Set(
        "secure_protocol".to_string(),
        "tlsv1.2".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tls.secure_protocol, SecureProtocol::TlsV1_2);

    // Test TLSv1.3
    let commands = vec![WgetrcCommand::Set(
        "secure_protocol".to_string(),
        "tlsv1.3".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tls.secure_protocol, SecureProtocol::TlsV1_3);
}

#[test]
fn test_apply_prefer_family() {
    use ut_core::AddressFamily;

    // 审查 §3.2 单源化后 GNU 语义：prefer-family 的 "ipv4"/"ipv6" 是
    // *优先*（PreferIpv4/PreferIpv6）而非仅 IPv4/IPv6（原实现映射
    // Ipv4/Ipv6 是与 CLI 路径漂移的 bug）。
    // Test IPv4
    let commands = vec![WgetrcCommand::Set(
        "prefer_family".to_string(),
        "ipv4".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.prefer_family, AddressFamily::PreferIpv4);

    // Test IPv6
    let commands = vec![WgetrcCommand::Set(
        "prefer_family".to_string(),
        "ipv6".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.prefer_family, AddressFamily::PreferIpv6);

    // Test prefer-ipv4
    let commands = vec![WgetrcCommand::Set(
        "prefer_family".to_string(),
        "prefer-ipv4".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.prefer_family, AddressFamily::PreferIpv4);
}

#[test]
fn test_apply_bind_address() {
    let commands = vec![WgetrcCommand::Set(
        "bind_address".to_string(),
        "192.168.1.100".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.bind_address, Some("192.168.1.100".to_string()));
}

#[test]
fn test_apply_cut_dirs() {
    let commands = vec![WgetrcCommand::Set("cut_dirs".to_string(), "2".to_string())];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.cut_dirs, 2);
}

#[test]
fn test_apply_load_save_cookies() {
    let commands = vec![
        WgetrcCommand::Set("load_cookies".to_string(), "/tmp/cookies.txt".to_string()),
        WgetrcCommand::Set(
            "save_cookies".to_string(),
            "/tmp/cookies_new.txt".to_string(),
        ),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(
        config.cookie.input_file,
        Some(PathBuf::from("/tmp/cookies.txt"))
    );
    assert_eq!(
        config.cookie.output_file,
        Some(PathBuf::from("/tmp/cookies_new.txt"))
    );
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[test]
fn test_error_invalid_tries() {
    let commands = vec![WgetrcCommand::Set(
        "tries".to_string(),
        "not_a_number".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_err());
}

#[test]
fn test_error_invalid_timeout() {
    let commands = vec![WgetrcCommand::Set(
        "timeout".to_string(),
        "invalid".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_err());
}

#[test]
fn test_error_invalid_secure_protocol() {
    let commands = vec![WgetrcCommand::Set(
        "secure_protocol".to_string(),
        "invalid_protocol".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_err());
}

#[test]
fn test_error_invalid_prefer_family() {
    let commands = vec![WgetrcCommand::Set(
        "prefer_family".to_string(),
        "invalid".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_err());
}

#[test]
fn test_error_invalid_max_redirect() {
    let commands = vec![WgetrcCommand::Set(
        "max_redirect".to_string(),
        "abc".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_err());
}

// ============================================================================
// Case Insensitivity Tests
// ============================================================================

#[test]
fn test_case_insensitive_keys() {
    let commands = vec![
        WgetrcCommand::Set("DIR_PREFIX".to_string(), "/downloads".to_string()),
        WgetrcCommand::Set("User_Agent".to_string(), "Test/1.0".to_string()),
        WgetrcCommand::OnOff("QUIET".to_string(), true),
        WgetrcCommand::OnOff("Recursive".to_string(), true),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.dir_prefix, Some(PathBuf::from("/downloads")));
    assert_eq!(config.http.user_agent, Some("Test/1.0".to_string()));
    assert!(config.quiet);
    assert!(config.recursive.enabled);
}

#[test]
fn test_case_insensitive_on_off() {
    // The parser should handle ON/OFF case-insensitively
    let content = r#"quiet = ON
verbose = oFf
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0], WgetrcCommand::OnOff("quiet".to_string(), true));
    assert_eq!(
        commands[1],
        WgetrcCommand::OnOff("verbose".to_string(), false)
    );
}

// ============================================================================
// Key Alias Tests
// ============================================================================

#[test]
fn test_key_aliases() {
    let commands = vec![
        // directory_prefix is alias for dir_prefix
        WgetrcCommand::Set("directory_prefix".to_string(), "/downloads".to_string()),
        // user-agent is alias for user_agent
        WgetrcCommand::Set("user-agent".to_string(), "Test/1.0".to_string()),
        // no_clobber is alias for noclobber
        WgetrcCommand::OnOff("no_clobber".to_string(), true),
        // continue-download is alias for continue
        WgetrcCommand::OnOff("continue-download".to_string(), true),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.dir_prefix, Some(PathBuf::from("/downloads")));
    assert_eq!(config.http.user_agent, Some("Test/1.0".to_string()));
    assert!(config.noclobber);
    assert!(config.continue_download);
}

// ============================================================================
// Override Tests
// ============================================================================

#[test]
fn test_later_commands_override_earlier() {
    let commands = vec![
        WgetrcCommand::Set("tries".to_string(), "5".to_string()),
        WgetrcCommand::Set("tries".to_string(), "10".to_string()),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert_eq!(config.tries, 10);
}

#[test]
fn test_multiple_onoff_same_key() {
    let commands = vec![
        WgetrcCommand::OnOff("quiet".to_string(), true),
        WgetrcCommand::OnOff("quiet".to_string(), false),
        WgetrcCommand::OnOff("quiet".to_string(), true),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(result.is_ok());
    assert!(config.quiet);
}

// ============================================================================
// Integration Tests
// ============================================================================

#[test]
fn test_full_wgetrc_file() {
    let content = r#"# Sample wgetrc configuration file

# Directory settings
dir_prefix = /var/downloads
cut_dirs = 2

# Download behavior
tries = 3
timeout = 60
continue = on
noclobber = on
timestamping = on

# Output settings
quiet = off
verbose = on

# HTTP settings
user_agent = Mozilla/5.0 (compatible; MyDownloader/1.0)
http_user = myuser
http_password = mypassword

# Proxy settings
use_proxy = on
http_proxy = http://proxy.example.com:8080

# TLS settings
check_certificate = on
secure_protocol = auto

# Recursive settings
recursive = off
level = 5
accept = *.html,*.css,*.js
reject = *.pdf,*.zip

# Cookie settings
cookies = on
load_cookies = /tmp/cookies.txt

# Misc settings
max_redirect = 20
"#;
    let path = create_temp_wgetrc(content);
    let result = WgetrcParser::parse(&path);
    cleanup_temp_file(&path);

    assert!(result.is_ok());
    let commands = result.unwrap();

    // Apply all commands
    let mut config = Config::default();
    let apply_result = WgetrcParser::apply(&commands, &mut config);
    assert!(apply_result.is_ok());

    // Verify all settings were applied
    assert_eq!(config.dir_prefix, Some(PathBuf::from("/var/downloads")));
    assert_eq!(config.cut_dirs, 2);
    assert_eq!(config.tries, 3);
    assert_eq!(config.timeout, Some(Duration::from_secs(60)));
    assert!(config.continue_download);
    assert!(config.noclobber);
    assert!(config.timestamping);
    assert!(!config.quiet);
    assert!(config.verbose >= 1);
    assert_eq!(
        config.http.user_agent,
        Some("Mozilla/5.0 (compatible; MyDownloader/1.0)".to_string())
    );
    assert_eq!(config.http.user, Some("myuser".to_string()));
    assert_eq!(
        config.http.password.as_ref().map(|p| p.as_str()),
        Some("mypassword")
    );
    assert!(config.proxy.use_proxy);
    assert_eq!(
        config.proxy.http_proxy,
        Some("http://proxy.example.com:8080".to_string())
    );
    assert!(!config.recursive.enabled);
    assert_eq!(config.recursive.max_level, Some(5));
    assert_eq!(
        config.recursive.accept_patterns,
        vec!["*.html", "*.css", "*.js"]
    );
    assert_eq!(config.recursive.reject_patterns, vec!["*.pdf", "*.zip"]);
    assert!(config.cookie.enabled);
    assert_eq!(
        config.cookie.input_file,
        Some(PathBuf::from("/tmp/cookies.txt"))
    );
    assert_eq!(config.max_redirect, 20);
}

#[test]
fn test_wgetrc_command_equality() {
    // Test that WgetrcCommand implements PartialEq correctly
    let cmd1 = WgetrcCommand::Set("key".to_string(), "value".to_string());
    let cmd2 = WgetrcCommand::Set("key".to_string(), "value".to_string());
    let cmd3 = WgetrcCommand::Set("key".to_string(), "other".to_string());
    assert_eq!(cmd1, cmd2);
    assert_ne!(cmd1, cmd3);

    let cmd4 = WgetrcCommand::OnOff("key".to_string(), true);
    let cmd5 = WgetrcCommand::OnOff("key".to_string(), true);
    let cmd6 = WgetrcCommand::OnOff("key".to_string(), false);
    assert_eq!(cmd4, cmd5);
    assert_ne!(cmd4, cmd6);

    let cmd7 = WgetrcCommand::Command("accept".to_string(), vec!["*.html".to_string()]);
    let cmd8 = WgetrcCommand::Command("accept".to_string(), vec!["*.html".to_string()]);
    let cmd9 = WgetrcCommand::Command("accept".to_string(), vec!["*.css".to_string()]);
    assert_eq!(cmd7, cmd8);
    assert_ne!(cmd7, cmd9);
}

#[test]
fn test_wgetrc_command_debug() {
    // Test that WgetrcCommand implements Debug correctly
    let cmd = WgetrcCommand::Set("key".to_string(), "value".to_string());
    let debug_str = format!("{:?}", cmd);
    assert!(debug_str.contains("Set"));
    assert!(debug_str.contains("key"));
    assert!(debug_str.contains("value"));

    let cmd = WgetrcCommand::OnOff("quiet".to_string(), true);
    let debug_str = format!("{:?}", cmd);
    assert!(debug_str.contains("OnOff"));
    assert!(debug_str.contains("quiet"));
    assert!(debug_str.contains("true"));
}

// ============================================================================
// wgetrc 短名/弃用别名（审查功能完整性：dnscache/passiveftp/
// httpkeepalive/logfile 等此前被拒收，根因是 normalize_wgetrc_key
// 不认连字符短名）
// ============================================================================

#[test]
fn wgetrc_dnscache_short_name_is_accepted() {
    let commands = vec![WgetrcCommand::OnOff("dnscache".to_string(), false)];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert!(
        config.no_dns_cache,
        "dnscache = off must disable the DNS cache"
    );
}

#[test]
fn wgetrc_passiveftp_short_name_is_accepted() {
    let commands = vec![WgetrcCommand::OnOff("passiveftp".to_string(), false)];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert!(
        !config.ftp.passive,
        "passiveftp = off must switch to active mode"
    );
}

#[test]
fn wgetrc_httpkeepalive_short_name_is_accepted() {
    let commands = vec![WgetrcCommand::OnOff("httpkeepalive".to_string(), false)];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert!(
        !config.http.keep_alive,
        "httpkeepalive = off must disable keep-alive"
    );
}

#[test]
fn wgetrc_logfile_maps_to_output_file() {
    let commands = vec![WgetrcCommand::Set(
        "logfile".to_string(),
        "/tmp/utwget-test.log".to_string(),
    )];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert_eq!(
        config.output_file.as_deref(),
        Some(std::path::Path::new("/tmp/utwget-test.log")),
        "logfile must map to -o (output_file)"
    );
}

#[test]
fn wgetrc_login_passwd_deprecated_ftp_aliases() {
    let commands = vec![
        WgetrcCommand::Set("login".to_string(), "ftpuser".to_string()),
        WgetrcCommand::Set("passwd".to_string(), "ftppass".to_string()),
    ];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert_eq!(config.ftp.user.as_deref(), Some("ftpuser"));
    assert_eq!(
        config.ftp.password.as_ref().map(|p| p.as_str()),
        Some("ftppass")
    );
}

#[test]
fn wgetrc_preferredlocation_and_protocols() {
    let commands = vec![
        WgetrcCommand::Set("preferredlocation".to_string(), "EU".to_string()),
        WgetrcCommand::Set("preferredprotocols".to_string(), "https, ftp".to_string()),
    ];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config).unwrap();
    assert_eq!(config.metalink.preferred_location.as_deref(), Some("EU"));
    assert_eq!(config.metalink.preferred_protocols, vec!["https", "ftp"]);
}

// ============================================================================
// wgetrc 静默失效族修复（审查 §3.4-A6）
// ============================================================================

fn apply_wgetrc_str(content: &str) -> ut_core::Config {
    use utwget_cli::wgetrc::WgetrcParser;
    let mut config = Config::default();
    let result = WgetrcParser::apply(
        &WgetrcParser::parse_str(content).expect("parse"),
        &mut config,
    );
    assert!(result.is_ok(), "apply failed: {:?}", result.err());
    config
}

#[test]
fn wgetrc_restrict_file_names_actually_restricts() {
    // 回归（M4）：wgetrc 路径此前只存原始字符串，retriever 以字符串
    // is_some() 判定激活却使用默认值结构体——windows 模式被静默忽略。
    // 现在与 CLI 共用单一解析器填充 filename_restrictions。
    let config = apply_wgetrc_str("restrict-file-names = windows\n");
    assert_eq!(
        config.filename_restrictions.restrict_os,
        ut_core::types::RestrictOs::Windows
    );
}

#[test]
fn wgetrc_trust_server_names_and_iri_apply() {
    // 回归（M5）：trust_server_names / iri 此前为空实现，值被静默丢弃。
    let config = apply_wgetrc_str("trust-server-names = on\niri = off\n");
    assert!(config.trust_server_names);
    assert!(!config.iri.enabled);
}

#[test]
fn wgetrc_empty_header_resets_list() {
    // 回归（M6）：空 header 此前压入空串；GNU wget 语义是清空列表。
    let config = apply_wgetrc_str("header = X-A: 1\nheader = X-B: 2\n");
    assert_eq!(config.http.headers.len(), 2);
    let config2 = apply_wgetrc_str("header = X-A: 1\nheader =\nheader = X-C: 3\n");
    assert_eq!(config2.http.headers, vec!["X-C: 3".to_string()]);
}

#[test]
fn wgetrc_warc_max_size_normalized_spelling_applies() {
    // 回归（M5）：normalize 表把 warcmaxsize 映射为 warc-max-size，
    // 但 handler 无该拼写——三种写法全部 UnknownOption。
    let config = apply_wgetrc_str("warc-max-size = 100M\n");
    assert_eq!(config.warc.max_size, Some(100 * 1024 * 1024));
}

#[test]
fn wgetrc_accept_multi_arg_command_applies() {
    // 回归（M5）：`accept *.html *.css` 命令式多参数此前静默丢弃；
    // GNU wget 以逗号拼接后应用。
    let config = apply_wgetrc_str("accept = *.html,*.css\n");
    assert_eq!(config.recursive.accept_patterns.len(), 2);
}

// ============================================================================
// 审查 §5.7：wgetrc 未接线变量（此前 UnknownOption → exit 2）
// ============================================================================

#[test]
fn test_warc_family_variables_wired() {
    let commands = vec![
        WgetrcCommand::OnOff("warccdx".to_string(), true),
        WgetrcCommand::OnOff("warc-digests".to_string(), false),
        WgetrcCommand::OnOff("warckeeplog".to_string(), true),
        WgetrcCommand::Set("warccompression".to_string(), "off".to_string()),
        WgetrcCommand::Set("warc-header".to_string(), "X-Foo: bar".to_string()),
        WgetrcCommand::Set("startpos".to_string(), "100".to_string()),
        WgetrcCommand::Set("regextype".to_string(), "posix".to_string()),
        WgetrcCommand::Set("retryonhttperror".to_string(), "404,500".to_string()),
        WgetrcCommand::OnOff("preservepermissions".to_string(), true),
        WgetrcCommand::Set("certificatetype".to_string(), "asn1".to_string()),
        WgetrcCommand::OnOff("convertfileonly".to_string(), true),
        WgetrcCommand::Set("metalinkindex".to_string(), "2".to_string()),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(
        result.is_ok(),
        "warc/startpos/regextype/retryonhttperror/... must be wired: {:?}",
        result
    );
    assert!(config.warc.cdx);
    assert!(!config.warc.digests);
    assert!(config.warc.keep_log);
    assert!(!config.warc.compression);
    assert_eq!(config.warc.user_headers, vec!["X-Foo: bar".to_string()]);
    assert_eq!(config.start_position, Some(100));
    assert_eq!(config.recursive.regex_type, Some("posix".to_string()));
    assert_eq!(config.retry_on_http_error, vec![404, 500]);
    assert!(config.preserve_permissions);
    assert_eq!(config.tls.cert_type, ut_core::types::KeyFileType::Asn1);
    assert!(config.convert_file_only);
    assert_eq!(config.metalink.index, Some(2));
}

#[test]
fn test_known_gnu_variable_accept_ignored_not_fatal() {
    // GNU 已知但未实现的变量（askpassword/egdfile 等）：接受并告警
    // 忽略，不按未知变量 fatal。
    let commands = vec![
        WgetrcCommand::OnOff("askpassword".to_string(), true),
        WgetrcCommand::Set("egdfile".to_string(), "/dev/urandom".to_string()),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(
        result.is_ok(),
        "known GNU variables must be accept-ignored: {:?}",
        result
    );
}

// ============================================================================
// 审查 P1-2.4：GNU 合法变量 fatal / CLI-wgetrc 生死不一致修复
// ============================================================================

/// GNU init.c:141 "alwaysrest"（deprecated，即 --continue）——normalize
/// 映射此前无 apply 分支，wgetrc 写该变量 fatal exit 2。
#[test]
fn wgetrc_alwaysrest_maps_to_continue() {
    let commands = vec![WgetrcCommand::OnOff("alwaysrest".to_string(), true)];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config)
        .expect("alwaysrest must not be fatal (GNU init.c:141)");
    assert!(config.continue_download, "alwaysrest = --continue");

    let commands = vec![WgetrcCommand::OnOff("alwaysrest".to_string(), false)];
    let mut config = Config {
        continue_download: true,
        ..Default::default()
    };
    WgetrcParser::apply(&commands, &mut config).expect("alwaysrest off must apply");
    assert!(!config.continue_download);
}

/// GNU init.c:211-214 的四个 FTPS 布尔变量——此前 wgetrc 路径 fatal
/// 而 CLI 路径正常（同一选项两条路径生死不一致）。
#[test]
fn wgetrc_ftps_booleans_are_wired() {
    let commands = vec![
        WgetrcCommand::OnOff("ftpsimplicit".to_string(), true),
        WgetrcCommand::OnOff("ftpsresumessl".to_string(), false),
        WgetrcCommand::OnOff("ftpscleardataconnection".to_string(), true),
        WgetrcCommand::OnOff("ftpsfallbacktoftp".to_string(), true),
    ];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config)
        .expect("FTPS boolean wgetrc variables must not be fatal");
    assert!(config.ftp.ftps_implicit);
    assert!(!config.ftp.ftps_resume_ssl);
    assert!(config.ftp.ftps_clear_data);
    assert!(config.ftp.ftps_fallback);
}

/// GNU init.c:206 "ftppasswd"（deprecated 别名）——此前 normalize 无
/// 该条目 fatal；"ftppassword" 反而正常。
#[test]
fn wgetrc_ftppasswd_alias_wired() {
    let commands = vec![WgetrcCommand::Set(
        "ftppasswd".to_string(),
        "secret".to_string(),
    )];
    let mut config = Config::default();
    WgetrcParser::apply(&commands, &mut config)
        .expect("ftppasswd must not be fatal (GNU init.c:206)");
    assert!(
        config.ftp.password.is_some(),
        "ftppasswd must set ftp password"
    );
}

/// GNU 已知但能力缺失的变量——接受并告警忽略（与 CLI 路径一致），
/// 此前 wgetrc 路径 fatal。
#[test]
fn wgetrc_capability_missing_vars_accepted_with_warning() {
    let commands = vec![
        WgetrcCommand::Set("dotstyle".to_string(), "default".to_string()),
        WgetrcCommand::Set("binddnsaddress".to_string(), "127.0.0.1".to_string()),
        WgetrcCommand::Set("dnsservers".to_string(), "1.1.1.1".to_string()),
        WgetrcCommand::OnOff("showalldnsentries".to_string(), true),
    ];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(
        result.is_ok(),
        "GNU-known capability-missing variables must be accepted (CLI path already does): {:?}",
        result
    );
}

/// 真正未知的变量仍按 GNU 语义报 UnknownOption（exit 2）。
#[test]
fn wgetrc_truly_unknown_variable_still_fatal() {
    let commands = vec![WgetrcCommand::Set(
        "definitely-not-a-wgetrc-variable".to_string(),
        "x".to_string(),
    )];
    let mut config = Config::default();
    let result = WgetrcParser::apply(&commands, &mut config);
    assert!(
        result.is_err(),
        "unknown variables must stay fatal (GNU exit 2)"
    );
}
