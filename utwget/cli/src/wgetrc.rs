//! wgetrc configuration file parser.
//!
//! This module provides parsing and application of wgetrc configuration files,
//! which contain wget settings in a simple `key = value` format. The parser
//! supports both system-wide (`/etc/wgetrc`) and user-specific (`~/.wgetrc`)
//! configuration files.
//!
//! # File Format
//!
//! wgetrc files use a simple line-based format:
//!
//! ```text
//! # This is a comment
//! key = value
//! flag = on
//! other_flag = off
//! ```
//!
//! Lines starting with `#` are comments. Settings can be:
//! - Key-value pairs: `key = value`
//! - Boolean flags: `flag = on` or `flag = off`
//! - Commands with arguments: `command arg1 arg2 ...`
//!
//! # Configuration Priority
//!
//! Settings are applied in this order (later overrides earlier):
//! 1. System-wide `/etc/wgetrc`
//! 2. User-specific `~/.wgetrc`
//! 3. Custom config file specified with `--config`
//! 4. Commands from `--execute` options
//!
//! # Example
//!
//! ```no_run
//! use std::path::Path;
//! use utwget_cli::wgetrc::{WgetrcParser, WgetrcCommand};
//!
//! // Parse a wgetrc file
//! let commands = WgetrcParser::parse(Path::new("/etc/wgetrc"))?;
//!
//! // Apply commands to configuration
//! let mut config = ut_core::Config::default();
//! WgetrcParser::apply(&commands, &mut config)?;
//! # Ok::<(), ut_core::error::WgetError>(())
//! ```

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use ut_core::error::{ConfigError, WgetError};

/// A parsed command from a wgetrc configuration file.
///
/// Commands can take three forms:
/// - `Set(key, value)` - A key-value assignment like `dir_prefix = /downloads`
/// - `OnOff(key, flag)` - A boolean toggle like `quiet = on`
/// - `Command(name, args)` - A command with arguments like `accept *.html *.css`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgetrcCommand {
    /// A key-value setting: `key = value`.
    Set(String, String),
    /// A boolean toggle: `key = on` or `key = off`.
    OnOff(String, bool),
    /// A command with space-separated arguments.
    Command(String, Vec<String>),
}

/// Parser for wgetrc configuration files.
///
/// This zero-sized type provides methods for parsing wgetrc files and
/// applying the parsed settings to a `Config` object.
///
/// # Supported Settings
///
/// The parser recognizes most wget configuration options, including:
/// - Download settings: `dir_prefix`, `tries`, `timeout`, `continue`
/// - HTTP settings: `user_agent`, `http_user`, `http_password`
/// - Proxy settings: `http_proxy`, `use_proxy`
/// - TLS settings: `check_certificate`, `secure_protocol`
/// - Recursive settings: `recursive`, `level`, `accept`, `reject`
/// - Cookie settings: `cookies`, `load_cookies`, `save_cookies`
pub struct WgetrcParser;

impl WgetrcParser {
    /// Parse a wgetrc configuration file.
    ///
    /// Reads the file at `path` line by line, skipping comments and empty lines,
    /// and returns a vector of parsed commands.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the wgetrc file to parse.
    ///
    /// # Returns
    ///
    /// A vector of `WgetrcCommand` representing the parsed settings.
    ///
    /// # Errors
    ///
    /// Returns `WgetError::Config` if the file cannot be opened or read.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use utwget_cli::wgetrc::WgetrcParser;
    /// let commands = WgetrcParser::parse(Path::new("/etc/wgetrc"))?;
    /// # Ok::<(), ut_core::error::WgetError>(())
    /// ```
    /// Parse wgetrc content from a string (test/helper convenience;
    /// file loading goes through [`Self::parse`]).
    pub fn parse_str(content: &str) -> Result<Vec<WgetrcCommand>, WgetError> {
        let mut commands = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(cmd) = Self::parse_line(trimmed, Path::new("<str>")) {
                commands.push(cmd);
            }
        }
        Ok(commands)
    }

    /// 审查 §4.2-H5：带行号的解析（GNU run_wgetrc 逐行报"文件+行号"）。
    pub fn parse_numbered(path: &Path) -> Result<Vec<(usize, WgetrcCommand)>, WgetError> {
        // Size cap (arch L3): a multi-gigabyte config is corrupt or hostile.
        const MAX_WGETRC_SIZE: u64 = 16 * 1024 * 1024;
        if let Ok(md) = fs::metadata(path) {
            if md.len() > MAX_WGETRC_SIZE {
                return Err(WgetError::Config(ConfigError::FileError {
                    path: path.to_path_buf(),
                    reason: format!("config file larger than {} bytes", MAX_WGETRC_SIZE),
                }));
            }
        }
        let file = fs::File::open(path).map_err(|e| {
            WgetError::Config(ConfigError::FileError {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })
        })?;
        let reader = BufReader::new(file);
        let mut commands = Vec::new();

        for (ln, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| {
                WgetError::Config(ConfigError::FileError {
                    path: path.to_path_buf(),
                    reason: e.to_string(),
                })
            })?;
            let trimmed = line.trim();

            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some(cmd) = Self::parse_line(trimmed, path) {
                commands.push((ln + 1, cmd));
            }
        }

        Ok(commands)
    }

    /// Parse a wgetrc file (line numbers stripped; kept for
    /// compat/test usage — the error path uses [`Self::parse_numbered`]).
    pub fn parse(path: &Path) -> Result<Vec<WgetrcCommand>, WgetError> {
        Ok(Self::parse_numbered(path)?
            .into_iter()
            .map(|(_, cmd)| cmd)
            .collect())
    }

    /// Parse a single line from a wgetrc file.
    ///
    /// Handles three formats:
    /// - `key = value` - Returns `Set` or `OnOff` depending on value
    /// - `key = on/off` - Returns `OnOff` with boolean flag
    /// - `command arg1 arg2 ...` - Returns `Command` with arguments
    ///
    /// # Arguments
    ///
    /// * `line` - The trimmed line to parse.
    /// * `_path` - Path to the file (used for error context, currently unused).
    ///
    /// # Returns
    ///
    /// `Some(WgetrcCommand)` if the line is valid, `None` if empty or invalid.
    fn parse_line(line: &str, _path: &Path) -> Option<WgetrcCommand> {
        if let Some(idx) = line.find('=') {
            let key = line[..idx].trim().to_string();
            let value = line[idx + 1..].trim().to_string();
            if key.is_empty() {
                return None;
            }

            // GNU wget (init.c:1037-1043 cmd_boolean_internal) accepts:
            // on/yes/1 → true, off/no/0 → false
            let v = value.trim();
            if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("yes") || v == "1" {
                Some(WgetrcCommand::OnOff(key, true))
            } else if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("no") || v == "0" {
                Some(WgetrcCommand::OnOff(key, false))
            } else {
                Some(WgetrcCommand::Set(key, value))
            }
        } else {
            let parts: Vec<String> = line.split_whitespace().map(String::from).collect();
            if parts.is_empty() {
                None
            } else {
                Some(WgetrcCommand::Command(
                    parts[0].clone(),
                    parts[1..].to_vec(),
                ))
            }
        }
    }

    /// Apply a list of parsed commands to a configuration object.
    ///
    /// Iterates through all commands and applies each one to the config.
    /// Commands are applied in order; later commands override earlier ones.
    ///
    /// # Arguments
    ///
    /// * `commands` - Slice of parsed commands to apply.
    /// * `config` - Mutable reference to the configuration to modify.
    ///
    /// # Returns
    ///
    /// `Ok(())` if all commands were applied successfully.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` if any command fails to apply.
    pub fn apply(
        commands: &[WgetrcCommand],
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        // 审查 §4.2-H5：GNU 语义是逐行统计错误、**继续应用其余行**
        // （init.c:706-731）——此前 `?` 遇到第一个错误行即中止，其后
        // 所有合法配置全部不生效。
        let mut first_err = None;
        for cmd in commands {
            if let Err(e) = Self::apply_command(cmd, config) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 审查 §4.2-H5：带行号的错误收集（GNU run_wgetrc 语义）：应用
    /// 全部命令、返回每个失败行 (行号, 错误)——调用方逐条打印
    /// "文件:行号: 错误" 并在存在错误时 exit 2（init.c:806-808）。
    pub fn apply_numbered(
        commands: &[(usize, WgetrcCommand)],
        config: &mut ut_core::Config,
    ) -> Vec<(usize, ConfigError)> {
        let mut errors = Vec::new();
        for (ln, cmd) in commands {
            if let Err(e) = Self::apply_command(cmd, config) {
                errors.push((*ln, e));
            }
        }
        errors
    }

    /// Apply a single command to the configuration.
    ///
    /// Dispatches to the appropriate handler based on command type.
    ///
    /// # Arguments
    ///
    /// * `cmd` - The command to apply.
    /// * `config` - Mutable reference to the configuration to modify.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` if the command fails to apply.
    fn apply_command(cmd: &WgetrcCommand, config: &mut ut_core::Config) -> Result<(), ConfigError> {
        match cmd {
            WgetrcCommand::Set(key, value) => Self::apply_set(key, value, config),
            WgetrcCommand::OnOff(key, flag) => Self::apply_onoff(key, *flag, config),
            WgetrcCommand::Command(key, args) => Self::apply_cmd(key, args, config),
        }
    }

    /// Apply a key-value setting to the configuration.
    ///
    /// Handles string and numeric settings like `dir_prefix`, `user_agent`,
    /// `tries`, `timeout`, etc. The key is matched case-insensitively.
    ///
    /// # Arguments
    ///
    /// * `key` - The setting name (case-insensitive).
    /// * `value` - The setting value as a string.
    /// * `config` - Mutable reference to the configuration to modify.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the setting was applied successfully.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::InvalidValue` if the value cannot be parsed
    /// (e.g., non-numeric value for a numeric setting).
    ///
    /// # Supported Keys
    ///
    /// - `dir_prefix`, `directory_prefix` - Download directory
    /// - `output_document` - Output file name
    /// - `input_file` - Input URL file
    /// - `user_agent` - HTTP User-Agent header
    /// - `http_user`, `http_password` - HTTP credentials
    /// - `ftp_user`, `ftp_password` - FTP credentials
    /// - `tries` - Number of retries
    /// - `timeout`, `connect_timeout`, `read_timeout`, `dns_timeout` - Timeouts
    /// - `accept`, `reject` - File pattern lists
    /// - And many more...
    pub fn apply_set(
        key: &str,
        value: &str,
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        let key = key.to_ascii_lowercase();
        let key = normalize_wgetrc_key(&key);

        match Self::apply_set_key(&key, value, config) {
            // 架构 #5（功能实测）：GNU wget 对 wgetrc 键的连字符与
            // 下划线形态等价（init.c 变量表两种都收）。未知键自动尝试
            // 另一种形态后再报错。
            Err(ConfigError::UnknownOption(k)) => {
                let alt = if k.contains('-') {
                    k.replace('-', "_")
                } else {
                    k.replace('_', "-")
                };
                Self::apply_set_key(&alt, value, config)
                    .map_err(|_| ConfigError::UnknownOption(key))
            }
            r => r,
        }
    }

    fn apply_set_key(
        key: &str,
        value: &str,
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        match key {
            "directory_prefix" => {
                config.dir_prefix = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "output_document" => {
                config.output_document =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "preferred_location" | "preferred-location" => {
                config.metalink.preferred_location = Some(value.to_string());
            }
            "preferred_protocols" | "preferred-protocols" => {
                config.metalink.preferred_protocols = value
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "output_file" | "output-file" => {
                config.output_file = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "append_output" | "append-output" => {
                config.append_output = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "input_file" => {
                config.input_filename =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "user_agent" | "user-agent" | "useragent" => {
                config.http.user_agent = Some(value.to_string());
            }
            "http_user" | "http-user" => {
                config.http.user = Some(value.to_string());
            }
            "http_password" | "http-password" => {
                config.http.password = Some(ut_core::types::Secret::new(value.to_string()));
            }
            "ftp_user" | "ftp-user" => {
                config.ftp.user = Some(value.to_string());
            }
            "ftp_password" | "ftp-password" => {
                config.ftp.password = Some(ut_core::types::Secret::new(value.to_string()));
            }
            "proxy_user" | "proxy-user" => {
                config.proxy.proxy_user = Some(value.to_string());
            }
            "proxy_password" | "proxy-password" => {
                config.proxy.proxy_password = Some(ut_core::types::Secret::new(value.to_string()));
            }
            "http_proxy" | "http-proxy" => {
                config.proxy.http_proxy = Some(value.to_string());
            }
            "https_proxy" | "https-proxy" => {
                config.proxy.https_proxy = Some(value.to_string());
            }
            "ftp_proxy" | "ftp-proxy" => {
                config.proxy.ftp_proxy = Some(value.to_string());
            }
            "no_proxy" | "no-proxy" => {
                config.proxy.no_proxy = value.split(',').map(String::from).collect();
            }
            "bind_address" | "bind-address" => {
                config.bind_address = Some(value.to_string());
            }
            "secure_protocol" | "secure-protocol" => {
                config.tls.secure_protocol = parse_secure_protocol(value)?;
            }
            "ciphers" => {
                config.tls.ciphers = Some(value.to_string());
            }
            "ca_certificate" | "ca-certificate" => {
                config.tls.ca_cert = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "ca_directory" | "ca-directory" => {
                config.tls.ca_directory =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "certificate" => {
                config.tls.cert_file = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "private_key" => {
                config.tls.private_key =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "crl_file" | "crl-file" => {
                config.tls.crl_file = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                    ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "invalid path".to_string(),
                    }
                })?);
            }
            "pinnedpubkey" => {
                config.tls.pinned_pubkey = Some(value.to_string());
            }
            "quota" => {
                config.quota = ut_core::utils::parse_size_string(value);
            }
            "limit_rate" | "limit-rate" => {
                config.limit_rate = ut_core::utils::parse_size_string(value);
            }
            "tries" => {
                config.tries = value.parse().map_err(|_| ConfigError::InvalidValue {
                    option: key.to_string(),
                    reason: "not a number".to_string(),
                })?;
            }
            "timeout" => {
                // GNU wget cmd_spec_timeout (init.c:1771-1780): setting
                // `timeout` sets all three timeout values at once.
                let t = parse_duration(value)?;
                config.timeout = t;
                if let Some(t) = t {
                    config.connect_timeout = Some(t);
                    config.read_timeout = Some(t);
                    config.dns_timeout = Some(t);
                }
            }
            "connect_timeout" | "connect-timeout" => {
                config.connect_timeout = parse_duration(value)?;
            }
            "read_timeout" | "read-timeout" => {
                config.read_timeout = parse_duration(value)?;
            }
            "dns_timeout" | "dns-timeout" => {
                config.dns_timeout = parse_duration(value)?;
            }
            "wait" => {
                config.wait = parse_duration(value)?;
            }
            "waitretry" | "wait_retry" => {
                config.wait_retry = parse_duration(value)?;
            }
            "level" => {
                // GNU wget accepts "inf" or 0 for unlimited depth
                if value.eq_ignore_ascii_case("inf") || value == "0" {
                    config.recursive.max_level = None;
                } else {
                    let level: u32 = value.parse().map_err(|_| ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "not a number (use 0 or inf for unlimited)".to_string(),
                    })?;
                    config.recursive.max_level = Some(level);
                }
            }
            "cut_dirs" | "cut-dirs" => {
                config.cut_dirs = value.parse().map_err(|_| ConfigError::InvalidValue {
                    option: key.to_string(),
                    reason: "not a number".to_string(),
                })?;
            }
            "max_redirect" | "max-redirect" => {
                config.max_redirect = value.parse().map_err(|_| ConfigError::InvalidValue {
                    option: key.to_string(),
                    reason: "not a number".to_string(),
                })?;
            }
            "accept" => {
                config.recursive.accept_patterns = value.split(',').map(String::from).collect();
            }
            "reject" => {
                config.recursive.reject_patterns = value.split(',').map(String::from).collect();
            }
            "accept_regex" | "accept-regex" => {
                config.recursive.accept_regex = Some(value.to_string());
            }
            "reject_regex" | "reject-regex" => {
                config.recursive.reject_regex = Some(value.to_string());
            }
            "domains" => {
                config.recursive.domains = value.split(',').map(String::from).collect();
            }
            "exclude_domains" | "exclude-domains" => {
                config.recursive.exclude_domains = value.split(',').map(String::from).collect();
            }
            "include_directories" | "include-directories" => {
                config.recursive.include_directories = value.split(',').map(String::from).collect();
            }
            "exclude_directories" | "exclude-directories" => {
                config.recursive.exclude_directories = value.split(',').map(String::from).collect();
            }
            "follow_tags" | "follow-tags" => {
                config.recursive.follow_tags = value.split(',').map(String::from).collect();
            }
            "ignore_tags" | "ignore-tags" => {
                config.recursive.ignore_tags = value.split(',').map(String::from).collect();
            }
            "reject_tags" | "reject-tags" => {
                let reject: Vec<String> = value.split(',').map(String::from).collect();
                config.recursive.ignore_tags.extend(reject);
            }
            "load_cookies" | "load-cookies" => {
                config.cookie.input_file =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "save_cookies" | "save-cookies" => {
                config.cookie.output_file =
                    Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
            }
            "hsts_file" | "hsts-file" => {
                #[cfg(feature = "hsts")]
                {
                    config.hsts.file = Some(value.parse::<std::path::PathBuf>().map_err(|_| {
                        ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: "invalid path".to_string(),
                        }
                    })?);
                }
            }
            "default_page" | "default-page" => {
                config.http.default_page = value.to_string();
            }
            "warc_file" | "warc-file" => {
                config.warc.filename = Some(value.to_string());
            }
            "warc_maxsize" | "warc-maxsize" | "warcmaxsize" | "warc_max_size" | "warc-max-size" => {
                config.warc.max_size = crate::config_mapping::parse_warc_maxsize(value);
            }
            "warc_tempdir" | "warc-tempdir" | "warctempdir" => {
                config.warc.tempdir = Some(PathBuf::from(value));
            }
            "prefer_family" | "prefer-family" => {
                config.prefer_family = parse_address_family(value)?;
            }
            // ── 审查 §5.7：wgetrc 未接线变量（normalize 表有紧凑拼写
            // 别名但 apply_set 无处理器 → UnknownOption）──
            "warc_dedup" | "warc-dedup" | "warcdedup" => {
                config.warc.cdx_dedup_filename = Some(value.to_string());
            }
            // Set 路径的双保险：真实 wgetrc 解析把 on/off 值解析为
            // OnOff，但直接构造的 Set 命令也接受（parse_wgetrc_bool）。
            "warc_cdx" | "warc-cdx" | "warccdx" => {
                config.warc.cdx = crate::wgetrc::parse_wgetrc_bool(value)?;
            }
            "warc_compression" | "warc-compression" | "warccompression" => {
                config.warc.compression = crate::wgetrc::parse_wgetrc_bool(value)?;
            }
            "warc_digests" | "warc-digests" | "warcdigests" => {
                config.warc.digests = crate::wgetrc::parse_wgetrc_bool(value)?;
            }
            "warc_keep_log" | "warc-keep-log" | "warckeeplog" => {
                config.warc.keep_log = crate::wgetrc::parse_wgetrc_bool(value)?;
            }
            "warc_header" | "warc-header" | "warcheader" => {
                config.warc.user_headers.push(value.to_string());
            }
            "start_pos" | "start-pos" | "startpos" => {
                config.start_position =
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| ConfigError::InvalidValue {
                                option: "start-pos".to_string(),
                                reason: format!("not a number: {}", value),
                            })?,
                    );
            }
            "regex_type" | "regex-type" | "regextype" => {
                config.recursive.regex_type = Some(value.to_string());
            }
            "reject_log" | "reject-log" | "rejectedlog" => {
                config.reject_log = Some(PathBuf::from(value));
            }
            "certificate_type" | "certificate-type" | "certificatetype" => {
                config.tls.cert_type = match value.to_ascii_lowercase().as_str() {
                    "pem" => ut_core::types::KeyFileType::Pem,
                    "asn1" => ut_core::types::KeyFileType::Asn1,
                    "der" => ut_core::types::KeyFileType::Der,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            option: "certificate-type".to_string(),
                            reason: format!("unknown value: {}", value),
                        })
                    }
                };
            }
            "private_key_type" | "private-key-type" | "privatekeytype" => {
                config.tls.private_key_type = match value.to_ascii_lowercase().as_str() {
                    "pem" => ut_core::types::KeyFileType::Pem,
                    "asn1" => ut_core::types::KeyFileType::Asn1,
                    "der" => ut_core::types::KeyFileType::Der,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            option: "private-key-type".to_string(),
                            reason: format!("unknown value: {}", value),
                        })
                    }
                };
            }
            "input_metalink" | "input-metalink" | "inputmetalink" => {
                config.metalink.input_file = Some(PathBuf::from(value));
            }
            "metalink_index" | "metalink-index" | "metalinkindex" => {
                config.metalink.index = value.parse::<i32>().ok();
            }
            "retry_on_http_error" | "retry-on-http-error" | "retryonhttperror" => {
                config.retry_on_http_error = value
                    .split(',')
                    .filter_map(|c| c.trim().parse::<u16>().ok())
                    .collect();
            }
            "dot_bytes" | "dot-bytes" | "dotbytes" | "dot_spacing" | "dot-spacing"
            | "dotspacing" | "dots_in_line" | "dots-in-line" | "dotsinline" => {
                // GNU 的 dot 进度参数（init.c:194-197）：作用于 dot 样式
                // 激活时的几何参数；样式非 Dot 时忽略。
                if let ut_core::ProgressStyle::Dot {
                    bytes_per_dot,
                    dots_per_line,
                    spacing,
                } = &mut config.progress.style
                {
                    let n = value.parse::<usize>().ok();
                    match key {
                        k if k.contains("bytes") => {
                            if let Some(n) = n {
                                *bytes_per_dot = n;
                            }
                        }
                        k if k.contains("spacing") => {
                            if let Some(n) = n {
                                *spacing = n;
                            }
                        }
                        _ => {
                            if let Some(n) = n {
                                *dots_per_line = n;
                            }
                        }
                    }
                }
            }
            "header" => {
                // wget init.c cmd_spec_header：wgetrc 路径同样校验，
                // 非法头部按命令错误拒绝（不 exit）。空值 = 清空头部
                // 列表（审查 §3.4-A6/M6：此前压入空串而非清空，与 CLI
                // 路径的清空语义不一致）。
                if value.is_empty() {
                    config.http.headers.clear();
                } else {
                    if !check_user_specified_header(value) {
                        return Err(ConfigError::InvalidValue {
                            option: "header".to_string(),
                            reason: format!("invalid header: {}", value),
                        });
                    }
                    config.http.headers.push(value.to_string());
                }
            }
            "post_data" | "post-data" => {
                config.http.post_data = Some(value.as_bytes().to_vec());
            }
            "post_file" | "post-file" => {
                config.http.post_file = Some(PathBuf::from(value));
            }
            "method" => {
                config.http.method =
                    Some(value.parse().map_err(|_| ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "unsupported method".to_string(),
                    })?);
            }
            "body_data" | "body-data" => {
                config.http.body_data = Some(value.as_bytes().to_vec());
            }
            "body_file" | "body-file" => {
                config.http.body_file = Some(PathBuf::from(value));
            }
            "referer" => {
                config.http.referer = Some(value.to_string());
            }
            "user" => {
                // Sets both HTTP and FTP user (GNU wget init.c:339)
                config.http.user = Some(value.to_string());
                config.ftp.user = Some(value.to_string());
            }
            "password" => {
                // Sets both HTTP and FTP password (GNU wget init.c:274)
                config.http.password = Some(ut_core::types::Secret::new(value.to_string()));
                config.ftp.password = Some(ut_core::types::Secret::new(value.to_string()));
            }
            "backups" => {
                let n: u32 = value.parse().map_err(|_| ConfigError::InvalidValue {
                    option: key.to_string(),
                    reason: "not a number".to_string(),
                })?;
                config.backups = Some(n);
            }
            "base" => {
                config.base_url = Some(value.to_string());
            }
            "compression" => {
                #[cfg(feature = "compression")]
                {
                    config.compression = match value.to_ascii_lowercase().as_str() {
                        "auto" => ut_core::CompressionMode::Auto,
                        "gzip" => ut_core::CompressionMode::Gzip,
                        "none" => ut_core::CompressionMode::None,
                        _ => {
                            return Err(ConfigError::InvalidValue {
                                option: key.to_string(),
                                reason: "must be auto, gzip, or none".to_string(),
                            })
                        }
                    };
                }
            }
            "progress" => {
                config.progress.style = match value.to_ascii_lowercase().as_str() {
                    "bar" => ut_core::ProgressStyle::Bar,
                    // 审查 §5.4-中3：dot 参数与 CLI 入口一致（此前
                    // wgetrc 用 spacing:1、CLI 默认 spacing:10，同一选项
                    // 两个入口参数不同，wgetrc 路径每个点后多一个空格）。
                    "dot" => ut_core::ProgressStyle::Dot {
                        bytes_per_dot: 1024,
                        dots_per_line: 50,
                        spacing: 10,
                    },
                    other => {
                        return Err(ConfigError::InvalidValue {
                            option: key.to_string(),
                            reason: format!("Invalid progress type {}", other),
                        });
                    }
                };
            }
            "report_speed" => {
                config.report_bps = value.eq_ignore_ascii_case("bits");
            }
            "use_askpass" | "use-askpass" => {
                config.http.use_askpass = Some(value.to_string());
            }
            "local_encoding" => {
                config.iri.locale = Some(value.to_string());
            }
            "remote_encoding" => {
                config.iri.remote_encoding = Some(value.to_string());
            }
            "restrict_file_names" | "restrict-file-names" => {
                // 审查 §3.4-A6/M4：与 CLI 共用单一解析器填充
                // filename_restrictions（双份真相源已删除）。
                crate::config_mapping::parse_restrict_file_names(value, config).map_err(
                    |reason| ConfigError::InvalidValue {
                        option: "restrict-file-names".to_string(),
                        reason,
                    },
                )?;
            }
            _ => {
                // 审查 §5.7：GNU 已知但 utwget 未实现的变量——接受并
                // 告警忽略（GNU 的已知变量误报未知比实现缺失更糟；
                // 真正未知的变量仍按 GNU 语义 exit 2）。
                if KEY_ACCEPT_IGNORE.contains(&key) {
                    eprintln!(
                        "utwget: warning: wgetrc variable \"{}\" is recognized but not supported; ignoring.",
                        key
                    );
                    return Ok(());
                }
                // GNU wget exits with code 2 on unknown wgetrc options.
                return Err(ConfigError::UnknownOption(key.to_string()));
            }
        }
        Ok(())
    }

    /// Apply a boolean toggle setting to the configuration.
    ///
    /// Handles settings like `verbose = on`, `quiet = off`, etc.
    /// The key is matched case-insensitively.
    ///
    /// # Arguments
    ///
    /// * `key` - The setting name (case-insensitive).
    /// * `flag` - The boolean value (`true` for "on", `false` for "off").
    /// * `config` - Mutable reference to the configuration to modify.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the setting was applied successfully.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` if the setting is invalid (currently always returns Ok).
    ///
    /// # Supported Keys
    ///
    /// - `verbose` - Verbosity level
    /// - `quiet` - Suppress output
    /// - `timestamping` - Use If-Modified-Since
    /// - `noclobber` - Don't overwrite existing files
    /// - `continue` - Resume partial downloads
    /// - `recursive` - Enable recursive download
    /// - `convert_links` - Convert links for local viewing
    /// - `check_certificate` - Verify SSL/TLS certificates
    /// - `use_proxy` - Enable proxy usage
    /// - `cookies` - Enable cookie handling
    /// - And many more...
    pub fn apply_onoff(
        key: &str,
        flag: bool,
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        let key = key.to_ascii_lowercase();
        let key = normalize_wgetrc_key(&key);

        match Self::apply_onoff_key(&key, flag, config) {
            // 架构 #5：同 apply_set——连字符/下划线等价。
            Err(ConfigError::UnknownOption(k)) => {
                let alt = if k.contains('-') {
                    k.replace('-', "_")
                } else {
                    k.replace('_', "-")
                };
                Self::apply_onoff_key(&alt, flag, config)
                    .map_err(|_| ConfigError::UnknownOption(key))
            }
            r => r,
        }
    }

    fn apply_onoff_key(
        key: &str,
        flag: bool,
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        match key {
            "verbose" => {
                if flag {
                    config.verbose = config.verbose.max(1);
                } else {
                    config.verbose = 0;
                }
            }
            "quiet" => {
                config.quiet = flag;
            }
            "timestamping" => {
                config.timestamping = flag;
            }
            "noclobber" | "no_clobber" | "no-clobber" => {
                config.noclobber = flag;
            }
            "continue_download" | "continue-download" | "continue" => {
                config.continue_download = flag;
            }
            "background" => {
                config.background = flag;
            }
            "debug" => {
                config.debug = flag;
            }
            "server_response" | "server-response" => {
                config.server_response = flag;
            }
            "force_html" | "force-html" => {
                config.force_html = flag;
            }
            "recursive" => {
                config.recursive.enabled = flag;
            }
            "page_requisites" | "page-requisites" => {
                config.page_requisites = flag;
            }
            "delete_after" | "delete-after" => {
                config.delete_after = flag;
            }
            "convert_links" | "convert-links" => {
                config.convert_links = flag;
            }
            "backup_converted" | "backup-converted" => {
                config.backup_converted = flag;
            }
            "adjust_extension" | "adjust-extension" => {
                config.adjust_extension = flag;
            }
            "random_wait" | "random-wait" => {
                config.random_wait = flag;
            }
            "retry_connrefused" | "retry-connrefused" => {
                config.retry_connrefused = flag;
            }
            "spider" => {
                config.recursive.spider = flag;
            }
            "content_disposition" | "content-disposition" => {
                config.content_disposition = flag;
            }
            "auth_without_challenge" | "auth-without-challenge" | "auth_no_challenge" => {
                config.auth_without_challenge = flag;
            }
            "if_modified_since" | "if-modified-since" => {
                config.if_modified_since = flag;
            }
            "use_server_timestamps" | "use-server-timestamps" => {
                config.use_server_timestamps = flag;
            }
            "save_headers" | "save-headers" => {
                config.http.save_headers = flag;
            }
            "content_on_error" | "content-on-error" => {
                config.http.content_on_error = flag;
            }
            "https_only" | "https-only" => {
                config.http.https_only = flag;
            }
            "span_hosts" | "span-hosts" => {
                config.recursive.span_hosts = flag;
            }
            "relative" => {
                config.recursive.relative_only = flag;
            }
            "no_parent" | "no-parent" => {
                config.recursive.no_parent = flag;
            }
            "follow_ftp" | "follow-ftp" => {
                config.ftp.follow_ftp = flag;
            }
            "no_host_directories" | "no-host-directories" => {
                config.no_host_directories = flag;
            }
            "protocol_directories" | "protocol-directories" => {
                config.protocol_directories = flag;
            }
            "check_certificate" | "check-certificate" => {
                config.tls.check_certificate = if flag {
                    ut_core::CheckCertMode::On
                } else {
                    ut_core::CheckCertMode::Off
                };
            }
            "keep_alive" | "keep-alive" | "http_keep_alive" => {
                config.http.keep_alive = flag;
            }
            "cookies" => {
                config.cookie.enabled = flag;
            }
            "keep_session_cookies" | "keep-session-cookies" => {
                config.cookie.keep_session_cookies = flag;
            }
            "glob" => {
                config.ftp.glob = flag;
            }
            "passive_ftp" | "passive-ftp" => {
                config.ftp.passive = flag;
            }
            "remove_listing" | "remove-listing" => {
                config.ftp.remove_listing = flag;
            }
            // ── 审查 §5.7：OnOff 未接线变量 ──
            "convert_file_only" | "convert-file-only" | "convertfileonly" => {
                config.convert_file_only = flag;
            }
            "preserve_permissions" | "preserve-permissions" | "preservepermissions" => {
                config.preserve_permissions = flag;
            }
            // GNU 的 addhostdir（opt.add_host_dir）——utwget 以
            // no_host_directories 的反向表达。
            "add_host_dir" | "add-host-dir" | "addhostdir" => {
                config.no_host_directories = !flag;
            }
            // ── 审查 §5.7：OnOff 的 warc 布尔族 ──
            "warc_cdx" | "warc-cdx" | "warccdx" => {
                config.warc.cdx = flag;
            }
            "warc_compression" | "warc-compression" | "warccompression" => {
                config.warc.compression = flag;
            }
            "warc_digests" | "warc-digests" | "warcdigests" => {
                config.warc.digests = flag;
            }
            "warc_keep_log" | "warc-keep-log" | "warckeeplog" => {
                config.warc.keep_log = flag;
            }
            "retrieve_symlinks" | "retr-symlinks" | "retr_symlinks" => {
                config.ftp.retrieve_symlinks = flag;
            }
            "htmlify" => {
                config.ftp.htmlify = flag;
            }
            "use_proxy" | "useproxy" => {
                config.proxy.use_proxy = flag;
            }
            "netrc" => {
                config.use_netrc = flag;
            }
            "mirror" => {
                // GNU wget cmd_spec_mirror: -N -r -l inf --no-remove-listing
                if flag {
                    config.recursive.enabled = true;
                    config.timestamping = true;
                    config.recursive.max_level = None;
                    config.ftp.remove_listing = false;
                }
            }
            "unlink" => {
                config.unlink = flag;
            }
            "xattr" => {
                config.xattr = flag;
            }
            "metalink_over_http" | "metalink-over-http" => {
                // 审查 §3.4-A6/M5：normalize 表映射 metalinkoverhttp →
                // metalink-over-http 但无 handler，静默 UnknownOption。
                config.metalink.over_http = flag;
            }
            "show_progress" | "show-progress" => {
                // 审查 §3.4-A6/M5：showprogress → show-progress 同上。
                // on/off 仅控制是否显示进度条（off → 强制非滚动），
                // 样式仍由 progress 决定，与 CLI 的 force_noscroll 逻辑
                // 一致。
                config.progress.force_noscroll = !flag;
            }
            "iri" => {
                // --iri / --no-iri toggle (default is on)。
                // 审查 §3.4-A6/M5：空实现修复，wgetrc 值真正生效。
                config.iri.enabled = flag;
            }
            "cache" => {
                config.http.no_cache = !flag;
            }
            "dirstruct" | "dir_struct" => {
                // dirstruct on = create directories (default), off = --no-directories
                if !flag {
                    config.no_directories = true;
                }
            }
            "inet4only" | "inet4-only" => {
                if flag {
                    config.force_ipv4 = true;
                }
            }
            "inet6only" | "inet6-only" => {
                if flag {
                    config.force_ipv6 = true;
                }
            }
            "hsts" => {
                #[cfg(feature = "hsts")]
                {
                    config.hsts.enabled = flag;
                }
            }
            "dns_cache" => {
                config.no_dns_cache = !flag;
            }
            "no_hsts" | "no-hsts" => {
                #[cfg(feature = "hsts")]
                {
                    config.hsts.enabled = !flag;
                }
            }
            "robots" => {
                config.recursive.use_robots = flag;
            }
            "trust_server_names" | "trust-server-names" => {
                // 审查 §3.4-A6/M5：空实现修复——此前注释称 "handled at
                // app level" 但 app 层只读 CLI，wgetrc 值被静默丢弃。
                config.trust_server_names = flag;
            }
            // 审查 P1-2.4：GNU init.c:141 "alwaysrest"（deprecated，
            // 即 --continue）——normalize 映射此前无 apply 分支，wgetrc
            // 写该变量会 fatal exit 2。
            "always-rest" => {
                config.continue_download = flag;
            }
            // 审查 P1-2.4：GNU HAVE_SSL 的四个 FTPS 布尔变量
            // （init.c:211-214）——normalize 映射此前无 apply 分支，
            // wgetrc 路径 fatal 而 CLI 路径正常（同一选项两条路径生死
            // 不一致）。
            "ftps-implicit" => {
                config.ftp.ftps_implicit = flag;
            }
            "ftps-resume-ssl" => {
                config.ftp.ftps_resume_ssl = flag;
            }
            "ftps-clear-data-connection" => {
                config.ftp.ftps_clear_data = flag;
            }
            "ftps-fallback-to-ftp" => {
                config.ftp.ftps_fallback = flag;
            }
            // 审查 P1-2.6：GNU init.c "keepbadhash"——config 字段此前
            // 不存在（KEY_ACCEPT_IGNORE 告警忽略）；接线后从忽略表移除。
            "keep-badhash" => {
                config.metalink.keep_badhash = flag;
            }
            _ => {
                // 审查 §5.7：同 apply_set——GNU 已知但未实现的变量接受
                // 并告警忽略；真正未知的变量按 GNU 语义 exit 2。
                if KEY_ACCEPT_IGNORE.contains(&key) {
                    eprintln!(
                        "utwget: warning: wgetrc variable \"{}\" is recognized but not supported; ignoring.",
                        key
                    );
                    return Ok(());
                }
                return Err(ConfigError::UnknownOption(key.to_string()));
            }
        }
        Ok(())
    }

    /// Apply a command-style setting to the configuration.
    ///
    /// Handles settings specified as `command arg1 arg2 ...` rather than
    /// `key = value`. Currently supports limited command-style syntax.
    ///
    /// # Arguments
    ///
    /// * `key` - The command name.
    /// * `args` - The command arguments.
    /// * `_config` - Mutable reference to the configuration (currently unused).
    ///
    /// # Returns
    ///
    /// `Ok(())` if the command was applied successfully.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` if the command is invalid.
    fn apply_cmd(
        key: &str,
        args: &[String],
        config: &mut ut_core::Config,
    ) -> Result<(), ConfigError> {
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "accept" | "reject" | "include_directories" | "exclude_directories" => {
                if args.is_empty() {
                    return Err(ConfigError::InvalidValue {
                        option: key.to_string(),
                        reason: "missing value".to_string(),
                    });
                }
                // 审查 §3.4-A6/M5：多参数命令式写法（`accept *.html *.css`）
                // 此前静默丢弃——GNU wget 以逗号拼接（init.c commands）。
                Self::apply_set(&key, &args.join(","), config)?;
                return Ok(());
            }
            _ => {}
        }
        Ok(())
    }
}
/// 审查 §5.7：GNU wget 已知但 utwget 未实现的 wgetrc 变量——
/// wgetrc 中出现时接受并告警忽略（不按未知变量 fatal）。
const KEY_ACCEPT_IGNORE: &[&str] = &[
    // 紧凑与连字符两种拼写（normalize 后为连字符形式）。
    "askpassword",
    "ask-password", // 需要终端提示（wgetrc 无法安全提示）
    "egdfile",
    "egd-file", // SSL 熵源（现代 OpenSSL 已移除 EGD，过时）
    "randomfile",
    "random-file", // SSL 随机源文件（过时）
    "chooseconfig",
    "choose-config", // 配置文件控制（--config 的老式拼写）
    "noconfig",
    "no-config", // 配置文件控制
    "ftp_stmlf",
    "ftp-stmlf", // 仅 VMS
    "wdebug",    // 仅 WATT32
    // 审查 P1-2.4：CLI 路径接受+告警（config_mapping.rs），wgetrc
    // 路径此前 fatal——两条路径对齐为接受+告警忽略。
    "dot-style",            // GNU deprecated（init.c:197）；CLI --dot-style 同为告警忽略
    "bind-dns-address",     // 需要 c-ares（GNU HAVE_LIBCARES 条件编译）
    "dns-servers",          // 同上（init.c:190）
    "show-all-dns-entries", // DNS 统计展示能力缺失（init.c:324）
];

/// 审查 §5.7：wgetrc 布尔取值解析（on/yes/1 → true，off/no/0 → false；
/// GNU cmd_boolean_internal init.c:1014-1033）。
pub fn parse_wgetrc_bool(value: &str) -> Result<bool, ConfigError> {
    let v = value.trim();
    if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("yes") || v == "1" {
        Ok(true)
    } else if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("no") || v == "0" {
        Ok(false)
    } else {
        Err(ConfigError::InvalidValue {
            option: "boolean".to_string(),
            reason: format!("unknown boolean value: {}", value),
        })
    }
}

/// Shared parser（审查 §3.2）：取值解析单源化到 `value_parsers`。
/// 此处仅做错误类型适配（`String` → `ConfigError::InvalidValue`）。
fn parse_secure_protocol(s: &str) -> Result<ut_core::SecureProtocol, ConfigError> {
    crate::value_parsers::parse_secure_protocol(s).map_err(|reason| ConfigError::InvalidValue {
        option: "secure_protocol".to_string(),
        reason,
    })
}

/// Shared parser（审查 §3.2）：ms/s/m/h 后缀解析单源化到
/// `value_parsers::parse_duration_str`，此处仅做错误类型适配。
fn parse_duration(s: &str) -> Result<Option<std::time::Duration>, ConfigError> {
    crate::value_parsers::parse_duration_str(s).map_err(|reason| ConfigError::InvalidValue {
        option: "duration".to_string(),
        reason,
    })
}

/// Shared parser（审查 §3.2）：`--prefer-family` 取值解析单源化到
/// `value_parsers::parse_address_family`（GNU 语义：`IPv4` 意为
/// *优先* IPv4），此处仅做错误类型适配。
fn parse_address_family(s: &str) -> Result<ut_core::AddressFamily, ConfigError> {
    crate::value_parsers::parse_address_family(s).map_err(|reason| ConfigError::InvalidValue {
        option: "prefer_family".to_string(),
        reason,
    })
}

/// Normalize wgetrc key names from original wget short format to long format.
///
/// Original wget uses short names like `acceptregex`, `adjustextension`, etc.
/// This function converts them to the long format used by utwget.
fn normalize_wgetrc_key(key: &str) -> String {
    match key {
        "acceptregex" => "accept-regex".to_string(),
        "addhostdir" => "add-host-dir".to_string(),
        "adjustextension" => "adjust-extension".to_string(),
        "alwaysrest" => "always-rest".to_string(),
        "askpassword" => "ask-password".to_string(),
        "authnochallenge" => "auth-without-challenge".to_string(),
        "backupconverted" => "backup-converted".to_string(),
        "bindaddress" => "bind-address".to_string(),
        "binddnsaddress" => "bind-dns-address".to_string(),
        "bodydata" => "body-data".to_string(),
        "bodyfile" => "body-file".to_string(),
        "cacertificate" => "ca-certificate".to_string(),
        "cadirectory" => "ca-directory".to_string(),
        "certificatetype" => "certificate-type".to_string(),
        "checkcertificate" => "check-certificate".to_string(),
        "chooseconfig" => "config".to_string(),
        "connecttimeout" => "connect-timeout".to_string(),
        "contentdisposition" => "content-disposition".to_string(),
        "contentonerror" => "content-on-error".to_string(),
        "convertfileonly" => "convert-file-only".to_string(),
        "convertlinks" => "convert-links".to_string(),
        "crlfile" => "crl-file".to_string(),
        "cutdirs" => "cut-dirs".to_string(),
        "d" => "debug".to_string(),
        "defaultpage" => "default-page".to_string(),
        "deleteafter" => "delete-after".to_string(),
        "dirprefix" | "dir_prefix" => "directory_prefix".to_string(),
        "dnscache" => "dns_cache".to_string(),
        "dnsservers" => "dns-servers".to_string(),
        "dnstimeout" => "dns-timeout".to_string(),
        "dotstyle" => "dot-style".to_string(),
        "excludedirectories" => "exclude-directories".to_string(),
        "excludedomains" => "exclude-domains".to_string(),
        "followftp" => "follow-ftp".to_string(),
        "followtags" => "follow-tags".to_string(),
        "forcehtml" => "force-html".to_string(),
        "ftppassword" => "ftp-password".to_string(),
        // 审查 P1-2.4：GNU 的 deprecated 别名（init.c:206 "ftppasswd"）。
        "ftppasswd" => "ftp-password".to_string(),
        "ftpproxy" => "ftp-proxy".to_string(),
        "ftpuser" => "ftp-user".to_string(),
        "ftpscleardataconnection" => "ftps-clear-data-connection".to_string(),
        "ftpsfallbacktoftp" => "ftps-fallback-to-ftp".to_string(),
        "ftpsimplicit" => "ftps-implicit".to_string(),
        "ftpsresumessl" => "ftps-resume-ssl".to_string(),
        "header" => "header".to_string(),
        "hstsfile" => "hsts-file".to_string(),
        "htmlextension" => "adjust-extension".to_string(),
        "httppassword" => "http-password".to_string(),
        "httpproxy" => "http-proxy".to_string(),
        "httpsonly" => "https-only".to_string(),
        "httpsproxy" => "https-proxy".to_string(),
        "httpuser" => "http-user".to_string(),
        "ifmodifiedsince" => "if-modified-since".to_string(),
        "ignorecase" => "ignore-case".to_string(),
        "ignorelength" => "ignore-length".to_string(),
        "ignoretags" => "ignore-tags".to_string(),
        "includedirectories" => "include-directories".to_string(),
        "httpkeepalive" => "http_keep_alive".to_string(),
        "input" => "input-file".to_string(),
        "inputmetalink" => "input-metalink".to_string(),
        "appendoutput" => "append-output".to_string(),
        "outputfile" => "output-file".to_string(),
        // wget 弃用别名（init.c: `login`/`passwd` 是 ftp-user/-password 的旧名）
        "login" => "ftp-user".to_string(),
        "logfile" => "output-file".to_string(),
        "keepsessioncookies" => "keep-session-cookies".to_string(),
        "limitrate" => "limit-rate".to_string(),
        "loadcookies" => "load-cookies".to_string(),
        "localencoding" => "local-encoding".to_string(),
        "maxredirect" => "max-redirect".to_string(),
        "metalinkoverhttp" => "metalink-over-http".to_string(),
        "noclobber" => "no-clobber".to_string(),
        "noconfig" => "no-config".to_string(),
        "noparent" => "no-parent".to_string(),
        "noproxy" => "no-proxy".to_string(),
        "numtries" => "tries".to_string(),
        "outputdocument" => "output-document".to_string(),
        "passiveftp" => "passive_ftp".to_string(),
        "pagerequisites" => "page-requisites".to_string(),
        "postdata" => "post-data".to_string(),
        "postfile" => "post-file".to_string(),
        "preferfamily" => "prefer-family".to_string(),
        "preferredlocation" => "preferred-location".to_string(),
        "preferredprotocols" => "preferred-protocols".to_string(),
        "preservepermissions" => "preserve-permissions".to_string(),
        "privatekey" => "private-key".to_string(),
        "privatekeytype" => "private-key-type".to_string(),
        "protocoldirectories" => "protocol-directories".to_string(),
        "proxypasswd" => "proxy-password".to_string(),
        // wget 弃用别名
        "passwd" => "ftp-password".to_string(),
        "proxypassword" => "proxy-password".to_string(),
        "proxyuser" => "proxy-user".to_string(),
        "randomwait" => "random-wait".to_string(),
        // 审查 P1-2.4：GNU init.c:324 "showalldnsentries"。
        "showalldnsentries" => "show-all-dns-entries".to_string(),
        "readtimeout" => "read-timeout".to_string(),
        "reclevel" => "level".to_string(),
        "regextype" => "regex-type".to_string(),
        "rejectedlog" => "rejected-log".to_string(),
        "rejectregex" => "reject-regex".to_string(),
        "relativeonly" => "relative".to_string(),
        "remoteencoding" => "remote-encoding".to_string(),
        "removelisting" => "remove-listing".to_string(),
        "reportspeed" => "report-speed".to_string(),
        "restrictfilenames" => "restrict-file-names".to_string(),
        "retrsymlinks" => "retr-symlinks".to_string(),
        "retryconnrefused" => "retry-connrefused".to_string(),
        "retryonhosterror" => "retry-on-host-error".to_string(),
        "retryonhttperror" => "retry-on-http-error".to_string(),
        "savecookies" => "save-cookies".to_string(),
        "saveheaders" => "save-headers".to_string(),
        "secureprotocol" => "secure-protocol".to_string(),
        "serverresponse" => "server-response".to_string(),
        "showprogress" => "show-progress".to_string(),
        "spanhosts" => "span-hosts".to_string(),
        "startpos" => "start-pos".to_string(),
        "strictcomments" => "strict-comments".to_string(),
        "timestamping" => "timestamping".to_string(),
        "trustservernames" => "trust-server-names".to_string(),
        "useragent" => "user-agent".to_string(),
        "useservertimestamps" => "use-server-timestamps".to_string(),
        "waitretry" => "waitretry".to_string(),
        "warccdx" => "warc-cdx".to_string(),
        "warccdxdedup" => "warc-dedup".to_string(),
        "warccompression" => "warc-compression".to_string(),
        "warcdigests" => "warc-digests".to_string(),
        "warcfile" => "warc-file".to_string(),
        "warcheader" => "warc-header".to_string(),
        "warckeeplog" => "warc-keep-log".to_string(),
        "warcmaxsize" => "warc-max-size".to_string(),
        "warctempdir" => "warc-tempdir".to_string(),
        _ => key.to_string(),
    }
}

/// Validate a user-specified header (wget init.c:1891-1909): must contain
/// `:` preceded by at least one non-whitespace character, and must not
/// contain newlines/whitespace before the colon.
pub(crate) fn check_user_specified_header(s: &str) -> bool {
    // The header MUST NOT contain newlines (checked over the whole value).
    if s.contains('\n') {
        return false;
    }
    let mut saw_any = false;
    for c in s.chars() {
        if c == ':' {
            return saw_any;
        }
        if c.is_whitespace() {
            return false;
        }
        saw_any = true;
    }
    false
}
