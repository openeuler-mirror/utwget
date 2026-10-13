//! 共享 value-parser（审查 §3.2）。
//!
//! 单一真相源：wgetrc.rs 与 config_mapping.rs 曾对同一选项各自手写
//! 一份取值解析，语义在漂移中分叉——例如 `"pfs"` 一处映射 `Pfs`、
//! 另一处映射 `Auto`；`"ipv4"` 一处映射 `Ipv4`（仅 IPv4）、另一处
//! 映射 `PreferIpv4`（GNU 语义）。本模块是 canonical 解析器，两侧
//! 统一调用；新增选项取值解析时先加在这里，不要在两侧复制。

/// 解析 `--secure-protocol` 取值（GNU wget cmd_spec_secure_protocol）。
///
/// 拒绝 TLS 1.0/1.1 与 SSLv2/v3 且不静默升级（审查安全2：不支持
/// 即报错，避免"请求 TLSv1 却按 TLSv1.2 发出"的静默降级）。
///
/// # Errors
///
/// 无法识别的取值返回 `Err(错误说明)`。
pub fn parse_secure_protocol(s: &str) -> Result<ut_core::SecureProtocol, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(ut_core::SecureProtocol::Auto),
        "pfs" => Ok(ut_core::SecureProtocol::Pfs),
        "tlsv1_2" | "tlsv1.2" | "tls1.2" => Ok(ut_core::SecureProtocol::TlsV1_2),
        "tlsv1_3" | "tlsv1.3" | "tls1.3" => Ok(ut_core::SecureProtocol::TlsV1_3),
        "tlsv1" | "tlsv1.1" | "tls1.1" => {
            Err("TLS 1.0/1.1 not supported (rejected explicitly)".to_string())
        }
        "sslv2" | "sslv3" => Err("SSLv2/v3 deprecated and unsafe".to_string()),
        other => Err(format!("unknown value: {}", other)),
    }
}

/// 解析 `--prefer-family` 取值（GNU wget cmd_spec_prefer_family：
/// `IPv4` 意为*优先* IPv4 而非仅 IPv4；`none` 关闭偏好）。
///
/// # Errors
///
/// 无法识别的取值返回 `Err(错误说明)`。
pub fn parse_address_family(s: &str) -> Result<ut_core::AddressFamily, String> {
    match s.to_ascii_lowercase().as_str() {
        "ipv4" | "4" | "ipv4-only" | "prefer_ipv4" | "prefer-ipv4" => {
            Ok(ut_core::AddressFamily::PreferIpv4)
        }
        "ipv6" | "6" | "ipv6-only" | "prefer_ipv6" | "prefer-ipv6" => {
            Ok(ut_core::AddressFamily::PreferIpv6)
        }
        "none" => Ok(ut_core::AddressFamily::Unspecified),
        other => Err(format!("unknown prefer-family value: {}", other)),
    }
}

/// 解析带后缀的时长字符串（wgetrc timeout 族）：`ms`/`s`/`m`/`h`，
/// 无后缀按秒。`<= 0` 返回 `Ok(None)`（视为未设置），负数/非有限值
/// 返回 `Err`。
///
/// # Errors
///
/// 非数字或负数返回 `Err(错误说明)`。
pub fn parse_duration_str(s: &str) -> Result<Option<std::time::Duration>, String> {
    let s = s.trim();
    let (num, mult): (&str, f64) = if let Some(rest) = s.strip_suffix("ms") {
        (rest, 1.0 / 1000.0)
    } else if let Some(rest) = s.strip_suffix('s') {
        (rest, 1.0)
    } else if let Some(rest) = s.strip_suffix('m') {
        (rest, 60.0)
    } else if let Some(rest) = s.strip_suffix('h') {
        (rest, 3600.0)
    } else {
        (s, 1.0)
    };
    let seconds: f64 = num
        .trim()
        .parse::<f64>()
        .map_err(|_| "not a number".to_string())?
        * mult;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(format!("invalid duration value: {}", seconds));
    }
    if seconds <= 0.0 {
        Ok(None)
    } else {
        Ok(Some(std::time::Duration::from_secs_f64(seconds)))
    }
}

/// 解析 WARC max-size：支持 K/M/G/T 后缀（"100K"、"2.5G"）；
/// `inf` 表示无限（wget 以 0 表示）。
pub fn parse_warc_maxsize(s: &str) -> Option<u64> {
    if s.trim().eq_ignore_ascii_case("inf") {
        return Some(0);
    }
    ut_core::utils::parse_size_string(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_protocol_rejects_unsupported_versions() {
        assert!(matches!(
            parse_secure_protocol("AUTO"),
            Ok(ut_core::SecureProtocol::Auto)
        ));
        assert!(matches!(
            parse_secure_protocol("pfs"),
            Ok(ut_core::SecureProtocol::Pfs)
        ));
        assert!(parse_secure_protocol("tlsv1").is_err());
        assert!(parse_secure_protocol("sslv3").is_err());
        assert!(parse_secure_protocol("bogus").is_err());
    }

    #[test]
    fn address_family_single_source_semantics() {
        // GNU 语义：prefer-family 的 "IPv4" 是*优先*而非仅 IPv4。
        assert!(matches!(
            parse_address_family("IPv4"),
            Ok(ut_core::AddressFamily::PreferIpv4)
        ));
        assert!(matches!(
            parse_address_family("prefer-ipv6"),
            Ok(ut_core::AddressFamily::PreferIpv6)
        ));
        assert!(matches!(
            parse_address_family("none"),
            Ok(ut_core::AddressFamily::Unspecified)
        ));
        assert!(parse_address_family("bogus").is_err());
    }

    #[test]
    fn duration_suffixes() {
        assert_eq!(
            parse_duration_str("500ms").unwrap(),
            Some(std::time::Duration::from_millis(500))
        );
        assert_eq!(
            parse_duration_str("5m").unwrap(),
            Some(std::time::Duration::from_secs(300))
        );
        assert_eq!(
            parse_duration_str("1h").unwrap(),
            Some(std::time::Duration::from_secs(3600))
        );
        assert_eq!(
            parse_duration_str("30").unwrap(),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(parse_duration_str("0").unwrap(), None);
        assert!(parse_duration_str("-5").is_err());
        assert!(parse_duration_str("abc").is_err());
    }

    #[test]
    fn warc_maxsize_suffixes() {
        assert_eq!(parse_warc_maxsize("inf"), Some(0));
        assert_eq!(parse_warc_maxsize("100K"), Some(102400));
    }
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
pub fn parse_progress_style(s: &str) -> Result<(ut_core::ProgressStyle, Option<bool>), String> {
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

/// 解析 `--certificate-type`/`--private-key-type` 取值（pem/asn1/der；
/// GNU init.c cmd_file_type）。审查 4.1b：此前 config_mapping 与
/// wgetrc 两侧手写同一 match——分叉风险，收敛到本单源。
///
/// # Errors
///
/// 无法识别的取值返回 `Err(错误说明)`。
pub fn parse_key_file_type(s: &str) -> Result<ut_core::types::KeyFileType, String> {
    match s.to_ascii_lowercase().as_str() {
        "pem" => Ok(ut_core::types::KeyFileType::Pem),
        "asn1" => Ok(ut_core::types::KeyFileType::Asn1),
        "der" => Ok(ut_core::types::KeyFileType::Der),
        other => Err(format!(
            "unknown key type '{}' (expected pem, asn1 or der)",
            other
        )),
    }
}

/// 解析 `--compression`/wgetrc compression 取值（auto/gzip/none；
/// GNU init.c:460 compression 默认 Auto）。
///
/// # Errors
///
/// 无法识别的取值返回 `Err(错误说明)`。
pub fn parse_compression_mode(s: &str) -> Result<ut_core::CompressionMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(ut_core::CompressionMode::Auto),
        "gzip" => Ok(ut_core::CompressionMode::Gzip),
        "none" => Ok(ut_core::CompressionMode::None),
        other => Err(format!(
            "unknown compression value '{}' (must be auto, gzip, or none)",
            other
        )),
    }
}
