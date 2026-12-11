//! Utility functions for utwget.
//!
//! This module provides various utility functions including filename
//! sanitization, size parsing, timestamp formatting, and rate limiting.

use crate::types::{CaseRestriction, RestrictOs};

/// Creates a safe filename by replacing unsafe characters.
///
/// Replaces path separators with underscores and handles control
/// characters and Windows-forbidden characters.
///
/// # Arguments
///
/// * `name` - The original filename.
///
/// # Returns
///
/// A sanitized filename safe for use on the current platform.
///
/// # Example
///
/// ```
/// use ut_core::utils::safe_filename;
///
/// assert_eq!(safe_filename("file.txt"), "file.txt");
/// assert_eq!(safe_filename("path/to/file"), "path_to_file");
/// ```
pub fn safe_filename(name: &str) -> String {
    let mut result = String::with_capacity(name.len());

    for ch in name.chars() {
        match ch {
            '/' | '\\' => {
                result.push('_');
            }
            c if is_control_char(c) => {
                result.push_str(&format!("\\x{:02X}", c as u8));
            }
            c if cfg!(windows) && is_windows_forbidden(c) => {
                result.push('_');
            }
            c => {
                result.push(c);
            }
        }
    }

    // Windows 保留设备名（CON/NUL/COM1-9/LPT1-9...）在 Windows 上打开
    // 即命中设备而非文件（审查 §3.5 单源化：此前仅 retriever 的
    // Content-Disposition 路径有此防护且跨平台生效——Linux 上的
    // "CON" 文件并无危害，故随单源化收敛为 cfg!(windows) 门控，
    // URL 派生与 Content-Disposition 派生两条路径统一）。
    if cfg!(windows) && is_windows_reserved_stem(&result) {
        result.insert(0, '_');
    }

    // Defense in depth: a single "." or ".." component must never survive
    // sanitization, as it could enable path traversal when the result is
    // joined into a filesystem path. Replace with a safe placeholder.
    match result.as_str() {
        "." | ".." => "_".to_string(),
        _ => result,
    }
}

/// Whether the name's stem (before the first dot) is a Windows reserved
/// device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
pub fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Creates a safe filename with custom restrictions.
///
/// Applies OS-specific, control character, non-ASCII, and case restrictions
/// according to the provided parameters.
///
/// # Arguments
///
/// * `name` - The original filename.
/// * `os` - Operating system restrictions to apply.
/// * `ctrl` - Whether to escape control characters.
/// * `nonascii` - Whether to escape non-ASCII characters.
/// * `case` - Case restriction to apply.
///
/// # Returns
///
/// A sanitized filename with all restrictions applied.
pub fn safe_filename_with_restrictions(
    name: &str,
    os: RestrictOs,
    ctrl: bool,
    nonascii: bool,
    case: CaseRestriction,
) -> String {
    let mut result = String::with_capacity(name.len());

    for ch in name.chars() {
        if ch == '/' || ch == '\\' {
            result.push('_');
            continue;
        }
        // 架构 SS-10：换行族与 NUL 无论 ctrl 开关一律替换——它们在
        // 终端/日志中伪造多行记录（文件名注入），且对文件系统本身
        // 毫无合法用途。其余控制字符仍由 ctrl 开关控制（保留
        // --restrict-file-names=unix 的既有语义）。
        if ch == '\n' || ch == '\r' || ch == '\0' {
            result.push('_');
            continue;
        }
        if ctrl && is_control_char(ch) {
            result.push_str(&format!("\\x{:02X}", ch as u8));
            continue;
        }
        if nonascii && !ch.is_ascii() {
            result.push_str(&format!("\\x{{{:04X}}}", ch as u32));
            continue;
        }
        match os {
            RestrictOs::Windows => {
                if is_windows_forbidden(ch) {
                    result.push('_');
                } else {
                    result.push(ch);
                }
            }
            RestrictOs::Unix => {
                result.push(ch);
            }
        }
    }

    let result = match case {
        CaseRestriction::Lowercase => result.to_ascii_lowercase(),
        CaseRestriction::Uppercase => result.to_ascii_uppercase(),
        CaseRestriction::None => result,
    };

    if result.is_empty() {
        "_".to_string()
    } else {
        result
    }
}

/// Checks if a character is a control character.
fn is_control_char(ch: char) -> bool {
    ch.is_ascii_control()
}

/// Checks if a character is forbidden in Windows filenames.
fn is_windows_forbidden(ch: char) -> bool {
    matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*') || (ch as u8) < 32
}

/// Formats a Unix timestamp as a human-readable string.
///
/// # Arguments
///
/// * `epoch_secs` - Unix timestamp in seconds.
///
/// # Returns
///
/// A string in "YYYY-MM-DD HH:MM:SS" format, or the raw number
/// if the timestamp is invalid.
///
/// # Example
///
/// ```
/// use ut_core::utils::format_timestamp;
///
/// assert_eq!(format_timestamp(0), "1970-01-01 00:00:00");
/// ```
pub fn format_timestamp(epoch_secs: i64) -> String {
    chrono::DateTime::from_timestamp(epoch_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| epoch_secs.to_string())
}

/// Parses a size string with optional suffix.
///
/// Supports suffixes: K/k (kilobytes), M/m (megabytes), G/g (gigabytes),
/// T/t (terabytes). Values can be decimal.
///
/// # Arguments
///
/// * `s` - The size string (e.g., "10M", "1.5G").
///
/// # Returns
///
/// `Some(bytes)` if parsing succeeds, `None` otherwise.
///
/// # Example
///
/// ```
/// use ut_core::utils::parse_size_string;
///
/// assert_eq!(parse_size_string("1K"), Some(1024));
/// assert_eq!(parse_size_string("1.5M"), Some(1572864));
/// ```
pub fn parse_size_string(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    let (num_str, multiplier) = if let Some(suffix) = s.strip_suffix('K') {
        (suffix, 1024u64)
    } else if let Some(suffix) = s.strip_suffix('k') {
        (suffix, 1024u64)
    } else if let Some(suffix) = s.strip_suffix('M') {
        (suffix, 1024 * 1024)
    } else if let Some(suffix) = s.strip_suffix('m') {
        (suffix, 1024 * 1024)
    } else if let Some(suffix) = s.strip_suffix('G') {
        (suffix, 1024 * 1024 * 1024)
    } else if let Some(suffix) = s.strip_suffix('g') {
        (suffix, 1024 * 1024 * 1024)
    } else if let Some(suffix) = s.strip_suffix('T') {
        (suffix, 1024 * 1024 * 1024 * 1024)
    } else if let Some(suffix) = s.strip_suffix('t') {
        (suffix, 1024 * 1024 * 1024 * 1024)
    } else {
        (s, 1u64)
    };

    num_str
        .trim()
        .parse::<f64>()
        .ok()
        .map(|n| (n * multiplier as f64) as u64)
}
