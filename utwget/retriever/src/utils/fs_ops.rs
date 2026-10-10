//! 文件系统域（审查 §3.6 拆分）：输出文件打开（O_NOFOLLOW）/备份
//! 轮转/时间戳回写/文件名派生与消毒/目录创建（逐级拒符号链接）。
//!
//! 从 utils.rs 大杂烩按域拆出；`crate::utils::*` 路径经根模块
//! re-export 保持稳定。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use log::{debug, warn};

/// Rotate backup files before writing.
///
/// For example, with n_backups=3:
///   file.2 -> file.3 (delete if exists)
///   file.1 -> file.2
///   file   -> file.1
pub(crate) fn rotate_backups(path: &Path, n_backups: u32) {
    if !path.exists() {
        return;
    }
    if let Ok(metadata) = fs::metadata(path) {
        if !metadata.is_file() {
            return;
        }
    }

    for i in (2..=n_backups).rev() {
        let from = format!("{}.{}", path.display(), i - 1);
        let to = format!("{}.{}", path.display(), i);
        let from_path = PathBuf::from(&from);
        let to_path = PathBuf::from(&to);

        if i == n_backups && to_path.exists() {
            let _ = fs::remove_file(&to_path);
        }

        if from_path.exists() {
            if let Err(e) = fs::rename(&from_path, &to_path) {
                if e.kind() != io::ErrorKind::NotFound {
                    warn!("Failed to rename {} to {}: {}", from, to, e);
                }
            }
        }
    }

    let backup1 = format!("{}.1", path.display());
    let backup1_path = PathBuf::from(&backup1);
    if let Err(e) = fs::rename(path, &backup1_path) {
        if e.kind() != io::ErrorKind::NotFound {
            warn!("Failed to rename {} to {}: {}", path.display(), backup1, e);
        }
    }
}

/// Adjust file extension based on Content-Type.
///
/// If `--adjust-extension` is set and the Content-Type indicates HTML or CSS,
/// the file is renamed to have the appropriate extension (.html or .css).
/// Compute the desired extension (`.html` or `.css`) for a Content-Type, or
/// `None` if the type is not HTML/CSS. Pure function, no filesystem access.
fn desired_extension_for(content_type: Option<&str>) -> Option<&'static str> {
    let ct = content_type?;
    let ct_lower = ct.to_lowercase();
    if ct_lower.contains("text/html") || ct_lower.contains("application/xhtml+xml") {
        Some(".html")
    } else if ct_lower.contains("text/css") {
        Some(".css")
    } else {
        None
    }
}

/// Compute the target path after adjusting the extension, without touching the
/// filesystem. Returns `None` when no adjustment is needed (the extension is
/// already correct or the content type is not HTML/CSS).
fn compute_adjusted_path(path: &Path, desired_ext: &str) -> Option<PathBuf> {
    let file_stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let last_dot = file_stem.rfind('.');
    let already_has = match last_dot {
        Some(idx) => {
            let existing = &file_stem[idx..]; // includes the leading '.'
            let existing_lower = existing.to_ascii_lowercase();
            existing_lower == desired_ext || (desired_ext == ".html" && existing_lower == ".htm")
        }
        None => false,
    };
    if already_has {
        return None;
    }
    // Append the desired extension to the full file name (GNU wget appends,
    // e.g. `file.txt` -> `file.txt.html`, `index` -> `index.html`).
    let mut new_path = path.as_os_str().to_owned();
    new_path.push(desired_ext);
    Some(PathBuf::from(new_path))
}

pub(crate) fn adjust_file_extension(path: &Path, content_type: Option<&str>) -> PathBuf {
    let desired_ext = match desired_extension_for(content_type) {
        Some(ext) => ext,
        None => return path.to_path_buf(),
    };

    let new_path = match compute_adjusted_path(path, desired_ext) {
        Some(p) => p,
        None => return path.to_path_buf(),
    };

    if path.exists() {
        if let Err(e) = fs::rename(path, &new_path) {
            warn!("Failed to adjust extension for {}: {}", path.display(), e);
            return path.to_path_buf();
        }
    }

    new_path
}

#[cfg(test)]
mod adjust_ext_tests {
    use super::*;

    #[test]
    fn append_html_to_extensionless() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("index"), ".html"),
            Some(std::path::PathBuf::from("index.html"))
        );
    }

    #[test]
    fn append_html_to_existing_ext() {
        // file.txt -> file.txt.html (append, NOT replace/merge)
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("file.txt"), ".html"),
            Some(std::path::PathBuf::from("file.txt.html"))
        );
    }

    #[test]
    fn already_html_no_change() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("page.html"), ".html"),
            None
        );
    }

    #[test]
    fn htm_treated_as_html() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("page.htm"), ".html"),
            None
        );
    }

    #[test]
    fn case_insensitive_html() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("PAGE.HTML"), ".html"),
            None
        );
    }

    #[test]
    fn css_extension() {
        assert_eq!(
            compute_adjusted_path(std::path::Path::new("style"), ".css"),
            Some(std::path::PathBuf::from("style.css"))
        );
    }
}

/// Apply file timestamp from server response.
pub(crate) fn apply_file_timestamp(path: &Path, dt: chrono::DateTime<chrono::Utc>) {
    let secs = dt.timestamp();
    let mtime = filetime::FileTime::from_unix_time(secs, dt.timestamp_subsec_nanos());
    if let Err(e) = filetime::set_file_mtime(path, mtime) {
        debug!("failed to set mtime on {}: {}", path.display(), e);
    }
}

/// Parse Content-Disposition header to extract filename.
///
/// Supports both `filename="..."` and `filename*=...` formats (RFC 6266).
pub fn parse_content_disposition(header: &str) -> Option<String> {
    let header_lower = header.to_lowercase();

    if let Some(pos) = header_lower.find("filename*") {
        let rest = &header_lower[pos + 9..];
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        if let Some(encoded) = parse_rfc5987_value(rest) {
            // Apply the same path-separator stripping as the plain branch:
            // the RFC 5987 value is percent-decoded user input, and a
            // filename like %2F..%2F..%2Fetc%2Fpasswd decodes to a path.
            // (sanitize_filename() at the call site is the final backstop,
            // but both branches must produce consistent intermediate
            // values so no future caller bypasses one of them.)
            let decoded = encoded.replace('\\', "/");
            let decoded = decoded.rsplit('/').next().unwrap_or(&decoded).to_string();
            return Some(decoded);
        }
    }

    if let Some(pos) = header_lower.find("filename") {
        let rest = &header_lower[pos + 8..];
        if rest.starts_with('*') {
            return None;
        }
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');

        let filename = if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"').map(|i| i + 1);
            if let Some(end) = end {
                &rest[1..end]
            } else {
                rest.trim_end_matches(';').trim()
            }
        } else {
            rest.split(';').next().unwrap_or("").trim()
        };

        if !filename.is_empty() {
            let filename = filename.replace('\\', "/");
            let filename = filename.rsplit('/').next().unwrap_or(&filename);
            let filename = url_decode(filename);
            return Some(filename.to_string());
        }
    }

    None
}

/// Parse RFC 5987 encoded value (e.g., `utf-8''%E4%B8%AD%E6%96%87.txt`).
fn parse_rfc5987_value(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.splitn(3, '\'').collect();
    if parts.len() != 3 {
        return None;
    }
    let encoded = parts[2].split(';').next().unwrap_or("").trim();
    if encoded.is_empty() {
        return None;
    }
    Some(url_decode(encoded))
}

/// Sanitize a filename to prevent path traversal attacks.
///
/// Removes or replaces characters that could be used for path traversal:
/// - Path separators (/ and \)
/// - Parent directory references (..)
/// - Null bytes
/// - Control characters
///
/// Returns a safe filename that can be safely joined with a directory path.
/// 审查 §3.5（文件名消毒单源化）：Content-Disposition 文件名的消毒
/// 与 URL 派生路径统一委托 core 的 `safe_filename`（分隔符替换而非
/// 丢弃、控制字符 \xHH 转义、Windows 保留设备名前缀）。此前两套
/// 实现语义分叉：CD 路径丢弃分隔符/控制字符并 trim 前导点，URL 路径
/// 替换/转义——同一文件名经两条路径落盘结果不同。
///
/// 丢弃前导点的旧规则随之移除，安全性不回退：路径穿越依赖分隔符，
/// 而 `safe_filename` 将分隔符替换为 `_` 且 "."/".." 整串换占位符
/// （GNU wget 也不 trim CD 前导点，unix 隐藏文件名合法）。
pub(crate) fn sanitize_filename(filename: &str) -> String {
    let sanitized = ut_core::utils::safe_filename(filename);
    if sanitized.is_empty() {
        // CD 文件名可能整串为控制字符等非法内容——消毒后为空时回退。
        return "download".to_string();
    }
    sanitized
}

/// URL percent-decoding for filename derivation (Content-Disposition,
/// RFC 5987 ext-value, URL path components).
///
/// 审查（架构详评 5）：此前这里自带一套解码，把每个 %XX 按 Latin-1
/// `byte as char` 直接映射——多字节 UTF-8 序列（如 %E6%96%87 → "文"）
/// 被拆成 3 个乱码字符，文件名落盘即损坏。统一委托给 core 的字节级
/// 实现（UTF-8 还原 + lossy 兜底），与 URL 解析路径共用单一语义。
pub(crate) fn url_decode(s: &str) -> String {
    ut_core::url::decode_iri(s)
}

/// Open (create/truncate-or-append) an output file WITHOUT following a
/// symlink at the final path component (arch M1).
///
/// A local attacker who can pre-create a symlink at the computed output
/// path (recursive downloads create predictable directory trees) would
/// otherwise have every downloaded byte written through the link to an
/// arbitrary target; `-c` even sizes the resume offset from the link
/// target. On `ELOOP` (final component is a symlink) we fail CLOSED with
/// a clear error rather than silently writing to a different name, which
/// would break `-O` semantics.
#[cfg(unix)]
pub(crate) fn open_output_file(
    path: &Path,
    truncate: bool,
    append: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(append)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Non-unix fallback: no O_NOFOLLOW available.
#[cfg(not(unix))]
pub(crate) fn open_output_file(
    path: &Path,
    truncate: bool,
    append: bool,
) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(append)
        .open(path)
}

/// Enrich the raw io::Error from [`open_output_file`] with the security
/// rationale when the path turned out to be a symlink (ELOOP / O_NOFOLLOW).
pub(crate) fn map_nofollow_error(err: std::io::Error, path: &Path) -> std::io::Error {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return std::io::Error::new(
            err.kind(),
            format!(
                "refusing to write through symlink {} (O_NOFOLLOW); remove the symlink or use --unlink",
                path.display()
            ),
        );
    }
    err
}

/// Create `dir` and missing parents, refusing to traverse any symlink
/// component already present in the path (架构 SS-3)。
///
/// `fs::create_dir_all` follows intermediate symlinks: on a multi-user
/// machine, an attacker who pre-creates `out/example.com/reports ->
/// /home/victim/.ssh` redirects the whole download tree. This walks the
/// components root→leaf; any existing symlink component is a hard error
/// (fail-closed) instead of being followed. The check and the create are
/// not atomic (classic TOCTOU), but they close the pre-planted-link
/// attack and match the report's recommendation short of full
/// openat(O_DIRECTORY|O_NOFOLLOW) traversal.
pub(crate) fn create_dir_all_nofollow(dir: &Path) -> io::Result<()> {
    use std::path::Component;

    let mut current = std::path::PathBuf::new();
    let mut components: Vec<std::path::PathBuf> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => current.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::Prefix(_) => current.push(comp.as_os_str()),
            other => current.push(other.as_os_str()),
        }
        components.push(current.clone());
    }

    for path in components {
        match fs::symlink_metadata(&path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to traverse symlink in output path: {}",
                            path.display()
                        ),
                    ));
                }
                // 已存在的普通目录：继续
                if !md.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("path component is not a directory: {}", path.display()),
                    ));
                }
            }
            Err(_) => {
                // 不存在：创建该级（F_OK 竞态窗口见上注释）
                fs::create_dir(&path).map_err(|e| {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        // 并发创建：复核非符号链接
                        match fs::symlink_metadata(&path) {
                            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                                io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    "concurrent dir creation".to_string(),
                                )
                            }
                            _ => e,
                        }
                    } else {
                        e
                    }
                })?;
            }
        }
    }
    Ok(())
}

/// 审查 §3.5：文件名消毒单源化回归——Content-Disposition 路径与
/// URL 派生路径统一走 `ut_core::utils::safe_filename` 语义。
#[cfg(test)]
mod sanitize_filename_tests {
    use super::sanitize_filename;

    #[test]
    fn delegates_to_core_replacement_semantics() {
        // 分隔符替换（而非旧实现的丢弃）：同一文件名经 CD 与 URL
        // 两条路径落盘结果一致。
        assert_eq!(sanitize_filename("a/b.txt"), "a_b.txt");
        assert_eq!(sanitize_filename("normal.txt"), "normal.txt");
        // "."/".." 整串换占位符（防路径穿越纵深）。
        assert_eq!(sanitize_filename(".."), "_");
        // 空输入（CD 空文件名等）→ 回退 "download"。
        assert_eq!(sanitize_filename(""), "download");
    }
}
