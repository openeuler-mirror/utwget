//! 文件落盘阶段：输出路径解析、已存在文件检查（-N / --no-clobber /
//! --backups rotate）、续传起点计算、服务器时间戳应用。
//!
//! Split from the monolithic `retriever.rs` . Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

use super::Retriever;
use crate::types::{ResponseMeta, RetrieveError};
use crate::utils::{apply_file_timestamp, parse_content_disposition, sanitize_filename};
use crate::FinishStatus;
use log::{debug, info};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use ut_core::url::ParsedUrl;
use ut_core::Config;
use ut_http::response::HttpResponse;

impl Retriever {
    /// Content-Disposition 文件名覆盖（--content-disposition）、目录创建
    /// （--no-directories / --force-directories / 默认逐级创建）与
    /// --unlink 预删除。返回最终输出路径。
    pub(crate) fn resolve_output_location(
        &mut self,
        response: &HttpResponse,
        output_path: &Path,
    ) -> Result<PathBuf, RetrieveError> {
        // Determine output path, considering Content-Disposition header.
        let output_path =
            if self.config.content_disposition && self.config.output_document.is_none() {
                // Try to get filename from Content-Disposition header
                let content_disp_filename = response
                    .headers
                    .get("Content-Disposition")
                    .and_then(parse_content_disposition);

                if let Some(ref filename) = content_disp_filename {
                    // Sanitize filename to prevent path traversal attacks
                    let safe_filename = sanitize_filename(filename);
                    debug!(
                        "using filename from Content-Disposition: {} (sanitized from: {})",
                        safe_filename, filename
                    );
                    let mut new_path = output_path.parent().unwrap_or(Path::new(".")).to_path_buf();
                    new_path.push(&safe_filename);
                    new_path
                } else {
                    output_path.to_path_buf()
                }
            } else {
                output_path.to_path_buf()
            };

        // Handle directory creation based on --no-directories / --force-directories
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                if self.config.no_directories {
                    // --no-directories: don't create directory hierarchy
                    // Only create if parent already exists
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
                    // --force-directories 或默认路径：创建目录层级。
                    // 逐级拒绝符号链接组件：create_dir_all
                    // 会跟随中间符号链接，多用户机器上预置
                    // `out/host/dir -> ~/.ssh` 可劫持整个下载树。
                    crate::utils::create_dir_all_nofollow(parent).map_err(|e| {
                        RetrieveError::Io(io::Error::new(
                            e.kind(),
                            format!("cannot create {:?}: {}", parent, e),
                        ))
                    })?;
                }
            }
        }

        // Remove existing file if --unlink is set
        if self.config.unlink && output_path.exists() {
            fs::remove_file(&output_path).map_err(RetrieveError::Io)?;
        }

        Ok(output_path)
    }

    /// Determine the local filesystem path for a downloaded URL.
    ///
    /// Thin delegate to the pure [`determine_output_path`](fn@determine_output_path)
    /// so the path policy can be unit-tested without a `Retriever`.
    #[doc(hidden)]
    pub fn determine_output_path(&self, url: &ParsedUrl) -> Result<PathBuf, RetrieveError> {
        determine_output_path(&self.config, url)
    }

    /// Check whether a file already exists and whether it should be skipped.
    ///
    /// Returns `true` if the file exists and should not be overwritten
    /// (e.g., `--noclobber` is set), `false` otherwise.
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path to check.
    /// * `_url` - The parsed URL (currently unused).
    ///
    /// # Returns
    ///
    /// `true` if the download should be skipped.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if filesystem metadata reading fails.
    pub(crate) fn check_existing(
        &mut self,
        path: &Path,
        _url: &ParsedUrl,
    ) -> Result<bool, RetrieveError> {
        if !path.exists() {
            return Ok(false);
        }

        if self.config.noclobber {
            info!("file already exists; not clobbering: {}", path.display());
            self.progress.finish(FinishStatus::AlreadyExists);
            return Ok(true);
        }

        Ok(false)
    }

    /// Compute the byte position from which to resume a download.
    ///
    /// Returns the size of the existing file if `--continue` is set and
    /// the file exists, or `0` otherwise.
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path to check.
    ///
    /// # Returns
    ///
    /// The byte position for resume.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if filesystem metadata cannot be read.
    pub(crate) fn compute_resume_position(&self, path: &Path) -> Result<u64, RetrieveError> {
        resume_position(&self.config, path)
    }

    /// Apply the server-provided Last-Modified timestamp to the local file.
    ///
    /// Only applies when `--use-server-timestamps` is enabled (the default).
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path.
    /// * `meta` - The response metadata containing the timestamp.
    pub(crate) fn apply_server_timestamp(&self, path: &Path, meta: &ResponseMeta) {
        apply_server_timestamp(&self.config, path, meta)
    }
}

/// Pure resume-position policy (`--continue`): the size of an existing file,
/// or 0. Depends only on `config` + `path`.
pub fn resume_position(config: &Config, path: &Path) -> Result<u64, RetrieveError> {
    if !config.continue_download || !path.exists() {
        return Ok(0);
    }
    let metadata = fs::metadata(path).map_err(RetrieveError::Io)?;
    if metadata.len() > 0 {
        debug!("resuming from position {}", metadata.len());
        Ok(metadata.len())
    } else {
        Ok(0)
    }
}

/// Pure server-timestamp policy (`--use-server-timestamps`).
pub fn apply_server_timestamp(config: &Config, path: &Path, meta: &ResponseMeta) {
    if !config.use_server_timestamps {
        return;
    }
    if let Some(lm) = meta.last_modified {
        apply_file_timestamp(path, lm);
    }
}

/// Pure output-path policy: computed from `config` and `url` only, so it
/// can be unit-tested without a `Retriever`.
#[doc(hidden)]
pub fn determine_output_path(config: &Config, url: &ParsedUrl) -> Result<PathBuf, RetrieveError> {
    if let Some(ref doc) = config.output_document {
        return Ok(doc.clone());
    }

    // Build the local path from the URL's directory and filename.
    // --force-directories (-x) is active; otherwise it saves flat with
    // just the filename. --no-host-directories (-nH) suppresses the
    // leading host directory.
    //
    // --no-directories (-nd) forces a flat layout (just the filename)
    let create_dirs =
        (config.recursive.enabled || config.force_directories) && !config.no_directories;

    // 此前硬编码，config.http.default_page 解析后无消费者。
    let file_name = if url.file.is_empty() {
        config.http.default_page.clone()
    } else {
        url.file.clone()
    };
    let r = &config.filename_restrictions;
    let restrictions_active = (
        r.restrict_os,
        r.restrict_ctrl_chars,
        r.restrict_nonascii,
        r.case_restriction,
    ) != (
        ut_core::types::RestrictOs::default(),
        true,
        false,
        ut_core::types::CaseRestriction::None,
    );
    let sanitize = move |s: &str| -> String {
        let mut name = if restrictions_active {
            ut_core::utils::safe_filename_with_restrictions(
                s,
                r.restrict_os,
                r.restrict_ctrl_chars,
                r.restrict_nonascii,
                r.case_restriction,
            )
        } else {
            ut_core::utils::safe_filename(s)
        };
        if name == "." || name == ".." {
            name = "_".to_string();
        }
        name
    };
    let safe_file = sanitize(&file_name);
    let safe_file: std::ffi::OsString = match iri_local_filename_os(config, &safe_file) {
        Some(os) => os,
        None => std::ffi::OsString::from(safe_file),
    };

    // Directory components from url.dir, sanitized and with --cut-dirs applied.
    let dir_parts: Vec<String> = url
        .dir
        .split('/')
        .filter(|s| !s.is_empty())
        .map(&sanitize)
        // Final guard: never allow a ".." component into the path, even
        // if it somehow survived normalization (e.g. from a malformed dir).
        .filter(|s| s != ".." && s != ".")
        .collect();
    let cut = if config.cut_dirs > 0 {
        (config.cut_dirs as usize).min(dir_parts.len())
    } else {
        0
    };
    let kept_dirs = &dir_parts[cut..];

    let mut path = PathBuf::new();

    // Host directory (unless -nH or saving flat without -r/-x)
    if !config.no_host_directories && create_dirs {
        let default_port = url.scheme.default_port();
        let host_dir = if url.port != default_port {
            format!("{}:{}", url.host, url.port)
        } else {
            url.host.clone()
        };
        path.push(sanitize(&host_dir));
    }

    // Protocol directory (--protocol-directories)
    if config.protocol_directories {
        path.push(url.scheme.as_str());
    }

    // URL directory components (only when creating directory structure)
    if create_dirs {
        for dir in kept_dirs {
            path.push(dir);
        }
    }

    path.push(&safe_file);

    // --directory-prefix (-P)
    if let Some(ref prefix) = config.dir_prefix {
        path = prefix.join(path);
    }

    Ok(path)
}

fn iri_local_filename_os(config: &Config, sanitized_name: &str) -> Option<std::ffi::OsString> {
    let remote = config.iri.remote_encoding.as_ref()?;
    let local = config.iri.locale.as_ref()?;
    let raw = percent_decode_bytes(sanitized_name)?;
    // 远端编码 → Unicode。
    let enc = encoding_rs::Encoding::for_label(remote.as_bytes())?;
    let (text, _, _) = enc.decode(&raw);
    // Unicode → 本地编码字节。
    let local_enc = encoding_rs::Encoding::for_label(local.as_bytes())?;
    let (bytes, _, _) = local_enc.encode(&text);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        Some(std::ffi::OsString::from_vec(bytes.into_owned()))
    }
    #[cfg(not(unix))]
    {
        Some(std::ffi::OsString::from(String::from_utf8_lossy(&bytes)))
    }
}
fn percent_decode_bytes(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(out)
}
