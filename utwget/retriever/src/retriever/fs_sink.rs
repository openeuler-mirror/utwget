//! 文件落盘阶段：输出路径解析、已存在文件检查（-N / --no-clobber /
//! --backups rotate）、续传起点计算、服务器时间戳应用。
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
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
        // 架构 H-1：用户显式指定 -O/--output-document 时忽略 CD（GNU
        // wget http.c:2319 同语义——-O 是用户的明确意图，服务器返回的
        // 文件名不得覆盖它，包括 -O - 写 stdout 的场景）。CD 仅在
        // 输出路径为自动推导时生效。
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
                    // 逐级拒绝符号链接组件（架构 SS-3）：create_dir_all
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
    /// Applies `--output-document`, protocol directory prefix,
    /// directory cut count, and `--directory-prefix` rules.
    ///
    /// # Arguments
    ///
    /// * `url` - The parsed URL to generate a filename for.
    ///
    /// # Returns
    ///
    /// A `PathBuf` pointing to the local output path.
    ///
    /// # Errors
    ///
    /// Returns `RetrieveError` if the URL cannot be converted to a filename.
    /// 审查 P2-3.7：--local-encoding 文件名转码（GNU IRI do_conversion，
    /// iri.c）——净化后的 percent-encoded 文件名 percent-decode 回原始
    /// 字节，以 `--remote-encoding` 解码为 Unicode，再以
    /// `--local-encoding` 重编码为本地文件名字节（`OsString::from_vec`
    /// 按字节落盘）。两个编码都显式设置时才转换（与 remote_encoding
    /// 的既有消费一致，不额外 gate iri.enabled）。任一编码名无效 /
    /// 转码失败 → None（回退原文件名，不致命）。
    fn iri_local_filename_os(&self, sanitized_name: &str) -> Option<std::ffi::OsString> {
        let remote = self.config.iri.remote_encoding.as_ref()?;
        let local = self.config.iri.locale.as_ref()?;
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

    pub(crate) fn determine_output_path(&self, url: &ParsedUrl) -> Result<PathBuf, RetrieveError> {
        if let Some(ref doc) = self.config.output_document {
            return Ok(doc.clone());
        }

        // Build the local path from the URL's directory and filename.
        // GNU wget creates the directory structure when recursive (-r) or
        // --force-directories (-x) is active; otherwise it saves flat with
        // just the filename. --no-host-directories (-nH) suppresses the
        // leading host directory.
        //
        // --no-directories (-nd) forces a flat layout (just the filename)
        // and takes precedence over both -r and -x, matching GNU wget's
        // `opt.ftp_dirstruct` / dirstruct handling (init.c, utils.c).
        let create_dirs = (self.config.recursive.enabled || self.config.force_directories)
            && !self.config.no_directories;

        // 审查 P2-3.6：--default-page 接线（GNU url.c:1738-1749——
        // index_filename 默认 "index.html"，opt.default_page 覆盖）。
        // 此前硬编码，config.http.default_page 解析后无消费者。
        let file_name = if url.file.is_empty() {
            self.config.http.default_page.clone()
        } else {
            url.file.clone()
        };
        let r = &self.config.filename_restrictions;
        // 审查 §3.4-A6/M4：restrict-file-names 单一真相源是
        // filename_restrictions 结构体（wgetrc 与 CLI 共用解析器），
        // 与默认值不同即激活。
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
        // 审查 P2-3.7：--local-encoding 转码在净化后做（GNU IRI
        // do_conversion：远端编码解码 → 本地编码重编码文件名）——
        // 此前 no-op，存入 config.iri.locale 后全库零消费。本地文件
        // 名是原始字节（GBK 等非 UTF-8 编码必须按字节构造 OsString，
        // String::from_utf8_lossy 会把非 UTF-8 字节 mangle 成 U+FFFD）。
        let safe_file: std::ffi::OsString = match self.iri_local_filename_os(&safe_file) {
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
        let cut = if self.config.cut_dirs > 0 {
            (self.config.cut_dirs as usize).min(dir_parts.len())
        } else {
            0
        };
        let kept_dirs = &dir_parts[cut..];

        let mut path = PathBuf::new();

        // Host directory (unless -nH or saving flat without -r/-x)
        if !self.config.no_host_directories && create_dirs {
            // 架构 #6（功能实测）：非默认端口时目录名附加 ":port"
            //（wget url.c:1782-1794 scheme_default_port 比较）——同主机
            // 不同端口此前会写到同一目录互相覆盖。
            let default_port = url.scheme.default_port();
            let host_dir = if url.port != default_port {
                format!("{}:{}", url.host, url.port)
            } else {
                url.host.clone()
            };
            path.push(sanitize(&host_dir));
        }

        // Protocol directory (--protocol-directories)
        if self.config.protocol_directories {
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
        if let Some(ref prefix) = self.config.dir_prefix {
            path = prefix.join(path);
        }

        Ok(path)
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

        // 审查 4.2d：此前的 `if !continue && !timestamping { return Ok(false) }`
        // 与其后的 `Ok(false)` 返回值相同——误导读者以为 -c/-N 在此有
        // 存在性短路（实际短路只发生在 noclobber）。纯 no-op 已删除。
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
        if !self.config.continue_download || !path.exists() {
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

    /// Apply the server-provided Last-Modified timestamp to the local file.
    ///
    /// Only applies when `--use-server-timestamps` is enabled (the default).
    ///
    /// # Arguments
    ///
    /// * `path` - The local file path.
    /// * `meta` - The response metadata containing the timestamp.
    pub(crate) fn apply_server_timestamp(&self, path: &Path, meta: &ResponseMeta) {
        if !self.config.use_server_timestamps {
            return;
        }
        if let Some(lm) = meta.last_modified {
            apply_file_timestamp(path, lm);
        }
    }
}

/// 审查 P2-3.7：percent-decode 回原始字节（`%XX` → 字节，其余原样
/// 透传；畸形 `%` 序列视为字面量）。文件名转码需要原始字节——
/// String 形态的 url.file 已经过 UTF-8 lossy，无法还原 GBK 等编码。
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

#[cfg(test)]
mod default_page_tests {
    use super::*;
    use ut_core::url::ParsedUrl;

    fn retriever_with(default_page: Option<String>) -> Retriever {
        let mut config = ut_core::Config::default();
        if let Some(dp) = default_page {
            config.http.default_page = dp;
        }
        let progress = Box::new(crate::progress_port::NoopProgress);
        Retriever::new(std::sync::Arc::new(config), progress)
    }

    /// 回归（审查 P2-3.6）：--default-page 接线（GNU url.c:1738-1749
    /// index_filename 默认 "index.html"，opt.default_page 覆盖）——
    /// 此前硬编码，config 值无消费者。
    #[test]
    fn default_page_overrides_index_html() {
        let r = retriever_with(Some("welcome.htm".into()));
        let url = ParsedUrl::parse("http://example.com/dir/").unwrap();
        let path = r.determine_output_path(&url).unwrap();
        assert_eq!(path.file_name().unwrap(), "welcome.htm");
    }

    #[test]
    fn default_page_default_is_index_html() {
        let r = retriever_with(None);
        let url = ParsedUrl::parse("http://example.com/dir/").unwrap();
        let path = r.determine_output_path(&url).unwrap();
        assert_eq!(path.file_name().unwrap(), "index.html");
    }

    #[test]
    fn non_empty_file_part_ignores_default_page() {
        let r = retriever_with(Some("welcome.htm".into()));
        let url = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
        let path = r.determine_output_path(&url).unwrap();
        assert_eq!(path.file_name().unwrap(), "page.html");
    }
}

#[cfg(test)]
mod iri_local_filename_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt as _;
    use ut_core::url::ParsedUrl;

    fn retriever_with(remote: Option<&str>, local: Option<&str>) -> Retriever {
        let mut config = ut_core::Config::default();
        config.iri.remote_encoding = remote.map(String::from);
        config.iri.locale = local.map(String::from);
        let progress = Box::new(crate::progress_port::NoopProgress);
        Retriever::new(std::sync::Arc::new(config), progress)
    }

    /// 回归（审查 P2-3.7）：--local-encoding 接线（GNU IRI
    /// do_conversion）——远端编码解码 → 本地编码重编码文件名。GBK
    /// 编码的 UTF-8 文件名以 remote=gbk → local=gbk 原样保留；以
    /// remote=utf-8 → local=gbk 转码为 GBK 字节。
    #[test]
    fn local_encoding_transcodes_filename() {
        // UTF-8 文件名 "文件.txt" percent-encoded。
        let url = ParsedUrl::parse("http://example.com/%E6%96%87%E4%BB%B6.txt").unwrap();
        let r = retriever_with(Some("utf-8"), Some("gbk"));
        let path = r.determine_output_path(&url).unwrap();
        // GBK 编码的 "文件" = CE C4 BC FE。文件名是原始字节（GBK 非
        // UTF-8），必须经 OsStr::as_bytes 断言（to_string_lossy 会把
        // 非 UTF-8 字节 mangle 成 U+FFFD）。
        let raw = path.file_name().unwrap().as_bytes();
        assert!(
            raw.windows(2).any(|w| w == [0xCE, 0xC4])
                && raw.windows(2).any(|w| w == [0xBC, 0xFE])
                && raw.ends_with(b".txt"),
            "filename must be transcoded to GBK bytes, got {:02X?}",
            raw
        );
    }

    #[test]
    fn no_encodings_keeps_original_name() {
        // 未设置编码时维持既有 fallback：url.file 的 percent-encoded
        // 形态原样保留（全局 decode 行为独立于本项）。
        let url = ParsedUrl::parse("http://example.com/%E6%96%87%E4%BB%B6.txt").unwrap();
        let r = retriever_with(None, None);
        let path = r.determine_output_path(&url).unwrap();
        assert_eq!(path.file_name().unwrap(), "%E6%96%87%E4%BB%B6.txt");
    }

    #[test]
    fn invalid_encoding_label_falls_back() {
        let url = ParsedUrl::parse("http://example.com/page.txt").unwrap();
        let r = retriever_with(Some("not-an-encoding"), Some("gbk"));
        let path = r.determine_output_path(&url).unwrap();
        assert_eq!(path.file_name().unwrap(), "page.txt");
    }
}
