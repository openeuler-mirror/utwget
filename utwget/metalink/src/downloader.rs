//! Metalink file downloader module.
//!
//! This module provides the `MetalinkDownloader` struct for downloading files
//! described in Metalink documents, with support for mirror selection,
//! protocol filtering, and checksum verification.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use log::{debug, info, warn};

use crate::checksum::FileChecksum;
use crate::parser::{MetalinkError, MetalinkFile, MetalinkPiece, MetalinkResource};

/// Function type for performing the actual download.
///
/// Takes a URL and destination path, returns success or an error.
/// 使用 Box<dyn Fn> 而非 fn 类型，允许闭包捕获环境（如 Retriever 实例）。
type DownloadFn = Box<dyn Fn(&str, &Path) -> Result<(), MetalinkError> + Send>;

/// Result of a Metalink file download operation.
///
/// Contains information about the downloaded file including its path,
/// size, download duration, and checksum verification status.
#[derive(Debug)]
pub struct DownloadResult {
    /// Path where the file was saved.
    pub file_path: PathBuf,
    /// Number of bytes downloaded.
    pub bytes_downloaded: u64,
    /// Time elapsed during the download.
    pub elapsed: Duration,
    /// Whether the checksum verification passed.
    ///
    /// `true` if verification succeeded, `false` if verification failed
    /// or no checksums were available.
    pub checksum_verified: bool,
}

/// Metalink file downloader with configurable mirror selection.
///
/// Handles downloading files from Metalink resources, selecting the best
/// mirror based on location, protocol, and preference settings.
///
/// # Example
///
/// ```no_run
/// use ut_metalink::downloader::MetalinkDownloader;
/// use ut_metalink::parser::MetalinkError;
/// use std::path::Path;
///
/// fn my_download(url: &str, path: &Path) -> Result<(), MetalinkError> {
///     // Implementation of actual download
///     Ok(())
/// }
///
/// let downloader = MetalinkDownloader::new(my_download)
///     .with_location("CN")
///     .with_protocols(vec!["HTTP".into(), "HTTPS".into()]);
/// ```
pub struct MetalinkDownloader {
    /// The function used to perform actual downloads.
    download_fn: DownloadFn,
    /// Preferred geographic location for mirror selection.
    preferred_location: Option<String>,
    /// List of allowed protocols for downloads.
    allowed_protocols: Vec<String>,
    /// Keep bad-hash files（--keep-badhash，审查 P1-2.6）：校验失败的
    /// 下载保留为 `<name>.badhash`（GNU badhash_suffix，metalink.c
    /// :1104-1129），否则删除。
    keep_badhash: bool,
}

impl MetalinkDownloader {
    /// Creates a new Metalink downloader with the given download function.
    ///
    /// # Arguments
    ///
    /// * `download_fn` - Function that performs the actual file download.
    ///
    /// # Returns
    ///
    /// A new `MetalinkDownloader` instance with no location or protocol filters.
    pub fn new<F>(download_fn: F) -> Self
    where
        F: Fn(&str, &Path) -> Result<(), MetalinkError> + Send + 'static,
    {
        MetalinkDownloader {
            download_fn: Box::new(download_fn),
            preferred_location: None,
            allowed_protocols: Vec::new(),
            keep_badhash: false,
        }
    }

    /// Sets the preferred geographic location for mirror selection.
    ///
    /// When set, mirrors in the preferred location will be prioritized
    /// over mirrors in other locations.
    ///
    /// # Arguments
    ///
    /// * `location` - The preferred location code (e.g., "CN", "US", "DE").
    ///
    /// # Returns
    ///
    /// The downloader instance for method chaining.
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.preferred_location = Some(location.into());
        self
    }

    /// Sets the allowed protocols for downloads.
    ///
    /// When set, only resources using the specified protocols will be
    /// considered for download.
    ///
    /// # Arguments
    ///
    /// * `protocols` - List of allowed protocol names (e.g., "HTTP", "HTTPS", "FTP").
    ///
    /// # Returns
    ///
    /// The downloader instance for method chaining.
    pub fn with_protocols(mut self, protocols: Vec<String>) -> Self {
        self.allowed_protocols = protocols;
        self
    }

    /// Keep bad-hash files（--keep-badhash，审查 P1-2.6）。
    ///
    /// When enabled, a download that fails checksum/size verification is
    /// kept as `<name>.badhash` (uniquely numbered) instead of being
    /// deleted (GNU badhash_suffix, metalink.c:1104-1129).
    pub fn with_keep_badhash(mut self, keep: bool) -> Self {
        self.keep_badhash = keep;
        self
    }

    /// Downloads a file described in a Metalink document.
    ///
    /// Selects the best resource from the available mirrors, downloads the file,
    /// and verifies its checksum if available.
    ///
    /// # Arguments
    ///
    /// * `file` - The Metalink file entry to download.
    /// * `output_dir` - Directory where the file should be saved.
    ///
    /// # Returns
    ///
    /// A `DownloadResult` containing download information on success.
    ///
    /// # Errors
    ///
    /// * `MetalinkError::NoResources` - No suitable download resources available.
    /// * `MetalinkError::Download` - The download operation failed.
    /// * `MetalinkError::Io` - An I/O error occurred during verification.
    pub fn download(
        &self,
        file: &MetalinkFile,
        output_dir: &Path,
    ) -> Result<DownloadResult, MetalinkError> {
        let safe_name = sanitize_metalink_filename(&file.name);
        let mut output_path = output_dir.join(&safe_name);
        // 审查 §5.2-c：rename 防覆盖——GNU metalink.c:453 用
        // unique_create 创建不冲突的唯一名（safe.1、safe.2...；-c 才
        // 续传已有文件，本管线不支持续传）——此前直接覆盖已存在目标。
        if output_path.exists() {
            let mut n = 1;
            loop {
                let candidate = output_dir.join(format!("{}.{}", safe_name, n));
                if !candidate.exists() {
                    output_path = candidate;
                    break;
                }
                n += 1;
                if n > 1000 {
                    break; // 防御：放弃唯一化，回退原名
                }
            }
        }
        // 架构 SS-5：下载写入同目录临时文件，校验（哈希+大小）通过后
        // rename 原子提交——未校验内容不再以正式文件名暴露（TOCTOU
        // 窗口），校验失败时正式路径从未被触碰。多个镜像复用同一
        // 临时文件（下载方以 create/truncate 打开）。
        let tmp_path =
            output_dir.join(format!(".{}.utwget-part-{}", safe_name, std::process::id()));
        // 清理上次运行可能残留的临时文件
        let _ = std::fs::remove_file(&tmp_path);

        // Mirror fallback (report 8.2-1, mirrors GNU wget metalink.c):
        // try resources in preference order; on download error OR checksum
        // mismatch, remove the file and move to the next mirror. Only an
        // exhausted list fails the download.
        // 架构 SS-6：零校验文档显著告警。GNU wget 同样接受无哈希的
        // metalink（行为对齐），但"完整性无从验证"是用户应当看到的
        // 安全信号——尤其 --metalink-over-http 场景下，中间人剥离
        // <hash> 元素后，任一被劫持镜像的内容都会被静默接受。
        // 保持接受（不阻断），仅告警。
        if file.hashes.is_empty() && file.pieces.is_empty() {
            warn!(
                "metalink file {} declares no checksums and no piece hashes; \
                 integrity cannot be verified",
                file.name
            );
            eprintln!(
                "utwget: WARNING: metalink file \"{}\" has no checksums; the download cannot be verified",
                file.name
            );
        }

        let resources = self.select_best_resources(&file.resources)?;
        let start = Instant::now();
        let mut last_error: Option<MetalinkError> = None;

        for resource in resources {
            info!("downloading {} from {}", file.name, resource.url);
            let download_result = (self.download_fn)(&resource.url, &tmp_path).and_then(|_| {
                // Verify checksums AND declared size before
                // accepting the download.
                let checksums_ok = self.verify_file(file, &tmp_path)?;
                if !checksums_ok {
                    return Err(MetalinkError::Download(format!(
                        "checksum verification failed for {}",
                        resource.url
                    )));
                }
                let size_ok = self.verify_size(file, &tmp_path)?;
                if !size_ok {
                    return Err(MetalinkError::Download(format!(
                        "size verification failed for {} (expected {})",
                        resource.url,
                        file.size.unwrap_or(0)
                    )));
                }
                // 审查 §5.2-b：加密签名验证——<signature> 存在时
                // 用 gpg 验证（GNU metalink.c:696-760 用 gpgme；
                // mediatype 非 pgp-signature 报错）。失败 → 该镜像
                // 拒绝、回退下一镜像。
                if let Some(ref sig) = file.signature {
                    verify_pgp_signature(sig, &tmp_path).map_err(|e| {
                        MetalinkError::Download(format!(
                            "signature verification failed for {}: {}",
                            resource.url, e
                        ))
                    })?;
                }
                Ok(())
            });

            match download_result {
                Ok(()) => {
                    // 校验通过：原子提交为正式文件名
                    std::fs::rename(&tmp_path, &output_path).map_err(|e| {
                        MetalinkError::Download(format!(
                            "failed to commit verified download {}: {}",
                            output_path.display(),
                            e
                        ))
                    })?;
                    let elapsed = start.elapsed();
                    let bytes_downloaded = std::fs::metadata(&output_path)
                        .map(|m| m.len())
                        .unwrap_or(0);
                    return Ok(DownloadResult {
                        file_path: output_path,
                        bytes_downloaded,
                        elapsed,
                        checksum_verified: true,
                    });
                }
                Err(e) => {
                    warn!("mirror {} failed: {}; trying next", resource.url, e);
                    last_error = Some(e);
                    // Remove the bad temp file before trying the next mirror
                    // (wget metalink.c deletes on checksum failure). The
                    // final path was never written.
                    // 审查 P1-2.6：--keep-badhash 时保留为 `<name>.badhash`
                    // （唯一化对齐 GNU badhash_suffix，metalink.c:1104-1129
                    // 与 unique_name；--delete-after 或未开 keep-badhash
                    // 时删除）——此前校验失败一律删除，--keep-badhash
                    // 是 no-op。
                    if self.keep_badhash && tmp_path.exists() {
                        let badhash = unique_badhash_name(output_dir, &safe_name);
                        match std::fs::rename(&tmp_path, &badhash) {
                            Ok(()) => {
                                log::info!(
                                    "Renaming {} to {}.",
                                    tmp_path.display(),
                                    badhash.display()
                                );
                            }
                            Err(err) => {
                                warn!("rename to {} failed: {}", badhash.display(), err);
                                let _ = std::fs::remove_file(&tmp_path);
                            }
                        }
                    } else {
                        let _ = std::fs::remove_file(&tmp_path);
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| MetalinkError::Download("no mirrors succeeded".into())))
    }

    /// Selects all usable resources in priority order (best first).
    ///
    /// Selection is performed in the following order:
    /// 1. Filter by allowed protocols (if configured).
    /// 2. Filter by preferred location (if configured).
    /// 3. Sort by preference value (higher is better).
    ///
    /// Used by `download` for mirror fallback.
    pub fn select_best_resources<'a>(
        &self,
        resources: &'a [MetalinkResource],
    ) -> Result<Vec<&'a MetalinkResource>, MetalinkError> {
        let mut indices: Vec<usize> = (0..resources.len()).collect();

        // 审查 §5.2-c：协议白名单——未配置时用 GNU 默认
        // RES_TYPE_SUPPORTED（metalink.h:37-42 仅 http/https/ftp/ftps）：
        // 此前 sftp/magnet 等资源 URL 也进入下载尝试、失败后才回退。
        // type_ 缺省时按 URL scheme 判定。
        let effective_allowed: Vec<String> = if self.allowed_protocols.is_empty() {
            vec!["http".into(), "https".into(), "ftp".into(), "ftps".into()]
        } else {
            self.allowed_protocols.clone()
        };
        let scheme_of = |r: &MetalinkResource| -> Option<String> {
            r.type_
                .as_ref()
                .map(|t| t.to_ascii_lowercase())
                .or_else(|| r.url.split("://").next().map(|s| s.to_ascii_lowercase()))
        };
        {
            let allowed: Vec<usize> = indices
                .iter()
                .filter(|&&i| {
                    scheme_of(&resources[i])
                        .map(|t| effective_allowed.iter().any(|p| t.eq_ignore_ascii_case(p)))
                        .unwrap_or(false)
                })
                .copied()
                .collect();
            if !allowed.is_empty() {
                indices = allowed;
            }
        }

        // 审查 P2-3.8：preferred-location 是**同级 tiebreak**而非硬
        // 过滤（GNU metalink_res_cmp，metalink.c:1247-1267——preference
        // 降序 → priority 升序 → location 仅在同级时前置）——此前任一
        // 本地镜像存在即完全丢弃其他镜像，即使本地镜像 preference 更
        // 低（本应排在后面）。
        let preferred_loc = self.preferred_location.clone();
        indices.sort_by(|&a, &b| {
            let ra = &resources[a];
            let rb = &resources[b];
            let pa = ra.preference.unwrap_or(0);
            let pb = rb.preference.unwrap_or(0);
            if pa != pb {
                return pb.cmp(&pa);
            }
            // 同级：preferred-location 命中者前置（GNU location-cmp）。
            let loc_match =
                |r: &MetalinkResource| match preferred_loc.as_ref() {
                    Some(p) => r
                        .location
                        .as_ref()
                        .map(|l| l.eq_ignore_ascii_case(p))
                        .unwrap_or(false),
                    None => false,
                };
            let la = loc_match(ra);
            let lb = loc_match(rb);
            lb.cmp(&la)
        });

        Ok(indices
            .into_iter()
            .filter_map(|i| resources.get(i))
            .filter(|r| !r.url.is_empty())
            .collect())
    }

    /// Verifies a downloaded file against the Metalink checksums.
    ///
    /// First tries to verify against full file hashes. If no hashes are
    /// available, verifies against piece hashes (chunk checksums).
    ///
    /// # Arguments
    ///
    /// * `file` - The Metalink file entry containing checksum information.
    /// * `path` - Path to the downloaded file.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` - Checksum verification passed.
    /// * `Ok(false)` - Checksum verification failed or no checksums available.
    ///
    /// # Errors
    ///
    /// Returns an error if an I/O error occurs during verification.
    pub fn verify_file(&self, file: &MetalinkFile, path: &Path) -> Result<bool, MetalinkError> {
        // Verify all available full-file hashes.
        // GNU wget verifies every hash and reports mismatches for each.
        //
        // Security hardening (report §7.2 M3): MD5 and SHA-1 are
        // collision-broken. A malicious mirror can craft a payload matching
        // the weak hashes in a poisoned metalink while SHA-256 (if present)
        // would expose it. Strategy: weak-hash mismatches are logged but do
        // NOT fail verification on their own — a mismatch is only fatal when
        // at least one STRONG hash (SHA-224+) is present and fails, or when
        // ONLY weak hashes exist and any of them fails (no better option).
        // This keeps compatibility with metalinks that ship md5 alongside
        // sha256 while never letting a weak-hash PASS override a strong-hash
        // FAIL.
        if !file.hashes.is_empty() {
            use crate::checksum::ChecksumType;
            let mut saw_weak_only = true;
            let mut strong_failed: Option<String> = None;
            for checksum in &file.hashes {
                let strong = !matches!(checksum.hash_type, ChecksumType::Md5 | ChecksumType::Sha1);
                if strong {
                    saw_weak_only = false;
                }
                match checksum.verify(path) {
                    Ok(true) => {
                        debug!("checksum verified ({:?})", checksum.hash_type);
                    }
                    Ok(false) => {
                        warn!(
                            "checksum mismatch ({:?}): expected {}",
                            checksum.hash_type, checksum.expected
                        );
                        if strong && strong_failed.is_none() {
                            strong_failed = Some(format!(
                                "{:?}: expected {}",
                                checksum.hash_type, checksum.expected
                            ));
                        }
                    }
                    Err(e) => {
                        warn!("checksum verification error: {}", e);
                        return Err(e);
                    }
                }
            }
            // Any STRONG-hash failure is fatal regardless of weak-hash passes.
            if let Some(detail) = strong_failed {
                warn!("verification failed: strong hash mismatch ({})", detail);
                return Ok(false);
            }
            // Only weak hashes present: their verdict is the best we have.
            if saw_weak_only {
                let any_failed = file
                    .hashes
                    .iter()
                    .any(|c| !matches!(c.verify(path), Ok(true)));
                if any_failed {
                    warn!("verification failed: only weak hashes (md5/sha1) present and one mismatched");
                    return Ok(false);
                }
                return Ok(true);
            }
            // Strong hashes passed; weak-hash mismatches already logged.
            return Ok(true);
        }

        if !file.pieces.is_empty() {
            return self.verify_pieces(&file.pieces, path);
        }

        // No hashes and no pieces: GNU wget treats this as success with a
        // warning (metalink.c: "no checksum" → accept the file); the old
        // Ok(false) here rejected valid downloads of metalinks without any
        // hashes (report 8.2-5).
        warn!(
            "no checksums in metalink for '{}'; accepting download without verification",
            file.name
        );
        Ok(true)
    }

    /// Verifies the declared `<size>` of a file against the actual size.
    ///
    /// Returns `Ok(false)` on mismatch (report 8.2-5: `<size>` was parsed
    /// but never checked). A missing size is not an error.
    pub fn verify_size(&self, file: &MetalinkFile, path: &Path) -> Result<bool, MetalinkError> {
        let Some(expected) = file.size else {
            return Ok(true);
        };
        let actual = std::fs::metadata(path).map_err(MetalinkError::Io)?.len();
        if actual != expected {
            warn!(
                "size mismatch for '{}': expected {} bytes, got {}",
                file.name, expected, actual
            );
            return Ok(false);
        }
        Ok(true)
    }

    /// Verifies a file against piece hashes (chunk checksums).
    ///
    /// Reads the file in chunks and verifies each chunk against its
    /// expected hash value.
    ///
    /// # Arguments
    ///
    /// * `pieces` - List of piece hash specifications.
    /// * `path` - Path to the file to verify.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` - All piece hashes match.
    /// * `Ok(false)` - One or more piece hashes do not match.
    ///
    /// # Errors
    ///
    /// Returns an error if an I/O error occurs while reading the file.
    fn verify_pieces(&self, pieces: &[MetalinkPiece], path: &Path) -> Result<bool, MetalinkError> {
        let file = std::fs::File::open(path).map_err(MetalinkError::Io)?;
        let mut reader = std::io::BufReader::new(file);

        let mut all_ok = true;
        // Cap individual piece size to prevent OOM from crafted .meta4 files
        // and to prevent 32-bit truncation bypass via `as usize`.
        const MAX_PIECE_SIZE: u64 = 1024 * 1024 * 1024; // 1 GiB
        for (i, piece) in pieces.iter().enumerate() {
            if piece.length > MAX_PIECE_SIZE {
                warn!(
                    "piece {} skipped: length {} exceeds max {}",
                    i, piece.length, MAX_PIECE_SIZE
                );
                all_ok = false;
                continue;
            }
            let alloc_len = piece.length as usize; // safe: <= 1 GiB and <= usize::MAX on 64-bit
            let mut buf = vec![0u8; alloc_len];
            let mut total_read: usize = 0;

            while total_read < buf.len() {
                let n = reader
                    .read(&mut buf[total_read..])
                    .map_err(MetalinkError::Io)?;
                if n == 0 {
                    break;
                }
                total_read += n;
            }

            buf.truncate(total_read);
            let actual = FileChecksum::compute(piece.hash_type.clone(), buf.as_slice())?;

            if actual.eq_ignore_ascii_case(&piece.hash) {
                debug!("piece {} verified", i);
            } else {
                warn!(
                    "piece {} hash mismatch: expected {}, got {}",
                    i, piece.hash, actual
                );
                all_ok = false;
            }
        }

        Ok(all_ok)
    }
}

/// Sanitize a filename from a Metalink document to prevent path traversal.
///
/// Mirrors GNU wget's `metalink_check_safe_path()` (metalink.c:150-183):
/// - Rejects absolute paths (leading `/` or drive letters).
/// - Rejects any `..` path component (directory traversal).
/// - Replaces backslashes with forward slashes, then strips leading slashes.
/// - If the name is empty or resolves to a traversal, falls back to "unnamed".
pub fn sanitize_metalink_filename(name: &str) -> String {
    // Replace backslashes (Windows separators) with forward slashes.
    let normalized = name.replace('\\', "/");

    // Split into components and filter out dangerous ones.
    let mut safe_parts: Vec<&str> = Vec::new();
    for part in normalized.split('/') {
        // Skip empty components (consecutive slashes, leading slash).
        if part.is_empty() {
            continue;
        }
        // Reject `..` (parent directory traversal).
        if part == ".." {
            continue;
        }
        // Reject `.` (current directory) — harmless but unnecessary.
        if part == "." {
            continue;
        }
        safe_parts.push(part);
    }

    if safe_parts.is_empty() {
        return "unnamed".to_string();
    }

    safe_parts.join("/")
}

/// 审查 P1-2.6：badhash 保留名——`<name>.badhash`，已存在时唯一化
/// 为 `.badhash.1`、`.badhash.2`……（GNU badhash_suffix +
/// unique_name，metalink.c:1104-1129）。
fn unique_badhash_name(output_dir: &Path, safe_name: &str) -> std::path::PathBuf {
    let base = format!("{}.badhash", safe_name);
    if !output_dir.join(&base).exists() {
        return output_dir.join(base);
    }
    for n in 1..1000 {
        let candidate = output_dir.join(format!("{}.{}", base, n));
        if !candidate.exists() {
            return candidate;
        }
    }
    output_dir.join(base)
}

/// 审查 §5.2-b：PGP 签名验证——armor 签名写入临时文件后用 `gpg
/// --verify` 验证（GNU 用 gpgme 库；shell out 无 gpgme 绑定依赖）。
/// mediatype 非 application/pgp-signature 报错（GNU metalink.c 同语义）。
fn verify_pgp_signature(
    sig: &crate::parser::MetalinkSignature,
    file_path: &std::path::Path,
) -> Result<(), String> {
    if !sig
        .mediatype
        .eq_ignore_ascii_case("application/pgp-signature")
    {
        return Err(format!(
            "unsupported signature mediatype: {} (only application/pgp-signature)",
            sig.mediatype
        ));
    }
    if sig.content.trim().is_empty() {
        return Err("empty signature content".to_string());
    }
    let sig_path = file_path.with_extension("utwget-sig");
    std::fs::write(&sig_path, sig.content.as_bytes())
        .map_err(|e| format!("cannot write signature file: {}", e))?;

    let result = std::process::Command::new("gpg")
        .arg("--verify")
        .arg(&sig_path)
        .arg(file_path)
        .output();
    let _ = std::fs::remove_file(&sig_path);

    match result {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(format!("gpg rejected signature: {}", stderr.trim()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // gpg 未安装：GNU 编译期 HAVE_GPGME 可选——不阻断下载，
            // 但必须显式告知用户签名未验证。
            eprintln!("utwget: WARNING: gpg not found; signature not verified");
            Ok(())
        }
        Err(e) => Err(format!("cannot run gpg: {}", e)),
    }
}
