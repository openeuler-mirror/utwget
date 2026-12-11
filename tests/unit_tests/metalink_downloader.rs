//! Unit tests for Metalink downloader — path traversal protection.
//!
//! Tests `sanitize_metalink_filename()` which prevents arbitrary file
//! writes via crafted `<file name="...">` attributes in Metalink
//! documents (CVE-equivalent to GNU wget's `metalink_check_safe_path`).

use ut_metalink::downloader::sanitize_metalink_filename;

#[test]
fn test_normal_name_unchanged() {
    assert_eq!(sanitize_metalink_filename("file.iso"), "file.iso");
    assert_eq!(sanitize_metalink_filename("dir/file.iso"), "dir/file.iso",);
}

#[test]
fn test_strips_leading_slash() {
    // 绝对路径应被剥离前导斜杠，防止写入任意绝对位置
    assert_eq!(sanitize_metalink_filename("/etc/passwd"), "etc/passwd");
    assert_eq!(sanitize_metalink_filename("//etc/passwd"), "etc/passwd");
}

#[test]
fn test_rejects_parent_traversal() {
    // `..` 组件应被丢弃，防止逃逸 output_dir
    assert_eq!(
        sanitize_metalink_filename("../../etc/cron.d/evil"),
        "etc/cron.d/evil",
    );
    assert_eq!(
        sanitize_metalink_filename("../../../etc/passwd"),
        "etc/passwd",
    );
}

#[test]
fn test_rejects_backslash_traversal() {
    // 反斜杠（Windows 分隔符）也应被处理
    assert_eq!(sanitize_metalink_filename("..\\..\\evil"), "evil");
}

#[test]
fn test_empty_name_fallback() {
    assert_eq!(sanitize_metalink_filename(""), "unnamed");
    assert_eq!(sanitize_metalink_filename("/"), "unnamed");
    assert_eq!(sanitize_metalink_filename("///"), "unnamed");
    assert_eq!(sanitize_metalink_filename(".."), "unnamed");
    assert_eq!(sanitize_metalink_filename("../.."), "unnamed");
}

#[test]
fn test_strips_dot_components() {
    assert_eq!(sanitize_metalink_filename("./file.iso"), "file.iso");
    assert_eq!(sanitize_metalink_filename("dir/./file.iso"), "dir/file.iso",);
}

// ============================================================================
// Mirror fallback (report 8.2-1)
// ============================================================================

#[test]
fn mirror_fallback_tries_next_on_checksum_failure() {
    use ut_metalink::checksum::{ChecksumType, FileChecksum};
    use ut_metalink::downloader::MetalinkDownloader;
    use ut_metalink::parser::{MetalinkFile, MetalinkResource};

    // Mirror 1 serves BAD content; mirror 2 serves GOOD content. The
    // sha256 matches only the good content. Download must succeed via
    // mirror 2 after mirror 1's checksum failure.
    let good = b"good content";
    use sha2::Digest;
    use std::fmt::Write as _;
    let good_sha = sha2::Sha256::digest(good)
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{:02x}", b);
            out
        });

    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let served2 = served.clone();

    let dl = MetalinkDownloader::new(move |url: &str, out: &std::path::Path| {
        served2.lock().unwrap().push(url.to_string());
        let content: &[u8] = if url.contains("mirror1") {
            b"bad"
        } else {
            good
        };
        std::fs::write(out, content).map_err(ut_metalink::MetalinkError::Io)
    });

    let file = MetalinkFile {
        name: "f.bin".into(),
        size: None,
        hashes: vec![FileChecksum {
            hash_type: ChecksumType::Sha256,
            expected: good_sha,
        }],
        pieces: vec![],
        resources: vec![
            MetalinkResource {
                url: "http://mirror1/f.bin".into(),
                type_: None,
                preference: Some(100),
                max_connections: None,
                location: None,
            },
            MetalinkResource {
                url: "http://mirror2/f.bin".into(),
                type_: None,
                preference: Some(50),
                max_connections: None,
                location: None,
            },
        ],
        identity: None,
        version: None,
        description: None,
        signature: None,
    };

    let dir = std::env::temp_dir().join(format!("ml_fb_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let result = dl
        .download(&file, &dir)
        .expect("download must succeed via mirror2");
    assert_eq!(
        *served.lock().unwrap(),
        vec![
            "http://mirror1/f.bin".to_string(),
            "http://mirror2/f.bin".to_string()
        ],
        "both mirrors must be tried in order"
    );
    assert!(result.checksum_verified);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 审查 P1-2.6：--keep-badhash 接线（GNU badhash_suffix，metalink.c:1104-1129）
// ============================================================================

#[test]
fn keep_badhash_preserves_failed_download() {
    use sha2::Digest;
    use std::fmt::Write as _;
    use ut_metalink::checksum::{ChecksumType, FileChecksum};
    use ut_metalink::downloader::MetalinkDownloader;
    use ut_metalink::parser::{MetalinkFile, MetalinkResource};

    let good = b"good content";
    let good_sha = sha2::Sha256::digest(good)
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{:02x}", b);
            out
        });

    let dl = MetalinkDownloader::new(|url: &str, out: &std::path::Path| {
        // 服务器返回与声明哈希不符的内容 → 校验失败。
        let _ = url;
        std::fs::write(out, b"tampered").map_err(ut_metalink::MetalinkError::Io)
    })
    .with_keep_badhash(true);

    let file = MetalinkFile {
        name: "f.bin".into(),
        size: None,
        hashes: vec![FileChecksum {
            hash_type: ChecksumType::Sha256,
            expected: good_sha,
        }],
        pieces: vec![],
        resources: vec![MetalinkResource {
            url: "http://mirror1/f.bin".into(),
            type_: None,
            preference: Some(100),
            max_connections: None,
            location: None,
        }],
        identity: None,
        version: None,
        description: None,
        signature: None,
    };

    let dir = std::env::temp_dir().join(format!("ml_badhash_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let result = dl.download(&file, &dir);
    assert!(result.is_err(), "checksum failure must fail the download");
    let badhash = dir.join("f.bin.badhash");
    assert!(
        badhash.exists(),
        "--keep-badhash must preserve the failed download as .badhash"
    );
    assert_eq!(
        std::fs::read(&badhash).unwrap(),
        b"tampered",
        ".badhash must contain the downloaded (rejected) content"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_keep_badhash_deletes() {
    use sha2::Digest;
    use std::fmt::Write as _;
    use ut_metalink::checksum::{ChecksumType, FileChecksum};
    use ut_metalink::downloader::MetalinkDownloader;
    use ut_metalink::parser::{MetalinkFile, MetalinkResource};

    let good_sha = sha2::Sha256::digest(b"good content".as_slice())
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{:02x}", b);
            out
        });

    let dl = MetalinkDownloader::new(|_url: &str, out: &std::path::Path| {
        std::fs::write(out, b"tampered").map_err(ut_metalink::MetalinkError::Io)
    });

    let file = MetalinkFile {
        name: "f.bin".into(),
        size: None,
        hashes: vec![FileChecksum {
            hash_type: ChecksumType::Sha256,
            expected: good_sha,
        }],
        pieces: vec![],
        resources: vec![MetalinkResource {
            url: "http://mirror1/f.bin".into(),
            type_: None,
            preference: Some(100),
            max_connections: None,
            location: None,
        }],
        identity: None,
        version: None,
        description: None,
        signature: None,
    };

    let dir = std::env::temp_dir().join(format!("ml_nokeep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert!(dl.download(&file, &dir).is_err());
    assert!(
        !dir.join("f.bin.badhash").exists(),
        "default (no --keep-badhash) must delete the failed download"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
