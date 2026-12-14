//! Unit tests for Metalink downloader — path traversal protection.
//!
//! Tests `sanitize_metalink_filename()` which prevents arbitrary file
//! writes via crafted `<file name="...">` attributes in Metalink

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

// Mirror fallback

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

fn resource(
    url: &str,
    preference: i32,
    location: Option<&str>,
) -> ut_metalink::parser::MetalinkResource {
    ut_metalink::parser::MetalinkResource {
        url: url.into(),
        type_: None,
        preference: Some(preference),
        max_connections: None,
        location: location.map(Into::into),
    }
}

/// location 仅在同级 tiebreak 前置——此前任一本地镜像存在即完全
/// 丢弃其他镜像。
#[test]
fn preferred_location_ties_break_same_preference() {
    use ut_metalink::downloader::MetalinkDownloader;

    let dl = MetalinkDownloader::new(|_u: &str, _p: &std::path::Path| Ok(())).with_location("CN");
    let resources = vec![
        resource("http://de.example.com/f", 50, Some("DE")),
        resource("http://cn.example.com/f", 50, Some("CN")),
        resource("http://us.example.com/f", 50, Some("US")),
    ];
    let ordered = dl.select_best_resources(&resources).unwrap();
    assert_eq!(ordered.len(), 3, "location must NOT drop other mirrors");
    assert_eq!(
        ordered[0].url, "http://cn.example.com/f",
        "local mirror first among equals"
    );
}

/// preference 更高的远端镜像必须排在 preference 更低的本地镜像之前
/// ——此前本地镜像存在即丢弃高 preference 远端。
#[test]
fn preferred_location_does_not_drop_higher_preference_remote() {
    use ut_metalink::downloader::MetalinkDownloader;

    let dl = MetalinkDownloader::new(|_u: &str, _p: &std::path::Path| Ok(())).with_location("CN");
    let resources = vec![
        resource("http://cn.example.com/f", 10, Some("CN")),
        resource("http://us.example.com/f", 100, Some("US")),
    ];
    let ordered = dl.select_best_resources(&resources).unwrap();
    assert_eq!(ordered.len(), 2, "location must NOT drop other mirrors");
    assert_eq!(
        ordered[0].url, "http://us.example.com/f",
        "higher preference dominates location (GNU metalink_res_cmp)"
    );
    assert_eq!(ordered[1].url, "http://cn.example.com/f");
}

// Protocol allow-list enforcement

fn res(url: &str) -> ut_metalink::parser::MetalinkResource {
    ut_metalink::parser::MetalinkResource {
        url: url.to_string(),
        type_: None,
        preference: None,
        max_connections: None,
        location: None,
    }
}

#[test]
fn protocol_allow_list_never_falls_back_to_disallowed() {
    use ut_metalink::downloader::MetalinkDownloader;

    let dl = MetalinkDownloader::new(|_u: &str, _o: &std::path::Path| Ok(()))
        .with_protocols(vec!["https".to_string()]);
    let resources = vec![res("ftp://mirror1/f.bin"), res("http://mirror2/f.bin")];
    let err = dl
        .select_best_resources(&resources)
        .expect_err("no allowed-protocol mirror must fail, not fall back");
    assert!(
        matches!(err, ut_metalink::MetalinkError::NoResources),
        "got {err:?}"
    );
}

#[test]
fn protocol_allow_list_keeps_only_allowed_schemes() {
    use ut_metalink::downloader::MetalinkDownloader;

    let dl = MetalinkDownloader::new(|_u: &str, _o: &std::path::Path| Ok(()))
        .with_protocols(vec!["https".to_string()]);
    let resources = vec![res("ftp://mirror1/f.bin"), res("https://mirror2/f.bin")];
    let selected = dl.select_best_resources(&resources).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].url, "https://mirror2/f.bin");
}
