//! hsts 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod hsts_save_tests {
    use ut_core::*;

    #[cfg(unix)]
    #[test]
    fn save_replaces_symlink_not_target_and_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("utwget-hsts-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // 预置符号链接指向"受害者"文件
        let victim = base.join("victim.txt");
        std::fs::write(&victim, b"do not touch").unwrap();
        let hsts_path = base.join("hsts");
        std::os::unix::fs::symlink(&victim, &hsts_path).unwrap();

        let mut store = HstsStore::new();
        store.add("example.com", 443, false, 3600);
        store.save_to_file(&hsts_path).unwrap();

        // 符号链接被替换为普通文件；受害者文件原样
        let md = std::fs::symlink_metadata(&hsts_path).unwrap();
        assert!(!md.file_type().is_symlink(), "symlink should be replaced");
        assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
        assert_eq!(md.permissions().mode() & 0o777, 0o600, "mode must be 0600");
        // 无残留临时文件
        let leftovers: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {:?}", leftovers);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_tightens_existing_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("utwget-hsts-tight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let hsts_path = base.join("hsts");
        std::fs::write(&hsts_path, b"old").unwrap();
        std::fs::set_permissions(&hsts_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut store = HstsStore::new();
        store.add("example.com", 443, false, 3600);
        store.save_to_file(&hsts_path).unwrap();

        let md = std::fs::metadata(&hsts_path).unwrap();
        assert_eq!(
            md.permissions().mode() & 0o777,
            0o600,
            "existing 0644 must be tightened"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod hsts_first_max_age_tests {
    use ut_core::HstsStore;

    #[test]
    fn duplicate_max_age_keeps_first_directive() {
        let mut store = HstsStore::new();
        // 恶意/异常服务器用第二个 max-age 缩短策略窗口——必须取第一个。
        store.add_from_header("example.com", 443, "max-age=31536000; max-age=1");
        let entry = store.should_upgrade("example.com", 443, ut_core::Scheme::Http);
        assert_eq!(
            entry,
            ut_core::Scheme::Https,
            "first max-age (31536000) must win over the shortened second"
        );
    }

    #[test]
    fn max_age_zero_deletes_entry() {
        let mut store = HstsStore::new();
        store.add("example.com", 443, false, 31536000);
        // RFC 6797：max-age=0 删除条目。
        store.add_from_header("example.com", 443, "max-age=0");
        assert_eq!(
            store.should_upgrade("example.com", 443, ut_core::Scheme::Http),
            ut_core::Scheme::Http,
            "max-age=0 must remove the entry"
        );
    }
}
