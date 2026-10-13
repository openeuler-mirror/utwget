//! retriever download_registry 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod redirect_backfill_tests {
    use std::path::PathBuf;
    use ut_retriever::download_registry::DownloadRegistry;

    /// 回归（审查高危#3）：register_redirection 在重定向跟随时刻调用，
    /// 此时目标必然尚未下载，其回填分支永不命中；目标随后下载时必须
    /// 反向补全 url_to_local，否则 --convert-links 无法改写指向重定向
    /// 源的链接（wget 在 retr.c:1131-1136 于目标下载完成后才注册重定向，
    /// 依赖注册时序；此处在下载注册时补齐）。
    #[test]
    fn download_after_redirect_maps_source_to_local() {
        let mut reg = DownloadRegistry::new();
        // 重定向先注册：此刻 target 尚未下载，旧代码 source 拿不到映射。
        reg.register_redirection("http://a/old", "http://a/new");
        assert!(reg.get_local("http://a/old").is_none());

        // 目标下载：source 必须立即获得同一本地文件。
        reg.register_download("http://a/new", &PathBuf::from("new.html"));
        assert_eq!(
            reg.get_local("http://a/old"),
            Some(&PathBuf::from("new.html"))
        );
        // 目标自身映射不受影响。
        assert_eq!(
            reg.get_local("http://a/new"),
            Some(&PathBuf::from("new.html"))
        );
    }

    #[test]
    fn multi_hop_chain_backfills_all_sources() {
        let mut reg = DownloadRegistry::new();
        reg.register_redirection("http://a/one", "http://a/two");
        reg.register_redirection("http://a/two", "http://a/three");
        reg.register_download("http://a/three", &PathBuf::from("three.html"));
        // 链条逐级传播：one → two → three 都应映射到 three.html。
        assert_eq!(
            reg.get_local("http://a/two"),
            Some(&PathBuf::from("three.html"))
        );
        assert_eq!(
            reg.get_local("http://a/one"),
            Some(&PathBuf::from("three.html"))
        );
    }

    #[test]
    fn redirect_to_already_downloaded_target_still_maps() {
        let mut reg = DownloadRegistry::new();
        reg.register_download("http://a/new", &PathBuf::from("new.html"));
        // 目标已下载后的重定向注册：原有回填分支（保留验证）。
        reg.register_redirection("http://a/old", "http://a/new");
        assert_eq!(
            reg.get_local("http://a/old"),
            Some(&PathBuf::from("new.html"))
        );
    }

    #[test]
    fn redirect_target_never_downloaded_yields_no_local_mapping() {
        let mut reg = DownloadRegistry::new();
        reg.register_redirection("http://a/old", "http://a/gone");
        assert!(reg.get_local("http://a/old").is_none());
        assert!(reg.is_visited("http://a/old"));
    }
}
