//! retriever fs_sink 的 crate 内测试。

#[cfg(test)]
mod default_page_tests {
    use ut_core::url::ParsedUrl;
    use ut_retriever::Retriever;

    fn retriever_with(default_page: Option<String>) -> Retriever {
        let mut config = ut_core::Config::default();
        if let Some(dp) = default_page {
            config.http.default_page = dp;
        }
        let progress = Box::new(ut_retriever::progress_port::NoopProgress);
        Retriever::new(std::sync::Arc::new(config), progress)
    }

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

    /// The output-path policy is a pure function of `config` + `url`, so it is
    /// unit-testable without constructing a `Retriever`.
    #[test]
    fn pure_output_path_matches_config_policy() {
        let mut config = ut_core::Config::default();
        config.force_directories = true;
        let url = ParsedUrl::parse("http://example.com/dir/page.html").unwrap();
        let path = ut_retriever::retriever::fs_sink::determine_output_path(&config, &url).unwrap();
        assert_eq!(path.file_name().unwrap(), "page.html");
    }
}

#[cfg(test)]
mod iri_local_filename_tests {
    use std::os::unix::ffi::OsStrExt as _;
    use ut_core::url::ParsedUrl;
    use ut_retriever::Retriever;

    fn retriever_with(remote: Option<&str>, local: Option<&str>) -> Retriever {
        let mut config = ut_core::Config::default();
        config.iri.remote_encoding = remote.map(String::from);
        config.iri.locale = local.map(String::from);
        let progress = Box::new(ut_retriever::progress_port::NoopProgress);
        Retriever::new(std::sync::Arc::new(config), progress)
    }

    /// 回归：--local-encoding 接线（GNU IRI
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
