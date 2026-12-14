//! retriever ftp 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod child_url_tests {
    use ut_core::url::ParsedUrl;
    use ut_retriever::ftp::{ftp_child_authority, write_ftp_index};

    #[test]
    fn child_authority_preserves_embedded_credentials() {
        // 架构 F3：URL 内嵌凭据必须出现在子 URL 中（ParsedUrl 保存
        // 解码值，输出重新编码）
        let url = ParsedUrl::parse("ftp://u:p%40ss@ftp.example.com:2121/pub/").unwrap();
        let auth = ftp_child_authority(&url);
        assert_eq!(auth, "ftp://u:p%40ss@ftp.example.com:2121");
    }

    #[test]
    fn ftp_index_html_matches_gnu_shape() {
        // 审查 P1-2.7：GNU ftp_index（ftp-ls.c:1057-1183）格式——标题
        // "Index of /{dir} on {host}:{port}"、条目 <a href> 链接、
        // 目录尾斜杠、符号链接目标、HTML 转义。
        let url = ParsedUrl::parse("ftp://ftp.example.com:2121/pub/").unwrap();
        let entries = vec![
            ut_ftp::FtpEntry {
                name: "file.txt".into(),
                is_dir: false,
                is_symlink: false,
                linkto: None,
                size: Some(123),
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
            ut_ftp::FtpEntry {
                name: "sub dir".into(),
                is_dir: true,
                is_symlink: false,
                linkto: None,
                size: None,
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
            ut_ftp::FtpEntry {
                name: "link<b>".into(),
                is_dir: false,
                is_symlink: true,
                linkto: Some("real/file.txt".into()),
                size: None,
                date: None,
                perms: None,
                owner: None,
                group: None,
            },
        ];
        let dir = std::env::temp_dir().join(format!(
            "utwget_ftp_index_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("index.html");
        write_ftp_index(&out, &url, &entries).expect("index write");
        let html = std::fs::read_to_string(&out).unwrap();

        assert!(
            html.contains("Index of /pub on ftp.example.com:2121"),
            "title: {}",
            &html[..html.len().min(600)]
        );
        // 文件条目：href 指向编码后的 FTP URL + 大小（GNU </a> 后
        // 双空格："</a> " + " (N bytes)"）。
        assert!(
            html.contains(
                "href=\"ftp://ftp.example.com:2121/pub/file.txt\">file.txt</a>  (123 bytes)"
            ),
            "file entry: {}",
            html
        );
        // 目录条目：href 与显示名均带尾斜杠；空格经 URL 转义。
        assert!(
            html.contains("href=\"ftp://ftp.example.com:2121/pub/sub%20dir/\">sub dir</a> /"),
            "dir entry: {}",
            html
        );
        // 符号链接条目：-> 目标；名称 HTML 转义（<b> 不出现在链接文本中）。
        assert!(
            html.contains("href=\"ftp://ftp.example.com:2121/pub/link&lt;b&gt;\">link&lt;b&gt;</a> -> real/file.txt"),
            "link entry: {}",
            html
        );
        // "."/".." 不出现在索引中。
        assert!(!html.contains(">../<") && !html.contains(">./<"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_authority_anonymous_has_no_userinfo() {
        let url = ParsedUrl::parse("ftp://ftp.example.com/pub/").unwrap();
        assert_eq!(ftp_child_authority(&url), "ftp://ftp.example.com:21");
    }
}
