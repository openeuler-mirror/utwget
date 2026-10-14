//! utils/fs_ops 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod adjust_ext_tests {
    use ut_retriever::utils::fs_ops::*;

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

#[cfg(test)]
mod sanitize_filename_tests {
    use ut_retriever::utils::fs_ops::sanitize_filename;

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
