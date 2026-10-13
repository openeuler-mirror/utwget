//! cli link_convert 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod css_charset_tests {
    use std::collections::HashMap;
    use utwget_cli::app::App;

    /// 回归（审查 P2-3.10）：GBK CSS（@charset "gbk"）此前
    /// read_to_string 直接失败；现按编码解码/重编码往返，URL 转换且
    /// 非 URL 内容字节保真。
    #[test]
    fn gbk_css_with_charset_converts_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "css_gbk_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("style.css");

        // GBK 编码：@charset 必须在最前（CSS 规范），注释含中文
        // "样式"（GBK 0xD1 0xF9 0xCA 0xBD）。
        let gbk = encoding_rs::GBK
            .encode("@charset \"gbk\";\n/* 样式 */\nbody { background: url(\"http://x.com/bg.png\"); }\n")
            .0
            .into_owned();
        std::fs::write(&path, &gbk).unwrap();

        let mut url_to_local = HashMap::new();
        // local_path 与 CSS 同目录（relative_to 的根一致）。
        url_to_local.insert(
            "http://x.com/bg.png".to_string(),
            dir.join("bg.png").to_string_lossy().into_owned(),
        );
        let opts = ut_html::ConvertOptions {
            convert_to_relative: true,
            convert_file_only: false,
            nullify_base: false,
            backup_converted: false,
        };
        let count = App::convert_css_links(path.to_str().unwrap(), &url_to_local, &opts)
            .expect("GBK CSS with @charset must convert");
        assert_eq!(count, 1, "the url() reference must be converted");

        let out_bytes = std::fs::read(&path).unwrap();
        // 以 GBK 解码回 Unicode 验证：URL 已转换、中文注释字节保真。
        let (text, _, had_errors) = encoding_rs::GBK.decode(&out_bytes);
        assert!(!had_errors, "roundtrip must be lossless");
        assert!(
            text.contains("url(\"bg.png\")"),
            "URL must be converted: {}",
            text
        );
        assert!(
            text.contains("/* 样式 */") || out_bytes.windows(2).any(|w| w == [0xD1, 0xF9]),
            "non-URL content must survive the roundtrip"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（审查 P2-3.10）：无 @charset 且非 UTF-8 → 跳过转换保持
    /// 原字节（宁可不转换也不损坏）。
    #[test]
    fn non_utf8_without_charset_is_left_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "css_raw_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("style.css");
        let raw: Vec<u8> = vec![0xFF, 0xFE, b'a', b'{', b'}', b'\n']; // 非法 UTF-8 前缀
        std::fs::write(&path, &raw).unwrap();

        let mut url_to_local = HashMap::new();
        url_to_local.insert("http://x.com/bg.png".to_string(), "bg.png".to_string());
        let opts = ut_html::ConvertOptions {
            convert_to_relative: true,
            convert_file_only: false,
            nullify_base: false,
            backup_converted: false,
        };
        let count = App::convert_css_links(path.to_str().unwrap(), &url_to_local, &opts)
            .expect("must not fail");
        assert_eq!(count, 0, "conversion must be skipped");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            raw,
            "content must stay byte-identical"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
