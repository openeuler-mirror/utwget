//! html converter 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod replace_all_urls_tests {
    use ut_html::convert_srcset_value;

    /// 回归（审查 P2-3.10）：srcset 中 URL 互为子串（a.png vs
    /// a.png.bak）——此前 out.replace 串行替换把长 URL 内部改写
    /// （a.png 命中 a.png.bak 的前缀）；单次扫描 + 最长匹配优先后
    /// 各自独立转换。
    #[test]
    fn substring_urls_are_not_clobbered() {
        let mut map = std::collections::HashMap::new();
        map.insert("http://x.com/a.png".to_string(), "local/a.png".to_string());
        map.insert(
            "http://x.com/a.png.bak".to_string(),
            "local/a.png.bak".to_string(),
        );
        let srcset = "http://x.com/a.png 1x, http://x.com/a.png.bak 2x";
        let out = convert_srcset_value(srcset, None, &map, false, std::path::Path::new("."))
            .expect("both URLs must convert");
        assert!(
            out.contains("local/a.png.bak"),
            "the longer URL must stay intact, got: {}",
            out
        );
        assert!(
            out.contains("local/a.png ") || out.contains("local/a.png,"),
            "the shorter URL must convert too, got: {}",
            out
        );
        assert!(
            !out.contains("local/local/"),
            "no double replacement, got: {}",
            out
        );
    }
}
