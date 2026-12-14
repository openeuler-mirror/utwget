//! i18n 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod i18n_internal_tests {
    use ut_core::*;
use ut_core::i18n::{
    catalogs,
    get_translation, normalize_to_supported, set_locale, translate_with_args, MoCatalog,
    MO_EN, MO_ZH_CN,
};

    /// 回归（审查 §3.4-A5）：LANGUAGE 常见形态 `zh_CN.UTF-8` 必须剥
    /// codeset 并命中 zh-CN——旧三处复制的归一化逻辑产出
    /// "zh-CN.UTF-8" 无法命中，中文用户静默回退英文。
    #[test]
    fn normalize_strips_codeset_and_underscore() {
        assert_eq!(
            normalize_to_supported("zh_CN.UTF-8").as_deref(),
            Some("zh-CN")
        );
        assert_eq!(normalize_to_supported("zh_CN").as_deref(), Some("zh-CN"));
        assert_eq!(normalize_to_supported("zh-CN").as_deref(), Some("zh-CN"));
        assert_eq!(normalize_to_supported("en").as_deref(), Some("en"));
        assert_eq!(normalize_to_supported("en_US.UTF-8").as_deref(), Some("en"));
        assert_eq!(normalize_to_supported("fr_FR.UTF-8"), None);
    }

    /// gettext .mo 查找：精确命中、语言主部回退、默认 locale 兜底。
    #[test]
    fn translation_index_lookup_and_fallback_chain() {
        // 精确命中（en）。
        assert_eq!(
            get_translation("en", "utwget.error_no_url"),
            Some("No URLs specified".to_string())
        );
        // 精确命中（zh-CN）。
        assert_eq!(
            get_translation("zh-CN", "utwget.error_no_url"),
            Some("未指定 URL".to_string())
        );
        // 语言主部回退：zh（不存在）→ 兜底 en。
        assert_eq!(
            get_translation("zh", "utwget.error_no_url"),
            Some("No URLs specified".to_string())
        );
        // 未知 key → None（translate 原样返回 key）。
        assert_eq!(get_translation("en", "utwget.nonexistent_key_xyz"), None);
    }

    /// .mo 解析器对非法输入必须返回 None（绝不 panic）。
    #[test]
    fn mo_parser_rejects_malformed_input() {
        assert!(MoCatalog::parse(&[]).is_none());
        assert!(MoCatalog::parse(&[0u8; 4]).is_none());
        assert!(MoCatalog::parse(&[0u8; 100]).is_none()); // 错误 magic
                                                          // 正确 magic + 截断的表：边界检查返回 None。
        let mut truncated = MO_ZH_CN.to_vec();
        truncated.truncate(40);
        assert!(MoCatalog::parse(&truncated).is_none());
    }
}

#[cfg(test)]
mod gettext_migration_tests {
    use ut_core::*;
use ut_core::i18n::{
    catalogs,
    get_translation, normalize_to_supported, set_locale, translate_with_args, MoCatalog,
    MO_EN, MO_ZH_CN,
};

    /// 审查 §4.9（gettext 迁移）守卫：.mo 目录必须覆盖 en 与 zh-CN，
    /// 且两者 key 集合一致——防止 .po 编辑后忘记 msgfmt 就提交
    /// （include_bytes! 缺文件会让构建失败，但内容陈旧只能靠这里）。
    #[test]
    fn embedded_catalogs_cover_all_locales_with_matching_keys() {
        let catalogs = catalogs();
        let en = catalogs.get("en").expect("en catalog must be embedded");
        let zh = catalogs
            .get("zh-CN")
            .expect("zh-CN catalog must be embedded");
        assert!(
            en.map.len() >= 240,
            "en catalog suspiciously small: {}",
            en.map.len()
        );
        assert_eq!(en.map.len(), zh.map.len(), "en/zh key counts must match");
        for k in en.map.keys() {
            assert!(zh.map.contains_key(k), "key missing in zh-CN: {}", k);
        }
    }

    /// 占位符插值在 gettext 迁移后仍工作（%{name} 机制保留在
    /// translate_with_args 层，不依赖 gettext 的命名插值）。
    /// locale 无关断言：set_locale 是 OnceLock（并行测试经 env 初始化
    /// 后为静默 no-op，LANG=zh_CN 的机器上 en 断言会失败）——本测试
    /// 验证插值机制（含参数、非裸 key），不锁定 locale。
    #[test]
    fn translate_with_args_survives_gettext_migration() {
        set_locale("en");
        let msg = translate_with_args(
            "utwget.error_file_not_found",
            &[("file", "x.txt".to_string())],
        );
        assert!(
            msg.contains("x.txt"),
            "placeholder interpolation must work: {}",
            msg
        );
        assert_ne!(
            msg, "utwget.error_file_not_found",
            "must not fall back to the raw key"
        );
    }
}
