use std::collections::HashMap;
use std::sync::OnceLock;

static CURRENT_LOCALE: OnceLock<String> = OnceLock::new();
const DEFAULT_LOCALE: &str = "en";
pub const SUPPORTED_LOCALES: &[&str] = &["en", "zh-CN"];

/// 审查 §3.4-A5：locale 归一化/回退的单点实现。此前 init_locale /
/// set_locale / current_locale 三处各自复制同一套归一化逻辑，且
/// `LANGUAGE=zh_CN.UTF-8:en`（gettext 语义中 LANGUAGE 优先级最高）
/// 会被归一成 `zh-CN.UTF-8` 而无法命中 `zh-CN`——中文用户在常见
/// 环境变量形态下静默回退英文。
///
/// 归一化链：剥 codeset（.UTF-8 等）→ `zh_CN` → `zh-CN` → 语言主部
/// `zh` → 支持列表精确匹配；语言主部回退模拟 gettext 的二级回退
/// （zh_CN → zh）。
fn normalize_to_supported(raw: &str) -> Option<String> {
    let stripped = raw.split('.').next().unwrap_or(raw);
    let normalized = stripped.replace('_', "-");
    if SUPPORTED_LOCALES.contains(&normalized.as_str()) {
        return Some(normalized);
    }
    if let Some(lang_part) = normalized.split('-').next() {
        if SUPPORTED_LOCALES.contains(&lang_part) {
            return Some(lang_part.to_string());
        }
    }
    None
}

/// 从环境变量解析受支持的 locale：LANGUAGE（冒号分隔列表，逐项回退）
/// 优先于 LC_ALL / LANG——gettext 语义。
fn resolve_locale_from_env() -> String {
    if let Ok(lang) = std::env::var("LANGUAGE") {
        for candidate in lang.split(':') {
            if candidate.is_empty() {
                continue;
            }
            if let Some(supported) = normalize_to_supported(candidate) {
                return supported;
            }
        }
    }
    if let Ok(lang) = std::env::var("LC_ALL").or_else(|_| std::env::var("LANG")) {
        if let Some(supported) = normalize_to_supported(&lang) {
            return supported;
        }
    }
    DEFAULT_LOCALE.to_string()
}

pub fn init_locale() {
    let _ = CURRENT_LOCALE.set(resolve_locale_from_env());
}

pub fn set_locale(locale: &str) {
    let locale = normalize_to_supported(locale).unwrap_or_else(|| DEFAULT_LOCALE.to_string());
    let _ = CURRENT_LOCALE.set(locale);
}

pub fn current_locale() -> &'static str {
    CURRENT_LOCALE.get_or_init(resolve_locale_from_env)
}

pub fn translate(key: &str) -> String {
    let locale = current_locale();
    get_translation(locale, key).unwrap_or_else(|| key.to_string())
}

pub fn translate_with_args(key: &str, args: &[(&str, String)]) -> String {
    let template = translate(key);
    let mut result = template;
    for (name, value) in args {
        result = result.replace(&format!("%{{{}}}", name), value);
    }
    result
}

/// 审查 §4.9（gettext 迁移）：翻译从内嵌表迁移到 `locales/` 下的
/// 标准 gettext 工具链产物——`xgettext` 可扩展提取、`.po` 供翻译者
/// 编辑（POEdit/Weblate 等标准工具）、`msgfmt` 编译为 `.mo`。运行时
/// 内嵌解析 `.mo`（GNU gettext 二进制格式，见 [`parse_mo`]），无外部
/// 依赖、无运行时文件查找。
///
/// msgid 采用**稳定 key**（如 `utwget.error_no_url`），en 的 msgstr 即
/// 英文文案；`.po` 中的 `#:` 参考注释标明逻辑来源，供翻译者定位。
static CATALOGS: OnceLock<HashMap<&'static str, MoCatalog>> = OnceLock::new();

/// 嵌入的 gettext `.mo`（标准 msgfmt 产物；构建流程见 locales/README.md）。
static MO_EN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../locales/en/LC_MESSAGES/utwget.mo"
));
static MO_ZH_CN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../locales/zh_CN/LC_MESSAGES/utwget.mo"
));

/// 单个 locale 的 gettext 目录：msgid（稳定 key）→ 译文。
struct MoCatalog {
    map: HashMap<String, String>,
}

impl MoCatalog {
    /// 解析 GNU gettext `.mo`（二进制）格式：
    /// magic(u32) version(u32) N(u32) O*(u32) T*(u32) ...
    /// 原始字符串表为 (offset, length) 对；全部边界检查，非法输入
    /// 返回 None（回退到 msgid 原样输出，绝不 panic）。
    fn parse(bytes: &[u8]) -> Option<MoCatalog> {
        if bytes.len() < 28 {
            return None;
        }
        let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 0x950412de;
        let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 0x950412de;
        if !le && !be {
            return None;
        }
        let rd = |off: usize| -> Option<u32> {
            let b = bytes.get(off..off + 4)?;
            let v = if le {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            };
            Some(v)
        };
        let n = rd(8)? as usize;
        let o_key = rd(12)? as usize;
        let o_val = rd(16)? as usize;

        let read_str = |off: usize, len: usize| -> Option<String> {
            let b = bytes.get(off..off.checked_add(len)?)?;
            Some(String::from_utf8_lossy(b).into_owned())
        };

        let mut map = HashMap::with_capacity(n);
        for i in 0..n {
            let klen = rd(o_key.checked_add(i.checked_mul(8)?)?)? as usize;
            let koff = rd(o_key.checked_add(i.checked_mul(8)?)?.checked_add(4)?)? as usize;
            let vlen = rd(o_val.checked_add(i.checked_mul(8)?)?)? as usize;
            let voff = rd(o_val.checked_add(i.checked_mul(8)?)?.checked_add(4)?)? as usize;
            let key = read_str(koff, klen)?;
            let val = read_str(voff, vlen)?;
            map.insert(key, val);
        }
        Some(MoCatalog { map })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(|s| s.as_str())
    }
}

fn catalogs() -> &'static HashMap<&'static str, MoCatalog> {
    CATALOGS.get_or_init(|| {
        let mut m = HashMap::new();
        if let Some(c) = MoCatalog::parse(MO_EN) {
            m.insert("en", c);
        }
        if let Some(c) = MoCatalog::parse(MO_ZH_CN) {
            m.insert("zh-CN", c);
        }
        m
    })
}

fn get_translation(locale: &str, key: &str) -> Option<String> {
    let catalogs = catalogs();
    if let Some(c) = catalogs.get(locale) {
        if let Some(t) = c.get(key) {
            return Some(t.to_string());
        }
    }
    if locale != DEFAULT_LOCALE {
        // 二级回退：语言主部（zh-CN → zh），再兜底默认 locale。
        let lang_part = locale.split('-').next().unwrap_or(locale);
        if lang_part != locale {
            if let Some(c) = catalogs.get(lang_part) {
                if let Some(t) = c.get(key) {
                    return Some(t.to_string());
                }
            }
        }
        if let Some(c) = catalogs.get(DEFAULT_LOCALE) {
            if let Some(t) = c.get(key) {
                return Some(t.to_string());
            }
        }
    }
    None
}

pub fn is_locale_supported(locale: &str) -> bool {
    SUPPORTED_LOCALES.contains(&locale)
}

pub fn get_supported_locales() -> &'static [&'static str] {
    SUPPORTED_LOCALES
}

#[cfg(test)]
mod i18n_internal_tests {
    use super::*;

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
    use super::*;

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
    #[test]
    fn translate_with_args_survives_gettext_migration() {
        set_locale("en");
        let msg = translate_with_args(
            "utwget.error_file_not_found",
            &[("file", "x.txt".to_string())],
        );
        assert_eq!(msg, "File not found: x.txt");
    }
}
