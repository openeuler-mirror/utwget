# utwget i18n 说明

**翻译的唯一事实来源是 `utwget/core/src/i18n.rs` 中的内嵌表**
（en 与 zh-CN 两个 locale）。

## 本目录现状（2026-09）

此前的 `en.yml` / `zh-CN.yml` 是早期文档性快照，早已过期且不参与
编译/运行时加载（审查架构8 指其为"死产物"），已删除。此前用于
校验 YAML 快照与内嵌表一致的守卫测试一并移除。

## 后续方向

若翻译规模增长或需要复数形式/上下文，迁移路径是标准 gettext
工具链（xgettext 提取 → .po 翻译 → msgfmt 生成 .mo → 运行时
gettext 加载）。在那之前，请直接编辑 `core/src/i18n.rs`。
