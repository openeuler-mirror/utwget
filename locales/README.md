# utwget i18n（标准 gettext 工具链）

翻译的唯一事实来源是本目录下的 gettext 目录文件（`.po` 源文件 +
`.mo` 编译产物）。运行时二进制**内嵌** `.mo`（`include_bytes!`），
无需安装 gettext 运行库或设置 `TEXTDOMAINDIR`。

## 目录结构

```
locales/
├── utwget.pot                      # 模板（msgid = 稳定 key，msgstr 空）
├── en/LC_MESSAGES/utwget.po|.mo    # en：msgid(key) → 英文文案
└── zh_CN/LC_MESSAGES/utwget.po|.mo # zh_CN：msgid(key) → 中文文案
```

- **msgid 是稳定 key**（如 `utwget.error_no_url`），不是英文原文——
  重写英文文案不会使全部翻译失效，diff 审查也以 key 定位。
- `.po` 中 `#:` 参考注释为逻辑来源路径，供翻译者定位上下文。

## 翻译流程（标准 gettext 工具链）

1. **新增/修改文案**：在 Rust 代码里使用 `ut_core::i18n::translate("utwget.new_key")`，
   并把 key 追加到 `locales/utwget.pot`（或用 `xgettext` 从源码重新提取）。
2. **更新翻译**：
   ```sh
   msgmerge --update locales/zh_CN/LC_MESSAGES/utwget.po locales/utwget.pot
   # 编辑 .po 填写 msgstr（POEdit / Weblate / 任意编辑器）
   ```
3. **编译 .mo**：
   ```sh
   msgfmt --check -o locales/zh_CN/LC_MESSAGES/utwget.mo locales/zh_CN/LC_MESSAGES/utwget.po
   msgfmt --check -o locales/en/LC_MESSAGES/utwget.mo locales/en/LC_MESSAGES/utwget.po
   ```
4. **提交 .po 与 .mo**：`.mo` 是构建产物但被 `include_bytes!` 嵌入二进制，
   需要入库；忘记编译时 Rust 构建会因文件缺失直接失败（不会静默用旧翻译）。

## 运行时行为

- locale 选择（gettext 语义）：`LANGUAGE`（冒号分隔列表逐项回退）>
  `LC_ALL` > `LANG`；codeset 后缀（`.UTF-8`）剥离；`zh_CN` → `zh-CN`；
  未支持的 locale 回退 `en`。
- 未命中的 key 原样输出（msgid 即 key，方便发现问题）。
- 回退链：当前 locale → 语言主部（zh-CN → zh）→ en。

## 限制（已知）

- 复数形式（ngettext）暂未使用——现有文案无复数需求，`Plural-Forms`
  头已就位，需要时切 `ngettext` 即可。
