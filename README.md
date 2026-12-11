# utwget

GNU wget 1.21.4 的 Rust 重构版：HTTP/HTTPS/FTP/FTPS 下载器，支持递归
抓取、断点续传、时间戳、WARC 归档、Metalink 多源、Cookie/HSTS、
进度条（GNU 兼容契约格式）与完整 GNU wget 选项面（wgetrc + CLI）。

## 构建

```sh
cargo build --release --bin utwget   # 产物 target/release/utwget
```

需要 Rust 1.82+（`rust-version`）。

## 快速上手

```sh
utwget http://example.com/file.iso
utwget -r -l 2 -np http://example.com/docs/        # 递归（同域、不跨父目录）
utwget -c http://example.com/big.iso               # 断点续传
utwget -N http://example.com/feed.xml              # 时间戳（比本地新才下载）
utwget --mirror http://example.com/                # -N -r -l inf --no-remove-listing
utwget -e robots=off -w 2 URL...                   # wgetrc 变量即时生效
```

CLI 选项与 wgetrc 变量与 GNU wget 语义对齐：`utwget --help`，
`man utwget`；配置加载顺序 `/etc/wgetrc` → `$WGETRC`/`~/.wgetrc` →
CLI（`--config FILE` 为替换语义）。

## 特性（feature flags）

| feature | 说明 |
|---|---|
| default | metalink + hsts + compression + auth-ntlm |
| http2 | HTTP/2（feature 门控 tokio；需配合 `--http2` 显式使用） |
| 无 default | `--no-default-features` 验证各 crate 的门控路径 |

## 架构

见 [ARCHITECTURE.md](ARCHITECTURE.md)：crate 依赖图、分层规则
（http 不碰 socket / warc 独立 / progress 端口反转）、feature 传播、
async 边界（仅 H2 用 tokio）、全局状态清单、安全防线。

## 测试

```sh
cargo test --workspace --all-features          # 全量（含真实 socket 集成）
cargo test --workspace --no-fail-fast          # 默认 feature
```

测试体系：`tests/support/http_server.rs`（可复用 HTTP mock，RFC 9110
HEAD 语义内建）、模块级单测、端到端集成、与 GNU wget 的兼容性对比
（`#[ignore]`，需系统 wget）。

## 国际化

标准 gettext 工具链（`locales/`）：msgid 为稳定 key；运行时内嵌
`.mo`。翻译流程见 `locales/README.md`。

## 许可

GPL-3.0-or-later（与 GNU wget 一致）。
