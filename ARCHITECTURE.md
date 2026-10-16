# utwget 架构

utwget 是 GNU wget 1.21.4 的 Rust 重构版：workspace 10 个 crate，约
4.5 万行，同步阻塞 + 有界线程池模型（tokio 仅限 HTTP/2 协议需要）。

## 依赖图

```
                        ┌──── utwget（根包 [[bin]] → src/main.rs 薄壳）────┐
                        │  deps: utwget-cli（全部入口逻辑居住在 cli 库）     │
                        └───────────────────────┬─────────────────────────┘
                                                │
                                       utwget-cli
                                       deps: core, http, retriever, progress,
                                             warc, html, metalink(opt)
                                                │
                                     ut-retriever（下载引擎）
                                     deps: core, net, http, ftp, html,
                                           warc(opt), metalink(opt)
                                                │
   ┌──────────┬──────────┬──────────┬──────────┼──────────┐
 ut-net     ut-http    ut-ftp     ut-html   ut-progress  ut-metalink
 (→core)    (→core)   (→core,net) (→core)   (→core,      (→core)
                                              retriever)
                                                │
   ut-core ←─────────── 底座（无内部依赖）        ut-warc（完全独立）
```

分层规则（任何改动必须维持）：

1. **ut-http 的 HTTP/1.1 路径不接触 socket**：它是传输无关的协议栈
   （请求构造/响应解析/chunked/认证），socket 全部在 ut-net 与
   ut-retriever 层——避免了 net↔http 互环。
2. **ut-warc 完全独立**（无内部依赖）；ut-retriever 的 WARC 记录
   组装在 `retriever/warc_sink.rs`。
3. **ut-progress 依赖 ut-retriever**（端口反转，见下）：进度显示
   实现引擎定义的端口；引擎不依赖任何 UI crate。
4. 底座 ut-core 无内部依赖。

## crate 职责

| crate | 职责 |
|---|---|
| `ut-core` | 共享底座：Config（13 个子结构）、URL（RFC 3986 解析/合并/IRI punycode）、Cookie（RFC 6265）、HSTS、robots.txt、.netrc、错误类型（WgetError/TlsError/ConfigError）、重试语义（`WgetError::is_retryable()`）、哈希 |
| `ut-net` | 传输层：TCP（connect 超时/绑定地址/EINTR 重试）、TLS（rustls，配置单源 `build_config`）、代理 CONNECT 隧道、存活探测（MSG_PEEK 三态）、DNS（缓存+解析）、统一连接器 `Connector`（DNS 缓存→地址族/优选排序→SSRF→bind/超时，H1/H2/FTP 共用） |
| `ut-http` | HTTP/1.1 协议栈（传输无关）：请求构造（CRLF 注入防线）、响应解析（头 64KB 上限/obs-fold/CL 冲突拒绝）、chunked（严格 CRLF + DoS 上限）、认证（Basic/Digest RFC 7616/NTLM）、gzip 解压；`h2/` 模块（feature 门控）是 workspace 唯一 tokio/async 消费者 |
| `ut-ftp` | FTP/FTPS 客户端：PASV/EPSV/PORT（bounce 警告）、LIST/NLST 解析（unix/windows/vms）、FTPS（rustls，控制/数据通道超时分离）、OPIE 质询 fail-closed |
| `ut-html` | HTML/CSS 提取与转换：lol_html 2.0 流式重写（`Settings.encoding` 支持 ASCII 兼容编码无损往返）、33 对 (tag, attr) 提取映射、srcset（GNU 语义：URL 含逗号）、`-k` 链接转换（relative/file-only basename 嫁接/meta refresh/style 块） |
| `ut-retriever` | 下载引擎：单 URL 流程（`retriever/http_flow.rs` 状态机）、重试（`retry.rs`：续传/退避）、递归（`recursive.rs`：串行/并行合一的 worker 循环）、URL 队列/注册表、连接池、文件写入（O_NOFOLLOW/断点续传/时间戳）、spider 二段式（HEAD 探测 → HTML/CSS 再 GET） |
| `ut-warc` | WARC/1.0：记录类型/digest/CDX/滚动/dedup/revisit（原始响应头 block） |
| `ut-metalink` | Metalink3/4 + RFC 6249 Metalink/HTTP（Link/Digest 头）+ 多镜像回退 + 分块校验 + `<signature>` gpg 验证 |
| `ut-progress` | 进度显示（实现引擎端口）：bar/dot（GNU `%6sK` 契约格式）/verbose/silent |
| `utwget-cli` | CLI：clap 参数（246 字段）、wgetrc（GNU 语义：未知变量 exit 2、错误带行号）、`-e` 位置序（分段解析）、sanity checks（GNU main.c 语义）、i18n（gettext .mo）、信号处理、退出码（exits.c 8 码） |

## 配置系统：单一真相源

- `utwget-cli/src/value_parsers.rs` 是取值解析的 canonical 位置
  （secure-protocol/prefer-family/duration/warc-maxsize）——新增
  解析先加在这里，不要在 wgetrc 与 config_mapping 两侧复制。
- 选项映射链：`args.rs`（clap）→ `config_mapping.rs`（仅当 CLI
  显式给值才覆盖——标量 Option 化）→ `core::Config`；
  `wgetrc.rs`（GNU 语义：逐行应用、错误带行号、未知变量 exit 2）。

## 引擎端口：进度显示（依赖倒置）

`ut-retriever/src/progress_port.rs` 定义 `ProgressDisplay` trait +
`FinishStatus` + `NoopProgress`（worker 静默进度）。ut-progress 实现
端口并 re-export（`ut_progress::ProgressDisplay` 等既有路径稳定）。
**引擎不依赖 UI crate**；新的事件类型加在 progress_port，显示侧实现。

## Feature 传播

```
根包 features（metalink/hsts/compression/http2/auth-ntlm）
  → utwget-cli/features → ut-http / ut-retriever / ut-core
```

- **http2 不在 default**：无 ALPN 协商前 force-flag-only 的 H2 不应
  默认编译（会经 feature 统一强制 tokio/rustls 进入一切默认构建）。
  需要时 `--features http2`（配合 `--http2` 使用）。
- hsts 传播链：cli → `ut-core/hsts` + `ut-retriever/hsts`（retriever
  内有 feature 门控代码路径）。
- 改动 feature 时三种组合必须全部验证：default、`--no-default-features`、
  `--all-features`（CI 矩阵已覆盖）。

## Async 边界

workspace 中**唯一**的 tokio/async 消费者是 `ut-http/src/h2/mod.rs`
及其在 retriever 的桥接层 `h2_integration.rs`（均 feature 门控）：

1. tokio 依赖不得泄漏出这两个模块（其他 crate 的 Cargo.toml 不出现
   tokio；`async fn`/`.await` 不出现在模块之外）。
2. 同步世界经 `shared_h2_runtime()`（OnceLock 单例）+ `block_on`
   桥接；禁止 runtime 线程内再 `block_on`（桥接点有防御性检测）。
3. "连接复用"因此分裂为两个池：H1 走 `retriever/tls_pool.rs`
   （空闲 300s + MSG_PEEK 探活），H2 走 `h2_integration.rs` 的
   `ConnectionPool`（LRU 8 条 + in-flight 感知驱逐）——键/条目数/
   容量/驱逐/探活五维均结构性不同，属 H1/H2 传输类型不可互通的
   结果（两模块头注释有对照表）。

## 全局可变状态清单

| 位置 | 类型 | 说明 |
|---|---|---|
| `net/dns/mod.rs` | `OnceLock<Mutex<HashMap>>` + `AtomicUsize` | 进程级 DNS 缓存（60s TTL、1024 条上限）；resolver 线程上限 64（`ut_retriever::dns` 为 re-export 保持旧路径） |
| `net/tls/rustls_impl.rs` | `OnceLock<Mutex<HashMap>>` + `AtomicU64` | TLS ClientConfig 缓存（LRU，键含全部影响字段） |
| `http/h2/mod.rs` | `OnceLock<Runtime>` | H2 单例 runtime（无 split-brain） |
| `retriever/h2_integration.rs` | `OnceLock<H2ConnectionPool>` | 进程级 H2 连接池（按 origin 复用） |
| `retriever/retriever.rs` | `OnceLock<Mutex<HashMap>>` + `AtomicU32` | WARC writer 注册表；会话序号 |
| `retriever/stop.rs` | `AtomicBool` | 停机旗标（信号处理器 → 数据面） |
| `warc/log_capture.rs` | `OnceLock<Mutex<Vec<u8>>>` | WARC 日志捕获缓冲 |
| `progress/lib.rs` | `AtomicBool` | 终端尺寸变化请求 |
| `core/i18n.rs` | 两个 `OnceLock` | locale + 内嵌 .mo 目录 |
| `cli/signal.rs` | Atomic | 信号旗标（handler 只做原子操作） |
| `cli/askpass.rs` | `AtomicPtr` + `AtomicBool` | askpass 期间保存/恢复的 termios |
| `cli/entry.rs` | `Mutex<Option<PathBuf>>` | 日志重定向目标（SIGHUP 重开用） |
| `core/cookie.rs` | AtomicU64 | cookie 创建序号（RFC 6265 §5.4 排序） |

无 `static mut`、无 `lazy_static`、无 `thread_local!`。

### 注入与重置

进程级缓存与跨请求资源聚合在 `EngineContext`（`retriever.rs`）中，`Retriever`
持有默认（进程级共享）实例，嵌入方经 `Retriever::with_engine_context` 注入
隔离实例：

- `EngineContext::connector`——`ut_net::Connector`（config + DNS 缓存），
  H1/H2/FTP 均经其连接。
- `EngineContext::connection_pool`——TLS/TCP keep-alive 池（`-j N` 共享）。
- `EngineContext::h2_pool`——HTTP/2 连接池（句柄为 `Arc`，与 H2 连接的
  取用/回池一一对应；`h2_pool_handle()`）。
- `EngineContext::warc_registry`——WARC writer 注册表
  （`process_warc_registry()`）。
- `EngineContext::session`——共享会话态（cookie/.netrc/HSTS）。
- `EngineContext::stop`——`stop::StopToken`：默认 `process_global()` 读取
  信号处理器设置的进程旗标；`isolated()` 提供独立旗标供嵌入/测试。
  停止检查经 token 贯穿（connect/retry/throttle/body 流），不再直接读全局。

`ut_net::DnsCache`（`process_global()` / `new()`）是 DNS 缓存的注入句柄，
由 `Connector` 持有。

`ut_retriever::reset_process_state()` 一次性清理 DNS 缓存、TLS 配置缓存、
HTTP/2 连接池、WARC writer 注册表与停机旗标，供同一进程内的独立运行
隔离状态。TLS ClientConfig 缓存不可变且键含全部策略字段，跨运行复用
安全，故仍为进程级；停机旗标由信号处理器驱动，本质进程级。

## 安全防线（对照 GNU wget 的已知薄弱点）

- **路径穿越**：URL dot-segment 解析期 RFC 3986 归一 → 目录组件
  二次过滤 → Content-Disposition filename 剥离（RFC 5987 同样）→
  O_NOFOLLOW fail-closed → 目录树逐级拒绝符号链接。
- **凭据**：Secret 包装（zeroize + Debug 脱敏 + serde 跳过）；
  cookie/HSTS 文件 world-writable 拒载、0600 at-open-time 保存、
  tmp+rename 原子写。
- **SSRF**：字面量 IP → connect 期解析地址单点检查（含 DNS
  rebinding）→ IPv4-mapped 归一 → FTPS/H2 绕过路径补查。
- **注入**：HTTP 头 CR/LF 整头丢弃、FTP 命令控制字符拒绝、代理
  CONNECT target 拒绝、日志终端控制字符过滤。
- **TLS**：rustls+ring；证书校验默认开启，`--no-check-certificate`
  是唯一关闭路径且显式告警；系统 CA 为空 fail-closed（不静默回退
  公共根）；pinnedpubkey/ciphers fail-closed。

## 测试架构

```
tests/
├── support/http_server.rs        # 可复用 HTTP mock（路由表/RFC HEAD 语义/
│                                 # 连接模式/请求记录/截断/延迟变体）
├── unit_tests/                   # 模块级单测（43 文件，自动发现为
│                                 # tests/unit_tests.rs 一个目标）
├── integration_tests/            # 端到端（#[path] 引入；support/ 内
│                                 # 进程内 rustls FTPS 服务器）
├── compatibility_tests/          # 与 GNU wget 1.21.4 行为对比
│                                 #（需系统 wget，默认 #[ignore]）
└── *_check.rs                    # 专项回归（路径穿越/HSTS/TLS 配置/
                                  # keep-alive 探测/gzip 截断/重试续传/spider）
```

- 测试树单一入口（cargo 自动发现），无双倍编译的重复目标。
- **真实 socket 行为**的测试用 `support/http_server.rs`（RFC 9110
  HEAD 语义内建）——场景自造服务器的行为偏差曾掩盖 P0/H1 级缺陷。
- CI（`.github/workflows/ci.yml`）：fmt + clippy(-D warnings) +
  test 三 feature 矩阵 + release 构建。

## 约定

- rust-version 1.82；edition 2021；GPL-3.0-or-later。
