//! utwget CLI entry logic (library side).
//!
//! 架构 M1：此前 main.rs 直接声明 `mod args; mod app; ...`，导致同一
//! 模块树被编译两次——一次作为 utwget-cli 库，一次经根包 `[[bin]]
//! path="utwget/cli/src/main.rs"` 编译进 utwget 二进制（clippy 警告
//! 双份、根包与 cli 包依赖表重复维护）。现在全部入口逻辑居住在本
//! 库中，main.rs 只剩一个薄壳调用 [`cli_main`]。

use std::process::ExitCode;

use crate::args::Args;
use clap::Parser;

/// Rearrange command-line arguments to put options before URLs.
///
/// GNU wget allows options to appear anywhere on the command line, including after URLs.
/// This function reorders arguments so that all options come before all URLs, which
/// simplifies parsing with clap.
///
/// # Returns
///
/// A new `Vec<String>` containing the rearranged arguments, with the program name
/// first, followed by all options, then all URLs.
///
/// # Example
///
/// If the original command line is:
/// ```text
/// utwget http://example.com -O output.txt http://example.org
/// ```
///
/// The rearranged arguments will be:
/// ```text
/// utwget -O output.txt http://example.com http://example.org
/// ```
fn rearrange_args() -> Result<Vec<String>, String> {
    let original_args: Vec<String> = std::env::args().collect();
    rearrange_args_from(&original_args)
}

/// Like [`rearrange_args`], but works on an explicit argv (program name included).
///
/// Exposed for the regression tests in `tests/unit_tests/cli_args.rs`.
pub fn rearrange_args_from(argv: &[String]) -> Result<Vec<String>, String> {
    let original_args: &[String] = argv;

    // Expand compound short options to long forms
    // e.g., -nc -> --no-clobber, -nd -> --no-directories, -nv -> --no-verbose, etc.
    //
    // GNU wget's -n<char> combinator (main.c:1524-1555) iterates each
    // character after -n and applies "no-" semantics:
    //   v → --no-verbose,  H → --no-host-directories,
    //   d → --no-directories,  c → --no-clobber,  p → --no-parent
    //
    // We handle the common two-char forms here. Multi-char forms like
    // -nHcp are split into individual flags.
    let n_char_map: std::collections::HashMap<char, &str> = [
        ('v', "no-verbose"),
        ('H', "no-host-directories"),
        ('d', "no-directories"),
        ('c', "no-clobber"),
        ('p', "no-parent"),
    ]
    .iter()
    .copied()
    .collect();

    // Also keep the old-style compound map for backward compat (e.g. -x)
    let compound_short_opts: std::collections::HashMap<&str, &str> =
        [("x", "force-directories")].iter().copied().collect();

    let mut args: Vec<String> = Vec::new();
    for arg in original_args {
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let short = &arg[1..];
            // Check the old-style compound map first (e.g. -x)
            if let Some(long_opt) = compound_short_opts.get(short) {
                args.push(format!("--{}", long_opt));
                continue;
            }
            // GNU wget -n<char> combinator: expand -nv, -nH, -nd, -nc, -np,
            // and multi-char forms like -nHcp into individual --no-XXX flags.
            if short.starts_with('n') && short.len() > 1 {
                let mut expanded = Vec::new();
                let mut all_known = true;
                for ch in short[1..].chars() {
                    if let Some(long_opt) = n_char_map.get(&ch) {
                        expanded.push(format!("--{}", long_opt));
                    } else {
                        all_known = false;
                        break;
                    }
                }
                if all_known {
                    args.extend(expanded);
                    continue;
                }
            }
        }
        args.push(arg.clone());
    }

    // Short options that take a value — derived from clap's own Args
    // definition (arch 6.3-11: the previously hardcoded list drifted,
    // e.g. missing 'j' so '-j 2' broke parsing).
    let short_opts_with_value = crate::args::short_options_with_value();

    // Long options that take a value — derived from clap's Args definition
    // (single source of truth, arch 6.3-11).
    let long_opts_with_value: Vec<String> = crate::args::long_options_with_value();

    let mut options: Vec<String> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut i = 1; // Skip program name

    // `--` ends option parsing: everything after it is a positional URL, even
    // if it looks like an option. This is what makes `utwget -- <url>` safe
    // when the URL is server-controlled (e.g. metalink mirror lists): a URL
    // such as `--use-askpass=/tmp/evil` can no longer be parsed as an option.
    let mut end_of_options = false;

    while i < args.len() {
        let arg = &args[i];

        if end_of_options {
            urls.push(arg.clone());
        } else if arg == "--" {
            // Keep the separator itself so clap still sees it after the
            // options-first reorder.
            end_of_options = true;
            urls.push(arg.clone());
        } else if let Some(long_form) = arg.strip_prefix("--") {
            // Long option
            let opt_name = long_form.split('=').next().unwrap_or("");
            options.push(arg.clone());

            // Check if this option takes a value and wasn't provided with =
            // 审查 §3.4-A7/M8：取值语义与 getopt 对齐——下一参数即值
            //（即便以 '-' 开头，如 `-O -v` 取 "-v" 为值）；缺值报错。
            if !arg.contains('=') && long_opts_with_value.iter().any(|o| o == opt_name) {
                if i + 1 < args.len() {
                    i += 1;
                    options.push(args[i].clone());
                } else {
                    return Err(format!("option '--{}' requires an argument", opt_name));
                }
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            // Short option
            // Safe because we checked arg.len() > 1
            let opt_char = arg.chars().nth(1).unwrap_or('-');
            options.push(arg.clone());

            // Check if this option takes a value
            // 审查 §3.4-A7/M8：与长选项统一——下一参数即值（不再拒绝
            // 以 '-' 开头的值，此前 `-O http://x` 把 URL 当 URL，与
            // getopt/wget 行为相反）；缺值报错。
            if short_opts_with_value.contains(&opt_char) {
                // Vec<char> contains(&char) ok
                if i + 1 < args.len() {
                    i += 1;
                    options.push(args[i].clone());
                } else {
                    return Err(format!("option '-{}' requires an argument", opt_char));
                }
            }
        } else {
            // URL
            urls.push(arg.clone());
        }

        i += 1;
    }

    // Combine: program name, then options, then URLs
    let mut result = vec![args[0].clone()];
    result.extend(options);
    result.extend(urls);

    // GNU wget auto-generates --no-FOO for every boolean option (main.c:540-548).
    // clap only accepts the --no-FOO forms we explicitly declared in args.rs.
    // For all other boolean options, preprocess --no-FOO → a hidden
    // --_no-foo flag that apply_args recognizes and converts to config.foo=false.
    // This avoids having to declare 35+ separate clap fields.
    //
    // Arch 6.3-11: both lists below are DERIVED from clap's own Args
    // definition (single source of truth). The hardcoded copies drifted
    // from args.rs twice — once omitting '-j' (breaking `-j 2`) and once
    // storing prefixed names in existing_no_opts (inverting the meaning of
    // every declared --no-FOO that also appeared in the boolean list).
    let boolean_opts: std::collections::HashSet<String> =
        crate::args::boolean_option_names().into_iter().collect();

    // --no-FOO forms already declared in args.rs are accepted by clap
    // directly; every other boolean option gets the hidden-flag rewrite.
    let declared_longs: std::collections::HashSet<String> =
        crate::args::declared_long_options().into_iter().collect();

    // Args after `--` are positional URLs, not options: the --no-FOO rewrite
    // must not touch them (a URL is free to start with "--no-...").
    let end_of_options_pos = result.iter().position(|a| a == "--");

    let result: Vec<String> = result
        .iter()
        .enumerate()
        .map(|(idx, arg)| {
            if end_of_options_pos.map_or(false, |pos| idx > pos) {
                return arg.clone();
            }
            if let Some(rest) = arg.strip_prefix("--no-") {
                let opt_name = rest.split('=').next().unwrap_or("");
                // If this --no-FOO is already declared in args.rs, leave it.
                let declared_no_form = declared_longs.contains(&format!("no-{}", opt_name));
                if declared_no_form {
                    return arg.clone();
                }
                // If --FOO is a known boolean option, convert to hidden flag
                if boolean_opts.contains(opt_name) {
                    return format!("--_no-{}", opt_name);
                }
            }
            arg.clone()
        })
        .collect();

    Ok(result)
}

/// Write to stderr, ignoring errors (e.g. broken pipe when piped to `head`).
///
/// Rust's `safe_eprintln!` panics on write error (e.g. EPIPE when stderr is a
/// closed pipe), producing exit code 101 instead of the intended exit code.
/// This helper silently discards write errors, matching the behavior of
/// GNU wget which uses `fprintf(stderr, ...)` and doesn't crash on SIGPIPE.
macro_rules! safe_eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let stderr = std::io::stderr();
        let _ = writeln!(stderr.lock(), $($arg)*);
    }};
}

/// Write to stdout, ignoring errors (e.g. broken pipe when piped to `head`).
macro_rules! safe_println {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let stdout = std::io::stdout();
        let _ = writeln!(stdout.lock(), $($arg)*);
    }};
}

/// Logger wrapper that tees diagnostics into the WARC log capture buffer
/// while delegating display to env_logger with its original env-driven
/// filter. See `cli_main` for the rationale (审查功能6).
struct WarcTeeLogger {
    display: env_logger::Logger,
    display_filter: log::LevelFilter,
}

impl log::Log for WarcTeeLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::LevelFilter::Info
    }

    fn log(&self, record: &log::Record) {
        if record.level() <= log::LevelFilter::Info {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            ut_warc::log_capture::append(&format!(
                "[{} {} {}] {}\n",
                secs,
                record.level(),
                record.target(),
                record.args()
            ));
        }
        if record.level() <= self.display_filter {
            self.display.log(record);
        }
    }

    fn flush(&self) {
        self.display.flush();
    }
}

/// Main entry point for the utwget command-line utility.
///
/// This function orchestrates the entire download process:
///
/// 1. Creates debug files for troubleshooting
/// 2. Rearranges command-line arguments to handle wget-style option placement
/// 3. Initializes the logger
/// 4. Parses command-line arguments
/// 5. Handles `--version` and `--help` flags
/// 6. Loads configuration from wgetrc files
/// 7. Applies `--execute` commands
/// 8. Creates and runs the download application
///
/// # Returns
///
/// An `ExitCode` indicating success (0) or failure (1).
///
/// # Exit Codes
///
/// * `0` - All downloads completed successfully
/// * `1` - One or more downloads failed, or a configuration/parsing error occurred
///
/// 审查 §4.3-M11：`-e`/`--execute` 按命令行位置即时生效（GNU main.c
/// getopt 循环内 case 'e' 即时 setoptval，main.c:1520-1523）——此前
/// 统一在全部 CLI 参数之后应用，`-e tries=5 --tries=1` 结果 tries=5
/// （GNU 为 1）。
///
/// 分段：在 `-e`/`--execute` 边界切分重排后的 argv（选项相对顺序已被
/// rearrange_args 稳定保留），逐段解析并应用，段间应用该边界的 -e
/// 命令——"先前选项 → -e → 后续选项"的位置序复刻。
///
/// # Errors
///
/// 段内选项解析失败或 -e 命令非法时返回 `Err`（exit 2，与
/// apply_execute_commands 的语义一致）。
pub fn apply_cli_positional(config: &mut ut_core::Config, argv: &[String]) -> Result<(), String> {
    let short_opts_with_value = crate::args::short_options_with_value();
    let long_opts_with_value: Vec<String> = crate::args::long_options_with_value();

    // 切段：segments[i] = (该段边界前的选项 tokens, 该边界的 -e 命令)。
    // 每个 -e 命令关闭当前段（"先前选项 → -e → 后续选项"的位置序）；
    // `--` 之后全部是 positional（与 rearrange_args 一致，不再切段）。
    let mut segments: Vec<(Vec<String>, Vec<String>)> = vec![(Vec::new(), Vec::new())];
    let mut end_of_options = false;
    let mut i = 1; // skip program name
    while i < argv.len() {
        let arg = &argv[i];
        if !end_of_options {
            if arg == "--" {
                end_of_options = true;
                segments.last_mut().unwrap().0.push(arg.clone());
                i += 1;
                continue;
            }
            let is_execute = arg == "-e" || arg == "--execute" || arg.starts_with("--execute=");
            if is_execute {
                let cmd = if let Some(rest) = arg.strip_prefix("--execute=") {
                    rest.to_string()
                } else {
                    // `-e X` / `--execute X`：下一 token 是值。
                    i += 1;
                    match argv.get(i) {
                        Some(v) => v.clone(),
                        None => {
                            return Err(format!("invalid --execute: missing value for {}", arg))
                        }
                    }
                };
                // 关闭当前段：段内选项已应用，随后应用该边界的 -e。
                segments.last_mut().unwrap().1.push(cmd);
                segments.push((Vec::new(), Vec::new()));
                i += 1;
                continue;
            }
            // 带值选项：值 token 随选项留在本段（不误判为 -e）。
            if let Some(name) = arg.strip_prefix("--") {
                let name = name.split('=').next().unwrap_or(name);
                if long_opts_with_value.iter().any(|o| o == name) && !arg.contains('=') {
                    segments.last_mut().unwrap().0.push(arg.clone());
                    i += 1;
                    if i < argv.len() {
                        segments.last_mut().unwrap().0.push(argv[i].clone());
                    }
                    i += 1;
                    continue;
                }
            } else if arg.starts_with('-') && arg.len() > 1 {
                let opt_char: char = arg[1..2].chars().next().unwrap_or(' ');
                if short_opts_with_value.contains(&opt_char) && arg.len() == 2 {
                    segments.last_mut().unwrap().0.push(arg.clone());
                    i += 1;
                    if i < argv.len() {
                        segments.last_mut().unwrap().0.push(argv[i].clone());
                    }
                    i += 1;
                    continue;
                }
            }
        }
        segments.last_mut().unwrap().0.push(arg.clone());
        i += 1;
    }

    // 逐段应用：段内选项 → 段末 -e 命令。
    for (seg_args, e_cmds) in segments {
        if !seg_args.is_empty() {
            let mut seg_argv = vec!["utwget".to_string()];
            seg_argv.extend(seg_args);
            let seg_parsed = Args::try_parse_from(&seg_argv);
            let seg_args = match seg_parsed {
                Ok(a) => a,
                Err(e) => {
                    use clap::error::ErrorKind;
                    let kind = e.kind();
                    if matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                        continue; // 全量 parse 已处理 --help/--version
                    }
                    return Err(e.to_string());
                }
            };
            crate::app::apply_args(config, &seg_args)?;
        }
        for cmd in &e_cmds {
            let parts: Vec<&str> = cmd.splitn(2, '=').collect();
            if parts.len() != 2 {
                return Err(format!(
                    "invalid --execute command \"{}\" (expected key=value)",
                    cmd
                ));
            }
            let key = parts[0].trim();
            let value = parts[1].trim();
            let v = value.trim();
            let is_true = v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("yes") || v == "1";
            let is_false =
                v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("no") || v == "0";
            let result = if is_true || is_false {
                crate::wgetrc::WgetrcParser::apply_onoff(key, is_true, config)
            } else {
                crate::wgetrc::WgetrcParser::apply_set(key, value, config)
            };
            if let Err(e) = result {
                return Err(e.to_string());
            }
        }
    }
    Ok(())
}

pub fn cli_main() -> ExitCode {
    // Initialize locale based on system language
    crate::i18n::init_locale();

    // Install signal handlers (SIGINT, SIGTERM, SIGHUP, SIGUSR1, SIGPIPE)
    // SAFETY: Signal handlers only set atomic flags, which is async-signal-safe.
    unsafe {
        crate::signal::install_signal_handlers();
    }

    // Rearrange args to handle wget-style command line
    // 审查 §3.4-A7/M8：取值缺失在此统一报错退出（exit 2）。
    let rearranged = match rearrange_args() {
        Ok(a) => a,
        Err(e) => {
            safe_eprintln!("utwget: {}", e);
            return ExitCode::from(2); // PARSE_ERROR
        }
    };

    // Initialize logger
    // Logger with WARC log capture (审查功能6): diagnostics are ALWAYS
    // teed into the WARC capture buffer at Info+ (archived by
    // --warc-keep-log on close, mirroring GNU wget where the archived log
    // is independent of console verbosity), while display keeps
    // env_logger's env-driven default filter unchanged.
    let display = env_logger::Builder::from_env(env_logger::Env::default()).build();
    let display_filter = display.filter();
    let logger = WarcTeeLogger {
        display,
        display_filter,
    };
    let _ = log::set_boxed_logger(Box::new(logger));
    // 审查 §4.9-L6：log crate 封顶 Info 且 --debug 不接线——log::debug!
    // 永久不可见。参数解析后按 --debug 提级（此处先保守 Info，parse
    // 完成后更新）。
    log::set_max_level(log::LevelFilter::Info);

    let args = match Args::try_parse_from(&rearranged) {
        Ok(a) => a,
        Err(e) => {
            safe_eprintln!("{}", e);
            return ExitCode::from(2); // PARSE_ERROR
        }
    };

    // --debug 接线（审查 §4.9-L6）：打开 log::debug! 通道，
    // 诊断输出体系（eprintln/log/WARC tee）至少在 log 侧贯通。
    if args.debug {
        log::set_max_level(log::LevelFilter::Debug);
    }

    if args.version {
        // 架构 #9（功能实测）：--version 布局对齐 GNU wget——
        // 首行"名称+平台"、特性标志、Wgetrc 路径、Copyright/授权、
        // bug 报告地址。此前缺 Copyright 段与 Wgetrc 行。
        // 审查 §5.6-高：--version 输出走 i18n（此前整体硬编码中文，
        // 英文环境也输出中文）；Copyright 对齐 utwget 身份（此前
        // 声称 FSF 版权——重构版的版权应为 utwget 维护者）。
        safe_println!(
            "{}",
            crate::i18n::translate_with_args(
                "utwget.version_compiled",
                &[
                    ("version", env!("CARGO_PKG_VERSION").to_string()),
                    ("target", env!("TARGET").to_string()),
                ]
            )
        );
        safe_println!();
        safe_println!("{}", crate::i18n::translate("utwget.version_title"));
        safe_println!();
        safe_println!("{}", crate::i18n::translate("utwget.version_features"));
        safe_println!("    +http +https +ftp +ftps");
        safe_println!("    +cookies +auth-basic +auth-digest");

        // 动态显示可选特性
        let optional_features: &[&str] = &[
            (cfg!(feature = "hsts"), "+hsts"),
            (cfg!(feature = "compression"), "+compression"),
            (cfg!(feature = "metalink"), "+metalink"),
            (cfg!(feature = "http2"), "+http2"),
            (cfg!(feature = "auth-ntlm"), "+auth-ntlm"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>();

        if !optional_features.is_empty() {
            safe_println!("    {}", optional_features.join(" "));
        }

        // WARC 总是可用
        safe_println!("    +warc +iri +ipv6");
        safe_println!();
        safe_println!("{}", crate::i18n::translate("utwget.version_wgetrc"));
        safe_println!("{}", crate::i18n::translate("utwget.version_wgetrc_system"));
        safe_println!("{}", crate::i18n::translate("utwget.version_wgetrc_user"));
        safe_println!();
        safe_println!(
            "{}",
            crate::i18n::translate_with_args(
                "utwget.version_build",
                &[("version", env!("RUSTC_VERSION").to_string()),]
            )
        );
        safe_println!(
            "{}",
            crate::i18n::translate_with_args(
                "utwget.version_link",
                &[("target", env!("TARGET").to_string()),]
            )
        );
        safe_println!();
        safe_println!("{}", crate::i18n::translate("utwget.version_copyright"));
        safe_println!("{}", crate::i18n::translate("utwget.version_license"));
        safe_println!("{}", crate::i18n::translate("utwget.version_warranty"));
        safe_println!();
        safe_println!("{}", crate::i18n::translate("utwget.version_author"));
        safe_println!("{}", crate::i18n::translate("utwget.version_bugs"));
        return ExitCode::SUCCESS;
    }

    if args.help || args.help_short {
        print_wget_help();
        return ExitCode::SUCCESS;
    }

    // First, load wgetrc files to get defaults
    // 审查 §4.2-H5：GNU run_wgetrc 语义——逐行应用、错误带行号逐条
    // 报告（init.c:712-713），存在错误时 exit 2（init.c:806-808）。
    // 此前仅 warning 继续，且与 --execute 未知键的 fatal 自相矛盾。
    let mut config = ut_core::Config::default();
    let config_paths = load_wgetrc_paths(&args);
    let mut wgetrc_errors: Vec<String> = Vec::new();
    for path in &config_paths {
        if path.exists() {
            match crate::wgetrc::WgetrcParser::parse_numbered(path) {
                Ok(commands) => {
                    for (ln, e) in
                        crate::wgetrc::WgetrcParser::apply_numbered(&commands, &mut config)
                    {
                        // GNU run_wgetrc 报文格式（init.c:712-713）。
                        safe_eprintln!("utwget: Error in {} at line {}.", path.display(), ln);
                        safe_eprintln!("utwget:   {}", e);
                        wgetrc_errors.push(e.to_string());
                    }
                }
                Err(e) => {
                    wgetrc_errors.push(format!("{}: {}", path.display(), e));
                    safe_eprintln!("utwget: error reading {}: {}", path.display(), e);
                }
            }
        }
    }
    if !wgetrc_errors.is_empty() {
        // GNU init.c:806-808: WGET_EXIT_PARSE_ERROR。
        return ExitCode::from(2);
    }

    // Then apply command-line arguments (they override wgetrc).
    // 审查 §3.3：非法取值由 apply_args 返回 Err，在此统一打印并
    // exit(2)——库层不再散布 std::process::exit（跳过 Drop、不可测试）。
    // 审查 §4.3-M11：-e/--execute 按命令行位置即时生效（GNU getopt
    // 循环内 case 'e' 即时应用）——分段应用覆盖先前选项 → -e →
    // 后续选项的位置序。
    if let Err(e) = apply_cli_positional(&mut config, &rearranged) {
        safe_eprintln!("utwget: {}", e);
        return ExitCode::from(2); // PARSE_ERROR
    }
    if let Err(e) = crate::app::validate_regex_type(&config) {
        safe_eprintln!("{}", e);
        return ExitCode::from(2); // PARSE_ERROR
    }

    // Redirect diagnostic output to -o/-a log file as early as possible so
    // every subsequent message (including those from apply_args/askpass) goes
    // to the log. CLI flags override wgetrc values, matching GNU wget.
    // 审查 §4.6-M3：append 与否由**最终选定**的来源判定——此前
    // `args.append_output || config.append_output` 任一存在即追加，
    // `-o new.log` + wgetrc append_output 会把 new.log 以 O_APPEND 打开
    // 而非 O_TRUNC，违反 -o 截断语义。
    let log_target = args
        .output_file
        .clone()
        .or(args.append_output.clone())
        .or(config.output_file.clone())
        .or(config.append_output.clone());
    let log_append = if args.output_file.is_some() || config.output_file.is_some() {
        // 显式 -o（或 wgetrc output_file）命中 → 截断
        false
    } else {
        // 仅 -a / append_output → 追加
        args.append_output.is_some() || config.append_output.is_some()
    };
    if let Some(ref target) = log_target {
        if let Err(e) = redirect_log_output(target, log_append) {
            safe_eprintln!("utwget: {}", e);
            return ExitCode::from(1);
        }
    }

    // 审查 §4.2-H6：互斥/组合 sanity check（GNU main.c:1600-1930）在
    // 全部选项应用后运行；致命冲突 exit 1（WGET_EXIT_GENERIC_ERROR）。
    if let Err(e) = crate::app::sanity_checks(&mut config, &args) {
        safe_eprintln!("utwget: {}", e);
        return ExitCode::from(1);
    }

    // Daemonize if --background is set
    if config.background {
        // GNU wget validates URLs before backgrounding so that errors like
        // "no URLs specified" are visible on the terminal, not swallowed by
        // the daemon's /dev/null.
        if args.urls.is_empty()
            && config.input_filename.is_none()
            && args.input_file.is_none()
            // 审查 §4.9-M17：--input-metalink 单独运行此前误报「缺少
            // URL」——app 层明确允许 metalink-only 运行（GNU wget
            // main.c 同样在 input_metalink 设置时跳过 URL 检查）。
            && config.metalink.input_file.is_none()
        {
            // 审查 P2-3.18：硬编码中文此前使英文环境看到中文提示；
            // 走 i18n（utwget.missing_url，en/zh 文案在 locales）。
            safe_eprintln!("utwget: {}", ut_core::i18n::translate("utwget.missing_url"));
            return ExitCode::from(1);
        }

        // If -o/-a redirected stderr to a log file, keep that redirection in
        // the daemon.  Otherwise, create a default "wget-log" file (GNU wget
        // behavior) and redirect output there.
        let keep_log = config.output_file.is_some() || config.append_output.is_some();
        if !keep_log {
            // GNU wget defaults to "wget-log" in the current directory.
            let default_log = std::path::PathBuf::from("wget-log");
            if let Err(e) = redirect_log_output(&default_log, false) {
                safe_eprintln!("utwget: {}", e);
                return ExitCode::from(1);
            }
        }

        // Print background message to the *original* stderr before forking.
        // After fork+setsid the child loses the terminal, so this must happen
        // in the parent before the fork returns.
        // (The actual message is printed by the parent below.)
        match daemonize(false) {
            Ok(child_pid) if child_pid > 0 => {
                // Parent process: child has been forked off.
                // 审查 P2-3.18：硬编码英文此前使中文环境看到英文提示；
                // 走 i18n（utwget.background_continuing / background_output）。
                safe_eprintln!(
                    "{}",
                    ut_core::i18n::translate_with_args(
                        "utwget.background_continuing",
                        &[("pid", child_pid.to_string())]
                    )
                );
                if !keep_log {
                    safe_eprintln!(
                        "{}",
                        ut_core::i18n::translate_with_args(
                            "utwget.background_output",
                            &[("file", "wget-log".to_string())]
                        )
                    );
                }
                return ExitCode::SUCCESS;
            }
            Ok(_) => {
                // Child (daemon) process — continue with the download.
                // Signal handlers were already reinstalled inside daemonize().
            }
            Err(e) => {
                safe_eprintln!("utwget: unable to daemonize: {}", e);
                return ExitCode::from(1);
            }
        }
    }

    match crate::app::App::new(config) {
        Ok(mut app) => {
            let result = app.run(&args.urls);
            // Persist cookies and HSTS regardless of whether the run succeeded.
            app.save_state();
            match result {
                Ok(status) => ExitCode::from(status.to_exit_code()),
                Err(e) => {
                    safe_eprintln!("utwget: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            safe_eprintln!("utwget: {}", e);
            ExitCode::from(1)
        }
    }
}

/// Determine the paths to wgetrc configuration files.
///
/// Returns a prioritized list of configuration file paths to load. The order is:
///
/// 1. `$SYSTEMRC` or `/etc/wgetrc` - system-wide configuration
/// 2. `$WGETRC` or `~/.wgetrc` - user-specific configuration
/// 3. Custom config file specified via `--config` argument
///
/// `$WGETRC` overrides `~/.wgetrc` (GNU wget init.c:575-590). If `$WGETRC`
/// points to a non-existent file, GNU wget prints an error and exits.
///
/// # Arguments
///
/// * `args` - The parsed command-line arguments
///
/// # Returns
///
/// A vector of `PathBuf` objects representing the configuration file paths.
/// Not all paths may exist; the caller should check for existence before reading.
fn load_wgetrc_paths(args: &Args) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();

    // --no-config: skip all configuration files (matches GNU wget behavior)
    if args.no_config {
        return paths;
    }

    // 审查 §4.3-M10：--config 是**替换**语义（GNU main.c:1426-1461——
    // 第一遍 getopt 预解析 --config 后直接生效，一旦给出就跳过整个
    // initialize()，/etc/wgetrc 与 ~/.wgetrc 都不读）——此前是追加
    // 语义（三个文件都加载）。
    if args.config_file.is_some() {
        return vec![args.config_file.clone().unwrap()];
    }

    // System wgetrc: $SYSTEM_WGETRC env var overrides the default
    // /etc/wgetrc (GNU wget init.c:754)。审查 §4.3-M10：此前环境变量
    // 名用 SYSTEMRC（与原版不符）。
    let system_rc = std::env::var_os("SYSTEM_WGETRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/etc/wgetrc"));
    paths.push(system_rc);

    // User wgetrc: $WGETRC overrides ~/.wgetrc (GNU wget init.c:575-590)
    if let Some(wgetrc) = std::env::var_os("WGETRC") {
        let path = std::path::PathBuf::from(wgetrc);
        if !path.exists() {
            safe_eprintln!("utwget: WGETRC points to {:?} which does not exist", path);
            std::process::exit(1);
        }
        paths.push(path);
    } else if let Some(home) = std::env::var_os("HOME") {
        paths.push(std::path::PathBuf::from(home).join(".wgetrc"));
    }

    paths
}

/// Print help message in wget-compatible format.
///
/// Outputs a comprehensive help message that matches the format and content of
/// GNU wget 1.21.4's `--help` output. This ensures script compatibility and
/// familiar user experience for users migrating from GNU wget.
///
/// The help text is organized into the following sections:
///
/// * Startup - version, help, background, execute
/// * Logging and input file - output redirection, verbosity, input sources
/// * Download - retry, timeout, quota, rate limiting
/// * Directories - directory creation and naming
/// * HTTP options - authentication, headers, cookies
/// * HTTPS (SSL/TLS) options - certificates, protocols, ciphers
/// * HSTS options - HTTP Strict Transport Security
/// * FTP options - authentication, transfer mode
/// * FTPS options - FTP over SSL/TLS
/// * WARC options - Web ARChive format
/// * Recursive download - crawling, depth, conversion
/// * Recursive accept/reject - filtering patterns
/// * Metalink options - Metalink download support
fn print_wget_help() {
    let t = |key: &str| crate::i18n::translate(key);

    safe_println!("{}", t("utwget.version"));
    safe_println!("{}", t("utwget.help_usage"));
    safe_println!();
    safe_println!("{}", t("utwget.help_mandatory"));
    safe_println!();

    safe_println!("{}:", t("utwget.help_startup"));
    safe_println!(
        "  -V,  --version                   {}",
        t("utwget.help_version")
    );
    safe_println!(
        "  -h,  --help                      {}",
        t("utwget.help_help")
    );
    safe_println!(
        "  -b,  --background                {}",
        t("utwget.help_background")
    );
    safe_println!(
        "  -e,  --execute=COMMAND           {}",
        t("utwget.help_execute")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_logging"));
    safe_println!(
        "  -o,  --output-file=FILE          {}",
        t("utwget.help_output_file")
    );
    safe_println!(
        "  -a,  --append-output=FILE        {}",
        t("utwget.help_append_output")
    );
    safe_println!(
        "  -d,  --debug                     {}",
        t("utwget.help_debug")
    );
    safe_println!(
        "  -q,  --quiet                     {}",
        t("utwget.help_quiet")
    );
    safe_println!(
        "  -v,  --verbose                   {}",
        t("utwget.help_verbose")
    );
    safe_println!(
        "  -nv, --no-verbose                {}",
        t("utwget.help_no_verbose")
    );
    safe_println!(
        "       --report-speed=TYPE         {}",
        t("utwget.help_report_speed")
    );
    safe_println!(
        "  -i,  --input-file=FILE           {}",
        t("utwget.help_input_file")
    );
    safe_println!(
        "  -F,  --force-html                {}",
        t("utwget.help_force_html")
    );
    safe_println!(
        "  -B,  --base=URL                  {}",
        t("utwget.help_base")
    );
    safe_println!(
        "       --config=FILE               {}",
        t("utwget.help_config")
    );
    safe_println!(
        "       --no-config                 {}",
        t("utwget.help_no_config")
    );
    safe_println!(
        "       --rejected-log=FILE         {}",
        t("utwget.help_rejected_log")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_download"));
    safe_println!(
        "  -t,  --tries=NUMBER              {}",
        t("utwget.help_tries")
    );
    safe_println!(
        "       --retry-connrefused         {}",
        t("utwget.help_retry_connrefused")
    );
    safe_println!(
        "       --retry-on-host-error       {}",
        t("utwget.help_retry_on_host_error")
    );
    safe_println!(
        "       --retry-on-http-error=ERRORS    {}",
        t("utwget.help_retry_on_http_error")
    );
    safe_println!(
        "  -O,  --output-document=FILE      {}",
        t("utwget.help_output_document")
    );
    safe_println!(
        "  -nc, --no-clobber                {}",
        t("utwget.help_no_clobber")
    );
    safe_println!(
        "       --no-netrc                  {}",
        t("utwget.help_no_netrc")
    );
    safe_println!(
        "  -c,  --continue                  {}",
        t("utwget.help_continue")
    );
    safe_println!(
        "       --start-pos=OFFSET          {}",
        t("utwget.help_start_pos")
    );
    safe_println!(
        "       --progress=TYPE             {}",
        t("utwget.help_progress")
    );
    safe_println!(
        "       --show-progress             {}",
        t("utwget.help_show_progress")
    );
    safe_println!(
        "  -j,  --concurrency=N             {}",
        t("utwget.help_concurrency")
    );
    safe_println!(
        "       --netrc                     {}",
        t("utwget.help_netrc")
    );
    safe_println!(
        "       --glob                      {}",
        t("utwget.help_glob")
    );
    safe_println!(
        "       --remove-listing            {}",
        t("utwget.help_remove_listing")
    );

    safe_println!(
        "  -N,  --timestamping              {}",
        t("utwget.help_timestamping")
    );
    safe_println!(
        "  -E,  --html-extension            {}",
        t("utwget.help_html_extension")
    );
    safe_println!(
        "       --metalink                  {}",
        t("utwget.help_metalink")
    );
    safe_println!(
        "       --metalink-index=N          {}",
        t("utwget.help_metalink_index")
    );

    safe_println!(
        "  -S,  --server-response           {}",
        t("utwget.help_server_response")
    );
    safe_println!(
        "       --spider                    {}",
        t("utwget.help_spider")
    );
    safe_println!(
        "  -T,  --timeout=SECONDS           {}",
        t("utwget.help_timeout")
    );
    safe_println!(
        "       --connect-timeout=SECS      {}",
        t("utwget.help_connect_timeout")
    );
    safe_println!(
        "       --read-timeout=SECS         {}",
        t("utwget.help_read_timeout")
    );
    safe_println!(
        "       --dns-timeout=SECS          {}",
        t("utwget.help_dns_timeout")
    );
    safe_println!(
        "  -w,  --wait=SECONDS              {}",
        t("utwget.help_wait")
    );
    safe_println!(
        "       --waitretry=SECONDS         {}",
        t("utwget.help_waitretry")
    );
    safe_println!(
        "       --random-wait               {}",
        t("utwget.help_random_wait")
    );
    safe_println!(
        "       --no-proxy                  {}",
        t("utwget.help_no_proxy")
    );
    safe_println!(
        "  -4,  --inet4-only                {}",
        t("utwget.help_inet4_only")
    );
    safe_println!(
        "  -6,  --inet6-only                {}",
        t("utwget.help_inet6_only")
    );
    safe_println!(
        "       --proxy-user=USER           {}",
        t("utwget.help_proxy_user")
    );
    safe_println!(
        "       --proxy-password=PASS       {}",
        t("utwget.help_proxy_password")
    );
    safe_println!(
        "  -Q,  --quota=NUMBER              {}",
        t("utwget.help_quota")
    );
    safe_println!(
        "       --limit-rate=RATE           {}",
        t("utwget.help_limit_rate")
    );
    safe_println!(
        "       --delete-after              {}",
        t("utwget.help_delete_after")
    );
    safe_println!(
        "       --content-disposition       {}",
        t("utwget.help_content_disposition")
    );
    safe_println!(
        "       --auth-no-challenge          {}",
        t("utwget.help_auth_no_challenge")
    );
    safe_println!(
        "       --ask-password              {}",
        t("utwget.help_ask_password")
    );
    safe_println!(
        "       --use-askpass=PROGRAM       {}",
        t("utwget.help_use_askpass")
    );
    safe_println!(
        "       --trust-server-names         {}",
        t("utwget.help_trust_server_names")
    );
    safe_println!(
        "       --block-private-redirects    {}",
        t("utwget.help_block_private_redirects")
    );
    safe_println!(
        "       --unlink                    {}",
        t("utwget.help_unlink")
    );
    safe_println!(
        "       --xattr                     {}",
        t("utwget.help_xattr")
    );
    safe_println!(
        "       --preserve-permissions      {}",
        t("utwget.help_preserve_permissions")
    );
    safe_println!(
        "       --backups=N                 {}",
        t("utwget.help_backups")
    );
    safe_println!(
        "       --bind-address=ADDRESS      {}",
        t("utwget.help_bind_address")
    );
    safe_println!(
        "       --no-dns-cache              {}",
        t("utwget.help_no_dns_cache")
    );
    safe_println!(
        "       --restrict-file-names=MODES {}",
        t("utwget.help_restrict_file_names")
    );
    safe_println!(
        "       --prefer-family=ADDRESS     {}",
        t("utwget.help_prefer_family")
    );
    safe_println!();
    safe_println!("{}:", t("utwget.help_directories"));
    safe_println!(
        "       --clobber                   {}",
        t("utwget.help_clobber")
    );
    safe_println!(
        "  -x,  --directories               {}",
        t("utwget.help_directories_opt")
    );
    safe_println!(
        "       --host-directories          {}",
        t("utwget.help_host_directories")
    );
    safe_println!(
        "       --passive-ftp               {}",
        t("utwget.help_passive_ftp")
    );

    safe_println!(
        "  -nd, --no-directories            {}",
        t("utwget.help_no_directories")
    );
    safe_println!(
        "  -x,  --force-directories         {}",
        t("utwget.help_force_directories")
    );
    safe_println!(
        "  -nH, --no-host-directories       {}",
        t("utwget.help_no_host_directories")
    );
    safe_println!(
        "       --protocol-directories      {}",
        t("utwget.help_protocol_directories")
    );
    safe_println!(
        "  -P,  --directory-prefix=PREFIX   {}",
        t("utwget.help_directory_prefix")
    );
    safe_println!(
        "       --cut-dirs=NUMBER           {}",
        t("utwget.help_cut_dirs")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_http_options"));
    safe_println!(
        "       --http-proxy=URL            {}",
        t("utwget.help_http_proxy")
    );
    safe_println!(
        "       --https-proxy=URL           {}",
        t("utwget.help_https_proxy")
    );
    safe_println!(
        "       --ftp-proxy=URL             {}",
        t("utwget.help_ftp_proxy")
    );
    safe_println!(
        "  -Y,  --proxy                     {}",
        t("utwget.help_proxy")
    );
    safe_println!(
        "       --use-proxy                 {}",
        t("utwget.help_use_proxy")
    );

    safe_println!(
        "       --user=USER                  {}",
        t("utwget.help_user")
    );
    safe_println!(
        "       --password=PASS              {}",
        t("utwget.help_password")
    );
    safe_println!(
        "       --http-user=USER            {}",
        t("utwget.help_http_user")
    );
    safe_println!(
        "       --http-password=PASS        {}",
        t("utwget.help_http_password")
    );
    safe_println!(
        "       --no-cache                  {}",
        t("utwget.help_no_cache")
    );
    safe_println!(
        "  -E,  --adjust-extension          {}",
        t("utwget.help_adjust_extension")
    );
    safe_println!(
        "       --header=STRING             {}",
        t("utwget.help_header")
    );
    safe_println!(
        "       --compression=TYPE          {}",
        t("utwget.help_compression")
    );
    safe_println!(
        "  -U,  --user-agent=AGENT          {}",
        t("utwget.help_user_agent")
    );
    safe_println!(
        "       --no-cookies                {}",
        t("utwget.help_no_cookies")
    );
    safe_println!(
        "       --load-cookies=FILE         {}",
        t("utwget.help_load_cookies")
    );
    safe_println!(
        "       --save-cookies=FILE         {}",
        t("utwget.help_save_cookies")
    );
    safe_println!(
        "       --keep-session-cookies      {}",
        t("utwget.help_keep_session_cookies")
    );
    safe_println!(
        "       --post-data=STRING          {}",
        t("utwget.help_post_data")
    );
    safe_println!(
        "       --post-file=FILE            {}",
        t("utwget.help_post_file")
    );
    safe_println!(
        "       --method=METHOD             {}",
        t("utwget.help_method")
    );
    safe_println!(
        "       --body-data=STRING          {}",
        t("utwget.help_body_data")
    );
    safe_println!(
        "       --body-file=FILE            {}",
        t("utwget.help_body_file")
    );
    safe_println!(
        "       --content-on-error          {}",
        t("utwget.help_content_on_error")
    );
    safe_println!(
        "       --save-headers              {}",
        t("utwget.help_save_headers")
    );
    safe_println!(
        "       --ignore-length             {}",
        t("utwget.help_ignore_length")
    );
    safe_println!(
        "       --max-redirect=NUM          {}",
        t("utwget.help_max_redirect")
    );
    safe_println!(
        "       --follow-tags=LIST          {}",
        t("utwget.help_follow_tags")
    );
    safe_println!(
        "       --ignore-tags=LIST          {}",
        t("utwget.help_ignore_tags")
    );
    safe_println!(
        "       --default-page=NAME         {}",
        t("utwget.help_default_page")
    );
    safe_println!(
        "       --no-http-keep-alive        {}",
        t("utwget.help_no_http_keep_alive")
    );
    safe_println!(
        "       --no-if-modified-since      {}",
        t("utwget.help_no_if_modified_since")
    );
    safe_println!(
        "       --no-use-server-timestamps  {}",
        t("utwget.help_no_use_server_timestamps")
    );
    safe_println!(
        "       --referer=URL               {}",
        t("utwget.help_referer")
    );
    safe_println!(
        "       --local-encoding=ENC        {}",
        t("utwget.help_local_encoding")
    );
    safe_println!(
        "       --remote-encoding=ENC       {}",
        t("utwget.help_remote_encoding")
    );
    safe_println!(
        "       --no-iri                    {}",
        t("utwget.help_no_iri")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_https_options"));
    safe_println!(
        "       --check-certificate         {}",
        t("utwget.help_check_certificate")
    );
    safe_println!(
        "       --hsts                      {}",
        t("utwget.help_hsts")
    );
    safe_println!(
        "       --iri                       {}",
        t("utwget.help_iri")
    );
    safe_println!(
        "       --no-compression            {}",
        t("utwget.help_no_compression")
    );
    safe_println!(
        "       --http-keep-alive           {}",
        t("utwget.help_http_keep_alive")
    );

    safe_println!(
        "       --secure-protocol=PR        {}",
        t("utwget.help_secure_protocol")
    );
    safe_println!(
        "       --https-only                {}",
        t("utwget.help_https_only")
    );
    safe_println!(
        "       --no-check-certificate      {}",
        t("utwget.help_no_check_certificate")
    );
    safe_println!(
        "       --certificate=FILE          {}",
        t("utwget.help_certificate")
    );
    safe_println!(
        "       --ca-certificate=FILE       {}",
        t("utwget.help_ca_certificate")
    );
    safe_println!(
        "       --ca-directory=DIR          {}",
        t("utwget.help_ca_directory")
    );
    safe_println!(
        "       --crl-file=FILE             {}",
        t("utwget.help_crl_file")
    );
    safe_println!(
        "       --ciphers=STR               {}",
        t("utwget.help_ciphers")
    );
    safe_println!(
        "       --pinnedpubkey=FILE         {}",
        t("utwget.help_pinnedpubkey")
    );
    safe_println!(
        "       --private-key=FILE          {}",
        t("utwget.help_private_key")
    );
    safe_println!(
        "       --private-key-type=TYPE     {}",
        t("utwget.help_private_key_type")
    );
    safe_println!(
        "       --certificate-type=TYPE     {}",
        t("utwget.help_certificate_type")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_hsts_options"));
    safe_println!(
        "       --no-hsts                   {}",
        t("utwget.help_no_hsts")
    );
    safe_println!(
        "       --hsts-file=FILE            {}",
        t("utwget.help_hsts_file")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_ftp_options"));
    safe_println!(
        "       --ftp-user=USER             {}",
        t("utwget.help_ftp_user")
    );
    safe_println!(
        "       --ftp-password=PASS         {}",
        t("utwget.help_ftp_password")
    );
    safe_println!(
        "       --no-remove-listing         {}",
        t("utwget.help_no_remove_listing")
    );
    safe_println!(
        "       --no-glob                   {}",
        t("utwget.help_no_glob")
    );
    safe_println!(
        "       --no-passive-ftp            {}",
        t("utwget.help_no_passive_ftp")
    );
    safe_println!(
        "       --retr-symlinks             {}",
        t("utwget.help_retr_symlinks")
    );
    safe_println!(
        "       --ftps-implicit             {}",
        t("utwget.help_ftps_implicit")
    );
    safe_println!(
        "       --ftps-resume-ssl           {}",
        t("utwget.help_ftps_resume_ssl")
    );
    safe_println!(
        "       --ftps-clear-data-connection {}",
        t("utwget.help_ftps_clear_data_connection")
    );
    safe_println!(
        "       --ftps-fallback-to-ftp      {}",
        t("utwget.help_ftps_fallback_to_ftp")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_recursive_download"));
    safe_println!(
        "       --parent                    {}",
        t("utwget.help_parent")
    );
    safe_println!(
        "       --cookies                   {}",
        t("utwget.help_cookies")
    );
    safe_println!(
        "       --if-modified-since         {}",
        t("utwget.help_if_modified_since")
    );
    safe_println!(
        "       --use-server-timestamps     {}",
        t("utwget.help_use_server_timestamps")
    );

    safe_println!(
        "  -r,  --recursive                 {}",
        t("utwget.help_recursive")
    );
    safe_println!(
        "  -l,  --level=NUMBER              {}",
        t("utwget.help_level")
    );
    safe_println!(
        "  -k,  --convert-links             {}",
        t("utwget.help_convert_links")
    );
    safe_println!(
        "  -K,  --backup-converted          {}",
        t("utwget.help_backup_converted")
    );
    safe_println!(
        "  -m,  --mirror                    {}",
        t("utwget.help_mirror")
    );
    safe_println!(
        "  -p,  --page-requisites           {}",
        t("utwget.help_page_requisites")
    );
    safe_println!(
        "       --strict-comments           {}",
        t("utwget.help_strict_comments")
    );
    safe_println!(
        "       --convert-file-only         {}",
        t("utwget.help_convert_file_only")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_recursive_accept"));
    safe_println!(
        "       --reject-tags=LIST          {}",
        t("utwget.help_reject_tags")
    );
    safe_println!(
        "       --use-robots                {}",
        t("utwget.help_use_robots")
    );
    safe_println!(
        "       --dns-cache                 {}",
        t("utwget.help_dns_cache")
    );

    safe_println!(
        "  -A,  --accept=LIST               {}",
        t("utwget.help_accept")
    );
    safe_println!(
        "  -R,  --reject=LIST               {}",
        t("utwget.help_reject")
    );
    safe_println!(
        "       --accept-regex=REGEX        {}",
        t("utwget.help_accept_regex")
    );
    safe_println!(
        "       --reject-regex=REGEX        {}",
        t("utwget.help_reject_regex")
    );
    safe_println!(
        "  -D,  --domains=LIST              {}",
        t("utwget.help_domains")
    );
    safe_println!(
        "       --exclude-domains=LIST      {}",
        t("utwget.help_exclude_domains")
    );
    safe_println!(
        "       --follow-ftp                {}",
        t("utwget.help_follow_ftp")
    );
    safe_println!(
        "  -H,  --span-hosts                {}",
        t("utwget.help_span_hosts")
    );
    safe_println!(
        "  -L,  --relative                  {}",
        t("utwget.help_relative")
    );
    safe_println!(
        "  -I,  --include-directories=LIST  {}",
        t("utwget.help_include_directories")
    );
    safe_println!(
        "  -X,  --exclude-directories=LIST  {}",
        t("utwget.help_exclude_directories")
    );
    safe_println!(
        "  -np, --no-parent                 {}",
        t("utwget.help_no_parent")
    );
    safe_println!(
        "       --robots                    {}",
        t("utwget.help_robots")
    );
    safe_println!(
        "       --regex-type=TYPE           {}",
        t("utwget.help_regex_type")
    );
    safe_println!(
        "       --ignore-case               {}",
        t("utwget.help_ignore_case")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_metalink_options"));
    safe_println!(
        "       --metalink-over-http        {}",
        t("utwget.help_metalink_over_http")
    );
    safe_println!(
        "       --input-metalink=FILE       {}",
        t("utwget.help_input_metalink")
    );
    safe_println!(
        "       --preferred-location=LOCALE {}",
        t("utwget.help_preferred_location")
    );
    safe_println!(
        "       --preferred-protocols=L1,L2 {}",
        t("utwget.help_preferred_protocols")
    );
    safe_println!();

    safe_println!("{}:", t("utwget.help_warc_options"));
    safe_println!(
        "       --warc-file=FILENAME        {}",
        t("utwget.help_warc_file")
    );
    safe_println!(
        "       --warc-max-size=NUMBER      {}",
        t("utwget.help_warc_maxsize")
    );
    safe_println!(
        "       --warc-cdx                  {}",
        t("utwget.help_warc_cdx")
    );
    safe_println!(
        "       --warc-dedup=FILE           {}",
        t("utwget.help_warc_dedup")
    );
    safe_println!(
        "       --warc-compression          {}",
        t("utwget.help_warc_compression")
    );
    safe_println!(
        "       --no-warc-compression       {}",
        t("utwget.help_no_warc_compression")
    );
    safe_println!(
        "       --warc-digests              {}",
        t("utwget.help_warc_digests")
    );
    safe_println!(
        "       --no-warc-digests           {}",
        t("utwget.help_no_warc_digests")
    );
    safe_println!(
        "       --warc-keep-log             {}",
        t("utwget.help_warc_keep_log")
    );
    safe_println!(
        "       --no-warc-keep-log          {}",
        t("utwget.help_no_warc_keep_log")
    );
    safe_println!(
        "       --warc-tempdir=DIR          {}",
        t("utwget.help_warc_temp_dir")
    );
    safe_println!(
        "       --warc-header=STRING        {}",
        t("utwget.help_warc_header")
    );
    safe_println!();

    safe_println!("{}", t("utwget.help_email"));
}

/// Redirect process logging to a file specified by `-o`/`-a`.
///
/// GNU wget routes all diagnostic output through a single log file pointer.
/// We achieve the same effect by redirecting the process's stderr file
/// descriptor to the target file with `dup2`, so that every `safe_eprintln!`
/// and `log` message flows into it automatically — no call-site changes
/// are required.
///
/// * `-o FILE`  — truncate FILE and write logs there.
/// * `-a FILE`  — append logs to FILE.
/// * `-o -`     — write logs to stdout (matching GNU wget).
///
/// When neither is set, stderr is left untouched. This must run before
/// `daemonize()` so the daemon inherits the redirected descriptor.
/// The active log-file path (recorded by `redirect_log_output`, consumed by
/// [`reopen_log_on_sighup`]). `None` when logging goes to stderr/stdout.
static LOG_FILE_PATH: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Reopen the log file after SIGHUP/SIGUSR1 (logrotate compatibility).
///
/// GNU wget reopens its log on SIGHUP so `logrotate` can rotate `-o` logs
/// without stopping downloads. The signal handler only sets a flag (async-
/// signal-safe); the actual reopen runs here from normal context, between
/// URL iterations. O_APPEND is used on reopen: after rotation the new file
/// (or the renamed old one) is appended to, never truncated.
pub fn reopen_log_on_sighup() {
    if !crate::signal::should_redirect_output() {
        return;
    }
    crate::signal::reset_sighup();
    let path = std::sync::Mutex::lock(&LOG_FILE_PATH)
        .ok()
        .and_then(|g| g.clone());
    if let Some(path) = path {
        unsafe {
            if let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
                let fd = libc::open(
                    c_path.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
                    0o600,
                );
                if fd >= 0 && libc::dup2(fd, libc::STDERR_FILENO) >= 0 && fd > libc::STDERR_FILENO {
                    libc::close(fd);
                }
            }
        }
        // 审查 §6-I7：SIGUSR1 也触发重开（与 SIGHUP 共用处理器）——
        // 消息不再误标单一信号。
        safe_eprintln!("utwget: log file reopened (SIGHUP/SIGUSR1)");
    }
}

fn redirect_log_output(
    file: &std::path::Path,
    append: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // `-o -` (or `-a -`) routes logs to stdout.
    if file == std::path::Path::new("-") {
        // dup2(stdout, stderr) so safe_eprintln!/log go to stdout.
        unsafe {
            if libc::dup2(libc::STDOUT_FILENO, libc::STDERR_FILENO) < 0 {
                return Err("failed to redirect stderr to stdout".into());
            }
        }
        return Ok(());
    }

    let flags = libc::O_WRONLY
        | libc::O_CREAT
        | if append {
            libc::O_APPEND
        } else {
            libc::O_TRUNC
        };
    let fd = unsafe {
        let c_path = std::ffi::CString::new(file.as_os_str().as_encoded_bytes())
            .map_err(|e| format!("invalid log path: {e}"))?;
        libc::open(c_path.as_ptr(), flags, 0o600)
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("cannot open log file {}: {}", file.display(), err).into());
    }

    // Redirect stderr to the log file. If stdout is not already the log
    // file, leave it untouched (downloaded content via `-O -` uses stdout).
    unsafe {
        if libc::dup2(fd, libc::STDERR_FILENO) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("failed to redirect stderr to {}: {}", file.display(), err).into());
        }
        if fd > libc::STDERR_FILENO {
            libc::close(fd);
        }
    }
    if let Ok(mut guard) = LOG_FILE_PATH.lock() {
        *guard = Some(file.to_path_buf());
    }
    Ok(())
}

/// Daemonize the process by forking and creating a new session.
///
/// Returns `Ok(child_pid)` in the parent process (should exit after
/// printing the background message), or `Err` on failure.  The child
/// process never returns from this function — it continues execution
/// as the daemon after the double-fork completes.
///
/// This follows the classic Unix double-fork pattern:
/// 1. Fork first time - parent returns with child PID, child continues
/// 2. Call setsid() to create new session
/// 3. Fork second time - first child exits, grandchild continues
/// 4. Redirect stdin/stdout/stderr to /dev/null
///
/// `redirect_stderr_to_null` controls whether stderr is sent to /dev/null.
/// When `-o`/`-a` or the default `wget-log` has already redirected stderr
/// to a log file, pass `false` to preserve that redirection.
fn daemonize(redirect_stderr_to_null: bool) -> Result<i32, Box<dyn std::error::Error>> {
    // First fork
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err("fork failed".into());
    }
    if pid > 0 {
        // Parent process - return child PID so caller can print message.
        return Ok(pid as i32);
    }

    // Child process - create new session
    let sid = unsafe { libc::setsid() };
    if sid < 0 {
        // We are already the first child: stderr may still be the terminal
        // but this process has no controlling terminal anymore and must not
        // fall back to the normal download flow. Terminate immediately.
        safe_eprintln!("utwget: unable to daemonize: setsid failed");
        unsafe {
            libc::_exit(1);
        }
    }

    // Second fork (prevent the daemon from acquiring a controlling terminal)
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // Same as above: the first child must NOT return through the
        // normal flow — a future refactor of main()'s error handling could
        // otherwise start a download from this half-daemonized process,
        // losing the double-fork isolation. _exit skips atexit handlers
        // and any chance of re-entering app code.
        safe_eprintln!("utwget: unable to daemonize: second fork failed");
        unsafe {
            libc::_exit(1);
        }
    }
    if pid > 0 {
        // First child - exit
        unsafe {
            libc::_exit(0);
        }
    }

    // Grandchild (daemon) process — redirect stdin/stdout/stderr to /dev/null
    unsafe {
        let devnull = libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
        if devnull >= 0 {
            libc::dup2(devnull, libc::STDIN_FILENO);
            libc::dup2(devnull, libc::STDOUT_FILENO);
            // Only redirect stderr to /dev/null when no log file (-o/-a)
            // was set up; otherwise keep the log-file redirection.
            if redirect_stderr_to_null {
                libc::dup2(devnull, libc::STDERR_FILENO);
            }
            if devnull > 2 {
                libc::close(devnull);
            }
        }
    }

    // Reinstall signal handlers in the daemon process.
    unsafe {
        crate::signal::install_signal_handlers();
    }

    // Return a sentinel PID (0) — the child never actually reaches this
    // return because the parent already returned above.  This is just to
    // satisfy the type system; the function effectively "diverges" here.
    // In practice, the child continues execution from the caller's match.
    Ok(0)
}
