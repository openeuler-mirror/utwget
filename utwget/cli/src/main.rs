//! utwget 二进制入口（薄壳）。
//!
//! 架构 M1：全部入口逻辑居住在 `utwget-cli` 库（`entry::cli_main`），
//! 本文件只做进程入口绑定。此前 main.rs 直接声明模块树，导致
//! `utwget-cli` 库与根包 `[[bin]]` 各编译一份完整的 CLI 模块树。

fn main() -> std::process::ExitCode {
    utwget_cli::entry::cli_main()
}
