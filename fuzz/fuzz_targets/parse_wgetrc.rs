//! fuzz：wgetrc 解析（审查 §6-I6）——逐行解析/布尔归一/未知变量
//! 语义对任意输入绝不 panic。
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let mut config = ut_core::Config::default();
        // apply_numbered 收集错误而非 panic；行号信息经错误路径。
        let _ = utwget_cli::wgetrc::WgetrcParser::parse_str(s)
            .map(|commands| utwget_cli::wgetrc::WgetrcParser::apply(&commands, &mut config));
    }
});
