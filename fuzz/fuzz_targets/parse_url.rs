//! fuzz：URL 解析（审查 §6-I6）——解析器对任意字节输入绝不 panic
//! （返回 Err/None 是唯一允许的失败方式）。
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = ut_core::url::ParsedUrl::parse(s);
    }
});
