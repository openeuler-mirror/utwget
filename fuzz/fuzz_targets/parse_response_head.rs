//! fuzz：HTTP 响应头解析（审查 §6-I6）——头 64KB 上限/obs-fold/CL
//! 冲突拒绝等防线对任意字节输入绝不 panic。
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ut_http::response::parse_response_head(data);
});
