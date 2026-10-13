// 兼容性测试模块
//
// 与原 GNU wget 1.21.4 的行为对比测试。Cargo 自动发现的
// `--test compatibility_tests` 入口（审查 5-6：此前注释自称被
// tests/compatibility.rs 引用——该文件不存在）。

#[path = "compatibility_tests/common.rs"]
mod common;
#[path = "integration_tests/support/ftps_e2e_server.rs"]
pub(crate) mod ftps_e2e_server;
#[path = "compatibility_tests/http.rs"]
mod http;
#[path = "support/http_server.rs"]
pub(crate) mod http_server;
#[path = "compatibility_tests/https.rs"]
mod https;
#[path = "support/https_server.rs"]
pub(crate) mod https_server;
#[path = "compatibility_tests/options.rs"]
mod options;
#[path = "compatibility_tests/output.rs"]
mod output;
