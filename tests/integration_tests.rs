#[path = "integration_tests/support/ftps_e2e_server.rs"]
pub(crate) mod ftps_e2e_server;
#[path = "support/http_server.rs"]
pub(crate) mod http_server;
#[path = "support/https_server.rs"]
pub(crate) mod https_server;
// 审查 5-6：*_check.rs 专项回归收敛为集成目标的模块（此前每个都是
// 独立测试二进制——16 个编译/链接目标拖慢 cargo test；duplicate_mod
// 由上方单次声明消除）。例外：concurrent_thread_bound_check 保持
// 独立目标——它测量本进程线程数（≤ 并发 + 开销），并行测试的
// 线程会污染测量（进程隔离是测量的前提）。
#[path = "integration_tests/checks/cd_resume_check.rs"]
mod cd_resume_check;
#[path = "integration_tests/checks/force_html_expansion_check.rs"]
mod force_html_expansion_check;
#[path = "integration_tests/checks/gzip_trailer_check.rs"]
mod gzip_trailer_check;
#[path = "integration_tests/checks/hsts_check.rs"]
mod hsts_check;
#[path = "integration_tests/checks/https_handshake_check.rs"]
mod https_handshake_check;
#[path = "integration_tests/checks/keepalive_probe_check.rs"]
mod keepalive_probe_check;
#[path = "integration_tests/checks/large_file_check.rs"]
mod large_file_check;
#[path = "integration_tests/checks/log_redirect_check.rs"]
mod log_redirect_check;
#[path = "integration_tests/checks/path_traversal_check.rs"]
mod path_traversal_check;
#[path = "integration_tests/checks/retry_resume_check.rs"]
mod retry_resume_check;
#[path = "integration_tests/checks/secure_protocol_check.rs"]
mod secure_protocol_check;
#[path = "integration_tests/checks/serial_recursive_unify_check.rs"]
mod serial_recursive_unify_check;
#[path = "integration_tests/checks/spider_exit_status_check.rs"]
mod spider_exit_status_check;
#[path = "integration_tests/checks/tls_config_check.rs"]
mod tls_config_check;
#[path = "integration_tests/checks/warc_request_record_check.rs"]
mod warc_request_record_check;
// 集成测试模块
//
// Cargo 自动发现的 `--test integration_tests` 入口（审查 5-6：此前
// 注释自称被 tests/integration.rs 引用——该文件不存在）。

#[path = "integration_tests/auth.rs"]
mod auth;
#[path = "integration_tests/e2e_basic.rs"]
mod e2e_basic;
#[path = "integration_tests/ftp_proxy_e2e.rs"]
mod ftp_proxy_e2e;
#[path = "integration_tests/ftps_e2e.rs"]
mod ftps_e2e;
#[path = "integration_tests/redirect.rs"]
mod redirect;
#[path = "integration_tests/resume.rs"]
mod resume;
#[path = "integration_tests/warc.rs"]
mod warc;
// ftps_e2e_server 经 ftp_proxy_e2e 内部 #[path] 引入一次即可，
// 重复加载会触发 clippy duplicate_mod（两个副本，其一直接死代码）。
