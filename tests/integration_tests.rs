#[path = "integration_tests/checks/broken_pipe_check.rs"]
mod broken_pipe_check;
#[path = "integration_tests/checks/cd_resume_check.rs"]
mod cd_resume_check;
#[path = "integration_tests/checks/force_html_expansion_check.rs"]
mod force_html_expansion_check;
#[path = "integration_tests/support/ftps_e2e_server.rs"]
pub(crate) mod ftps_e2e_server;
#[path = "integration_tests/checks/gzip_trailer_check.rs"]
mod gzip_trailer_check;
#[path = "integration_tests/checks/help_coverage_check.rs"]
mod help_coverage_check;
#[path = "integration_tests/checks/hsts_check.rs"]
mod hsts_check;
#[path = "support/http_server.rs"]
pub(crate) mod http_server;
#[path = "integration_tests/checks/https_handshake_check.rs"]
mod https_handshake_check;
#[path = "support/https_server.rs"]
pub(crate) mod https_server;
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
