#[path = "unit_tests/internal/core_regex_filter2.rs"]
mod internal_core_regex_filter2;
#[path = "unit_tests/internal/core_url2.rs"]
mod internal_core_url2;
#[path = "unit_tests/internal/retriever_fs_ops.rs"]
mod internal_retriever_fs_ops;
#[cfg(feature = "http2")]
#[path = "unit_tests/internal/retriever_h2_integration.rs"]
mod internal_retriever_h2_integration;
#[path = "unit_tests/internal/retriever_proxy.rs"]
mod internal_retriever_proxy;
#[path = "unit_tests/internal/retriever_recursive_mod.rs"]
mod internal_retriever_recursive_mod;
#[path = "unit_tests/internal/retriever_ssrf.rs"]
mod internal_retriever_ssrf;
#[path = "unit_tests/internal/retriever_throttle.rs"]
mod internal_retriever_throttle;
#[path = "unit_tests/internal/retriever_utils_retry.rs"]
mod internal_retriever_utils_retry;
#[path = "unit_tests/internal/retriever_utils_root.rs"]
mod internal_retriever_utils_root;
// 单元测试模块
//
// Cargo 自动发现的 `--test unit_tests` 入口（审查 5-6：此前注释自称
// 被 tests/unit.rs 引用——该文件不存在）。每个子模块用 #[path] 显式
// 指向 unit_tests/ 子目录。

#[path = "unit_tests/cli_args.rs"]
mod cli_args;
// 审查 5 章收尾：crate 内测试迁移到 tests/（原 #[cfg(test)] 模块）。
#[path = "unit_tests/cli_wgetrc.rs"]
mod cli_wgetrc;
#[path = "unit_tests/connection_pool.rs"]
mod connection_pool;
#[path = "unit_tests/core_cookie.rs"]
mod core_cookie;
#[path = "unit_tests/core_hsts.rs"]
mod core_hsts;
#[path = "unit_tests/core_netrc.rs"]
mod core_netrc;
#[path = "unit_tests/core_robots.rs"]
mod core_robots;
#[path = "unit_tests/core_semantics.rs"]
mod core_semantics;
#[path = "unit_tests/core_url.rs"]
mod core_url;
#[path = "unit_tests/core_utils.rs"]
mod core_utils;
#[path = "unit_tests/dns_ssrf.rs"]
mod dns_ssrf;
#[path = "unit_tests/ftp_listing.rs"]
mod ftp_listing;
#[path = "unit_tests/ftp_opie.rs"]
mod ftp_opie;
#[path = "unit_tests/ftps.rs"]
mod ftps;
#[path = "unit_tests/html_converter.rs"]
mod html_converter;
#[path = "unit_tests/html_extractor.rs"]
mod html_extractor;
#[path = "unit_tests/internal/cli_link_convert.rs"]
mod internal_cli_link_convert;
#[path = "unit_tests/internal/cli_value_parsers.rs"]
mod internal_cli_value_parsers;
#[path = "unit_tests/internal/core_error.rs"]
mod internal_core_error;
#[path = "unit_tests/internal/core_hsts.rs"]
mod internal_core_hsts;
#[path = "unit_tests/internal/core_i18n.rs"]
mod internal_core_i18n;
#[path = "unit_tests/internal/core_regex_filter.rs"]
mod internal_core_regex_filter;
#[path = "unit_tests/internal/core_url.rs"]
mod internal_core_url;
#[path = "unit_tests/internal/ftp_client.rs"]
mod internal_ftp_client;
#[path = "unit_tests/internal/ftp_data_conn.rs"]
mod internal_ftp_data_conn;
#[path = "unit_tests/internal/ftp_listing.rs"]
mod internal_ftp_listing;
#[path = "unit_tests/internal/ftps.rs"]
mod internal_ftps;
#[path = "unit_tests/internal/html_converter.rs"]
mod internal_html_converter;
#[path = "unit_tests/internal/html_extractor.rs"]
mod internal_html_extractor;
#[path = "unit_tests/internal/http_auth_mod.rs"]
mod internal_http_auth_mod;
#[path = "unit_tests/internal/http_chunked.rs"]
mod internal_http_chunked;
#[path = "unit_tests/internal/http_request.rs"]
mod internal_http_request;
#[path = "unit_tests/internal/http_response.rs"]
mod internal_http_response;
#[path = "unit_tests/internal/net_tls_impl.rs"]
mod internal_net_tls_impl;
#[path = "unit_tests/internal/net_tls_policies.rs"]
mod internal_net_tls_policies;
#[path = "unit_tests/internal/progress_status.rs"]
mod internal_progress_status;
#[path = "unit_tests/internal/retriever_dns.rs"]
mod internal_retriever_dns;
#[path = "unit_tests/internal/retriever_download_registry.rs"]
mod internal_retriever_download_registry;
#[path = "unit_tests/internal/retriever_fs_sink.rs"]
mod internal_retriever_fs_sink;
#[path = "unit_tests/internal/retriever_ftp.rs"]
mod internal_retriever_ftp;
#[path = "unit_tests/internal/retriever_progress_port.rs"]
mod internal_retriever_progress_port;
#[path = "unit_tests/internal/retriever_response.rs"]
mod internal_retriever_response;
#[path = "unit_tests/internal/retriever_retriever.rs"]
mod internal_retriever_retriever;
#[path = "unit_tests/internal/retriever_retry.rs"]
mod internal_retriever_retry;
#[path = "unit_tests/internal/retriever_stop.rs"]
mod internal_retriever_stop;
#[path = "unit_tests/internal/retriever_url_queue.rs"]
mod internal_retriever_url_queue;
#[path = "unit_tests/internal/retriever_utils.rs"]
mod internal_retriever_utils;
#[path = "unit_tests/internal/retriever_wire.rs"]
mod internal_retriever_wire;

// h2_integration 测试依赖 retriever 的 h2_integration 模块（feature 门控），
// 需 `cargo test --features http2` 运行（审查高危#12：默认构建不再编译 h2）。
#[path = "unit_tests/cli_concurrency.rs"]
mod cli_concurrency;
#[path = "unit_tests/error_retry_semantics.rs"]
mod error_retry_semantics;
#[path = "unit_tests/ftp_active_mode.rs"]
mod ftp_active_mode;
#[path = "unit_tests/ftp_pasv.rs"]
mod ftp_pasv;
#[path = "unit_tests/ftp_transient.rs"]
mod ftp_transient;
#[cfg(feature = "http2")]
#[path = "unit_tests/h2_integration.rs"]
mod h2_integration;
#[path = "unit_tests/http2.rs"]
mod http2;
#[path = "unit_tests/http_auth.rs"]
mod http_auth;
#[path = "unit_tests/http_chunked.rs"]
mod http_chunked;
#[path = "unit_tests/http_headers.rs"]
mod http_headers;
#[path = "unit_tests/http_request.rs"]
mod http_request;
#[path = "unit_tests/http_response.rs"]
mod http_response;
#[path = "unit_tests/i18n.rs"]
mod i18n;
#[path = "unit_tests/metalink_downloader.rs"]
mod metalink_downloader;
#[path = "unit_tests/metalink_parser.rs"]
mod metalink_parser;
#[path = "unit_tests/metalink_security.rs"]
mod metalink_security;
#[path = "unit_tests/net_proxy.rs"]
mod net_proxy;
#[path = "unit_tests/no_proxy_match.rs"]
mod no_proxy_match;
#[path = "unit_tests/progress_bar.rs"]
mod progress_bar;
#[path = "unit_tests/recursive_parallel.rs"]
mod recursive_parallel;
#[path = "unit_tests/recursive_queue.rs"]
mod recursive_queue;
#[path = "unit_tests/retriever_response.rs"]
mod retriever_response;
#[path = "unit_tests/retriever_types.rs"]
mod retriever_types;
#[path = "unit_tests/retriever_url_queue.rs"]
mod retriever_url_queue;
#[path = "unit_tests/set_cookie_redact.rs"]
mod set_cookie_redact;
#[path = "unit_tests/signal.rs"]
mod signal;
#[path = "unit_tests/tries_zero_unlimited.rs"]
mod tries_zero_unlimited;
#[path = "unit_tests/warc_digest.rs"]
mod warc_digest;
#[path = "unit_tests/warc_format.rs"]
mod warc_format;
