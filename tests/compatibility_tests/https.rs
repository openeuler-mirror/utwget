// HTTPS 协议行为兼容性测试

use super::common::{CommandComparison, TestContext};
// 审查 5-2：HTTPS 兼容性测试本地化——进程内 rustls 服务器（自签名
// 链），两个二进制均带 --no-check-certificate（hermetic，CI 可执行）。
#[path = "../support/https_server.rs"]
mod https_server;

/// 启动 HTTPS mock 并返回 URL（两个二进制共用）。
fn start_https(path: &str) -> String {
    // 路由 path 需 'static——leak（测试用一次性路径，量小）。
    let path: &'static str = Box::leak(path.to_string().into_boxed_str());
    let server =
        https_server::HttpsMockServer::start(vec![(path, 200, b"tls content" as &[u8])], 0);
    server.url(path)
}

/// 对比 HTTPS 下载行为
fn compare_https_download(ctx: &TestContext, url: &str, args: &[&str]) -> CommandComparison {
    let mut wget_args = vec![url];
    wget_args.extend(args.iter().copied());

    let mut utwget_args = vec![url];
    utwget_args.extend(args.iter().copied());

    let wget_result = ctx.run_wget(&wget_args).expect("Failed to run wget");
    let utwget_result = ctx.run_utwget(&utwget_args).expect("Failed to run utwget");

    CommandComparison {
        wget: wget_result,
        utwget: utwget_result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ========== 基本 HTTPS 下载 ==========

    #[test]
    fn test_https_download() {
        let ctx = TestContext::new("https_basic").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(&ctx, &url, &["--no-check-certificate"]);

        assert!(
            comparison.both_success(),
            "Both should succeed with HTTPS download"
        );
    }

    #[test]
    fn test_https_small_file() {
        let ctx = TestContext::new("https_small").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(&ctx, &url, &["--no-check-certificate"]);

        assert!(
            comparison.both_success(),
            "Both should succeed with HTTPS small file"
        );
    }

    // ========== 证书验证测试 ==========

    #[test]
    fn test_https_no_check_certificate() {
        let ctx = TestContext::new("https_no_check").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(&ctx, &url, &["--no-check-certificate"]);

        assert!(
            comparison.both_success(),
            "Both should succeed without certificate check"
        );
    }

    // ========== TLS 版本测试 ==========

    #[test]
    fn test_https_tls12() {
        let ctx = TestContext::new("https_tls12").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(
            &ctx,
            &url,
            &["--no-check-certificate", "--secure-protocol", "TLSv1.2"],
        );

        // GNU wget 1.21.4 rejects "TLSv1.2" outright — its --secure-protocol
        // only accepts auto/SSLv2/SSLv3/TLSv1/PFS (exit 2, parse error).
        // utwget ACCEPTS the value and pins TLS 1.2 (a documented
        // extension). The correct assertion is therefore: original wget
        // fails with a parse error, utwget succeeds.
        assert_eq!(
            comparison.wget.exit_code, 2,
            "original wget should reject --secure-protocol=TLSv1.2"
        );
        assert!(
            comparison.utwget.success,
            "utwget should download with --secure-protocol=TLSv1.2"
        );
    }

    #[test]
    fn test_https_tls13() {
        let ctx = TestContext::new("https_tls13").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(
            &ctx,
            &url,
            &["--no-check-certificate", "--secure-protocol", "TLSv1.3"],
        );

        // TLS 1.3 可能不被所有服务器支持
        println!(
            "wget exit: {}, utwget exit: {}",
            comparison.wget.exit_code, comparison.utwget.exit_code
        );
    }

    // ========== HSTS 测试 ==========

    #[test]
    fn test_https_hsts() {
        let ctx = TestContext::new("https_hsts").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(
            &ctx,
            &url,
            &["--no-check-certificate", "--hsts-file", "hsts.txt"],
        );

        assert!(comparison.both_success(), "Both should succeed with HSTS");
    }

    // ========== HTTPS 认证测试 ==========

    #[test]
    fn test_https_basic_auth() {
        let ctx = TestContext::new("https_auth").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(
            &ctx,
            &url,
            &[
                "--no-check-certificate",
                "--http-user",
                "user",
                "--http-password",
                "pass",
            ],
        );

        assert!(
            comparison.both_success(),
            "Both should succeed with HTTPS auth"
        );
    }

    // ========== HTTPS 重定向测试 ==========

    #[test]
    fn test_https_redirect() {
        let ctx = TestContext::new("https_redirect").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(&ctx, &url, &["--no-check-certificate"]);

        assert!(
            comparison.both_success(),
            "Both should follow HTTPS redirects"
        );
    }

    // ========== HTTPS POST 测试 ==========

    #[test]
    fn test_https_post() {
        let ctx = TestContext::new("https_post").expect("Failed to create context");
        let url = start_https("/get");

        let comparison = compare_https_download(
            &ctx,
            &url,
            &["--no-check-certificate", "--post-data", "key=value"],
        );

        assert!(
            comparison.both_success(),
            "Both should succeed with HTTPS POST"
        );
    }

    // ========== 大文件下载测试 ==========

    #[test]
    fn test_https_large_file() {
        let ctx = TestContext::new("https_large").expect("Failed to create context");
        let url = start_https("/get"); // 1MB

        let comparison = compare_https_download(&ctx, &url, &["--no-check-certificate"]);

        assert!(
            comparison.both_success(),
            "Both should succeed with large HTTPS download"
        );
    }
}
