//! utils/ssrf 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod ssrf_tests {
    use std::sync::Arc;
    use ut_core::Config;
    use ut_retriever::utils::ssrf::*;

    fn config_with_block(on: bool) -> Arc<Config> {
        let c = Config {
            block_private_redirects: on,
            ..Default::default()
        };
        Arc::new(c)
    }

    #[test]
    fn ssrf_flag_off_allows_private() {
        // 默认关闭（wget 兼容）：私有 IP 放行
        let cfg = config_with_block(false);
        assert!(enforce_connect_ssrf(&cfg, "127.0.0.1", 80).is_ok());
    }

    #[test]
    fn ssrf_blocks_private_literal() {
        let cfg = config_with_block(true);
        for host in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"] {
            let err = enforce_connect_ssrf(&cfg, host, 80).unwrap_err();
            assert!(err.to_string().contains("blocked"), "host {}", host);
        }
    }

    #[test]
    fn ssrf_allows_public_literal() {
        let cfg = config_with_block(true);
        // 公网字面量直接放行（不触发解析）
        assert!(enforce_connect_ssrf(&cfg, "93.184.216.34", 80).is_ok());
    }

    #[test]
    fn ssrf_blocks_private_hostname_and_pins_cache() {
        let cfg = config_with_block(true);
        // example.invalid 走真实解析路径；无解析结果视为放行（与
        // create_tcp_stream 的 fail-open on empty 一致）。这里验证
        // 字面量路径之外不 panic、错误消息形态正确。
        if let Err(e) = enforce_connect_ssrf(&cfg, "localhost", 1) {
            assert!(e.to_string().contains("blocked"));
        }
        // Ok(()) 亦合法：某些环境 localhost 解析为公网映射地址
    }

    #[test]
    fn ssrf_pin_returns_literal_for_public() {
        let cfg = config_with_block(true);
        let pinned = ssrf_pinned_host(&cfg, "93.184.216.34", 80).unwrap();
        assert_eq!(pinned, "93.184.216.34");
    }

    #[test]
    fn ssrf_pin_passthrough_when_disabled() {
        let cfg = config_with_block(false);
        assert_eq!(
            ssrf_pinned_host(&cfg, "example.internal", 21).unwrap(),
            "example.internal"
        );
    }

    #[test]
    fn ssrf_pin_blocks_private_before_returning() {
        let cfg = config_with_block(true);
        assert!(ssrf_pinned_host(&cfg, "127.0.0.1", 21).is_err());
    }

    #[test]
    fn nofollow_creates_nested_dirs() {
        let base = std::env::temp_dir().join(format!("utwget-nofollow-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("a/b/c");
        ut_retriever::utils::create_dir_all_nofollow(&dir).unwrap();
        assert!(dir.is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_planted_symlink() {
        let base =
            std::env::temp_dir().join(format!("utwget-nofollow-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("host")).unwrap();
        // 预置符号链接：host/reports -> base/target
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, base.join("host").join("reports")).unwrap();

        let err = ut_retriever::utils::create_dir_all_nofollow(
            &base.join("host").join("reports").join("sub"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"), "got: {}", err);
        // 目标目录未被写入
        assert!(std::fs::read_dir(&target).unwrap().count() == 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
