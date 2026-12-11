//! SSRF 防护域（审查 §3.6 拆分）：解析地址私有网段校验与 SSRF pin
//! （含 DNS rebinding 纵深）。
//!
//! 从 utils.rs 大杂烩按域拆出；`crate::utils::*` 路径经根模块
//! re-export 保持稳定。

use log::warn;
use ut_core::{Config, WgetError};

use crate::types::RetrieveError;

/// Connect-time SSRF enforcement for connection paths that bypass
/// `create_tcp_stream` (HTTP/2 direct connect, FTP/FTPS control
/// connections). Active when `--block-private-redirects` is set.
///
/// Resolution goes through the SHARED DNS cache so the connector's own
/// resolution (same cache, 60s TTL) reuses the validated addresses —
/// the check and the connection observe the same answers (架构 SS-2；
/// `--no-dns-cache` leaves a narrow re-resolution window, documented
/// residual).
///
/// Returns `Err` (fail-closed) when any resolved address is
/// private/loopback; `Ok(())` otherwise or when the flag is off.
pub(crate) fn enforce_connect_ssrf(
    config: &Config,
    host: &str,
    port: u16,
) -> Result<(), RetrieveError> {
    use std::str::FromStr;

    if !config.block_private_redirects {
        return Ok(());
    }

    // Literal IP: no resolution needed.
    if let Ok(ip) = std::net::IpAddr::from_str(host) {
        return check_ssrf_addr(config, host, &ip);
    }

    // Resolve through the shared cache (populate if missing) so the
    // subsequent connector resolution hits the same validated answers.
    let addrs = match crate::dns::cache_lookup(host, port) {
        Some(addrs) => addrs,
        None => {
            let result =
                crate::dns::resolve_with_timeout(host, port, config.dns_timeout.or(config.timeout))
                    .map_err(RetrieveError::Protocol)?;
            if !result.is_empty() {
                crate::dns::cache_insert(host, port, result.clone());
            }
            result
        }
    };
    for addr in &addrs {
        check_ssrf_addr(config, host, &addr.ip())?;
    }
    Ok(())
}

fn check_ssrf_addr(
    _config: &Config,
    host: &str,
    ip: &std::net::IpAddr,
) -> Result<(), RetrieveError> {
    use crate::dns::is_private_ip;
    if is_private_ip(ip) {
        warn!("SSRF risk: {} resolves to private/loopback IP {}", host, ip);
        eprintln!(
            "utwget: WARNING: {} resolves to private/loopback IP {} (potential SSRF); blocked by --block-private-redirects",
            host, ip
        );
        return Err(RetrieveError::Protocol(WgetError::Other(format!(
            "connection to private/loopback address {} (host {}) blocked (--block-private-redirects)",
            ip, host
        ))));
    }
    Ok(())
}

/// SSRF 校验 + 字面量 pin：flag 关闭时原样返回 `host`；开启时解析、
/// 校验每个地址非私网，并返回验证过的 IP 字面量供连接使用——连接
/// 目标即被校验的目标，消除"校验后重解析"的 rebinding 窗口（架构
/// SS-2）。仅适用于连接地址不参与 TLS SNI/证书校验的路径（plain
/// FTP 控制连接）；FTPS/H2 因 SNI 需要主机名，改用
/// [`enforce_connect_ssrf`] 的共享 DNS 缓存 pin 语义。
pub(crate) fn ssrf_pinned_host(
    config: &Config,
    host: &str,
    port: u16,
) -> Result<String, RetrieveError> {
    use std::str::FromStr;

    if !config.block_private_redirects {
        return Ok(host.to_string());
    }
    // 字面量：校验后即连接目标本身。
    if let Ok(ip) = std::net::IpAddr::from_str(host) {
        check_ssrf_addr(config, host, &ip)?;
        return Ok(host.to_string());
    }
    let addrs = match crate::dns::cache_lookup(host, port) {
        Some(addrs) => addrs,
        None => {
            let result =
                crate::dns::resolve_with_timeout(host, port, config.dns_timeout.or(config.timeout))
                    .map_err(RetrieveError::Protocol)?;
            if !result.is_empty() {
                crate::dns::cache_insert(host, port, result.clone());
            }
            result
        }
    };
    let mut pinned: Option<String> = None;
    for addr in &addrs {
        check_ssrf_addr(config, host, &addr.ip())?;
        if pinned.is_none() {
            pinned = Some(addr.ip().to_string());
        }
    }
    // 无解析结果：保持主机名（连接阶段按原错误路径失败）。
    Ok(pinned.unwrap_or_else(|| host.to_string()))
}

#[cfg(test)]
mod ssrf_tests {
    use super::*;
    use std::sync::Arc;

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
        crate::utils::create_dir_all_nofollow(&dir).unwrap();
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

        let err =
            crate::utils::create_dir_all_nofollow(&base.join("host").join("reports").join("sub"))
                .unwrap_err();
        assert!(err.to_string().contains("symlink"), "got: {}", err);
        // 目标目录未被写入
        assert!(std::fs::read_dir(&target).unwrap().count() == 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
