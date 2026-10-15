//! SSRF 防护域：解析地址私有网段校验与 SSRF pin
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
/// the check and the connection observe the same answers
/// (`--no-dns-cache` leaves a narrow re-resolution window, documented
/// residual).
///
/// Returns `Err` (fail-closed) when any resolved address is
/// private/loopback; `Ok(())` otherwise or when the flag is off.
#[doc(hidden)]
pub fn enforce_connect_ssrf(config: &Config, host: &str, port: u16) -> Result<(), RetrieveError> {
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
        {
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "utwget: WARNING: {} resolves to private/loopback IP {} (potential SSRF); blocked by --block-private-redirects",
                host, ip
            );
        }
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
#[doc(hidden)]
pub fn ssrf_pinned_host(config: &Config, host: &str, port: u16) -> Result<String, RetrieveError> {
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
