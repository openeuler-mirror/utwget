//! 代理域（审查 §3.6 拆分）：代理解析/决策/CONNECT 请求构造。
//!
//! 从 utils.rs 大杂烩按域拆出；`crate::utils::*` 路径经根模块
//! re-export 保持稳定。

use ut_core::url::ParsedUrl;
use ut_core::{Config, Scheme};
use ut_http::request::HttpRequest;

/// Information about a proxy server.
pub(crate) struct ProxyInfo {
    /// Proxy hostname.
    pub host: String,
    /// Proxy TCP port.
    pub port: u16,
    /// Credentials extracted from the proxy URL (user:pass@host:port), if any.
    ///
    /// Zeroized on drop (审查安全6)：ProxyInfo 存活于整个下载过程，明文
    /// String 会在释放后把代理凭据残留进已回收的堆内存；其余凭据路径
    /// （URL userinfo、wgetrc、Credentials）均已 Zeroizing，此处对齐。
    pub user: Option<zeroize::Zeroizing<String>>,
    pub password: Option<zeroize::Zeroizing<String>>,
}

/// Resolve the proxy configuration for a given URL.
///
/// Parse a proxy URL string into host, port, and optional credentials.
///
/// Supports formats:
/// - `http://host:port`
/// - `http://user:pass@host:port`
/// - `host:port`
/// - `user:pass@host:port`
/// - `host`
fn parse_proxy_url(
    proxy: &str,
) -> (
    String,
    u16,
    Option<zeroize::Zeroizing<String>>,
    Option<zeroize::Zeroizing<String>>,
) {
    // Remove scheme prefix if present
    let addr = proxy
        .strip_prefix("http://")
        .or_else(|| proxy.strip_prefix("https://"))
        .or_else(|| proxy.strip_prefix("socks5://"))
        .unwrap_or(proxy);

    // Parse host:port. Strip trailing slash from port (e.g. "host:8080/").
    let addr = addr.trim_end_matches('/');

    // Extract credentials (user:pass@host:port)
    let (user, password, host_port) = if let Some(at_pos) = addr.rfind('@') {
        let userinfo = &addr[..at_pos];
        let rest = &addr[at_pos + 1..];
        if let Some((user, pass)) = userinfo.split_once(':') {
            (
                Some(zeroize::Zeroizing::new(user.to_string())),
                Some(zeroize::Zeroizing::new(pass.to_string())),
                rest,
            )
        } else {
            (
                Some(zeroize::Zeroizing::new(userinfo.to_string())),
                None,
                rest,
            )
        }
    } else {
        (None, None, addr)
    };

    // Parse host:port. 协议审查 X3：此前无差别 rsplit_once(':')——
    // 无端口的 IPv6 字面量（如 "http://::1" 或 "[2001:db8::1]"）被劈成
    // host=":" port=1。方括号形式按 ']' 边界解析；裸 IPv6
    // （多个冒号且无方括号）整体视为主机名并取默认端口。
    let default_port = 8080u16;
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            log::warn!("proxy URL has unclosed IPv6 bracket: {}", proxy);
            return (host_port.to_string(), default_port, user, password);
        };
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(port_str) => port_str.parse::<u16>().unwrap_or_else(|_| {
                log::warn!(
                    "proxy URL has invalid port '{}', using default {}",
                    port_str,
                    default_port
                );
                default_port
            }),
            None => default_port,
        };
        return (host.to_string(), port, user, password);
    }
    if host_port.matches(':').count() > 1 {
        // 裸 IPv6 字面量（无端口）：多个冒号不可能属于合法 host:port。
        return (host_port.to_string(), default_port, user, password);
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() {
            // ":8080" 之类畸形输入：保持旧行为，警告后用默认端口。
            log::warn!(
                "proxy URL has invalid host '{}', using default port {}",
                host_port,
                default_port
            );
            return (host_port.to_string(), default_port, user, password);
        }
        let port = port_str.parse::<u16>().unwrap_or_else(|_| {
            log::warn!(
                "proxy URL has invalid port '{}', using default {}",
                port_str,
                default_port
            );
            default_port
        });
        (host.to_string(), port, user, password)
    } else {
        (host_port.to_string(), default_port, user, password)
    }
}

/// Returns the proxy host and port based on the URL scheme and the
/// corresponding proxy setting (`--http-proxy`, `--https-proxy`, `--ftp-proxy`).
pub(crate) fn resolve_proxy(url: &ParsedUrl, config: &Config) -> ProxyInfo {
    match url.scheme {
        Scheme::Http => {
            let proxy_str = config.proxy.http_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo {
                host,
                port,
                user,
                password,
            }
        }
        Scheme::Https => {
            let proxy_str = config.proxy.https_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo {
                host,
                port,
                user,
                password,
            }
        }
        Scheme::Ftp | Scheme::Ftps => {
            let proxy_str = config.proxy.ftp_proxy.as_deref().unwrap_or("");
            let (host, port, user, password) = parse_proxy_url(proxy_str);
            ProxyInfo {
                host,
                port,
                user,
                password,
            }
        }
    }
}

/// GNU wget `sufmatch` semantics (host.c:1018-1043) for --no-proxy / no_proxy
/// entries, case-insensitive:
///
/// - exact match: `host == domain`
/// - subdomain match: `host` ends with `.` + `domain` (NO_PROXY=example.com
///   also matches sub.example.com — the proxy-bypass entry covers its
///   whole domain, not just the literal host)
/// - dot-prefixed entry: domain `.example.com` matches any host ending with
///   `.example.com` but NOT the bare `example.com`
///
/// A suffix match always requires a dot boundary: `anexample.com` never
/// matches `example.com`.
pub fn no_proxy_matches(host: &str, no_proxy: &[String]) -> bool {
    let host_lower = host.to_ascii_lowercase();
    for domain in no_proxy {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if domain == host_lower {
            return true;
        }
        if let Some(prefix) = host_lower.strip_suffix(&domain) {
            // host is a subdomain of domain iff a dot sits right before the
            // domain suffix; a dot-prefixed entry carries its own leading dot.
            if prefix.ends_with('.') || domain.starts_with('.') {
                return true;
            }
        }
    }
    false
}

/// Check if a URL should use a proxy based on the configuration.
pub(crate) fn is_url_proxied(url: &ParsedUrl, config: &Config) -> bool {
    if !config.proxy.use_proxy {
        return false;
    }

    // Check if a proxy is actually configured for this scheme
    let proxy_configured = match url.scheme {
        Scheme::Http => config.proxy.http_proxy.is_some(),
        Scheme::Https => config.proxy.https_proxy.is_some(),
        Scheme::Ftp | Scheme::Ftps => config.proxy.ftp_proxy.is_some(),
    };
    if !proxy_configured {
        return false;
    }

    // Check --no-proxy domains (GNU wget sufmatch semantics, see
    // [`no_proxy_matches`])
    !no_proxy_matches(&url.host, &config.proxy.no_proxy)
}

/// Build a proxy request by rewriting the request line to use an absolute URL.
/// Optionally adds Proxy-Authorization header if proxy credentials are provided.
pub(crate) fn build_proxy_request(
    request: &HttpRequest,
    target_host: &str,
    target_port: u16,
    proxy_user: Option<&str>,
    proxy_password: Option<&str>,
) -> HttpRequest {
    let mut proxy_req = request.clone();
    // 架构 H-10：IPv6 字面量目标必须加方括号（RFC 3986 §3.2.2）——
    // 裸 `http://::1:8080/...` 是非法请求行（CONNECT 路径
    // net/proxy.rs::build_connect_request 已正确处理，此处是缺口）。
    let host_for_uri = if target_host.contains(':') {
        format!("[{}]", target_host)
    } else {
        target_host.to_string()
    };
    proxy_req.path = format!("http://{}:{}{}", host_for_uri, target_port, request.path);

    // Add Proxy-Authorization header if credentials are provided.
    // 协议审查 X2：仅有用户名、无密码时也要发 Basic（密码按空处理）——
    // 此前直接不发 Proxy-Authorization，代理认证静默失效；wget 在此
    // 场景会（提示并）发送凭据。
    if let Some(user) = proxy_user {
        let credentials = format!("{}:{}", user, proxy_password.unwrap_or(""));
        let encoded = crate::utils::base64_encode(&credentials);
        proxy_req.headers.push((
            "Proxy-Authorization".to_string(),
            format!("Basic {}", encoded),
        ));
    }

    proxy_req
}

#[cfg(test)]
mod proxy_uri_tests {
    use super::*;

    // H-10：代理绝对 URI 的 IPv6 字面量加方括号（RFC 3986 §3.2.2）
    #[test]
    fn ipv6_target_gets_brackets_in_proxy_uri() {
        use ut_core::config::Config;
        use ut_core::types::HttpMethod;
        use ut_core::url::ParsedUrl;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://[::1]:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert!(
            proxy_req.path.starts_with("http://[::1]:8080/"),
            "got: {}",
            proxy_req.path
        );
    }

    #[test]
    fn ipv4_target_unchanged() {
        use ut_core::config::Config;
        use ut_core::types::HttpMethod;
        use ut_core::url::ParsedUrl;
        use ut_http::request::build_request;

        let url = ParsedUrl::parse("http://127.0.0.1:8080/x").unwrap();
        let config = Config::default();
        let req = build_request(
            &url,
            &config,
            &[],
            Some(HttpMethod::Get),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let proxy_req = build_proxy_request(&req, &url.host, url.port, None, None);
        assert_eq!(proxy_req.path, "http://127.0.0.1:8080/x");
    }
}
