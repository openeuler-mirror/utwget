//! Common type definitions for utwget.
//!
//! This module defines enumerations and structures used throughout
//! the application, including URL schemes, HTTP methods, and
//! configuration-related types.

use serde::{Deserialize, Serialize};
use std::fmt;

/// URL scheme (protocol) enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scheme {
    /// HTTP protocol (port 80).
    Http,
    /// HTTPS protocol (port 443).
    Https,
    /// FTP protocol (port 21).
    Ftp,
    /// FTPS protocol (port 990).
    Ftps,
}

impl Scheme {
    /// Returns the default port for this scheme.
    ///
    /// # Returns
    ///
    /// The default port number (80 for HTTP, 443 for HTTPS, etc.).
    pub fn default_port(&self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
            Scheme::Ftp => 21,
            Scheme::Ftps => 990,
        }
    }

    /// Checks if this scheme uses encryption.
    ///
    /// # Returns
    ///
    /// `true` for HTTPS and FTPS, `false` otherwise.
    pub fn is_secure(&self) -> bool {
        matches!(self, Scheme::Https | Scheme::Ftps)
    }

    /// Returns the scheme as a string.
    ///
    /// # Returns
    ///
    /// The lowercase scheme name ("http", "https", "ftp", "ftps").
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Ftp => "ftp",
            Scheme::Ftps => "ftps",
        }
    }

}

impl std::str::FromStr for Scheme {
    type Err = String;

    /// Parses a scheme from a string (case-insensitive).
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "http" => Ok(Scheme::Http),
            "https" => Ok(Scheme::Https),
            "ftp" => Ok(Scheme::Ftp),
            "ftps" => Ok(Scheme::Ftps),
            other => Err(format!("unsupported scheme: {}", other)),
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HTTP request method enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// GET method.
    Get,
    /// POST method.
    Post,
    /// PUT method.
    Put,
    /// DELETE method.
    Delete,
    /// HEAD method.
    Head,
    /// OPTIONS method.
    Options,
    /// PATCH method.
    Patch,
}

impl HttpMethod {
    /// Returns the method as an uppercase string.
    ///
    /// # Returns
    ///
    /// The HTTP method name ("GET", "POST", etc.).
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Head => "HEAD",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Patch => "PATCH",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for HttpMethod {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Ok(HttpMethod::Get),
            "POST" => Ok(HttpMethod::Post),
            "PUT" => Ok(HttpMethod::Put),
            "DELETE" => Ok(HttpMethod::Delete),
            "HEAD" => Ok(HttpMethod::Head),
            "OPTIONS" => Ok(HttpMethod::Options),
            "PATCH" => Ok(HttpMethod::Patch),
            other => Err(format!("unsupported HTTP method: {}", other)),
        }
    }
}

/// Address family preference for DNS resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressFamily {
    /// Use IPv4 only.
    Ipv4,
    /// Use IPv6 only.
    Ipv6,
    /// Prefer IPv4, fallback to IPv6.
    PreferIpv4,
    /// Prefer IPv6, fallback to IPv4.
    PreferIpv6,
    /// Use system default.
    Unspecified,
}

/// Progress display style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum ProgressStyle {
    /// Bar-style progress indicator.
    #[default]
    Bar,
    /// Dot-style progress indicator.
    Dot { bytes_per_dot: usize, dots_per_line: usize, spacing: usize },
    /// No progress output.
    Silent,
    /// Verbose output without progress.
    Verbose,
}


/// TLS protocol version selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum SecureProtocol {
    /// Automatically negotiate the best version.
    #[default]
    Auto,
    /// TLS 1.2 only.
    TlsV1_2,
    /// TLS 1.3 only.
    TlsV1_3,
    /// Perfect Forward Secrecy ciphers only.
    Pfs,
}

/// Certificate verification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CheckCertMode {
    /// Do not verify certificates.
    Off,
    /// Verify certificates and report errors.
    #[default]
    On,
    /// Verify certificates but suppress output.
    Quiet,
}

/// Key/certificate file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum KeyFileType {
    /// PEM format (base64 encoded).
    #[default]
    Pem,
    /// ASN.1 format.
    Asn1,
    /// DER format (binary).
    Der,
}

/// Operating system for filename restrictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[derive(Default)]
pub enum RestrictOs {
    /// Unix-style restrictions.
    #[default]
    Unix,
    /// Windows-style restrictions.
    Windows,
}


/// Case restriction for filenames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[derive(Default)]
pub enum CaseRestriction {
    /// No case restriction.
    #[default]
    None,
    /// Force lowercase.
    Lowercase,
    /// Force uppercase.
    Uppercase,
}


/// Compression mode for downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[derive(Default)]
pub enum CompressionMode {
    /// Automatically handle compression based on Content-Encoding.
    #[default]
    Auto,
    /// Request and handle gzip compression.
    Gzip,
    /// Disable compression.
    None,
}


/// Username and password credentials.
///
/// 密码以 `Zeroizing<String>` 存储，离开作用域时自动 zeroize 内存，
/// 减少 core dump / 进程内存取证 / 调试日志中的密码泄露窗口。
///
/// Serde 序列化时跳过密码字段（避免明文进入任何持久化路径）；
/// 反序列化时密码默认为空字符串。
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Credentials {
    /// The username.
    pub username: String,
    /// The password (zeroized on drop).
    pub password: zeroize::Zeroizing<String>,
}

/// A password string with a REDACTED `Debug` (review bug#9).
///
/// `zeroize::Zeroizing<String>` wipes its buffer on drop but derives a
/// *transparent* `Debug`, so `format!("{config:?}")` printed plaintext
/// `--http-password` / `--ftp-password` / `--proxy-password` values. `Secret`
/// keeps the zeroize-on-drop behaviour and the `as_str()` accessor while
/// masking `Debug`. Serde stays transparent for config deserialization, and
/// the config password fields are additionally `#[serde(skip_serializing)]`
/// so plaintext never leaves the process through serialization either.
#[derive(Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Secret(zeroize::Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl Secret {
    /// Wrap a plaintext password.
    pub fn new(password: impl Into<String>) -> Self {
        Secret(zeroize::Zeroizing::new(password.into()))
    }

    /// View the password as `&str` (for building auth headers).
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Whether the password is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Credentials {
    /// Create a new `Credentials` from username and password strings.
    ///
    /// The password is wrapped in `Zeroizing<String>` so it is wiped from
    /// memory when this `Credentials` is dropped.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: zeroize::Zeroizing::new(password.into()),
        }
    }

    /// View the password as `&str`.
    ///
    /// Borrows the inner string without cloning. The caller must not retain
    /// the reference beyond the lifetime of this `Credentials`.
    pub fn password_str(&self) -> &str {
        self.password.as_str()
    }
}

// Serde: 密码字段不参与序列化（避免明文进入任何 JSON / TOML / WARC 等持久化路径）。
// 反序列化时密码默认为空字符串，调用方需自行用 `Credentials::new` 或直接赋值填充。
impl Serialize for Credentials {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Credentials", 1)?;
        state.serialize_field("username", &self.username)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Credentials {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Helper {
            username: String,
        }
        let h = Helper::deserialize(deserializer)?;
        Ok(Credentials {
            username: h.username,
            password: zeroize::Zeroizing::new(String::new()),
        })
    }
}
