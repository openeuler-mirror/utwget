//! .netrc file parsing for automatic authentication.
//!
//! This module parses .netrc files as specified in the FTP client
//! documentation, providing automatic credential lookup for hosts.

use crate::types::Credentials;
use std::collections::HashMap;
use std::io;
use std::path::Path;

/// A single .netrc entry for a machine.
///
/// Contains login credentials and optional macro definitions.
#[derive(Debug, Clone)]
pub struct NetrcEntry {
    /// The machine hostname (empty for default entry).
    pub machine: String,
    /// Optional account name.
    pub account: Option<String>,
    /// Login username.
    pub login: Option<String>,
    /// Login password（zeroize on drop——与全 crate 凭据策略一致；
    /// 审查 §4.1：此前裸 String 常驻内存，是凭据清零策略的漏网点）。
    pub password: Option<zeroize::Zeroizing<String>>,
    /// Macro definitions for FTP.
    pub macros: HashMap<String, String>,
}

/// Database of .netrc entries.
///
/// Provides credential lookup for hosts, with fallback to a default entry.
#[derive(Debug, Clone)]
pub struct NetrcDb {
    /// Machine-specific entries.
    entries: Vec<NetrcEntry>,
    /// Default entry for unmatched hosts.
    default: Option<NetrcEntry>,
}

impl NetrcDb {
    /// Creates a new empty netrc database.
    ///
    /// # Returns
    ///
    /// A new `NetrcDb` with no entries.
    pub fn new() -> Self {
        NetrcDb {
            entries: Vec::new(),
            default: None,
        }
    }

    /// Loads entries from a .netrc file.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the .netrc file.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an IO error on failure.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read.
    pub fn load_from_file(&mut self, path: &Path) -> io::Result<()> {
        // Security: warn (and skip) when .netrc is readable by group or others.
        // .netrc may contain plaintext passwords; a loose permission indicates
        // the file may have been tampered with or is inadvertently exposed.
        // 使用 File::open + fstat 模式消除 TOCTOU 窗口（代码审查 S7）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let file = match std::fs::File::open(path) {
                Ok(f) => f,
                Err(e) => {
                    log::debug!("cannot open .netrc {}: {}", path.display(), e);
                    return Ok(());
                }
            };
            let meta = file.metadata()?;
            let mode = meta.mode();
            if mode & 0o077 != 0 {
                log::warn!(
                    "Refusing to load .netrc {}: permissions {:o} are too open \
                     (should be 0600 or stricter). Use `chmod 600 {}` to fix.",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
                return Ok(());
            }
            // 从同一 fd 读取，消除 TOCTOU 窗口
            use std::io::Read;
            let mut content = String::new();
            {
                let mut reader = std::io::BufReader::new(file);
                reader.read_to_string(&mut content)?;
            }
            self.parse(&content);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let content = fs::read_to_string(path)?;
            self.parse(&content);
            Ok(())
        }
    }

    /// Loads entries from a string.
    ///
    /// Clears any existing entries before parsing.
    ///
    /// # Arguments
    ///
    /// * `content` - The .netrc file content.
    pub fn load_from_str(&mut self, content: &str) {
        self.entries.clear();
        self.default = None;
        self.parse(content);
    }

    /// Parses .netrc content into entries.
    fn parse(&mut self, content: &str) {
        let tokens = tokenize(content);
        let mut i = 0;
        let mut current_entry: Option<NetrcEntry> = None;

        while i < tokens.len() {
            let token = &tokens[i];
            let token_lc = token.to_ascii_lowercase();

            match token_lc.as_str() {
                "machine" => {
                    if let Some(entry) = current_entry.take() {
                        self.entries.push(entry);
                    }
                    if i + 1 < tokens.len() {
                        i += 1;
                        current_entry = Some(NetrcEntry {
                            machine: tokens[i].clone(),
                            account: None,
                            login: None,
                            password: None,
                            macros: HashMap::new(),
                        });
                    }
                }
                "default" => {
                    if let Some(entry) = current_entry.take() {
                        self.entries.push(entry);
                    }
                    current_entry = Some(NetrcEntry {
                        machine: String::new(),
                        account: None,
                        login: None,
                        password: None,
                        macros: HashMap::new(),
                    });
                }
                "login" => {
                    if let Some(ref mut entry) = current_entry {
                        if i + 1 < tokens.len() {
                            i += 1;
                            entry.login = Some(tokens[i].clone());
                        }
                    }
                }
                "password" => {
                    if let Some(ref mut entry) = current_entry {
                        if i + 1 < tokens.len() {
                            i += 1;
                            entry.password = Some(zeroize::Zeroizing::new(tokens[i].clone()));
                        }
                    }
                }
                "account" => {
                    if let Some(ref mut entry) = current_entry {
                        if i + 1 < tokens.len() {
                            i += 1;
                            entry.account = Some(tokens[i].clone());
                        }
                    }
                }
                "macdef" => {
                    if let Some(ref mut entry) = current_entry {
                        if i + 1 < tokens.len() {
                            i += 1;
                            let macro_name = tokens[i].clone();
                            i += 1;
                            // netrc 语义（审查 §4.1）：宏体到**空行**为止，
                            // 其后的 machine/login 条目照常解析。此前宏体
                            // 吞掉文件所有剩余 token——macdef 之后的
                            // machine 条目全部丢失。tokenize 在每个空行
                            // 处压入空串哨兵，遇哨兵即结束宏体。
                            let mut macro_body = Vec::new();
                            while i < tokens.len() && !tokens[i].is_empty() {
                                macro_body.push(tokens[i].as_str());
                                i += 1;
                            }
                            entry.macros.insert(macro_name, macro_body.join(" "));
                            continue;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }

        if let Some(entry) = current_entry.take() {
            if entry.machine.is_empty() {
                self.default = Some(entry);
            } else {
                self.entries.push(entry);
            }
        }
    }

    /// Looks up credentials for a host.
    ///
    /// Searches machine-specific entries first, then falls back to
    /// the default entry if no match is found.
    ///
    /// # Arguments
    ///
    /// * `host` - The hostname to look up.
    ///
    /// # Returns
    ///
    /// `Some(Credentials)` if a matching entry with login and password exists,
    /// `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use ut_core::netrc::NetrcDb;
    ///
    /// let mut db = NetrcDb::new();
    /// db.load_from_str("machine example.com\nlogin user\npassword pass");
    /// let creds = db.lookup("example.com");
    /// ```
    pub fn lookup(&self, host: &str) -> Option<Credentials> {
        let host_lc = host.to_ascii_lowercase();

        for entry in &self.entries {
            if entry.machine.to_ascii_lowercase() == host_lc {
                if let (Some(user), Some(pass)) = (&entry.login, &entry.password) {
                    return Some(Credentials::new(user.clone(), pass.as_str()));
                }
            }
        }

        if let Some(ref def) = self.default {
            if let (Some(user), Some(pass)) = (&def.login, &def.password) {
                return Some(Credentials::new(user.clone(), pass.as_str()));
            }
        }

        None
    }

    /// Checks if the database contains no entries.
    ///
    /// # Returns
    ///
    /// `true` if there are no machine entries and no default entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.default.is_none()
    }
}

impl Default for NetrcDb {
    fn default() -> Self {
        Self::new()
    }
}

/// Tokenizes .netrc content into a vector of tokens.
///
/// Handles quoted strings and ignores comment lines.
///
/// # Arguments
///
/// * `content` - The .netrc file content.
///
/// # Returns
///
/// A vector of whitespace-separated tokens.
fn tokenize(content: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            tokens.push(String::new());
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        let mut current = String::new();
        for ch in trimmed.chars() {
            match ch {
                '\'' => {
                    in_single_quote = !in_single_quote;
                }
                '"' => {
                    // 审查 §4.1 低危：双引号 token（常见 netrc 实现支持
                    // `password "my pass"`）此前被原样收入 token。
                    in_double_quote = !in_double_quote;
                }
                ' ' | '\t' if !in_single_quote && !in_double_quote => {
                    if !current.is_empty() {
                        tokens.push(current.clone());
                        current.clear();
                    }
                }
                _ => {
                    current.push(ch);
                }
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        in_single_quote = false;
        in_double_quote = false;
    }

    tokens
}
