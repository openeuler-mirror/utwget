use chrono::{DateTime, Datelike, TimeZone, Utc};

/// Represents a single entry parsed from an FTP directory listing.
///
/// Each entry corresponds to one file or directory returned by the FTP `LIST` or `MLSD` command.
#[derive(Debug, Clone)]
pub struct FtpEntry {
    /// The name of the file or directory.
    pub name: String,
    /// Whether this entry is a directory rather than a regular file.
    pub is_dir: bool,
    /// Whether this entry is a symbolic link (Unix `l` type).
    pub is_symlink: bool,
    /// The symlink target path, if this entry is a symbolic link.
    pub linkto: Option<String>,
    /// The size of the file in bytes, if available from the listing.
    pub size: Option<u64>,
    /// The modification date and time of the entry, if available.
    pub date: Option<DateTime<Utc>>,
    /// The permission string (e.g., `-rw-r--r--` for Unix listings), if available.
    pub perms: Option<String>,
    /// The owner of the entry, if available from the listing.
    pub owner: Option<String>,
    /// The group of the entry, if available from the listing.
    pub group: Option<String>,
}

/// Identifies the format style of an FTP directory listing.
///
/// FTP servers return listings in various formats depending on the server platform.
/// This enum is used to select the appropriate parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingFormat {
    /// Unix-style listing (e.g., `-rw-r--r--  1 user group 1024 Jan 15 10:30 file.txt`).
    Unix,
    /// Windows-style listing (e.g., `01-15-2025  10:30AM       <DIR>          docs`).
    Windows,
    /// VMS-style listing (e.g., `FILE.TXT;1 1024 15-JAN-2025 10:30`).
    Vms,
    /// The listing format could not be determined from the available content.
    Unknown,
}

/// Parse an FTP directory listing string and return a vector of [`FtpEntry`] items.
///
/// The listing format (Unix, Windows, or VMS) is automatically detected
/// from the content by sampling the first lines. If detection is ambiguous,
/// all parser strategies are attempted on each line.
///
/// # Arguments
/// * `raw` - The raw text of the FTP directory listing.
///
/// # Returns
/// A vector of parsed [`FtpEntry`] values for all recognized lines.
pub fn parse_listing(raw: &str) -> Vec<FtpEntry> {
    let lines: Vec<&str> = raw
        .lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.is_empty())
        .collect();

    if lines.is_empty() {
        return Vec::new();
    }

    let format = detect_format(&lines);

    match format {
        ListingFormat::Unix => lines.iter().filter_map(|l| parse_unix_entry(l)).collect(),
        ListingFormat::Windows => lines
            .iter()
            .filter_map(|l| parse_windows_entry(l))
            .collect(),
        ListingFormat::Vms => lines.iter().filter_map(|l| parse_vms_entry(l)).collect(),
        // 审查 §4.4：Unknown 格式的三连兜底此前把 banner/垃圾行也当
        // 条目（"Welcome to VMS FTP server" → unix 解析出 name="FTP
        // server"）。加结构判据：unix 行必须有权限串（真实 LIST 行以
        // "-rw-r--r--" 开头）、windows 行必须有日期、VMS 行必须有
        // ";version"（parse_vms_entry 内已强制）。
        ListingFormat::Unknown => lines
            .iter()
            .filter_map(|l| {
                parse_unix_entry(l)
                    .filter(|e| e.perms.is_some())
                    .or_else(|| parse_windows_entry(l).filter(|e| e.date.is_some()))
                    .or_else(|| parse_vms_entry(l))
            })
            .collect(),
    }
}

/// Detect the listing format by examining a sample of the first lines.
///
/// Each line is scored against heuristics for Unix, Windows, and VMS formats.
/// The format with the highest score (most matching lines) is returned.
///
/// # Arguments
/// * `lines` - Slice of non-empty lines from the listing.
///
/// # Returns
/// The most likely [`ListingFormat`].
fn detect_format(lines: &[&str]) -> ListingFormat {
    let sample_size = lines.len().min(10);
    let mut unix = 0usize;
    let mut windows = 0usize;
    let mut vms = 0usize;

    for line in &lines[..sample_size] {
        if looks_like_unix(line) {
            unix += 1;
        }
        if looks_like_windows(line) {
            windows += 1;
        }
        if looks_like_vms(line) {
            vms += 1;
        }
    }

    let max = unix.max(windows).max(vms);
    if max == 0 {
        return ListingFormat::Unknown;
    }
    if unix == max {
        ListingFormat::Unix
    } else if windows == max {
        ListingFormat::Windows
    } else {
        ListingFormat::Vms
    }
}

/// Check whether a line appears to be from a Unix-style FTP listing.
///
/// Heuristic: the first whitespace-separated token is at least 10 characters
/// long and starts with a character typical of Unix permission strings
/// (`-`, `d`, `l`, `c`, `b`, `p`, `s`).
///
/// # Arguments
/// * `line` - A single line from the listing.
///
/// # Returns
/// `true` if the line looks like a Unix-style entry.
fn looks_like_unix(line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return false;
    }
    let perms = parts[0];
    if perms.len() < 10 {
        return false;
    }
    matches!(
        perms.as_bytes()[0],
        b'-' | b'd' | b'l' | b'c' | b'b' | b'p' | b's'
    )
}

/// Check whether a line appears to be from a Windows-style FTP listing.
///
/// Heuristic: the line starts with a date in `MM-DD-YYYY` format (hyphens at
/// positions 2 and 5) followed by a space before the time portion.
///
/// # Arguments
/// * `line` - A single line from the listing.
///
/// # Returns
/// `true` if the line looks like a Windows-style entry.
fn looks_like_windows(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 18 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    (bytes[2] == b'-' || bytes[5] == b'-') && (bytes[10] == b' ' || bytes[11] == b' ')
}

/// Check whether a line appears to be from a VMS-style FTP listing.
///
/// Heuristic: the line contains a `;` (version separator) together with
/// brackets (`[` or `]`) or the word "Directory".
///
/// # Arguments
/// * `line` - A single line from the listing.
///
/// # Returns
/// `true` if the line looks like a VMS-style entry.
fn looks_like_vms(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.contains(';') && (trimmed.contains('[') || trimmed.contains(']'))
        || trimmed.contains("Directory")
}

/// Parse a Unix-style FTP directory listing and return a vector of [`FtpEntry`] items.
///
/// This is a convenience wrapper around [`parse_unix_entry`] that processes all non-empty lines.
///
/// # Arguments
/// * `raw` - The raw text of a Unix-style FTP listing.
///
/// # Returns
/// A vector of parsed [`FtpEntry`] values.
pub fn parse_unix_listing(raw: &str) -> Vec<FtpEntry> {
    raw.lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.is_empty())
        .filter_map(parse_unix_entry)
        .collect()
}

/// Parse a single line of a Unix-style FTP listing into an [`FtpEntry`].
///
/// Accepts the standard `ls -l` format
/// `permissions links owner group size month day [year|time] filename`
/// as well as the **groupless** variant emitted by busybox ftpd / AIX /
/// some IIS emulations:
/// `permissions links owner size month day [year|time] filename`.
///
/// 协议审查 F2：此前强制 8 字段且把 parts[4] 当 size——无 group 列时
/// size 位上是月份名，解析失败导致整行被静默丢弃（递归 FTP 对该类
/// 服务器返回空列表）。现在以"月份令牌"定位日期三元组，按其位置
/// 反推 size 与 owner/group 布局，两种格式均容忍。
///
/// # Arguments
/// * `line` - A single Unix listing line.
///
/// # Returns
/// `Some(FtpEntry)` if the line could be parsed, or `None` if it is malformed.
fn parse_unix_entry(line: &str) -> Option<FtpEntry> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 7 {
        return None;
    }

    let perms = parts[0].to_string();
    let is_dir = perms.as_bytes().first() == Some(&b'd');
    let is_symlink = perms.as_bytes().first() == Some(&b'l');

    // Locate the date triple "month day year|time" by scanning for a month
    // token whose preceding field parses as the size and whose following
    // fields look like a day and a time/year. Scanning is required because
    // the owner/group columns (present or absent) shift the month position,
    // and a naive "first month-like token" scan would trip over users or
    // groups literally named "mar"/"may".
    let month_idx = parts
        .iter()
        .enumerate()
        .filter(|(i, p)| *i >= 4 && p.len() == 3 && month_to_num(p).is_some())
        .map(|(i, _)| i)
        .find(|&i| {
            i + 2 < parts.len()
                && parts[i - 1].parse::<u64>().is_ok()
                && parts[i + 1]
                    .parse::<u32>()
                    .map(|d| (1..=31).contains(&d))
                    .unwrap_or(false)
                && (parts[i + 2].parse::<i32>().is_ok() || parts[i + 2].split(':').count() == 2)
        })?;

    let size: u64 = parts[month_idx - 1].parse().ok()?;

    // Between links (parts[1]) and size (parts[month_idx-1]) sit the owner
    // and, when present, the group columns.
    let owner = parts.get(2).map(|s| s.to_string());
    let group = if month_idx > 4 {
        parts.get(3).map(|s| s.to_string())
    } else {
        None
    };

    let date_str = format!(
        "{} {} {}",
        parts[month_idx],
        parts[month_idx + 1],
        parts[month_idx + 2]
    );
    let date = parse_unix_date(&date_str);

    // Reconstruct the remainder of the line after the date triple. This
    // handles filenames and symlink targets that contain spaces.
    //
    // Unix listing format for symlinks:
    //   lrwxrwxrwx  1 user group  1024 Jan 15 10:30 linkname -> target
    // The ` -> ` delimiter separates the link name from the target.
    let fields_before_name = month_idx + 3;
    let remainder = {
        let mut idx = 0;
        let mut fields_seen = 0;
        let bytes = line.as_bytes();
        while idx < bytes.len() && fields_seen < fields_before_name {
            // Skip whitespace
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            // Skip non-whitespace (the field)
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            fields_seen += 1;
        }
        // Skip leading whitespace before the filename
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        line[idx..].trim_end()
    };

    let (name, linkto): (String, Option<String>) = if is_symlink {
        if let Some(pos) = remainder.find(" -> ") {
            let name = remainder[..pos].to_string();
            let target = remainder[pos + 4..].to_string();
            (name, Some(target))
        } else {
            (remainder.to_string(), None)
        }
    } else {
        (remainder.to_string(), None)
    };

    if name.is_empty() {
        return None;
    }

    Some(FtpEntry {
        name,
        is_dir,
        is_symlink,
        linkto,
        size: Some(size),
        date,
        perms: Some(perms),
        owner,
        group,
    })
}

/// Parse a Unix date/time string (e.g., `"Jan 15 10:30"` or `"Jan 15 2025"`) into a UTC [`DateTime`].
///
/// If the token after the day is a four-digit year, it is used directly.
/// Otherwise it is treated as `HH:MM` and the current year is assumed, with a
/// one-year rollback if the resulting date is in the future.
///
/// # Arguments
/// * `s` - A three-part date string (`Mon DD YYYY` or `Mon DD HH:MM`).
///
/// # Returns
/// `Some(DateTime<Utc>)` on success, `None` if the string is malformed.
fn parse_unix_date(s: &str) -> Option<DateTime<Utc>> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 3 {
        return None;
    }

    let month = month_to_num(parts[0])?;
    let day: u32 = parts[1].parse().ok()?;

    if let Ok(year) = parts[2].parse::<i32>() {
        return Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).single();
    }

    let time_parts: Vec<&str> = parts[2].split(':').collect();
    if time_parts.len() != 2 {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let minute: u32 = time_parts[1].parse().ok()?;

    let now = Utc::now();
    let mut year = now.year();
    let file_date = Utc
        .with_ymd_and_hms(year, month, day, hour, minute, 0)
        .single()?;

    if file_date > now {
        year -= 1;
        Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
            .single()
    } else {
        Some(file_date)
    }
}

/// Convert a three-letter English month abbreviation to its numeric value (1-12).
///
/// # Arguments
/// * `s` - The month abbreviation (case-insensitive), e.g. `"Jan"`, `"FEB"`, `"mar"`.
///
/// # Returns
/// `Some(u32)` between 1 and 12, or `None` if the abbreviation is not recognised.
fn month_to_num(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Parse a Windows-style FTP directory listing and return a vector of [`FtpEntry`] items.
///
/// This is a convenience wrapper around [`parse_windows_entry`] that processes all non-empty lines.
///
/// # Arguments
/// * `raw` - The raw text of a Windows-style FTP listing.
///
/// # Returns
/// A vector of parsed [`FtpEntry`] values.
pub fn parse_windows_listing(raw: &str) -> Vec<FtpEntry> {
    raw.lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.is_empty())
        .filter_map(parse_windows_entry)
        .collect()
}

/// Parse a single line of a Windows-style FTP listing into an [`FtpEntry`].
///
/// Expects the format: `MM-DD-YYYY  HH:MM[AP]M  [<DIR> | <size>]  name`.
///
/// # Arguments
/// * `line` - A single Windows listing line.
///
/// # Returns
/// `Some(FtpEntry)` if the line could be parsed, or `None` if it is malformed.
fn parse_windows_entry(line: &str) -> Option<FtpEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Windows format: MM-DD-YYYY  HH:MM[AP]M  [size or <DIR>]  name
    // Example: 01-15-2025  10:30AM       <DIR>          docs
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }

    let date_str = parts.first()?;
    let time_str = parts.get(1)?;

    // Check if it's a directory
    let is_dir = parts.get(2).map(|s| *s == "<DIR>").unwrap_or(false);

    let (name, size) = if is_dir {
        let name = parts.get(3..).map(|s| s.join(" ")).unwrap_or_default();
        (name, None)
    } else {
        // File: size is in position 2, name starts from position 3
        let size: Option<u64> = parts.get(2).and_then(|s| s.parse().ok());
        let name = parts.get(3..).map(|s| s.join(" ")).unwrap_or_default();
        (name, size)
    };

    if name.is_empty() {
        return None;
    }

    let date = parse_windows_datetime(date_str, time_str);

    Some(FtpEntry {
        name,
        is_dir,
        is_symlink: false,
        linkto: None,
        size,
        date,
        perms: None,
        owner: None,
        group: None,
    })
}

/// Parse a Windows date and time string into a UTC [`DateTime`].
///
/// Date format: `MM-DD-YYYY`. Time format: `HH:MM[AP]M` (12-hour clock with AM/PM).
///
/// # Arguments
/// * `date_str` - The date portion, e.g. `"01-15-2025"`.
/// * `time_str` - The time portion, e.g. `"10:30AM"`.
///
/// # Returns
/// `Some(DateTime<Utc>)` if both strings are valid, `None` otherwise.
fn parse_windows_datetime(date_str: &str, time_str: &str) -> Option<DateTime<Utc>> {
    // Date format: MM-DD-YYYY（IIS 常见两位年变体 MM-DD-YY，审查 §4.4）
    let date_parts: Vec<&str> = date_str.split('-').collect();
    if date_parts.len() != 3 {
        return None;
    }

    let month: u32 = date_parts[0].parse().ok()?;
    let day: u32 = date_parts[1].parse().ok()?;
    let mut year: i32 = date_parts[2].parse().ok()?;
    if date_parts[2].len() == 2 {
        // wget ftp-ls.c:455-459 的两位年规则：≤70 → 2000+yy，否则
        // 1900+yy。此前 "01-15-25" 被解析为公元 25 年——静默产生
        // 错误时间戳，污染 -N/--timestamping 比较。
        if year <= 70 {
            year += 2000;
        } else {
            year += 1900;
        }
    }

    // Time format: HH:MM[AP]M or HH:MM:SS[AP]M
    let time_upper = time_str.to_ascii_uppercase();
    let is_pm = time_upper.ends_with("PM");
    let is_am = time_upper.ends_with("AM");

    let time_clean = time_upper.trim_end_matches("AM").trim_end_matches("PM");
    let time_parts: Vec<&str> = time_clean.split(':').collect();

    if time_parts.is_empty() {
        return None;
    }

    let hour_raw: u32 = time_parts.first()?.parse().ok()?;
    let minute: u32 = time_parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);

    let hour = if is_pm && hour_raw != 12 {
        hour_raw + 12
    } else if is_am && hour_raw == 12 {
        0
    } else {
        hour_raw
    };

    Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
        .single()
}

/// Parse a VMS-style FTP directory listing and return a vector of [`FtpEntry`] items.
///
/// This is a convenience wrapper around [`parse_vms_entry`] that processes all non-empty lines.
///
/// # Arguments
/// * `raw` - The raw text of a VMS-style FTP listing.
///
/// # Returns
/// A vector of parsed [`FtpEntry`] values.
pub fn parse_vms_listing(raw: &str) -> Vec<FtpEntry> {
    raw.lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.is_empty())
        .filter_map(parse_vms_entry)
        .collect()
}

/// Parse a single line of a VMS-style FTP listing into an [`FtpEntry`].
///
/// VMS entries typically look like `FILE.TXT;1 1024 15-JAN-2025 10:30`.
/// Lines starting with "Directory" or "Total" are skipped as headers/summaries.
/// Files ending in `.DIR` are treated as directories.
///
/// # Arguments
/// * `line` - A single VMS listing line.
///
/// # Returns
/// `Some(FtpEntry)` if the line could be parsed, or `None` if it is a header/summary line.
fn parse_vms_entry(line: &str) -> Option<FtpEntry> {
    let trimmed = line.trim();

    if trimmed.starts_with("Directory") || trimmed.starts_with("Total") {
        return None;
    }

    // 审查 §4.4：VMS 条目必须有 ";version" 标记——此前 else 兜底把
    // 任何无法归类的行（服务器 banner、空提示等）当条目返回，垃圾
    // 行变假文件。Unknown 格式的三连 or_else 兜底同样受益。
    if !trimmed.contains(';') {
        return None;
    }

    if let Some(idx) = trimmed.find(';') {
        let name_part = &trimmed[..idx];
        let is_dir = name_part.ends_with(".DIR") || name_part.ends_with(".dir");
        let name = if is_dir {
            let dir_name = &name_part[..name_part.len() - 4];
            dir_name.to_string()
        } else {
            name_part.to_string()
        };

        let rest = &trimmed[idx..];
        let size: Option<u64> = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());

        let date = parse_vms_date(rest);

        Some(FtpEntry {
            name,
            is_dir,
            is_symlink: false,
            linkto: None,
            size,
            date,
            perms: None,
            owner: None,
            group: None,
        })
    } else {
        let name = trimmed.to_string();
        let is_dir = name.ends_with(".DIR") || name.ends_with(".dir");
        Some(FtpEntry {
            name,
            is_dir,
            is_symlink: false,
            linkto: None,
            size: None,
            date: None,
            perms: None,
            owner: None,
            group: None,
        })
    }
}

/// Parse a VMS date-time string from the remainder of a listing line.
///
/// Scans whitespace-separated tokens for a date in `DD-Mon-YYYY` format and,
/// if available, the following token for a time in `HH:MM` format.
///
/// # Arguments
/// * `s` - The portion of the VMS listing line after the file name and version.
///
/// # Returns
/// `Some(DateTime<Utc>)` if a valid date token is found, `None` otherwise.
fn parse_vms_date(s: &str) -> Option<DateTime<Utc>> {
    let tokens: Vec<&str> = s.split_whitespace().collect();

    for (i, token) in tokens.iter().enumerate() {
        let date_opt = parse_vms_date_token(token);
        if let Some((year, month, day)) = date_opt {
            let time_opt = if i + 1 < tokens.len() {
                parse_vms_time_token(tokens[i + 1])
            } else {
                None
            };
            let (hour, minute) = time_opt.unwrap_or((0, 0));
            return Utc
                .with_ymd_and_hms(year, month, day, hour, minute, 0)
                .single();
        }
    }

    None
}

/// Parse a VMS date token in `DD-Mon-YYYY` format.
///
/// # Arguments
/// * `s` - A token such as `"15-JAN-2025"`.
///
/// # Returns
/// `Some((year, month, day))` on success, or `None` if the token is malformed.
fn parse_vms_date_token(s: &str) -> Option<(i32, u32, u32)> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return None;
    }

    let day: u32 = parts[0].parse().ok()?;
    let month = month_abbrev_to_num(parts[1])?;
    let year: i32 = parts[2].parse().ok()?;
    Some((year, month, day))
}

/// Parse a VMS time token in `HH:MM` format.
///
/// Leading and trailing colons are stripped before parsing.
///
/// # Arguments
/// * `s` - A token such as `"10:30"`.
///
/// # Returns
/// `Some((hour, minute))` on success, or `None` if the token is malformed.
fn parse_vms_time_token(s: &str) -> Option<(u32, u32)> {
    let s = s.trim_matches(':');
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    let hour: u32 = parts[0].parse().ok()?;
    let minute: u32 = parts[1].parse().ok()?;
    Some((hour, minute))
}

/// Convert a three-letter month abbreviation to its numeric value for VMS date parsing.
///
/// # Arguments
/// * `s` - The month abbreviation (case-insensitive), e.g. `"JAN"`, `"feb"`.
///
/// # Returns
/// `Some(u32)` between 1 and 12, or `None` if the abbreviation is not recognised.
fn month_abbrev_to_num(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Parse a Unix permission string (`rwxr-xr-x`, the 9 chars after the
/// type char) into mode bits (架构 F12)。
///
/// `s` may include the leading type char (`-rw-r--r--`); it is skipped.
/// Returns `None` for malformed input or non-Unix formats.
pub fn parse_permission_string(s: &str) -> Option<u32> {
    let bytes: Vec<u8> = s.bytes().collect();
    // Skip the leading type char if present
    let p: &[u8] = if bytes.len() >= 10 {
        &bytes[1..10]
    } else if bytes.len() == 9 {
        &bytes[..]
    } else {
        return None;
    };
    let mut mode = 0u32;
    for (i, &b) in p.iter().enumerate() {
        // 每组三位：r=4, w=2, x=1（组位移 owner 6 / group 3 / other 0）
        let digit: u32 = match b {
            b'r' | b'R' => 4,
            b'w' | b'W' => 2,
            b'x' => 1,
            b's' => 1, // setuid/setgid 同位含 exec
            b'S' => 0,
            b't' => 1, // sticky 同位含 exec
            b'T' => 0,
            b'-' => 0,
            _ => return None,
        };
        // 审查 §4.4 低危：特殊权限位此前全部丢失——s/S（owner 位）是
        // setuid（0o4000）、s/S（group 位）是 setgid（0o2000）、t/T
        // （other 位）是 sticky（0o1000）。
        match (i, b) {
            // owner exec 位（i=2）的 s/S = setuid，group（i=5）= setgid，
            // other（i=8）的 t/T = sticky。
            (2, b's') | (2, b'S') => mode |= 0o4000,
            (5, b's') | (5, b'S') => mode |= 0o2000,
            (8, b't') | (8, b'T') => mode |= 0o1000,
            _ => {}
        }
        mode |= digit << (6 - (i / 3) * 3);
    }
    Some(mode)
}

#[cfg(test)]
mod perm_string_tests {
    use super::*;

    // F12：LIST 权限串 → mode bits
    #[test]
    fn parses_common_permission_strings() {
        assert_eq!(parse_permission_string("-rw-r--r--"), Some(0o644));
        assert_eq!(parse_permission_string("-rwxr-xr-x"), Some(0o755));
        assert_eq!(parse_permission_string("drwx------"), Some(0o700));
        assert_eq!(parse_permission_string("lrwxrwxrwx"), Some(0o777));
    }

    #[test]
    fn rejects_malformed_strings() {
        assert_eq!(parse_permission_string("rw"), None);
        assert_eq!(parse_permission_string("-rwz-r--r--"), None);
    }
}
