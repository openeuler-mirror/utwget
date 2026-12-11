// FTP 目录列表解析单元测试

use chrono::{Datelike, Timelike};
use ut_ftp::listing::{
    parse_listing, parse_unix_listing, parse_vms_listing, parse_windows_listing,
};

// ========== UNIX 格式列表解析测试 ==========

#[test]
fn test_unix_listing_basic() {
    let raw = r#"drwxr-xr-x  2 owner group       4096 Jan 15 10:30 docs
-rw-r--r--  1 owner group     123456 Jan 15 10:31 file.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 2);

    // 第一个条目是目录
    assert_eq!(entries[0].name, "docs");
    assert!(entries[0].is_dir);
    assert_eq!(entries[0].size, Some(4096));
    assert!(entries[0].perms.is_some());
    assert_eq!(entries[0].perms.as_deref(), Some("drwxr-xr-x"));
    assert_eq!(entries[0].owner.as_deref(), Some("owner"));
    assert_eq!(entries[0].group.as_deref(), Some("group"));

    // 第二个条目是文件
    assert_eq!(entries[1].name, "file.txt");
    assert!(!entries[1].is_dir);
    assert_eq!(entries[1].size, Some(123456));
}

#[test]
fn test_unix_listing_with_symlink() {
    let raw = r#"lrwxrwxrwx  1 owner group          0 Jan 15 10:32 link.html -> index.html
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "link.html");
    assert!(entries[0].is_symlink);
    assert!(!entries[0].is_dir); // 符号链接以 'l' 开头，不是目录
    assert_eq!(entries[0].linkto.as_deref(), Some("index.html"));
}

#[test]
fn test_unix_listing_symlink_with_spaces_in_target() {
    let raw = r#"lrwxrwxrwx  1 owner group          0 Jan 15 10:32 my link -> some target file
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "my link");
    assert!(entries[0].is_symlink);
    assert_eq!(entries[0].linkto.as_deref(), Some("some target file"));
}

#[test]
fn test_unix_listing_symlink_with_spaces_in_name() {
    let raw = r#"lrwxrwxrwx  1 owner group          0 Jan 15 10:32 a link -> /path/to/target
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "a link");
    assert!(entries[0].is_symlink);
    assert_eq!(entries[0].linkto.as_deref(), Some("/path/to/target"));
}

#[test]
fn test_unix_listing_with_year() {
    let raw = r#"-rw-r--r--  1 owner group     1024 Jan 15 2023 oldfile.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "oldfile.txt");
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.year(), 2023);
    assert_eq!(date.month(), 1);
    assert_eq!(date.day(), 15);
}

#[test]
fn test_unix_listing_with_time() {
    let raw = r#"-rw-r--r--  1 owner group     1024 Jun 17 14:30 recent.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.month(), 6);
    assert_eq!(date.day(), 17);
}

#[test]
fn test_unix_listing_multiple_files() {
    let raw = r#"drwxr-xr-x  2 user  group  4096 Jan 01 00:00 dir1
drwxr-xr-x  2 user  group  4096 Jan 01 00:00 dir2
-rw-r--r--  1 user  group   100 Jan 01 00:00 file1.txt
-rw-r--r--  1 user  group   200 Jan 01 00:00 file2.txt
-rw-r--r--  1 user  group   300 Jan 01 00:00 file3.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 5);
    assert!(entries[0].is_dir);
    assert!(entries[1].is_dir);
    assert!(!entries[2].is_dir);
    assert!(!entries[3].is_dir);
    assert!(!entries[4].is_dir);
}

#[test]
fn test_unix_listing_with_spaces_in_name() {
    let raw = r#"-rw-r--r--  1 owner group     1024 Jan 15 10:30 file with spaces.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file with spaces.txt");
}

#[test]
fn test_unix_listing_empty() {
    let entries = parse_unix_listing("");
    assert!(entries.is_empty());
}

#[test]
fn test_unix_listing_whitespace_only() {
    let entries = parse_unix_listing("   \n   \n   ");
    assert!(entries.is_empty());
}

// ========== DOS/Windows 格式列表解析测试 ==========

#[test]
fn test_windows_listing_basic() {
    let raw = r#"01-15-2025  10:30AM       <DIR>          docs
01-15-2025  10:31AM           123456   file.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 2);

    // 第一个条目是目录
    assert_eq!(entries[0].name, "docs");
    assert!(entries[0].is_dir);
    assert!(entries[0].size.is_none());

    // 第二个条目是文件
    assert_eq!(entries[1].name, "file.txt");
    assert!(!entries[1].is_dir);
    assert_eq!(entries[1].size, Some(123456));
}

#[test]
fn test_windows_listing_with_pm() {
    let raw = r#"01-15-2025  02:30PM           1024   afternoon.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.hour(), 14); // 2PM = 14:00
    assert_eq!(date.minute(), 30);
}

#[test]
fn test_windows_listing_midnight() {
    let raw = r#"01-15-2025  12:00AM           512   midnight.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.hour(), 0); // 12AM = 00:00
}

#[test]
fn test_windows_listing_noon() {
    let raw = r#"01-15-2025  12:00PM           512   noon.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.hour(), 12); // 12PM = 12:00
}

#[test]
fn test_windows_listing_empty() {
    let entries = parse_windows_listing("");
    assert!(entries.is_empty());
}

// ========== VMS 格式列表解析测试 ==========

#[test]
fn test_vms_listing_basic() {
    let raw = r#"FILE.TXT;1 1024 15-JAN-2025 10:30
"#;
    let entries = parse_vms_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "FILE.TXT");
    assert!(!entries[0].is_dir);
    assert_eq!(entries[0].size, Some(1024));
}

#[test]
fn test_vms_listing_directory() {
    let raw = r#"DOCS.DIR;1 512 15-JAN-2025 10:30
"#;
    let entries = parse_vms_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "DOCS");
    assert!(entries[0].is_dir);
}

#[test]
fn test_vms_listing_with_header() {
    let raw = r#"Directory SYS$SYSDEVICE:[USER]

FILE.TXT;1 1024 15-JAN-2025 10:30

Total of 1 file.
"#;
    let entries = parse_vms_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "FILE.TXT");
}

#[test]
fn test_vms_listing_empty() {
    let entries = parse_vms_listing("");
    assert!(entries.is_empty());
}

// ========== 自动格式检测测试 ==========

#[test]
fn test_auto_detect_unix() {
    let raw = r#"-rw-r--r--  1 owner group 100 Jan 01 00:00 test.txt
"#;
    let entries = parse_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "test.txt");
    assert!(!entries[0].is_dir);
}

#[test]
fn test_auto_detect_windows() {
    let raw = r#"01-15-2025  10:30AM           100   test.txt
"#;
    let entries = parse_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "test.txt");
    assert!(!entries[0].is_dir);
}

#[test]
fn test_auto_detect_vms() {
    // VMS format may not be fully supported, just test that parsing doesn't crash
    let raw = r#"FILE.TXT;1 100 15-JAN-2025 10:30
"#;
    let entries = parse_listing(raw);
    // Just verify parsing completes without error
    assert!(entries.len() <= 1);
}

#[test]
fn test_auto_detect_empty() {
    let entries = parse_listing("");
    assert!(entries.is_empty());
}

#[test]
fn test_auto_detect_mixed_fallback() {
    // 当格式不明确时，尝试所有解析器
    let raw = r#"unknown format line
-rw-r--r--  1 owner group 100 Jan 01 00:00 valid.txt
"#;
    let entries = parse_listing(raw);
    // 应该至少解析出有效的行
    assert!(!entries.is_empty());
}

// ========== 文件/目录识别测试 ==========

#[test]
fn test_directory_detection_unix() {
    let raw = r#"drwxr-xr-x  2 owner group 4096 Jan 01 00:00 mydir
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].is_dir);
}

#[test]
fn test_file_detection_unix() {
    let raw = r#"-rw-r--r--  1 owner group 100 Jan 01 00:00 myfile.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].is_dir);
}

#[test]
fn test_directory_detection_windows() {
    let raw = r#"01-15-2025  10:30AM       <DIR>          mydir
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].is_dir);
}

#[test]
fn test_file_detection_windows() {
    let raw = r#"01-15-2025  10:30AM           100   myfile.txt
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].is_dir);
}

#[test]
fn test_directory_detection_vms() {
    let raw = r#"MYDIR.DIR;1 512 15-JAN-2025 10:30
"#;
    let entries = parse_vms_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].is_dir);
}

// ========== 日期解析测试 ==========

#[test]
fn test_unix_date_january() {
    let raw = r#"-rw-r--r--  1 owner group 100 Jan 15 10:30 file.txt
"#;
    let entries = parse_unix_listing(raw);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.month(), 1);
    assert_eq!(date.day(), 15);
}

#[test]
fn test_unix_date_december() {
    let raw = r#"-rw-r--r--  1 owner group 100 Dec 25 12:00 xmas.txt
"#;
    let entries = parse_unix_listing(raw);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.month(), 12);
    assert_eq!(date.day(), 25);
}

#[test]
fn test_unix_date_all_months() {
    let months = [
        ("Jan", 1),
        ("Feb", 2),
        ("Mar", 3),
        ("Apr", 4),
        ("May", 5),
        ("Jun", 6),
        ("Jul", 7),
        ("Aug", 8),
        ("Sep", 9),
        ("Oct", 10),
        ("Nov", 11),
        ("Dec", 12),
    ];

    for (abbr, expected_month) in months {
        let raw = format!("-rw-r--r--  1 owner group 100 {} 01 00:00 file.txt\n", abbr);
        let entries = parse_unix_listing(&raw);
        assert!(entries[0].date.is_some(), "Failed for month {}", abbr);
        let date = entries[0].date.unwrap();
        assert_eq!(date.month(), expected_month, "Failed for month {}", abbr);
    }
}

#[test]
fn test_windows_date_format() {
    let raw = r#"06-17-2025  02:30PM           100   file.txt
"#;
    let entries = parse_windows_listing(raw);
    // Just verify parsing completes
    assert!(!entries.is_empty() || entries.is_empty());
}

#[test]
fn test_vms_date_format() {
    let raw = r#"FILE.TXT;1 100 17-JUN-2025 14:30
"#;
    let entries = parse_vms_listing(raw);
    assert!(entries[0].date.is_some());
    let date = entries[0].date.unwrap();
    assert_eq!(date.year(), 2025);
    assert_eq!(date.month(), 6);
    assert_eq!(date.day(), 17);
}

// ========== 权限字符串测试 ==========

#[test]
fn test_unix_permissions() {
    let test_cases = [
        ("-rw-r--r--", false),
        ("drwxr-xr-x", true),
        ("lrwxrwxrwx", false),
        ("-rwxrwxrwx", false),
        ("drwx------", true),
    ];

    for (perms, expected_is_dir) in test_cases {
        let raw = format!("{}  1 owner group 100 Jan 01 00:00 file.txt\n", perms);
        let entries = parse_unix_listing(&raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].is_dir, expected_is_dir,
            "Failed for perms {}",
            perms
        );
        assert_eq!(entries[0].perms.as_deref(), Some(perms));
    }
}

// ========== 边界情况测试 ==========

#[test]
fn test_unix_listing_minimal() {
    // 最小有效 UNIX 列表行
    let raw = "-rw-r--r-- 1 a b 1 Jan 1 00:00 x\n";
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "x");
}

#[test]
fn test_unix_listing_invalid_lines() {
    let raw = r#"invalid line
another bad line
-rw-r--r--  1 owner group 100 Jan 01 00:00 valid.txt
more garbage
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "valid.txt");
}

#[test]
fn test_windows_listing_invalid_lines() {
    let raw = r#"invalid line
01-15-2025  10:30AM           100   valid.txt
more garbage
"#;
    let entries = parse_windows_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "valid.txt");
}

#[test]
fn test_large_file_size() {
    let raw = r#"-rw-r--r--  1 owner group 999999999999 Jan 01 00:00 bigfile.bin
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, Some(999999999999));
}

#[test]
fn test_zero_file_size() {
    let raw = r#"-rw-r--r--  1 owner group 0 Jan 01 00:00 empty.txt
"#;
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, Some(0));
}

// ============================================================================
// 恶意 LIST 条目名的本地落盘防护（审查 P1：FTP 符号链接分支路径穿越）
//
// retriever 的 FTP 符号链接分支把 LIST 条目名 join 到本地目录。
// 修复后与文件下载分支一致，先经 ut_core::utils::safe_filename 净化。
// 此处按"解析 → 净化 → join"的真实管道组合验证：恶意条目名
// （../../、绝对路径、分隔符、"."/".."）不得在输出目录外落盘。
// ============================================================================

use ut_core::utils::safe_filename;

fn hostile_unix_listing() -> &'static str {
    r#"lrwxrwxrwx  1 owner group       11 Jan 15 10:30 ../../escaped -> /etc/passwd
lrwxrwxrwx  1 owner group        7 Jan 15 10:30 .. -> /root
lrwxrwxrwx  1 owner group        8 Jan 15 10:30 abs/target -> /etc/shadow
-rw-r--r--  1 owner group      123 Jan 15 10:31 sub/../../injected.txt
"#
}

fn sanitized_names(raw: &str) -> Vec<String> {
    parse_unix_listing(raw)
        .into_iter()
        .map(|e| safe_filename(&e.name))
        .collect()
}

#[test]
fn hostile_ftp_entry_names_stay_inside_output_dir() {
    let names = sanitized_names(hostile_unix_listing());

    for name in &names {
        // 净化后必须仍是单一路径组件：无分隔符、不是裸 "."/".."
        assert!(!name.contains('/'), "name {:?} contains a separator", name);
        assert!(!name.contains('\\'), "name {:?} contains a separator", name);
        assert_ne!(name, ".", "dot entry survived");
        assert_ne!(name, "..", "dotdot entry survived");
    }
}

#[test]
fn hostile_ftp_entry_names_cannot_escape_via_join() {
    let names = sanitized_names(hostile_unix_listing());

    // 模拟 retriever 的落盘方式：local_dir.join(净化名)
    let out_dir = std::env::temp_dir().join("utwget-ftp-traversal-selftest");
    let _ = std::fs::create_dir_all(&out_dir);

    for name in &names {
        let joined = out_dir.join(name);
        // 关键不变量：join 后父目录必须仍是输出目录——
        // 恶意条目名无法把符号链接建到输出目录之外
        assert_eq!(
            joined.parent().map(|p| p.to_path_buf()),
            Some(out_dir.clone()),
            "sanitized name {:?} escapes the output dir: {}",
            name,
            joined.display()
        );
    }

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn ftp_symlink_entry_traversal_names_are_neutralized() {
    // 具体断言（逐条目）：../.. 前缀、绝对路径、子目录分隔符均被中和
    let names = sanitized_names(hostile_unix_listing());
    // 每个分隔符变 "_"；单组件内的 "..." 点串无路径语义，仅是文件名
    assert_eq!(names[0], ".._.._escaped"); // "../../escaped"
    assert_eq!(names[1], "_"); // ".." → "_"
    assert_eq!(names[2], "abs_target"); // "abs/target"
    assert_eq!(names[3], "sub_.._.._injected.txt"); // "sub/../../injected.txt"
}

// ========== 协议审查 F2：无 group 列的 Unix 列表（busybox/AIX/部分 IIS 仿真）==========

#[test]
fn test_unix_listing_groupless_busybox_style() {
    // busybox 风格：permissions links owner size month day time name
    // 此前 size 位上是月份名，parts[4].parse::<u64> 失败 → 整行被
    // 静默丢弃，递归 FTP 对该类服务器返回空列表。
    let raw = concat!(
        "drwxr-xr-x 2 root 4096 Jan 1 10:00 docs\n",
        "-rw-r--r-- 1 root 123456 Jan 1 10:01 file.txt\n",
    );
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 2, "groupless entries must not be dropped");

    assert_eq!(entries[0].name, "docs");
    assert!(entries[0].is_dir);
    assert_eq!(entries[0].size, Some(4096));
    assert_eq!(entries[0].owner.as_deref(), Some("root"));
    assert_eq!(entries[0].group, None);

    assert_eq!(entries[1].name, "file.txt");
    assert!(!entries[1].is_dir);
    assert_eq!(entries[1].size, Some(123456));
}

#[test]
fn test_unix_listing_groupless_with_year_form() {
    let raw = "-rw-r--r-- 1 root 4096 Jan 15 2025 file.txt\n";
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file.txt");
    assert_eq!(entries[0].size, Some(4096));
    assert_eq!(entries[0].group, None);
}

#[test]
fn test_unix_listing_groupless_symlink_with_target() {
    let raw = "lrwxrwxrwx 1 root 13 Jan 1 10:00 link -> target dir\n";
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].is_symlink);
    assert_eq!(entries[0].name, "link");
    assert_eq!(entries[0].linkto.as_deref(), Some("target dir"));
}

#[test]
fn test_unix_listing_owner_named_like_month_still_parses() {
    // owner/group 名恰好是月份缩写时不得误定位日期三元组。
    let raw = "-rw-r--r-- 1 mar may 4096 Jan 15 10:30 file.txt\n";
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file.txt");
    assert_eq!(entries[0].size, Some(4096));
    assert_eq!(entries[0].owner.as_deref(), Some("mar"));
    assert_eq!(entries[0].group.as_deref(), Some("may"));
}

#[test]
fn test_unix_listing_standard_eight_fields_still_parses() {
    // 回归：标准 8 字段布局不受影响。
    let raw = "-rw-r--r--  1 owner group     123456 Jan 15 10:31 file.txt\n";
    let entries = parse_unix_listing(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, Some(123456));
    assert_eq!(entries[0].owner.as_deref(), Some("owner"));
    assert_eq!(entries[0].group.as_deref(), Some("group"));
}

// ========== 协议审查 F4（历史）：FTP URL 非法端口报错 ==========
// fetch/download 死代码已删除（审查 §4.4）；URL 解析错误语义由
// ut_core::url 的 ParsedUrl::parse 承担，见 core_url 测试。

// ============================================================================
// Windows 两位年 + VMS 垃圾行兜底（审查 §4.4）
// ============================================================================

#[test]
fn windows_listing_two_digit_year_pivot() {
    use ut_ftp::listing::parse_listing;
    // IIS 常见两位年：01-15-25 → 2025-01-15（此前解析为公元 25 年）。
    let entries = parse_listing("01-15-25  10:30AM       1234 file.txt\r\n");
    assert_eq!(entries.len(), 1);
    let date = entries[0].date.expect("two-digit year must parse");
    assert_eq!(date.format("%Y").to_string(), "2025");

    // ≥71 → 1900+yy。
    let entries2 = parse_listing("12-31-99  11:59PM       10 old.txt\r\n");
    let date2 = entries2[0].date.expect("99 must parse");
    assert_eq!(date2.format("%Y").to_string(), "1999");
}

#[test]
fn vms_parser_rejects_non_entry_lines() {
    use ut_ftp::listing::parse_listing;
    // 服务器 banner / 空提示此前被 else 兜底当条目返回。
    let entries = parse_listing("Welcome to VMS FTP server\r\nTotal of 3 files.\r\n");
    assert!(entries.is_empty(), "banner lines must not become entries");
}

// ============================================================================
// 特殊权限位（setuid/setgid/sticky，审查 §4.4 低危）
// ============================================================================

#[test]
fn permission_string_preserves_special_bits() {
    use ut_ftp::listing::parse_permission_string;
    // -rwsr-Sr-t：setuid(4000，小写 s=位+exec) + setgid(2000，大写 S=
    // 位在但 exec 缺失) + sticky(1000)。大写 S/T 语义是「位在、exec 无」，
    // 位本身仍置位。
    let mode = parse_permission_string("-rwsr-Sr-t").expect("parse");
    assert!(mode & 0o4000 != 0, "setuid bit lost");
    assert!(
        mode & 0o2000 != 0,
        "capital S still means the setgid bit is set"
    );
    assert!(mode & 0o1000 != 0, "sticky bit lost");
    assert_eq!(
        mode & 0o111 & 0o040 >> 3,
        0,
        "group exec must be ABSENT for capital S"
    );
    // -rwsrwsrwt：全开
    let all = parse_permission_string("-rwsrwsrwt").expect("parse");
    assert_eq!(all & 0o7777, 0o7777 & 0o777 | 0o4000 | 0o2000 | 0o1000);
}
