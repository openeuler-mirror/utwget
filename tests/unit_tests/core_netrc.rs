//! Unit tests for .netrc file parsing.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use ut_core::netrc::NetrcDb;

// ============================================================================
// Basic Parsing Tests
// ============================================================================

#[test]
fn test_netrc_new() {
    let db = NetrcDb::new();
    assert!(db.is_empty());
}

#[test]
fn test_parse_single_machine() {
    let content = r#"
machine ftp.example.com
login myuser
password mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
    assert_eq!(creds.password_str(), "mypass");
}

#[test]
fn test_parse_multiple_machines() {
    let content = r#"
machine host1.example.com
login user1
password pass1

machine host2.example.com
login user2
password pass2
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds1 = db.lookup("host1.example.com").unwrap();
    assert_eq!(creds1.username, "user1");

    let creds2 = db.lookup("host2.example.com").unwrap();
    assert_eq!(creds2.username, "user2");
}

#[test]
fn test_parse_with_default() {
    let content = r#"
machine specific.example.com
login specificuser
password specificpass

default
login anonymous
password anon@example.com
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Specific machine should match
    let creds = db.lookup("specific.example.com").unwrap();
    assert_eq!(creds.username, "specificuser");

    // Unknown machine should use default
    let creds = db.lookup("unknown.example.com").unwrap();
    assert_eq!(creds.username, "anonymous");
}

#[test]
fn test_parse_with_account() {
    let content = r#"
machine ftp.example.com
login myuser
password mypass
account myaccount
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    assert!(!db.is_empty());
    // Account is stored but not returned by lookup
}

// ============================================================================
// Lookup Tests
// ============================================================================

#[test]
fn test_lookup_case_insensitive() {
    let content = r#"
machine Example.COM
login myuser
password mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("example.com").unwrap();
    assert_eq!(creds.username, "myuser");

    let creds = db.lookup("EXAMPLE.COM").unwrap();
    assert_eq!(creds.username, "myuser");
}

#[test]
fn test_lookup_no_match() {
    let content = r#"
machine ftp.example.com
login myuser
password mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    assert!(db.lookup("other.com").is_none());
}

#[test]
fn test_lookup_no_match_no_default() {
    let content = r#"
machine ftp.example.com
login myuser
password mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // No default, so unknown host returns None
    assert!(db.lookup("unknown.com").is_none());
}

#[test]
fn test_lookup_missing_password() {
    let content = r#"
machine ftp.example.com
login myuser
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Entry without password should return None
    assert!(db.lookup("ftp.example.com").is_none());
}

#[test]
fn test_lookup_missing_login() {
    let content = r#"
machine ftp.example.com
password mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Entry without login should return None
    assert!(db.lookup("ftp.example.com").is_none());
}

// ============================================================================
// Format Variations Tests
// ============================================================================

#[test]
fn test_parse_with_comments() {
    let content = r#"
# This is a comment
machine ftp.example.com
login myuser
password mypass
# Another comment
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
}

#[test]
fn test_parse_with_whitespace() {
    let content = r#"
machine   ftp.example.com
login   myuser
password   mypass
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
}

#[test]
fn test_parse_with_tabs() {
    let content = "machine\tftp.example.com\nlogin\tmyuser\npassword\tmypass";
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
}

#[test]
fn test_parse_with_quoted_strings() {
    let content = r#"
machine ftp.example.com
login 'my user'
password 'my pass'
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "my user");
    assert_eq!(creds.password_str(), "my pass");
}

#[test]
fn test_parse_empty_lines() {
    let content = r#"

machine ftp.example.com

login myuser

password mypass

"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("ftp.example.com").unwrap();
    assert_eq!(creds.username, "myuser");
}

// ============================================================================
// File Loading Tests
// ============================================================================

#[test]
fn test_load_from_file() {
    // Create a temp netrc file
    let content = r#"
machine test.example.com
login testuser
password testpass
"#;
    let temp_path = std::env::temp_dir().join("utwget_netrc_test.txt");
    fs::write(&temp_path, content).unwrap();
    // Restrict permissions to 0600 so the security check in load_from_file
    // does not reject the file (group/other read bits must be clear).
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        let _ = fs::set_permissions(&temp_path, Permissions::from_mode(0o600));
    }

    let mut db = NetrcDb::new();
    db.load_from_file(&temp_path).unwrap();

    let creds = db.lookup("test.example.com").unwrap();
    assert_eq!(creds.username, "testuser");

    // Cleanup
    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_load_from_file_nonexistent() {
    // 代码审查 S7 修复后，.netrc 不存在时返回 Ok(()) 静默跳过
    // （与 GNU wget 行为一致：~/.netrc 不存在不是错误）。
    let mut db = NetrcDb::new();
    let path = PathBuf::from("/nonexistent/path/netrc");

    let result = db.load_from_file(&path);
    assert!(
        result.is_ok(),
        "nonexistent .netrc should be silently skipped, got: {:?}",
        result
    );
}

// ============================================================================
// Macro Definition Tests
// ============================================================================

#[test]
fn test_parse_with_macdef() {
    let content = r#"
machine ftp.example.com
login myuser
password mypass
macdef mymacro
cd /pub
get file.txt
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Macros are stored but not returned by lookup
    assert!(!db.is_empty());
}

// ============================================================================
// Edge Cases
// ============================================================================

#[test]
fn test_parse_empty_content() {
    let mut db = NetrcDb::new();
    db.load_from_str("");

    assert!(db.is_empty());
}

#[test]
fn test_parse_only_comments() {
    let content = r#"
# Comment 1
# Comment 2
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    assert!(db.is_empty());
}

#[test]
fn test_parse_only_default() {
    let content = r#"
default
login anonymous
password anon@example.com
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Default should match any host
    let creds = db.lookup("any.example.com").unwrap();
    assert_eq!(creds.username, "anonymous");
}

#[test]
fn test_load_from_str_clears_previous() {
    let mut db = NetrcDb::new();

    db.load_from_str("machine a.com\nlogin user\npassword pass");
    assert!(db.lookup("a.com").is_some());

    db.load_from_str("machine b.com\nlogin user\npassword pass");
    assert!(db.lookup("a.com").is_none());
    assert!(db.lookup("b.com").is_some());
}

#[test]
fn test_multiple_defaults() {
    // Only one default should be used (the last one)
    let content = r#"
default
login user1
password pass1

default
login user2
password pass2
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    let creds = db.lookup("unknown.com").unwrap();
    assert_eq!(creds.username, "user2");
}

#[test]
fn test_machine_without_credentials() {
    let content = r#"
machine ftp.example.com
"#;
    let mut db = NetrcDb::new();
    db.load_from_str(content);

    // Machine without login/password should not match
    assert!(db.lookup("ftp.example.com").is_none());
}

// ============================================================================
// macdef 宏体到空行为止（审查 §4.1）
// ============================================================================

#[test]
fn macdef_does_not_swallow_following_entries() {
    use ut_core::netrc::NetrcDb;

    // netrc 规范：macdef 宏体以空行结束；规范文件在宏体后有空行，
    // 其后的 machine 条目必须照常解析（此前宏体吞到 EOF）。
    let content = "machine a.example.com login ua password pa\n\
                   macdef upload\n  put file.txt\n  quit\n\
                   \n\
                   machine b.example.com login ub password pb\n";
    let mut db = NetrcDb::new();
    db.load_from_str(content);
    // macdef 之后的 machine 条目必须仍然可查（此前被宏体吞掉）。
    let b = db
        .lookup("b.example.com")
        .expect("entry after macdef must survive");
    assert_eq!(b.username, "ub");
}

// ============================================================================
// 双引号 token（审查 §4.1 低危）
// ============================================================================

#[test]
fn netrc_double_quoted_tokens_parse() {
    use ut_core::netrc::NetrcDb;

    let content = "machine h.example.com login \"my user\" password \"my pass\"\n";
    let mut db = NetrcDb::new();
    db.load_from_str(content);
    let creds = db.lookup("h.example.com").expect("quoted token entry");
    assert_eq!(creds.username, "my user");
    assert_eq!(creds.password_str(), "my pass");
}
