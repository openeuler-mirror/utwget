//! ftp listing 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

use ut_ftp::listing::parse_permission_string;

#[cfg(test)]
mod perm_string_tests {
    use ut_ftp::*;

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
