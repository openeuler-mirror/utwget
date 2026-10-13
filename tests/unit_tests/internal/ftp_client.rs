//! ftp client 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod guard_tests {
    // Inline coverage for the FTP command-injection guard (arch 4.4: the
    // ftp crate previously had zero tests outside ftps.rs EPSV parsing).
    use ut_ftp::validate_ftp_input;

    #[test]
    fn accepts_ordinary_paths_and_names() {
        assert!(validate_ftp_input("pub/docs/report.txt").is_ok());
        assert!(validate_ftp_input("my file.txt").is_ok());
        assert!(validate_ftp_input("a%20b.txt").is_ok());
        assert!(validate_ftp_input("").is_ok()); // empty = CWD to root
    }

    #[test]
    fn rejects_crlf_injection() {
        // FTP commands are CRLF-terminated: embedded CR/LF would let a
        // hostile path append arbitrary commands (e.g. "x\r\nDELE file").
        assert!(validate_ftp_input("x\r\nDELE important").is_err());
        assert!(validate_ftp_input("x\nDELE important").is_err());
        assert!(validate_ftp_input("x\rDELE").is_err());
    }

    #[test]
    fn rejects_null_and_other_control_characters() {
        assert!(validate_ftp_input("x\0y").is_err());
        assert!(validate_ftp_input("\x01").is_err());
        assert!(validate_ftp_input("\x1b[31m").is_err()); // ESC
    }

    #[test]
    fn accepts_high_bytes_and_unicode() {
        // Non-ASCII names are legal (percent-decoded from the URL); only
        // ASCII control characters are rejected.
        assert!(validate_ftp_input("文件.txt").is_ok());
        assert!(validate_ftp_input("café.png").is_ok());
    }
}
