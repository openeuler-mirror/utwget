//! ftp data_conn 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod pasv_parse_tests {
    // RFC 959 PASV reply framing (arch 4.4).
    use ut_ftp::parse_pasv_response;

    #[test]
    fn parses_parenthesized_form() {
        let addr = parse_pasv_response("227 Entering Passive Mode (127,0,0,1,20,30)").unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:5150"); // 20*256+30
    }

    #[test]
    fn parses_parenless_form() {
        // Old/embedded servers omit the parentheses; wget's parser accepts
        // both (ftp-basic.c digit scan).
        let addr = parse_pasv_response("227 Entering Passive Mode 10,0,0,1,4,1").unwrap();
        assert_eq!(addr.to_string(), "10.0.0.1:1025");
    }

    #[test]
    fn rejects_malformed_replies() {
        assert!(parse_pasv_response("227 whatever").is_err());
        assert!(parse_pasv_response("227 (1,2,3)").is_err()); // too few fields
    }
}
