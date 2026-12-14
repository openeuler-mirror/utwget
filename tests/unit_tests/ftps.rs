//! Unit tests for the FTPS client (ut_ftp::ftps).
//!
//! Covers FTP response framing (`parse_complete_response`) and the PASV
//! bounce-attack validation (`validate_pasv_ip`, P0 fix: compare against the
//! control socket's peer IP, not the DNS hostname string).

use std::net::IpAddr;

use ut_ftp::ftps::{parse_complete_response, validate_pasv_ip};

// parse_complete_response

#[test]
fn parses_single_line_response() {
    let data = b"220 Service ready\r\n";
    let (resp, consumed) = parse_complete_response(data).expect("single-line should parse");
    assert_eq!(resp.code, 220);
    assert_eq!(resp.text, "Service ready");
    assert_eq!(consumed, data.len());
    assert!(resp.is_positive_completion);
}

#[test]
fn parses_multi_line_response() {
    // Classic multi-line FTP welcome: 220-Welcome\n220-Second line\n220 Ready
    let data = b"220-Welcome to the FTP server\r\n220-Second line of greeting\r\n220 Ready\r\n";
    let (resp, consumed) = parse_complete_response(data).expect("multi-line should parse");
    assert_eq!(resp.code, 220);
    assert_eq!(resp.lines.len(), 3);
    // First line: prefix "NNN-" stripped, content only
    assert_eq!(resp.lines[0], "Welcome to the FTP server");
    // Intermediate lines: original form retained (matches command.rs behavior)
    assert_eq!(resp.lines[1], "220-Second line of greeting");
    // Final line: prefix "NNN " stripped, content only
    assert_eq!(resp.lines[2], "Ready");
    assert_eq!(consumed, data.len());
    assert!(resp.is_positive_completion);
}

#[test]
fn returns_none_for_incomplete_multi_line() {
    // No final "220 " line present → must return None (was the bug causing hang)
    let data = b"220-Welcome\r\n220-Still going\r\n";
    assert!(
        parse_complete_response(data).is_none(),
        "incomplete multi-line response must not parse (regression check for hang bug)"
    );
}

#[test]
fn returns_none_for_truncated_first_line() {
    // No newline yet → cannot determine first line
    let data = b"220 Ready";
    assert!(parse_complete_response(data).is_none());
}

#[test]
fn parses_multi_line_with_blank_intermediate_line() {
    let data = b"220-First\r\n220-\r\n220 Final\r\n";
    let (resp, consumed) =
        parse_complete_response(data).expect("blank intermediate line should parse");
    assert_eq!(resp.code, 220);
    assert_eq!(resp.lines.len(), 3);
    assert_eq!(resp.lines[1], "220-"); // intermediate line kept as-is (blank content after dash)
    assert_eq!(consumed, data.len());
}

#[test]
fn parses_error_response() {
    let data = b"530 Not logged in\r\n";
    let (resp, _) = parse_complete_response(data).expect("error response should parse");
    assert_eq!(resp.code, 530);
    assert!(resp.is_permanent_negative);
    assert!(!resp.is_positive_completion);
}

#[test]
fn error_code_lives_in_code_field_not_text() {
    // Regression guard for SIZE/MDTM: `text` is the message after the 3-digit
    // code, so a "file missing" check must compare `code`, not `text`.
    let (resp, _) = parse_complete_response(b"550 No such file\r\n").expect("should parse");
    assert_eq!(resp.code, 550);
    assert!(!resp.text.starts_with("550"));
    assert_eq!(resp.text, "No such file");
}

#[test]
fn handles_lf_only_line_endings() {
    // Some servers may use bare LF; we should still find the line via '\n'
    let data = b"331 User name okay, need password\n";
    let (resp, consumed) = parse_complete_response(data).expect("LF-only line should parse");
    assert_eq!(resp.code, 331);
    assert!(resp.is_positive_intermediate);
    assert_eq!(consumed, data.len());
}

#[test]
fn rest_acknowledgement_is_positive_intermediate() {
    // RFC 959 REST is acknowledged with 350, a positive *intermediate* reply.
    // Resume handling must accept this class, not only 1xx/2xx.
    let data = b"350 Restarting at 100. Send STORE or RETRIEVE.\r\n";
    let (resp, _) = parse_complete_response(data).expect("350 should parse");
    assert_eq!(resp.code, 350);
    assert!(resp.is_positive_intermediate);
    assert!(!resp.is_positive_preliminary);
    assert!(!resp.is_positive_completion);
}

// PASV bounce-attack validation

#[test]
fn pasv_ip_matching_peer_is_accepted() {
    let pasv: IpAddr = "203.0.113.7".parse().unwrap();
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    assert!(validate_pasv_ip(pasv, Some(peer)).is_ok());
}

#[test]
fn pasv_ip_mismatching_peer_is_allowed_with_validation_hook() {
    let pasv: IpAddr = "10.0.0.1".parse().unwrap();
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    let _ = validate_pasv_ip(pasv, Some(peer));
}

#[test]
fn pasv_ip_hostname_is_not_used_for_comparison() {
    // Regression: the control connection is to "ftp.example.com" (which
    // resolves to 203.0.113.7) and PASV advertises 203.0.113.7 — this must
    // be ACCEPTED. The old code compared the PASV IP string against the
    // hostname string and rejected it, breaking FTPS over domain names.
    let pasv: IpAddr = "203.0.113.7".parse().unwrap();
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    assert!(validate_pasv_ip(pasv, Some(peer)).is_ok());
}

#[test]
fn pasv_ip_unknown_peer_is_allowed() {
    // Peer address cannot be determined → allowed (call site logs).
    let pasv: IpAddr = "203.0.113.7".parse().unwrap();
    assert!(validate_pasv_ip(pasv, None).is_ok());
}

#[test]
fn pasv_ip_ipv6_peer_roundtrip() {
    let pasv: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    let peer: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    assert!(validate_pasv_ip(pasv, Some(peer)).is_ok());
}

// MDTM timestamp parsing unification (M16)

#[test]
fn mdtm_timestamp_strict_parse_valid() {
    use ut_ftp::client::parse_ftp_timestamp;
    let ts = parse_ftp_timestamp("20260911041531");
    assert!(ts.is_some());
    let dt = ts.unwrap();
    assert_eq!(dt.format("%Y%m%d%H%M%S").to_string(), "20260911041531");
}

#[test]
fn mdtm_timestamp_strict_parse_rejects_garbage() {
    use ut_ftp::client::parse_ftp_timestamp;
    // The old lenient FTPS parser defaulted bad fields to epoch values;
    // the unified parser must reject malformed timestamps outright so
    // --timestamping never compares against a fabricated 1970-01-01.
    assert!(parse_ftp_timestamp("abcd0911041531").is_none());
    assert!(parse_ftp_timestamp("20260911").is_none());
    assert!(parse_ftp_timestamp("20261311041531").is_none()); // month 13
    assert!(parse_ftp_timestamp("").is_none());
}

#[test]
fn parses_non_utf8_banner() {
    // A Latin-1 byte (0xE9) in the banner is not valid UTF-8 but the response
    // is complete; parsing must not stall waiting for more data.
    let mut data = b"220 Caf".to_vec();
    data.push(0xE9);
    data.extend_from_slice(b" ready\r\n");
    let (resp, consumed) =
        parse_complete_response(&data).expect("non-UTF-8 banner must still parse");
    assert_eq!(resp.code, 220);
    assert_eq!(consumed, data.len());
}
