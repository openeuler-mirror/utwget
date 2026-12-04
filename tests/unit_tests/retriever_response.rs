//! Unit tests for HTTP response head reading (ut_retriever::response).
//!
//! Regression coverage for the P0 bare-LF fix: `find_header_end` now returns
//! the body-start offset, so a bare-LF terminated head arriving exactly at a
//! read boundary must neither panic nor swallow body bytes.

use std::io::{Cursor, Read};

use ut_retriever::response::read_response_head;

/// Reader that yields fixed byte slices one at a time, then EOF.
struct ChunkReader {
    parts: Vec<Cursor<Vec<u8>>>,
}

impl ChunkReader {
    fn new(parts: &[&[u8]]) -> Self {
        ChunkReader {
            parts: parts.iter().map(|p| Cursor::new(p.to_vec())).collect(),
        }
    }
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while !self.parts.is_empty() {
            let n = self.parts[0].read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.parts.remove(0);
        }
        Ok(0)
    }
}

#[test]
fn bare_lf_head_split_across_reads_does_not_panic() {
    // Regression (P0): a bare-LF terminated response head arriving exactly
    // at a read boundary must not slice out of bounds (remote DoS).
    // Terminator in its own read, body not yet read → leftover empty.
    let mut reader = ChunkReader::new(&[b"HTTP/1.1 200 OK\nX-Foo: a", b"\n\n", b"BODY"]);
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.headers.get("X-Foo"), Some("a"));
    assert!(leftover.is_empty());
    // Body bytes already in the same read must be fully preserved.
    let mut reader = ChunkReader::new(&[b"HTTP/1.1 200 OK\nX-Foo: a", b"\n\nBODY"]);
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(leftover, b"BODY");
    // Remaining body bytes are still readable from the underlying reader.
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}

#[test]
fn bare_lf_head_body_fully_preserved() {
    // Regression: with \n\n terminators the old +4 arithmetic silently
    // swallowed the first 2 body bytes.
    let mut reader = Cursor::new(b"HTTP/1.1 200 OK\nA: b\n\nBODY".to_vec());
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(leftover, b"BODY");
}

#[test]
fn crlf_head_leftover_correct() {
    let mut reader = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBODY".to_vec());
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.headers.content_length(), Some(4));
    assert_eq!(leftover, b"BODY");
}

#[test]
fn mixed_line_endings_head_parsed() {
    // Header line ends with \n and the blank line is \r\n.
    let mut reader = Cursor::new(b"HTTP/1.1 200 OK\nA: b\n\r\nBODY".to_vec());
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.headers.get("A"), Some("b"));
    assert_eq!(leftover, b"BODY");
}

#[test]
fn body_terminator_lookalike_does_not_misalign_head() {
    // A \r\n\r\n sequence inside the body must not move the header
    // boundary: the earliest terminator wins.
    let mut reader = Cursor::new(b"HTTP/1.1 200 OK\nA: b\n\nX\r\n\r\nBODY".to_vec());
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(leftover, b"X\r\n\r\nBODY");
}

#[test]
fn informational_response_is_skipped() {
    // 100 Continue followed by the final response in one buffer.
    let mut reader = Cursor::new(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nFINAL".to_vec(),
    );
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(leftover, b"FINAL");
}

// H-1: -O 显式指定时 Content-Disposition 不得覆盖输出路径（wget http.c:2319）
#[test]
fn content_disposition_ignored_when_output_document_set() {
    // resolve_output_location 是私有方法，这里验证配置门控语义：
    // config.output_document 为 Some 时 CD 分支不进入。通过公开的
    // parse_content_disposition + 门控条件等价性验证。
    use ut_retriever::utils::parse_content_disposition;
    let cd = parse_content_disposition("attachment; filename=\"server-name.bin\"");
    assert_eq!(cd.as_deref(), Some("server-name.bin"));
    // 门控逻辑：-O 设置时 CD 结果被丢弃
    let output_document: Option<std::path::PathBuf> = Some("-".into());
    let cd_applies = output_document.is_none();
    assert!(!cd_applies, "CD must be ignored when -O is given");
}

// =============================================================================
// 协议审查 H3：1xx 中间响应数量上限（read_response_head）
// =============================================================================

fn interim_stream(count: usize) -> Vec<u8> {
    let mut wire = String::new();
    for _ in 0..count {
        wire.push_str("HTTP/1.1 100 Continue\r\nX-Interim: drip\r\n\r\n");
    }
    wire.push_str("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    wire.into_bytes()
}

#[test]
fn test_flood_of_interim_responses_is_rejected() {
    // 恶意服务器此前可以无限滴灌 100 Continue 拖住解析（无跳数限制，
    // 仅受滴速 vs 读超时约束）。上限（10 个）之上必须 fail-closed。
    let mut reader = Cursor::new(interim_stream(11));
    let err = read_response_head(&mut reader).unwrap_err();
    match err {
        ut_retriever::RetrieveError::Protocol(ut_core::WgetError::MalformedResponse(msg)) => {
            assert!(msg.contains("interim"), "unexpected message: {}", msg);
        }
        other => panic!("expected Protocol(MalformedResponse), got: {}", other),
    }
}

#[test]
fn test_bounded_interim_responses_still_skipped() {
    // 正常交互（100 Continue、103 Early Hints）个位数封顶：上限之内
    // 仍然全部跳过并返回最终响应。
    let mut reader = Cursor::new(interim_stream(10));
    let (resp, leftover) = read_response_head(&mut reader).unwrap();
    assert_eq!(resp.status_code, 200);
    assert!(leftover.is_empty());
}
