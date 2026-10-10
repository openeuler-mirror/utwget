//! Chunked 传输编码单元测试（ut_http::chunked::ChunkedReader）。
//!
//! 协议审查 C1/C2：chunk-size 严格校验（1*HEXDIG）与裸 LF 帧容忍。

use std::io::Cursor;

use ut_http::chunked::ChunkedReader;

fn read_all(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut cursor = Cursor::new(data);
    let mut reader = ChunkedReader::new(&mut cursor);
    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    Ok(out)
}

// =============================================================================
// 协议审查 C1：chunk-size 按 RFC 1*HEXDIG 严格校验
// =============================================================================

#[test]
fn test_plus_signed_chunk_size_is_rejected() {
    // '+' 号此前被 usize::from_str_radix 宽松接受（RFC 只允许 HEXDIG）。
    let err = read_all(b"+5\r\nhello\r\n0\r\n\r\n").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("invalid chunk size"),
        "got: {}",
        err
    );
}

#[test]
fn test_whitespace_padded_chunk_size_is_rejected() {
    for padded in [
        b" 5\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"5 \r\nhello\r\n0\r\n\r\n",
    ] {
        let err = read_all(padded).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "input: {:?}",
            padded
        );
        assert!(
            err.to_string().contains("invalid chunk size"),
            "got: {}",
            err
        );
    }
}

#[test]
fn test_valid_hex_sizes_still_accepted() {
    // 大小写十六进制与 chunk 扩展不受严格校验影响。
    assert_eq!(
        read_all(b"1A\r\n0123456789ABCDEFGHIJKLMNOP\r\n0\r\n\r\n").unwrap(),
        b"0123456789ABCDEFGHIJKLMNOP"
    );
    assert_eq!(
        read_all(b"5;name=value\r\nhello\r\n0\r\n\r\n").unwrap(),
        b"hello"
    );
}

// =============================================================================
// 协议审查 C2：裸 LF chunk 帧容忍（对齐 wget fd_read_line）
// =============================================================================

#[test]
fn test_bare_lf_chunk_frames_are_tolerated() {
    assert_eq!(read_all(b"5\nhello\n0\n\n").unwrap(), b"hello");
}

#[test]
fn test_mixed_crlf_and_lf_frames_are_tolerated() {
    assert_eq!(
        read_all(b"4\r\nWiki\n5\npedia\r\n0\r\n\r\n").unwrap(),
        b"Wikipedia"
    );
}

#[test]
fn test_missing_terminator_after_chunk_data_is_still_an_error() {
    // 严格性保留：chunk 数据后的终止符既非 CRLF 也非 LF 时必须报错。
    let err = read_all(b"5\r\nhelloXX0\r\n\r\n").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("CRLF"), "got: {}", err);
}
