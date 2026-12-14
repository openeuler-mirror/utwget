//! http chunked 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

use std::io::Cursor;
use std::io;
use ut_http::chunked::ChunkedReader;

#[cfg(test)]
mod chunked_tests {
    use super::*;

    #[test]
    fn reads_simple_chunked_body() {
        let data = b"5\r\nhello\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        let n = reader.read_to_end(&mut out).unwrap();
        assert_eq!(n, 5);
        assert_eq!(out, b"hello");
    }

    #[test]
    fn rejects_overlong_chunk_size_line() {
        // A chunk-size line with no terminating CRLF that exceeds the cap
        // must error instead of buffering forever (memory-exhaustion DoS).
        let data = vec![b'A'; 16 * 1024];
        let mut cursor = Cursor::new(data);
        let mut reader = ChunkedReader::new(&mut cursor);
        let err = reader.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("too long"),
            "unexpected error: {}",
            err
        );
    }
}

#[cfg(test)]
mod chunked_edge_tests {
    // Edge-case coverage for the protocol-critical chunked decoder
    // (arch 4.4: previously only happy-path + oversized-line were tested).
    use std::io;
use ut_http::chunked::ChunkedReader;
    use std::io::Cursor;

    #[test]
    fn chunk_extensions_are_ignored() {
        // RFC 7230 §4.1.1: chunk-size [ chunk-ext ] — extensions must not
        // corrupt the size parsing.
        let data = b"5;name=value\r\nhello\r\n2;x=\"a;b\"\r\nok\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"hello");
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"ok");
        assert!(reader.read_next_chunk().unwrap().is_none());
    }

    #[test]
    fn trailers_after_last_chunk_are_consumed() {
        // Trailer section after the 0-chunk: the decoder must consume it so
        // the underlying connection is left positioned at the next response
        // (keep-alive correctness).
        let data = b"5\r\nhello\r\n0\r\nX-Sum: 5\r\nX-Note: trailing\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert_eq!(reader.read_next_chunk().unwrap().unwrap(), b"hello");
        assert!(reader.read_next_chunk().unwrap().is_none());
    }

    #[test]
    fn case_insensitive_hex_and_uppercase_sizes() {
        let data = b"1A\r\n0123456789ABCDEFGHIJKLMNOP\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let chunk = reader.read_next_chunk().unwrap().unwrap();
        assert_eq!(chunk, b"0123456789ABCDEFGHIJKLMNOP");
    }

    #[test]
    fn premature_eof_between_chunks_is_an_error() {
        // Connection dies mid-body: must error (the caller maps this to a
        // retryable truncated body), never silently return short data.
        let data = b"A\r\nshort";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        // 0xA = 10 bytes promised, only 5 delivered before EOF: the FIRST
        // read must error, never return the short payload as if complete.
        let err = reader.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn missing_crlf_after_chunk_data_is_an_error() {
        // RFC 7230 §4.1: chunk data MUST be followed by CRLF. Lenient
        // parsing here would mis-frame the next chunk size.
        let data = b"5\r\nhelloXX0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert!(reader.read_next_chunk().is_err());
    }

    #[test]
    fn read_to_end_across_many_chunks() {
        let data = b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.");
    }

    #[test]
    fn invalid_hex_chunk_size_is_an_error() {
        let data = b"zz\r\nhello\r\n0\r\n\r\n";
        let mut cursor = Cursor::new(&data[..]);
        let mut reader = ChunkedReader::new(&mut cursor);
        assert!(reader.read_next_chunk().is_err());
    }
}

#[cfg(test)]
mod max_chunk_size_tests {
    use super::*;
    #[test]
    fn oversized_chunk_size_rejected() {
        // 架构 H-7：16 MiB 上限——0x1000001 = 16MiB+1 必须拒绝
        let data = b"1000001\r\n";
        let mut cur = std::io::Cursor::new(&data[..]);
        let mut r = ChunkedReader::new(&mut cur);
        let err = r.read_next_chunk().unwrap_err();
        assert!(
            err.to_string().contains("chunk size too large"),
            "got: {}",
            err
        );
    }

    #[test]
    fn exactly_max_chunk_size_accepted() {
        // 恰好 16 MiB 合法（但真正读满需要服务器发 16MiB 数据——这里
        // 只验证 size 解析被接受，进入 ReadData 后 EOF 报 UnexpectedEof）
        let data = b"1000000\r\nshort";
        let mut cur = std::io::Cursor::new(&data[..]);
        let mut r = ChunkedReader::new(&mut cur);
        let err = r.read_next_chunk().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
