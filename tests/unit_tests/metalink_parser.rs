//! Unit tests for metalink parser module.
//!
//! Tests for Metalink XML parsing and file info extraction.

use std::io::Cursor;
use ut_metalink::checksum::ChecksumType;
use ut_metalink::MetalinkParser;

#[test]
fn test_metalink_xml_structure() {
    // Basic Metalink XML structure validation —— 调用真实 parser
    //（审查 5-3：此前 9 个用例只对 XML 字面量做 contains 自身断言，
    // 不调用 parser——伪覆盖）。
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0">
  <file name="example.zip">
    <size>1234567</size>
    <url>http://example.com/example.zip</url>
  </file>
</metalink>"#;

    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "example.zip");
    assert_eq!(files[0].size, Some(1234567));
    assert_eq!(files[0].resources.len(), 1);
    assert_eq!(files[0].resources[0].url, "http://example.com/example.zip");
}

#[test]
fn test_metalink_file_name() {
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="test-file.zip">
    <url>http://m/x</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "test-file.zip");
}

#[test]
fn test_metalink_file_size() {
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f.bin">
    <size>1048576</size>
    <url>http://m/f.bin</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files[0].size, Some(1048576));
}

#[test]
fn test_metalink_url_priority() {
    // Metalink can have multiple URLs with different priorities
    //（Metalink3 的属性名是 preference；Metalink4 才是 priority。）
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f">
    <url preference="1">http://mirror1.example.com/file</url>
    <url preference="2">http://mirror2.example.com/file</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    let resources = &files[0].resources;
    assert_eq!(resources.len(), 2);
    assert_eq!(resources[0].url, "http://mirror1.example.com/file");
    assert_eq!(resources[0].preference, Some(1));
    assert_eq!(resources[1].preference, Some(2));
}

#[test]
fn test_metalink_checksum() {
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f">
    <hash type="sha-256">abc123def456</hash>
    <hash type="md5">0123456789abcdef</hash>
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    let hashes = &files[0].hashes;
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes[0].hash_type, ChecksumType::Sha256);
    assert_eq!(hashes[0].expected, "abc123def456");
    assert_eq!(hashes[1].hash_type, ChecksumType::Md5);
    assert_eq!(hashes[1].expected, "0123456789abcdef");
}

#[test]
fn test_metalink_pieces() {
    // Metalink can specify piece hashes for verification
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f">
    <pieces length="1048576" type="sha-1">
      <hash>piece1hash</hash>
      <hash>piece2hash</hash>
    </pieces>
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    let pieces = &files[0].pieces;
    assert_eq!(pieces.len(), 2);
    assert_eq!(pieces[0].length, 1048576);
    assert_eq!(pieces[0].hash_type, ChecksumType::Sha1);
    assert_eq!(pieces[0].hash, "piece1hash");
    assert_eq!(pieces[1].hash, "piece2hash");
}

#[test]
fn test_checksum_types() {
    // 全部支持的哈希类型经真实 parser 解析映射。
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f">
    <hash type="md5">m</hash>
    <hash type="sha-1">s1</hash>
    <hash type="sha-256">s256</hash>
    <hash type="sha-512">s512</hash>
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    let hashes = &files[0].hashes;
    assert_eq!(hashes.len(), 4);
    assert_eq!(hashes[0].hash_type, ChecksumType::Md5);
    assert_eq!(hashes[1].hash_type, ChecksumType::Sha1);
    assert_eq!(hashes[2].hash_type, ChecksumType::Sha256);
    assert_eq!(hashes[3].hash_type, ChecksumType::Sha512);
}

#[test]
fn test_url_protocol_preference() {
    // Prefer HTTPS over HTTP —— parser 解析协议类型（type 缺省按
    // URL scheme 判定）。
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f">
    <url type="http">http://example.com/file</url>
    <url type="https">https://example.com/file</url>
    <url type="ftp">ftp://example.com/file</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    let types: Vec<Option<&str>> = files[0]
        .resources
        .iter()
        .map(|r| r.type_.as_deref())
        .collect();
    assert_eq!(types, vec![Some("http"), Some("https"), Some("ftp")]);
}

#[test]
fn test_metalink_version() {
    // Metalink version 3.0 and 4.0 are common —— 两种版本经真实
    // parser 都能解析。
    let v3 = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="f3">
    <url>http://m/f3</url>
  </file>
</metalink>"#;
    let v4 = r#"<?xml version="1.0"?>
<metalink xmlns="urn:ietf:params:xml:ns:metalink">
  <file name="f4">
    <size>1</size>
    <url>http://m/f4</url>
  </file>
</metalink>"#;
    let files3 = MetalinkParser::parse(Cursor::new(v3)).unwrap();
    assert_eq!(files3[0].name, "f3");
    let files4 = MetalinkParser::parse(Cursor::new(v4)).unwrap();
    assert_eq!(files4[0].name, "f4");
}

#[test]
fn test_metalink_parse_pieces_with_hashes() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0">
  <file name="bigfile.iso">
    <size>3145728</size>
    <hash type="sha-256">aabbccdd</hash>
    <pieces length="1048576" type="sha-1">
      <hash>11111111111111111111</hash>
      <hash>22222222222222222222</hash>
      <hash>33333333333333333333</hash>
    </pieces>
    <url>http://example.com/bigfile.iso</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files.len(), 1);
    let f = &files[0];
    assert_eq!(f.name, "bigfile.iso");
    assert_eq!(f.size, Some(3145728));
    // Full file hash
    assert_eq!(f.hashes.len(), 1);
    assert_eq!(f.hashes[0].hash_type, ChecksumType::Sha256);
    assert_eq!(f.hashes[0].expected, "aabbccdd");
    // Pieces
    assert_eq!(f.pieces.len(), 3);
    assert_eq!(f.pieces[0].length, 1048576);
    assert_eq!(f.pieces[0].hash_type, ChecksumType::Sha1);
    assert_eq!(f.pieces[0].hash, "11111111111111111111");
    assert_eq!(f.pieces[1].hash, "22222222222222222222");
    assert_eq!(f.pieces[2].hash, "33333333333333333333");
}

#[test]
fn test_metalink_parse_no_pieces() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0">
  <file name="small.txt">
    <size>100</size>
    <hash type="md5">abc123</hash>
    <url>http://example.com/small.txt</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files[0].pieces.len(), 0);
    assert_eq!(files[0].hashes.len(), 1);
}

#[test]
fn test_metalink_parse_multiple_checksums() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0">
  <file name="file.zip">
    <size>1000</size>
    <hash type="md5">aaa</hash>
    <hash type="sha-1">bbb</hash>
    <hash type="sha-256">ccc</hash>
    <url>http://example.com/file.zip</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files[0].hashes.len(), 3);
    assert_eq!(files[0].hashes[0].hash_type, ChecksumType::Md5);
    assert_eq!(files[0].hashes[1].hash_type, ChecksumType::Sha1);
    assert_eq!(files[0].hashes[2].hash_type, ChecksumType::Sha256);
}

#[test]
fn test_metalink_parse_extended_checksums() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0">
  <file name="file.zip">
    <size>1000</size>
    <hash type="sha-224">aaa</hash>
    <hash type="sha-384">bbb</hash>
    <hash type="sha-512">ccc</hash>
    <url>http://example.com/file.zip</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files[0].hashes.len(), 3);
    assert_eq!(files[0].hashes[0].hash_type, ChecksumType::Sha224);
    assert_eq!(files[0].hashes[1].hash_type, ChecksumType::Sha384);
    assert_eq!(files[0].hashes[2].hash_type, ChecksumType::Sha512);
}

#[test]
fn test_checksum_type_from_str_all() {
    assert_eq!(
        ("md5").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Md5)
    );
    assert_eq!(
        ("sha-1").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha1)
    );
    assert_eq!(
        ("sha1").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha1)
    );
    assert_eq!(
        ("sha-224").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha224)
    );
    assert_eq!(
        ("sha-256").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha256)
    );
    assert_eq!(
        ("sha-384").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha384)
    );
    assert_eq!(
        ("sha-512").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha512)
    );
    assert_eq!(
        ("SHA-512").parse::<ChecksumType>().ok(),
        Some(ChecksumType::Sha512)
    );
    assert_eq!(("unknown").parse::<ChecksumType>().ok(), None);
}

// ============================================================================
// URL attributes: location / maxconnections (report 8.2-3)
// ============================================================================

#[test]
fn parses_url_location_and_maxconnections_attributes() {
    // Report 8.2-3: location/maxconnections were dropped (always None),
    // disabling --preferred-location mirror sorting.
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org">
  <files>
    <file name="test.iso">
      <resources>
        <url type="http" location="CN" preference="90" maxconnections="2">http://cn.example.com/test.iso</url>
        <url type="http" location="US" preference="80" maxconnections="5">http://us.example.com/test.iso</url>
      </resources>
    </file>
  </files>
</metalink>"#;

    let files = MetalinkParser::parse(std::io::Cursor::new(xml)).expect("parse");
    assert_eq!(files.len(), 1);
    let r = &files[0].resources;
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].location.as_deref(), Some("CN"));
    assert_eq!(r[0].max_connections, Some(2));
    assert_eq!(r[1].location.as_deref(), Some("US"));
    assert_eq!(r[1].max_connections, Some(5));
}

// ============================================================================
// Self-closing element parsing (report 8.2-4)
// ============================================================================

#[test]
fn self_closing_hash_element_does_not_swallow_next_element() {
    // Regression: <hash .../> arrived as Event::Empty but was treated like
    // Start — read_text consumed events until the next End, swallowing the
    // following <url> element entirely.
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org">
  <files>
    <file name="f.iso">
      <size>100</size>
      <hash type="sha256"/>
      <url type="http" preference="1">http://example.com/f.iso</url>
    </file>
  </files>
</metalink>"#;

    let files = MetalinkParser::parse(Cursor::new(xml)).expect("parse");
    assert_eq!(files.len(), 1);
    // The <url> after the self-closing <hash/> must still be parsed.
    assert_eq!(
        files[0].resources.len(),
        1,
        "url element must survive a self-closing <hash/>"
    );
    assert_eq!(files[0].resources[0].url, "http://example.com/f.iso");
}

// ============================================================================
// 审查 §5.2-b：<signature> 元素解析（此前静默丢弃）
// ============================================================================

#[test]
fn signature_element_is_parsed() {
    use ut_metalink::MetalinkParser;

    let xml = r#"<?xml version="1.0"?>
<metalink version="4.0">
  <file name="example.iso">
    <hash type="sha-256">deadbeef</hash>
    <url>http://mirror.example/example.iso</url>
    <signature mediatype="application/pgp-signature">
-----BEGIN PGP SIGNATURE-----
fake
-----END PGP SIGNATURE-----
    </signature>
  </file>
</metalink>"#;

    let files = MetalinkParser::parse(std::io::Cursor::new(xml)).unwrap();
    assert_eq!(files.len(), 1);
    let sig = files[0]
        .signature
        .as_ref()
        .expect("signature must be parsed (was silently dropped)");
    assert_eq!(sig.mediatype, "application/pgp-signature");
    assert!(sig.content.contains("PGP SIGNATURE"));
}

// ============================================================================
// 审查 5-7：XXE / DOCTYPE 回归（防御锚定）
// ============================================================================

/// DOCTYPE + 内部 ENTITY：quick-xml pull 解析器只展开预定义/数字
/// 实体（unescape()）；ENTITY 声明事件（Event::DocType）被忽略——
/// 实体不展开，XXE 结构上不可行。此前全仓无 DOCTYPE/ENTITY 测试。
#[test]
fn xxe_internal_entity_not_expanded() {
    let xml = r#"<?xml version="1.0"?>
<!DOCTYPE metalink [
  <!ENTITY xxe "pwned-content">
]>
<metalink version="3.0">
  <file name="&xxe;.zip">
    <size>1</size>
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml))
        .expect("DOCTYPE must not break parsing");
    assert_eq!(files.len(), 1);
    assert_ne!(
        files[0].name, "pwned-content.zip",
        "internal ENTITY must NOT be expanded (XXE)"
    );
}

/// DOCTYPE + 外部 ENTITY（file://）：不发起文件读取、不展开。
#[test]
fn xxe_external_entity_not_fetched() {
    let xml = r#"<?xml version="1.0"?>
<!DOCTYPE metalink [
  <!ENTITY passwd SYSTEM "file:///etc/passwd">
]>
<metalink version="3.0">
  <file name="f">
    <size>&passwd;</size>
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml))
        .expect("DOCTYPE must not break parsing");
    assert_eq!(files.len(), 1);
    // size 不含 /etc/passwd 的内容（未展开）；数字解析失败 → None。
    assert_eq!(files[0].size, None, "external ENTITY must NOT be fetched");
}

/// 预定义实体（&amp; 等）仍正常展开（防误伤）。
#[test]
fn predefined_entities_still_expand() {
    let xml = r#"<?xml version="1.0"?>
<metalink version="3.0">
  <file name="a&amp;b.xml">
    <url>http://m/f</url>
  </file>
</metalink>"#;
    let files = MetalinkParser::parse(Cursor::new(xml)).unwrap();
    assert_eq!(files[0].name, "a&b.xml");
}
