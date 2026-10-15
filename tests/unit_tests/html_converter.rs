//! Unit tests for HTML link converter — relative path construction.
//!
//! Tests `relative_path()` which computes a relative path from the
//! `construct_relative()` (convert.c:411-447). This is essential for
//! `--convert-links` to produce working offline-browsable links.

use std::path::Path;

use ut_html::converter::relative_path;

#[test]
fn test_same_directory() {
    let result = relative_path(Path::new("example.com"), Path::new("example.com/page.html"));
    assert_eq!(result, "page.html");
}

#[test]
fn test_subdirectory() {
    // 从父目录指向子目录：无需 `..`
    let result = relative_path(
        Path::new("example.com"),
        Path::new("example.com/sub/page.html"),
    );
    assert_eq!(result, "sub/page.html");
}

#[test]
fn test_parent_directory() {
    // 从子目录指向父目录：需要 `..`
    let result = relative_path(
        Path::new("example.com/sub"),
        Path::new("example.com/page.html"),
    );
    assert_eq!(result, "../page.html");
}

#[test]
fn test_sibling_directory() {
    // 从一个子目录指向另一个子目录：需要 `../other/`
    let result = relative_path(
        Path::new("example.com/sub"),
        Path::new("example.com/other/page.html"),
    );
    assert_eq!(result, "../other/page.html");
}

#[test]
fn test_deep_nesting() {
    // 深层嵌套：共享前缀 `a`，源还需上溯 2 级 (b, c)
    let result = relative_path(
        Path::new("example.com/a/b/c"),
        Path::new("example.com/a/x/y.html"),
    );
    assert_eq!(result, "../../x/y.html");
}

// Fragment preservation in link conversion

#[test]
fn convert_preserves_fragment_on_local_links() {
    // page1.html links to page2.html#section; page2 downloaded. After -k,
    // the link must become page2.html#section (fragment re-attached).
    let dir = std::env::temp_dir().join(format!("conv_frag_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html = br#"<html><body><a href="http://x.com/page2.html#section">go</a></body></html>"#;
    std::fs::write(dir.join("page2.html"), b"<html>p2</html>").unwrap();
    let in_path = dir.join("page1.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/page2.html".to_string(),
        "page2.html".to_string(),
    );

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page1.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        converted.contains("#section"),
        "fragment must survive conversion, got: {}",
        converted
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// --convert-file-only basename rewriting

#[test]
fn convert_file_only_rewrites_basename_only() {
    let dir = std::env::temp_dir().join(format!("conv_fo_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html = br#"<html><body><a href="http://x.com/deep/dir/page2.html">go</a></body></html>"#;
    let in_path = dir.join("page1.html");
    std::fs::write(&in_path, html).unwrap();
    std::fs::write(dir.join("page2.html"), b"<html>p2</html>").unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    // Local file is at the FLAT dir root, not deep/dir/.
    url_to_local.insert(
        "http://x.com/deep/dir/page2.html".to_string(),
        "page2.html".to_string(),
    );

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: true,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page1.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        converted.contains(r#"href="http://x.com/deep/dir/page2.html""#),
        "same-basename link must keep original URL, got: {}",
        converted
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_file_only_grafts_basename_onto_original_url() {
    // -E 重命名场景：URL basename "page" 与本地 basename "page.html"
    // 不同 → 本地 basename 嫁接回原 URL 目录（目录保留）。
    let dir = std::env::temp_dir().join(format!("conv_fo2_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html = br#"<html><body><a href="http://x.com/deep/dir/page">go</a></body></html>"#;
    let in_path = dir.join("page1.html");
    std::fs::write(&in_path, html).unwrap();
    std::fs::write(dir.join("page.html"), b"<html>p</html>").unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/deep/dir/page".to_string(),
        "page.html".to_string(),
    );

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: true,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page1.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        converted.contains(r#"href="http://x.com/deep/dir/page.html""#),
        "local basename must be grafted onto the original URL directory, got: {}",
        converted
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// 共享 URL_ATTR_MAP：全部 (tag, attr) 组合参与转换

#[test]
fn convert_rewrites_all_attributes_from_shared_map() {
    // 回归：转换器旧属性表是提取器的缩水副本且每 tag 只取第一个属性——
    // video[src]、audio[src]、img[lowsrc]、table[background] 等被下载
    // 却不被 -k 转换，离线浏览损坏。现在转换器与提取器共享
    // types::URL_ATTR_MAP，且遍历该 tag 的全部属性。
    let dir = std::env::temp_dir().join(format!("conv_map_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html = b"<html><body>\
        <video src=\"http://x.com/v.mp4\"></video>\
        <audio src=\"http://x.com/a.mp3\"></audio>\
        <img src=\"http://x.com/i.png\" lowsrc=\"http://x.com/lo.png\">\
        <table background=\"http://x.com/t.png\"><td background=\"http://x.com/c.png\"></td></table>\
        <applet codebase=\"http://x.com/app/\"></applet>\
        </body></html>";
    std::fs::write(dir.join("v.mp4"), b"v").unwrap();
    std::fs::write(dir.join("a.mp3"), b"a").unwrap();
    std::fs::write(dir.join("i.png"), b"i").unwrap();
    std::fs::write(dir.join("lo.png"), b"l").unwrap();
    std::fs::write(dir.join("t.png"), b"t").unwrap();
    std::fs::write(dir.join("c.png"), b"c").unwrap();
    let in_path = dir.join("page.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    for (u, l) in [
        ("http://x.com/v.mp4", "v.mp4"),
        ("http://x.com/a.mp3", "a.mp3"),
        ("http://x.com/i.png", "i.png"),
        ("http://x.com/lo.png", "lo.png"),
        ("http://x.com/t.png", "t.png"),
        ("http://x.com/c.png", "c.png"),
    ] {
        url_to_local.insert(u.to_string(), l.to_string());
    }

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    for remote in [
        "http://x.com/v.mp4",
        "http://x.com/a.mp3",
        "http://x.com/i.png",
        "http://x.com/lo.png",
        "http://x.com/t.png",
        "http://x.com/c.png",
    ] {
        assert!(
            !converted.contains(remote),
            "{} must be rewritten to a local path, got: {}",
            remote,
            converted
        );
    }
    assert!(converted.contains("v.mp4") && converted.contains("lo.png"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_does_not_touch_meta_or_base_href() {
    // meta[content] 与 base[href] 在选择器中仅为命中后跳过/移除：
    // meta content 是条件 URL（提取侧判定 http-equiv refresh），
    // 盲改会损坏 meta 标签。
    let dir = std::env::temp_dir().join(format!("conv_mb_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html = b"<html><head>\
        <base href=\"http://x.com/dir/\">\
        <meta http-equiv=\"refresh\" content=\"5; url=http://x.com/next.html\">\
        </head><body>ok</body></html>";
    let in_path = dir.join("page.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/next.html".to_string(),
        "next.html".to_string(),
    );

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        converted.contains("<base href=\"http://x.com/dir/\">"),
        "base href must survive: {}",
        converted
    );
    assert!(
        !converted.contains("url=http://x.com/next.html") && converted.contains("next.html"),
        "meta refresh URL must be converted to a relative path: {}",
        converted
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_links_preserves_latin1_bytes() {
    use ut_html::LinkConverter;

    // latin-1（ISO-8859-1）页面：0xC0-0xFF 高位字节 + meta charset 声明。
    let mut html = b"<html><head><meta charset=\"iso-8859-1\"></head><body>".to_vec();
    html.extend_from_slice(&[0xC9, 0xC0]); // ÉÀ in latin-1
    html.extend_from_slice(b"<a href=\"page2.html\">link</a></body></html>");
    html.extend_from_slice(&[0xC8]); // È in latin-1

    let dir = std::env::temp_dir().join(format!("utwget_51a_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("page.html");
    std::fs::write(&path, &html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/page2.html".to_string(),
        "page2.html".to_string(),
    );
    let converter = LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let out = std::fs::read(&path).unwrap();
    // 字节保真：latin-1 高位字节原样保留（此前 from_utf8_lossy 替换为
    // U+FFFD）；链接正确改写为相对路径。
    assert!(
        out.windows(2).any(|w| w == [0xC9, 0xC0]),
        "latin-1 bytes must survive conversion, got: {:02x?}",
        &out[..out.len().min(80)]
    );
    assert!(
        !out.windows(3).any(|w| w == [0xEF, 0xBF, 0xBD]),
        "no U+FFFD replacement chars allowed"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("http://x.com/page2.html") && text.contains("href=\""),
        "link converted to relative path: {}",
        text
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skip_attribute_does_not_abort_remaining_url_attributes() {
    // 第一个 URL 属性为 javascript: 时 continue 到下一属性——此前
    // return Ok(()) 退出整个元素处理器，同 tag 其余 URL 属性
    // （如 <video src="javascript:.." poster="..."> 的 poster）不再
    // 转换。
    let dir = std::env::temp_dir().join(format!("conv_skip_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let html =
        br#"<html><body><video src="javascript:void(0)" poster="http://x.com/poster.png"></video></body></html>"#;
    std::fs::write(dir.join("poster.png"), b"png").unwrap();
    let in_path = dir.join("page.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/poster.png".to_string(),
        "poster.png".to_string(),
    );

    let converter = ut_html::LinkConverter::new();
    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    converter
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        !converted.contains("http://x.com/poster.png"),
        "poster (second URL attribute) must be converted despite the skipped src, got: {}",
        converted
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_rewrites_srcset_and_style_only_elements() {
    // A `<source>` with only `srcset` and a `<div>` with only `style` carry
    // URLs but have no mapped URL attribute; they must still be converted.
    let dir = std::env::temp_dir().join(format!("conv_srcset_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let html = br#"<html><body>
<picture><source srcset="http://x.com/a.webp 1x"></picture>
<div style="background:url(http://x.com/bg.png)">x</div>
</body></html>"#;
    let in_path = dir.join("page.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert("http://x.com/a.webp".to_string(), "a.webp".to_string());
    url_to_local.insert("http://x.com/bg.png".to_string(), "bg.png".to_string());

    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    ut_html::LinkConverter::new()
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    assert!(
        !converted.contains("http://x.com/a.webp"),
        "srcset URL must be converted, got: {converted}"
    );
    assert!(
        converted.contains("a.webp"),
        "srcset must point at the local file, got: {converted}"
    );
    assert!(
        !converted.contains("http://x.com/bg.png"),
        "style URL must be converted, got: {converted}"
    );
    assert!(
        converted.contains("bg.png"),
        "style url() must point at the local file, got: {converted}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn convert_rewrites_quoted_meta_refresh_url() {
    let dir = std::env::temp_dir().join(format!("conv_meta_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let html = br#"<html><head><meta http-equiv="refresh" content='0; url="http://x.com/next.html"'></head></html>"#;
    let in_path = dir.join("page.html");
    std::fs::write(&in_path, html).unwrap();

    let mut url_to_local = std::collections::HashMap::new();
    url_to_local.insert(
        "http://x.com/next.html".to_string(),
        "next.html".to_string(),
    );

    let opts = ut_html::ConvertOptions {
        convert_to_relative: true,
        convert_file_only: false,
        nullify_base: false,
        backup_converted: false,
    };
    ut_html::LinkConverter::new()
        .convert_links_with_base(
            in_path.to_str().unwrap(),
            &url_to_local,
            &opts,
            Some("http://x.com/page.html"),
        )
        .unwrap();

    let converted = std::fs::read_to_string(&in_path).unwrap();
    // The rewriter re-serializes the attribute, so the inner quotes appear as
    // `&quot;`; the converted URL must be intact and the tail uncorrupted.
    assert!(
        converted.contains("next.html"),
        "meta refresh must contain the converted URL, got: {converted}"
    );
    assert!(
        converted.contains("url=&quot;") && converted.contains("&quot;"),
        "meta refresh must keep the quoting around the URL, got: {converted}"
    );
    assert!(
        !converted.contains("htmls") && !converted.contains(".htmls"),
        "meta refresh rewrite must not corrupt the tail, got: {converted}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
