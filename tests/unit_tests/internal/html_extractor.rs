//! html extractor 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod extractor_tests {
    // Inline coverage for the recursive-download driver (arch 4.4: the
    // html crate previously had zero inline tests) and for the multi-
    // attribute harvest added with the wget tag_url_attributes alignment.
    use std::io::Cursor;
    use ut_html::types::ContentExtractor;
    use ut_html::url_position::{ExtractOptions, LinkType};
    use ut_html::HtmlExtractor;

    fn extract(html: &str) -> Vec<ut_html::url_position::UrlPosition> {
        let opts = ExtractOptions::default();
        let base = "http://example.com/dir/page.html";
        HtmlExtractor
            .extract_urls(&mut Cursor::new(html.as_bytes()), base, &opts)
            .expect("extraction failed")
    }

    #[test]
    fn harvests_every_url_attribute_of_a_tag() {
        // img has src/lowsrc/href in wget's tag_url_attributes — all three
        // must be collected (previously only src).
        let links = extract(r#"<img src="a.png" lowsrc="b.png" href="c.png">"#);
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        assert!(urls.contains(&"a.png"), "missing src: {:?}", urls);
        assert!(urls.contains(&"b.png"), "missing lowsrc: {:?}", urls);
        assert!(urls.contains(&"c.png"), "missing href: {:?}", urls);
    }

    #[test]
    fn form_action_and_input_src_are_harvested() {
        let links = extract(r#"<form action="/submit"><input type="image" src="btn.png"></form>"#);
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        assert!(urls.contains(&"/submit"), "missing form action: {:?}", urls);
        assert!(urls.contains(&"btn.png"), "missing input src: {:?}", urls);
    }

    #[test]
    fn table_background_and_video_poster_and_src() {
        let links = extract(
            r#"<table background="tbl.png"><td background="td.png"></td><video src="v.mp4" poster="p.jpg"></video><audio src="a.mp3"></audio></table>"#,
        );
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        for expect in ["tbl.png", "td.png", "v.mp4", "p.jpg", "a.mp3"] {
            assert!(urls.contains(&expect), "missing {}: {:?}", expect, urls);
        }
    }

    #[test]
    fn javascript_data_and_fragment_are_skipped() {
        let links = extract(
            r##"<a href="javascript:void(0)">j</a><img src="data:image/png;base64,AAA"><a href="#top">f</a>"##,
        );
        assert!(links.is_empty(), "unexpected links: {:?}", links);
    }

    #[test]
    fn relative_links_are_classified_relative() {
        let links = extract(r#"<a href="next.html">n</a>"#);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].link_type, LinkType::Relative);
    }

    #[test]
    fn meta_robots_nofollow_flags_descendants() {
        let links = extract(r#"<meta name="robots" content="nofollow"><a href="x.html">x</a>"#);
        assert_eq!(links.len(), 1);
        assert!(links[0].meta_disallow_follow);
    }

    #[test]
    fn base_is_emitted_as_basehref() {
        let links = extract(r#"<base href="http://cdn.example.com/"><a href="x.png">x</a>"#);
        let base = links.iter().find(|l| l.link_type == LinkType::BaseHref);
        assert!(base.is_some(), "base href not emitted: {:?}", links);
    }
}
