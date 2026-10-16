//! Shared parser for the `content` attribute of
//! `<meta http-equiv="refresh">` elements.
//!
//! Both the download-side extractor and the rewrite-side `-k` converter use
//! this single parser so their notion of "the refresh URL" cannot drift.

/// Byte span of the URL inside a meta-refresh `content` value, excluding any
/// surrounding quotes and leading whitespace.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MetaRefresh {
    pub start: usize,
    pub end: usize,
}

impl MetaRefresh {
    /// The URL slice within the original content string.
    pub(crate) fn url<'a>(&self, content: &'a str) -> &'a str {
        &content[self.start..self.end]
    }
}

/// Locate the URL in a meta-refresh `content` value (e.g. `0; url=foo.html`
/// or `5; URL='foo.html'`). Returns `None` when there is no non-empty URL.
pub(crate) fn parse(content: &str) -> Option<MetaRefresh> {
    let lower = content.to_ascii_lowercase();
    let url_idx = lower.find("url=")?;
    let mut i = url_idx + 4;
    // Skip whitespace between `url=` and the value.
    while i < content.len() && content.as_bytes()[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= content.len() {
        return None;
    }

    let (start, end) = match content.as_bytes()[i] {
        quote @ (b'"' | b'\'') => {
            let s = i + 1;
            match content[s..].find(quote as char) {
                Some(rel) => (s, s + rel),
                None => (s, content.len()),
            }
        }
        _ => {
            let s = i;
            let rel = content[s..].find(|c: char| c == ';' || c.is_whitespace());
            (s, rel.map(|r| s + r).unwrap_or(content.len()))
        }
    };

    let raw = &content[start..end];
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Narrow the span to the trimmed URL.
    let lead = raw.len() - raw.trim_start().len();
    let trail = raw.len() - raw.trim_end().len();
    Some(MetaRefresh {
        start: start + lead,
        end: end - trail,
    })
}
