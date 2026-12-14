//! Unit tests for retriever URL queue module.
//!
//! Tests for URL queue push/pop, visited marking, and URL deduplication.

use ut_retriever::*;

// ========== UrlQueue basic tests ==========

#[test]
fn test_url_queue_new() {
    let queue = UrlQueue::new(None);
    assert!(queue.is_empty());
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.visited_count(), 0);
}

#[test]
fn test_url_queue_new_with_max_depth() {
    let queue = UrlQueue::new(Some(3));
    assert!(queue.is_empty());
    assert_eq!(queue.len(), 0);
}

// ========== UrlQueue push/pop tests ==========

#[test]
fn test_url_queue_push_pop_single() {
    let mut queue = UrlQueue::new(None);
    queue.push(QueueEntry {
        url: "http://example.com/".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    assert!(!queue.is_empty());
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.visited_count(), 1);

    let entry = queue.pop();
    assert!(entry.is_some());
    let entry = entry.unwrap();
    assert_eq!(entry.url, "http://example.com/");
    assert_eq!(entry.depth, 0);
    assert!(entry.expect_html);
    assert!(!entry.expect_css);

    assert!(queue.is_empty());
    assert_eq!(queue.len(), 0);
    // visited_count should still be 1 after pop
    assert_eq!(queue.visited_count(), 1);
}

#[test]
fn test_url_queue_push_pop_multiple() {
    let mut queue = UrlQueue::new(None);

    // Push multiple entries
    for i in 0..5 {
        queue.push(QueueEntry {
            redirect_count: 0,
            inline_requisite: false,
            url: format!("http://example.com/page{}.html", i),
            referer: Some("http://example.com/".to_string()),
            depth: 1,
            expect_html: true,
            expect_css: false,
            redirect_follow: false,
        });
    }

    assert_eq!(queue.len(), 5);

    // Pop all entries (FIFO order)
    for i in 0..5 {
        let entry = queue.pop().unwrap();
        assert_eq!(entry.url, format!("http://example.com/page{}.html", i));
    }

    assert!(queue.is_empty());
}

#[test]
fn test_url_queue_pop_empty() {
    let mut queue = UrlQueue::new(None);
    assert!(queue.pop().is_none());
}

// ========== URL deduplication tests ==========

#[test]
fn test_url_queue_dedup_exact_match() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Push same URL again - should be ignored
    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: Some("http://other.com/".to_string()),
        depth: 1,
        expect_html: false,
        expect_css: true,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Only one entry should be in queue
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.visited_count(), 1);
}

#[test]
fn test_url_queue_dedup_fragment() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // URL with fragment should be considered the same
    queue.push(QueueEntry {
        url: "http://example.com/page.html#section".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Only one entry should be in queue
    assert_eq!(queue.len(), 1);
}

#[test]
fn test_url_queue_dedup_different_fragments() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html#section1".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Different fragment but same base URL
    queue.push(QueueEntry {
        url: "http://example.com/page.html#section2".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Only one entry should be in queue
    assert_eq!(queue.len(), 1);
}

#[test]
fn test_url_queue_dedup_whitespace() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // URL with leading/trailing whitespace should be considered the same
    queue.push(QueueEntry {
        url: "  http://example.com/page.html  ".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Only one entry should be in queue
    assert_eq!(queue.len(), 1);
}

#[test]
fn test_url_queue_different_urls_not_deduped() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page1.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    queue.push(QueueEntry {
        url: "http://example.com/page2.html".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Both entries should be in queue
    assert_eq!(queue.len(), 2);
}

// ========== Max depth tests ==========

#[test]
fn test_url_queue_max_depth_exceeded() {
    let mut queue = UrlQueue::new(Some(2));

    // Depth 0 - should be added
    queue.push(QueueEntry {
        url: "http://example.com/".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Depth 1 - should be added
    queue.push(QueueEntry {
        url: "http://example.com/page1.html".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Depth 2 - should be added (equal to max_depth)
    queue.push(QueueEntry {
        url: "http://example.com/page2.html".to_string(),
        referer: None,
        depth: 2,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Depth 3 - should NOT be added (exceeds max_depth)
    queue.push(QueueEntry {
        url: "http://example.com/page3.html".to_string(),
        referer: None,
        depth: 3,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    assert_eq!(queue.len(), 3);
}

#[test]
fn test_url_queue_no_max_depth() {
    let mut queue = UrlQueue::new(None);

    // Any depth should be allowed
    for depth in 0..=100 {
        queue.push(QueueEntry {
            redirect_count: 0,
            inline_requisite: false,
            url: format!("http://example.com/page{}.html", depth),
            referer: None,
            depth,
            expect_html: true,
            expect_css: false,
            redirect_follow: false,
        });
    }

    assert_eq!(queue.len(), 101);
}

// ========== is_visited tests ==========

#[test]
fn test_url_queue_is_visited_after_push() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    assert!(queue.is_visited("http://example.com/page.html"));
    assert!(!queue.is_visited("http://example.com/other.html"));
}

#[test]
fn test_url_queue_is_visited_with_fragment() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // URL with fragment should also be considered visited
    assert!(queue.is_visited("http://example.com/page.html#section"));
}

#[test]
fn test_url_queue_is_visited_after_pop() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    queue.pop();

    // URL should still be marked as visited after pop
    assert!(queue.is_visited("http://example.com/page.html"));
}

// ========== mark_visited tests ==========

#[test]
fn test_url_queue_mark_visited() {
    let mut queue = UrlQueue::new(None);

    queue.mark_visited("http://example.com/excluded.html");

    assert!(queue.is_visited("http://example.com/excluded.html"));
    // URL should not be in queue (only in blacklist)
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.visited_count(), 1);
}

#[test]
fn test_url_queue_mark_visited_prevents_push() {
    let mut queue = UrlQueue::new(None);

    queue.mark_visited("http://example.com/page.html");

    // Pushing the same URL should be ignored
    queue.push(QueueEntry {
        url: "http://example.com/page.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    assert_eq!(queue.len(), 0);
}

// ========== clear tests ==========

#[test]
fn test_url_queue_clear() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page1.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    queue.push(QueueEntry {
        url: "http://example.com/page2.html".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    assert_eq!(queue.len(), 2);
    assert_eq!(queue.visited_count(), 2);

    queue.clear();

    assert!(queue.is_empty());
    assert_eq!(queue.visited_count(), 0);
    assert!(!queue.is_visited("http://example.com/page1.html"));
}

// ========== visited_count tests ==========

#[test]
fn test_url_queue_visited_count() {
    let mut queue = UrlQueue::new(None);

    assert_eq!(queue.visited_count(), 0);

    queue.push(QueueEntry {
        url: "http://example.com/page1.html".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });
    assert_eq!(queue.visited_count(), 1);

    queue.push(QueueEntry {
        url: "http://example.com/page2.html".to_string(),
        referer: None,
        depth: 1,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });
    assert_eq!(queue.visited_count(), 2);

    // Duplicate should not increase count
    queue.push(QueueEntry {
        url: "http://example.com/page1.html".to_string(),
        referer: None,
        depth: 2,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });
    assert_eq!(queue.visited_count(), 2);

    // mark_visited should increase count
    queue.mark_visited("http://example.com/page3.html");
    assert_eq!(queue.visited_count(), 3);
}

// ========== QueueEntry tests ==========

#[test]
fn test_queue_entry_clone() {
    let entry = QueueEntry {
        redirect_count: 0,
        inline_requisite: false,
        url: "http://example.com/".to_string(),
        referer: Some("http://referer.com/".to_string()),
        depth: 2,
        expect_html: true,
        expect_css: false,
        redirect_follow: false,
    };

    let cloned = entry.clone();
    assert_eq!(entry.url, cloned.url);
    assert_eq!(entry.referer, cloned.referer);
    assert_eq!(entry.depth, cloned.depth);
    assert_eq!(entry.expect_html, cloned.expect_html);
    assert_eq!(entry.expect_css, cloned.expect_css);
}

// ========== FIFO order tests ==========

#[test]
fn test_url_queue_fifo_order() {
    let mut queue = UrlQueue::new(None);

    // Push URLs in order
    let urls = [
        "http://example.com/first.html",
        "http://example.com/second.html",
        "http://example.com/third.html",
    ];

    for url in &urls {
        queue.push(QueueEntry {
            url: url.to_string(),
            referer: None,
            depth: 0,
            expect_html: true,
            expect_css: false,
            redirect_count: 0,
            inline_requisite: false,
            redirect_follow: false,
        });
    }

    // Pop should return in same order (FIFO)
    for url in &urls {
        let entry = queue.pop().unwrap();
        assert_eq!(entry.url, *url);
    }
}

// ========== Edge cases ==========

#[test]
fn test_url_queue_empty_url() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // Empty URL should still be added
    assert_eq!(queue.len(), 1);
    assert!(queue.is_visited(""));
}

#[test]
fn test_url_queue_fragment_only() {
    let mut queue = UrlQueue::new(None);

    queue.push(QueueEntry {
        url: "http://example.com/page.html#".to_string(),
        referer: None,
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });

    // URL ending with # should be normalized
    assert!(queue.is_visited("http://example.com/page.html"));
    assert!(queue.is_visited("http://example.com/page.html#"));
}

// Redirect hop counting in recursive queue

#[test]
fn queue_entry_tracks_redirect_count() {
    use ut_retriever::{QueueEntry, UrlQueue};

    // Seed entry: zero hops.
    let seed = QueueEntry::new("http://a.com/start".into(), None, 0);
    assert_eq!(seed.redirect_count, 0);

    // Redirect re-queue carries an incremented count — the value the crawl
    // loop checks against --max-redirect (previously the field did not
    // exist and redirect chains were unbounded).
    let redirected = QueueEntry {
        url: "http://a.com/final".into(),
        referer: Some("http://a.com/start".into()),
        depth: 0,
        expect_html: true,
        expect_css: false,
        redirect_count: seed.redirect_count + 1,
        inline_requisite: false,
        redirect_follow: false,
    };
    assert_eq!(redirected.redirect_count, 1);

    let mut q = UrlQueue::new(Some(5));
    q.push(redirected);
    let popped = q.pop().unwrap();
    assert_eq!(popped.redirect_count, 1);
}

// 默认端口归一 + -p 第二 pseudo-level

#[test]
fn normalize_strips_default_port() {
    use ut_retriever::url_queue::UrlQueue;
    let mut q = UrlQueue::new(None);
    q.push(ut_retriever::QueueEntry::new(
        "http://example.com:80/page".into(),
        None,
        0,
    ));
    // http://x:80/page 与 http://x/page 同一资源（blacklist 去重生效）。
    assert!(q.is_visited("http://example.com/page"));
    assert!(!q.is_visited("http://example.com:443/page"));
}

#[test]
fn inline_requisite_oversteps_two_pseudo_levels() {
    use ut_retriever::{QueueEntry, UrlQueue};
    let mut q = UrlQueue::new(Some(1));
    q.push(QueueEntry {
        url: "http://x/a".into(),
        referer: None,
        depth: 1,
        expect_html: false,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: false,
        redirect_follow: false,
    });
    q.push(QueueEntry {
        url: "http://x/b".into(),
        referer: None,
        depth: 2,
        expect_html: false,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: true,
        redirect_follow: false,
    });
    q.push(QueueEntry {
        url: "http://x/c".into(),
        referer: None,
        depth: 3,
        expect_html: false,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: true,
        redirect_follow: false,
    });
    q.push(QueueEntry {
        url: "http://x/d".into(),
        referer: None,
        depth: 4,
        expect_html: false,
        expect_css: false,
        redirect_count: 0,
        inline_requisite: true,
        redirect_follow: false,
    });
    // depth 1（普通）、depth 2/3（-p inline，md+1 与 md+2）入队；
    let mut got = Vec::new();
    while let Some(e) = q.pop() {
        got.push(e.url);
    }
    assert!(got.contains(&"http://x/a".to_string()));
    assert!(got.contains(&"http://x/b".to_string()));
    assert!(
        got.contains(&"http://x/c".to_string()),
        "md+2 requisite must pass"
    );
    assert!(
        !got.contains(&"http://x/d".to_string()),
        "md+3 must be rejected"
    );
}

#[test]
fn registry_and_queue_share_url_key_space() {
    use std::path::Path;
    use ut_retriever::url_queue;
    use ut_retriever::DownloadRegistry;

    let mut reg = DownloadRegistry::new();
    reg.register_download("HTTP://Example.com:80/a/page#frag", Path::new("page"));
    // Registry canonicalizes scheme case, default port and fragment...
    assert!(reg.is_downloaded("http://example.com/a/page"));
    // ...identically to the queue normalizer.
    assert_eq!(
        url_queue::normalize("HTTP://Example.com:80/a/page#frag"),
        "http://example.com/a/page"
    );
}
