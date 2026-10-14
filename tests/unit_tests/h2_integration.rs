// HTTP/2 连接池与多路复用单元测试

use ut_core::url::ParsedUrl;
use ut_core::Config;
use ut_retriever::h2_integration::{
    h2_pool, is_h2_forbidden_header, should_use_http2, ConnectionPool, H2PoolEntry,
};

/// Mock connection for testing pool logic without a real network.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct MockConn {
    id: u32,
    alive: bool,
    /// 协议审查 K2：模拟在途 body 流（驱逐应跳过）。
    inflight: bool,
}

impl H2PoolEntry for MockConn {
    fn has_inflight_work(&self) -> bool {
        self.inflight
    }
}

#[test]
fn test_pool_new_is_empty() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
}

#[test]
fn test_pool_put_and_take() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    let conn = MockConn {
        id: 1,
        alive: true,
        inflight: false,
    };
    pool.put("example.com".to_string(), 443, conn);

    assert_eq!(pool.len(), 1);
    assert!(!pool.is_empty());

    let taken = pool.take("example.com", 443);
    assert!(taken.is_some());
    assert_eq!(taken.unwrap().id, 1);

    // After take, pool is empty
    assert!(pool.is_empty());
}

#[test]
fn test_pool_take_missing_returns_none() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    assert!(pool.take("missing.com", 443).is_none());
}

#[test]
fn test_pool_take_wrong_key_returns_none() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    assert!(pool.take("b.com", 443).is_none());
    // Wrong port
    assert!(pool.take("a.com", 8443).is_none());
}

#[test]
fn test_pool_multiple_hosts() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(8);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "c.com".to_string(),
        8443,
        MockConn {
            id: 3,
            alive: true,
            inflight: false,
        },
    );

    assert_eq!(pool.len(), 3);

    // Each key retrieves its own connection
    assert_eq!(pool.take("b.com", 443).unwrap().id, 2);
    assert_eq!(pool.take("a.com", 443).unwrap().id, 1);
    assert_eq!(pool.take("c.com", 8443).unwrap().id, 3);
    assert!(pool.is_empty());
}

#[test]
fn test_pool_eviction_when_full() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(2);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: false,
        },
    );
    assert_eq!(pool.len(), 2);

    // Adding a third entry should evict one (cache is at capacity)
    pool.put(
        "c.com".to_string(),
        443,
        MockConn {
            id: 3,
            alive: true,
            inflight: false,
        },
    );
    assert_eq!(pool.len(), 2, "pool should not exceed max_entries");

    // The new entry must be present
    assert!(pool.take("c.com", 443).is_some());
}

#[test]
fn test_pool_replace_existing_does_not_evict() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(2);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: false,
        },
    );

    // Replacing an existing key should NOT evict (contains_key check)
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 99,
            alive: true,
            inflight: false,
        },
    );
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.take("a.com", 443).unwrap().id, 99);
    assert_eq!(pool.take("b.com", 443).unwrap().id, 2);
}

#[test]
fn test_pool_clear() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: false,
        },
    );
    assert_eq!(pool.len(), 2);

    pool.clear();
    assert!(pool.is_empty());
    assert!(pool.take("a.com", 443).is_none());
}

#[test]
fn test_pool_max_entries_minimum_one() {
    // max_entries = 0 should be clamped to 1
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(0);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    assert_eq!(pool.len(), 1);
}

#[test]
fn test_pool_take_removes_entry() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(4);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );

    let _ = pool.take("a.com", 443);
    // Second take should return None (entry was removed, not just peeked)
    assert!(pool.take("a.com", 443).is_none());
}

#[test]
fn test_is_h2_forbidden_header() {
    // Connection-specific headers must be dropped
    assert!(is_h2_forbidden_header("connection"));
    assert!(is_h2_forbidden_header("transfer-encoding"));
    assert!(is_h2_forbidden_header("keep-alive"));
    assert!(is_h2_forbidden_header("proxy-connection"));
    assert!(is_h2_forbidden_header("upgrade"));
    assert!(is_h2_forbidden_header("host"));
    assert!(is_h2_forbidden_header("te"));

    // Normal headers are allowed
    assert!(!is_h2_forbidden_header("content-type"));
    assert!(!is_h2_forbidden_header("content-length"));
    assert!(!is_h2_forbidden_header("user-agent"));
    assert!(!is_h2_forbidden_header("accept-encoding"));
    assert!(!is_h2_forbidden_header("cookie"));
    assert!(!is_h2_forbidden_header("set-cookie"));
}

#[test]
fn test_should_use_http2_requires_force_flag() {
    let mut config = Config::default();
    config.http.force_http2 = false;
    let url = ParsedUrl::parse("https://example.com/").unwrap();
    assert!(!should_use_http2(&url, &config));

    config.http.force_http2 = true;
    assert!(should_use_http2(&url, &config));
}

#[test]
fn test_should_use_http2_requires_https() {
    let mut config = Config::default();
    config.http.force_http2 = true;

    // HTTP (not HTTPS) should not use HTTP/2
    let url = ParsedUrl::parse("http://example.com/").unwrap();
    assert!(!should_use_http2(&url, &config));

    // HTTPS should use HTTP/2
    let url = ParsedUrl::parse("https://example.com/").unwrap();
    assert!(should_use_http2(&url, &config));
}

#[test]
fn test_h2_pool_singleton_is_consistent() {
    // The process-wide pool should always return the same instance
    let p1 = h2_pool() as *const _;
    let p2 = h2_pool() as *const _;
    assert_eq!(p1, p2, "h2_pool() must return the same singleton");
}

// =============================================================================
// 协议审查 K2：LRU 驱逐跳过在途 body 流连接
// =============================================================================

#[test]
fn test_pool_eviction_skips_inflight_entries() {
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(2);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: true,
        },
    );
    // 池满：最旧的 a（无在途）被驱逐，在途的 b 存活。
    pool.put(
        "c.com".to_string(),
        443,
        MockConn {
            id: 3,
            alive: true,
            inflight: false,
        },
    );
    assert!(
        pool.take("a.com", 443).is_none(),
        "idle oldest entry should be evicted"
    );
    assert!(
        pool.take("b.com", 443).is_some(),
        "inflight entry must survive eviction"
    );
    assert!(pool.take("c.com", 443).is_some());
}

#[test]
fn test_pool_all_inflight_falls_back_to_lru() {
    // 全部条目在途时退回 LRU 驱逐——容量上界必须仍然成立。
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(2);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: true,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: true,
        },
    );
    pool.put(
        "c.com".to_string(),
        443,
        MockConn {
            id: 3,
            alive: true,
            inflight: false,
        },
    );
    // 审查 P2-3.15：全部在途时不再驱逐（此前退回 LRU 驱逐在途连接，
    // drop 切断其正在消费的 body 流）——容量临时超出为 3。
    assert_eq!(pool.len(), 3, "in-flight entries must NOT be evicted");
    assert!(pool.take("a.com", 443).is_some());
    assert!(pool.take("b.com", 443).is_some());
    assert!(pool.take("c.com", 443).is_some());
}

#[test]
fn test_pool_plain_lru_order_preserved_when_idle() {
    // 无在途时保持原 LRU 语义。
    let pool: ConnectionPool<MockConn> = ConnectionPool::new(2);
    pool.put(
        "a.com".to_string(),
        443,
        MockConn {
            id: 1,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "b.com".to_string(),
        443,
        MockConn {
            id: 2,
            alive: true,
            inflight: false,
        },
    );
    pool.put(
        "c.com".to_string(),
        443,
        MockConn {
            id: 3,
            alive: true,
            inflight: false,
        },
    );
    assert!(pool.take("a.com", 443).is_none());
    assert!(pool.take("b.com", 443).is_some());
    assert!(pool.take("c.com", 443).is_some());
}
