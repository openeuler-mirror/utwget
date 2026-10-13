use ut_core::types::Scheme;
use ut_core::HstsStore;

#[test]
fn hsts_add_from_header_and_upgrade() {
    let mut store = HstsStore::new();
    // Parse a standard STS header
    store.add_from_header("example.com", 443, "max-age=31536000; includeSubDomains");
    // HTTP should be upgraded to HTTPS
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Http),
        Scheme::Https
    );
    // Subdomain should also be upgraded
    assert_eq!(
        store.should_upgrade("sub.example.com", 443, Scheme::Http),
        Scheme::Https
    );
    // HTTPS stays HTTPS
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Https),
        Scheme::Https
    );
    // Unrelated host is not upgraded
    assert_eq!(
        store.should_upgrade("other.com", 443, Scheme::Http),
        Scheme::Http
    );
}

#[test]
fn hsts_max_age_zero_removes() {
    let mut store = HstsStore::new();
    store.add_from_header("example.com", 443, "max-age=3600");
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Http),
        Scheme::Https
    );
    // max-age=0 deletes the entry
    store.add_from_header("example.com", 443, "max-age=0");
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Http),
        Scheme::Http
    );
}

#[test]
fn hsts_missing_max_age_ignored() {
    let mut store = HstsStore::new();
    store.add_from_header("example.com", 443, "includeSubDomains");
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Http),
        Scheme::Http
    );
}

#[test]
fn hsts_case_insensitive_directives() {
    let mut store = HstsStore::new();
    store.add_from_header("example.com", 443, "Max-Age=3600; INCLUDESUBDOMAINS");
    assert_eq!(
        store.should_upgrade("sub.example.com", 443, Scheme::Http),
        Scheme::Https
    );
}

// HSTS policies are keyed by host+port (wget hsts.c): a policy received on
// one port must not upgrade requests to a different port on the same host.
#[test]
fn hsts_port_keyed() {
    let mut store = HstsStore::new();
    store.add_from_header("example.com", 8443, "max-age=3600");
    // Same port: upgraded.
    assert_eq!(
        store.should_upgrade("example.com", 8443, Scheme::Http),
        Scheme::Https
    );
    // Different port on the same host: no policy applies.
    assert_eq!(
        store.should_upgrade("example.com", 443, Scheme::Http),
        Scheme::Http
    );
}
