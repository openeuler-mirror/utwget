//! DNS resolution module.
//!
//! DNS resolution lives in the retriever crate (`retriever/src/dns.rs`),
//! which owns the shared resolver (thread+channel timeout pattern) and the
//! process-wide DNS cache. A pluggable `DnsResolver` trait was defined here
//! historically but was never wired into the connection path; it — together
//! with the `DnsError` enum and the dead `connect_to_host` pipeline in
//! `tcp.rs` — has been removed (审查架构2：net crate 不保留从未接线的
//! 死代码). If pluggable DNS is needed in the future (e.g. DoH/DoT),
//! re-introduce a trait in the retriever's DNS module and inject it there.
