//! Re-export of the shared DNS/SSRF pipeline now owned by `ut-net`.
//!
//! The process-wide cache, the timeout-aware resolver and the private-address
//! classifier live in `ut_net::dns` so the connector (`ut_net::connect`) and
//! every retriever path share one implementation. This module keeps the
//! historical `crate::dns::*` / `ut_retriever::dns::*` paths stable.

pub use ut_net::dns::*;
