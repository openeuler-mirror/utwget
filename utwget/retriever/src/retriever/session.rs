//! Shared session state (cookie jar / .netrc / HSTS) for cross-worker
//! session adoption.
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility.

// Inherit the parent module's imports and items (child sees private items).
#[allow(unused_imports)]
use super::*;

/// Shared per-session state: cookie jar, .netrc credentials and the HSTS
/// store. Retriever owns these behind `Arc<Mutex<>>`; `session_context()`
/// snapshots the handles and `adopt_session_context()` points a second
/// Retriever at the SAME instances, so parallel recursive workers and
/// concurrent batch workers share login state and persist it on exit
/// (review bug#4 — previously every worker loaded its own copy, cookies
/// received by one worker were invisible to the others, and worker
/// cookies were never saved).
#[derive(Clone)]
pub struct SessionContext {
    /// Shared cookie jar handle.
    pub cookie_jar: std::sync::Arc<std::sync::Mutex<CookieJar>>,
    /// Shared .netrc database handle.
    pub netrc: std::sync::Arc<std::sync::Mutex<NetrcDb>>,
    /// Shared HSTS store handle.
    #[cfg(feature = "hsts")]
    pub hsts: std::sync::Arc<std::sync::Mutex<HstsStore>>,
}

impl Retriever {
    /// Snapshot the session state handles (cookies, netrc, HSTS) for
    /// sharing with other Retrievers.
    pub fn session_context(&self) -> SessionContext {
        SessionContext {
            cookie_jar: self.cookie_jar.clone(),
            netrc: self.netrc.clone(),
            #[cfg(feature = "hsts")]
            hsts: self.hsts.clone(),
        }
    }

    /// Adopt a shared session context: from this point the retriever reads
    /// and writes the SAME cookie jar / netrc / HSTS instances as the
    /// retriever the context was snapshotted from (review bug#4).
    pub fn adopt_session_context(&mut self, ctx: SessionContext) {
        self.cookie_jar = ctx.cookie_jar;
        self.netrc = ctx.netrc;
        #[cfg(feature = "hsts")]
        {
            self.hsts = ctx.hsts;
        }
    }
}
