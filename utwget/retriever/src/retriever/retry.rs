//! Retry loop and backoff scheduling for the retriever.
//!
//! Split from the monolithic `retriever.rs` . Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility. The retry semantics mirror GNU
//! `--random-wait` jitter between retrievals.

use super::Retriever;
use crate::types::{ProtocolState, RetrieveError, RetrieveOutcome};
use crate::utils::is_retryable;
use log::{debug, info};
use std::time::Duration;
use ut_core::url::ParsedUrl;
use ut_core::WgetError;

impl Retriever {
    /// Shared retry loop for `retrieve_with_retry` /
    /// `retrieve_new_chain_with_retry`.
    pub(super) fn retry_loop(
        &mut self,
        url: &str,
        reset_chain: bool,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        if reset_chain {
            self.request.transfer.chain.redirect_count = 0;
            self.request.transfer.chain.output_path = None;
            self.request.transfer.chain.method_suspended = false;
            // 4096 host 后按插入序淘汰，递归爬取的冷 host 被淘汰可
            // 接受：最坏是多一次 401 往返）。
            self.request.transfer.chain.get_method_urls.clear();
            const MAX_BASIC_AUTHED_HOSTS: usize = 4096;
            if self.session.auth.basic_authed_hosts.len() >= MAX_BASIC_AUTHED_HOSTS {
                // HashSet 无序——淘汰任一半数（递归场景冷 host 居多）。
                let to_drop = self.session.auth.basic_authed_hosts.len() / 2;
                let evict: Vec<String> = self
                    .session
                    .auth
                    .basic_authed_hosts
                    .iter()
                    .take(to_drop)
                    .cloned()
                    .collect();
                for h in evict {
                    self.session.auth.basic_authed_hosts.remove(&h);
                }
            }
        }
        let parsed = ParsedUrl::parse(url).map_err(RetrieveError::Protocol)?;
        // count >= opt.tries 永不成立；帮助文本 "0 for unlimited"）。
        // 此前 0..0 会一次都不尝试。
        let max_tries = if self.config.tries == 0 {
            u32::MAX
        } else {
            self.config.tries
        };

        let mut last_error = None;

        for attempt in 0..max_tries {
            // Reset state for each retry attempt (redirect_count etc. should not persist)
            let mut state = ProtocolState {
                retry_count: attempt,
                ..Default::default()
            };

            match self.retrieve_inner(&parsed, &mut state, None) {
                Ok(outcome) => return Ok(outcome),
                Err(e) => {
                    let retryable = is_retryable(&e, &self.config);
                    if retryable && attempt + 1 < max_tries {
                        if !self.request.transfer.transfer_was_decompressed {
                            if let Some(ref out) = self.request.transfer.chain.output_path {
                                if let Ok(md) = std::fs::metadata(out) {
                                    if md.len() > 0 {
                                        debug!("retry resumes from {} bytes", md.len());
                                        self.request.transfer.retry_resume_from = Some(md.len());
                                    }
                                }
                            }
                        }
                        let wait = self.calculate_backoff(attempt);
                        info!("retry {} after {:?}: {}", attempt + 1, wait, e);
                        if self.ctx.stop.interruptible_sleep(wait) {
                            last_error = Some(e);
                            break;
                        }
                        last_error = Some(e);
                        continue;
                    }
                    last_error = Some(e);
                    break;
                }
            }
        }

        Err(
            last_error.unwrap_or(RetrieveError::Protocol(WgetError::Other(
                "unknown error".into(),
            ))),
        )
    }

    ///
    /// - `--waitretry` with retry N (1-based): linear backoff — sleep
    /// N-1 seconds, capped at --waitretry. The previous exponential ×2^attempt schedule diverged from
    /// - otherwise `--wait`: **fixed interval**。
    #[doc(hidden)]
    pub fn calculate_backoff(&self, attempt: u32) -> Duration {
        // number, so count = attempt + 2 for a retry sleep.
        let count = attempt + 2;
        if let Some(waitretry) = self.config.wait_retry {
            let capped_secs = waitretry.as_secs();
            let secs = if count as u64 <= capped_secs {
                count as u64 - 1
            } else {
                capped_secs
            };
            return Duration::from_secs(secs.max(1));
        }
        // 重试（count>1）恒用精确 --wait——随机抖动仅属于检索之间
        self.config.wait.unwrap_or(Duration::ZERO)
    }
}
