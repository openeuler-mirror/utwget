//! Retry loop and backoff scheduling for the retriever.
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility. The retry semantics mirror GNU
//! wget retr.c: `--tries` loop, `--waitretry` linear backoff,
//! `--random-wait` jitter between retrievals.

use rand::Rng;
use log::{debug, info};
use std::time::Duration;
use ut_core::{WgetError};
use ut_core::url::ParsedUrl;
use crate::types::{ProtocolState, RetrieveError, RetrieveOutcome};
use crate::utils::{is_retryable};
use super::Retriever;


impl Retriever {
    /// Shared retry loop for `retrieve_with_retry` /
    /// `retrieve_new_chain_with_retry`.
    pub(crate) fn retry_loop(
        &mut self,
        url: &str,
        reset_chain: bool,
    ) -> Result<RetrieveOutcome, RetrieveError> {
        if reset_chain {
            self.chain_redirect_count = 0;
            self.chain_output_path = None;
            // A fresh chain also starts with an unsuspended method (wget
            // retr.c SUSPEND_METHOD scope is one retrieve_url chain).
            self.redirect_method_suspended = false;
            // 审查 §4.6-L29：两个集合在递归爬取下无界增长。与方法挂起
            // 记忆同生命周期（链级）——链开始时清空 redirect 集合；
            // basic_authed_hosts 保留 wget 的会话级语义但封顶（超过
            // 4096 host 后按插入序淘汰，递归爬取的冷 host 被淘汰可
            // 接受：最坏是多一次 401 往返）。
            self.redirect_get_method_urls.clear();
            const MAX_BASIC_AUTHED_HOSTS: usize = 4096;
            if self.basic_authed_hosts.len() >= MAX_BASIC_AUTHED_HOSTS {
                // HashSet 无序——淘汰任一半数（递归场景冷 host 居多）。
                let to_drop = self.basic_authed_hosts.len() / 2;
                let evict: Vec<String> =
                    self.basic_authed_hosts.iter().take(to_drop).cloned().collect();
                for h in evict {
                    self.basic_authed_hosts.remove(&h);
                }
            }
        }
        let parsed = ParsedUrl::parse(url).map_err(RetrieveError::Protocol)?;
        // wget 语义：--tries=0 表示无限重试（retr.c 中 opt.tries==0 时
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
                        // 审查 §4.3-M1：重试续传——GNU http.c:4395-4408
                        // 重试（count>1）从上次收到的字节继续（restval =
                        // hstat.len）；此前每次重试从头截断重下，弱网 +
                        // --tries=20 传输量可达 20×。数据流式落盘，文件
                        // 大小即已接收字节；gzip 解压传输的落盘是解压后
                        // 尺寸（Range 不适用，维持从头重下）。
                        if !self.transfer_was_decompressed {
                            if let Some(ref out) = self.chain_output_path {
                                if let Ok(md) = std::fs::metadata(out) {
                                    if md.len() > 0 {
                                        debug!("retry resumes from {} bytes", md.len());
                                        self.retry_resume_from = Some(md.len());
                                    }
                                }
                            }
                        }
                        let wait = self.calculate_backoff(attempt);
                        info!("retry {} after {:?}: {}", attempt + 1, wait, e);
                        std::thread::sleep(wait);
                        last_error = Some(e);
                        continue;
                    }
                    last_error = Some(e);
                    break;
                }
            }
        }

        Err(last_error.unwrap_or(RetrieveError::Protocol(
            WgetError::Other("unknown error".into()),
        )))
    }


    /// Sleep between retry attempts, mirroring GNU wget's
    /// sleep_between_retrievals (retr.c:1333-1375):
    ///
    /// - `--waitretry` with retry N (1-based): linear backoff — sleep
    ///   N-1 seconds, capped at --waitretry. The previous exponential
    ///   ×2^attempt schedule diverged from wget's documented linear
    ///   behavior.
    /// - otherwise `--wait`: fixed interval; with `--random-wait` a
    ///   random duration in [0.5×wait, 1.5×wait] (the previous jitter of
    ///   0..500 ms bore no relation to the configured wait).
    pub(crate) fn calculate_backoff(&self, attempt: u32) -> Duration {
        // `attempt` is 0-based here; wget's `count` is the 1-based retry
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
        if let Some(wait) = self.config.wait {
            if !self.config.random_wait {
                return wait;
            }
            // random_float() in wget yields [0, 1): 0.5 + r ∈ [0.5, 1.5).
            let r: f64 = rand::thread_rng().gen_range(0.0..1.0);
            let secs = (0.5 + r) * wait.as_secs_f64();
            return Duration::from_secs_f64(secs);
        }
        Duration::ZERO
    }
}
