//! Retry loop and backoff scheduling for the retriever.
//!
//! Split from the monolithic `retriever.rs` (arch review §3.1). Declared
//! as a CHILD module of `retriever` so `Retriever`'s private fields remain
//! accessible without widening visibility. The retry semantics mirror GNU
//! wget retr.c: `--tries` loop, `--waitretry` linear backoff,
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
                let evict: Vec<String> = self
                    .basic_authed_hosts
                    .iter()
                    .take(to_drop)
                    .cloned()
                    .collect();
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
                        // 审查 P2-3.20：退避 sleep 可被停机请求打断
                        // （Ctrl-C 即时响应，此前 --wait 3600 的退避睡
                        // 满全程）；打断即不再重试。
                        if crate::stop::interruptible_sleep(wait) {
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

    /// Sleep between retry attempts, mirroring GNU wget's
    /// sleep_between_retrievals (retr.c:1333-1375):
    ///
    /// - `--waitretry` with retry N (1-based): linear backoff — sleep
    ///   N-1 seconds, capped at --waitretry. The previous exponential
    ///   ×2^attempt schedule diverged from wget's documented linear
    ///   behavior.
    /// - otherwise `--wait`: **fixed interval**（审查 §4.3-M4/L1：GNU
    ///   retr.c:1355-1359 重试（count>1）用精确 `--wait`，`--random-wait`
    ///   的 [0.5×wait, 1.5×wait) 抖动只作用于 count==1 的**检索之间**
    ///   等待——递归循环的 per-URL 等待（recursive.rs run_worker_loop）
    ///   已实现该抖动；此前本函数把抖动错误应用到每次重试）。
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
        // 重试（count>1）恒用精确 --wait——随机抖动仅属于检索之间
        // 的等待（retr.c:1355-1359 `if (!opt.random_wait || count > 1)`）。
        self.config.wait.unwrap_or(Duration::ZERO)
    }
}

/// 审查 §4.3-M4/L1：重试退避语义回归。
#[cfg(test)]
mod backoff_tests {
    use super::Retriever;
    use crate::progress_port::NoopProgress;
    use std::sync::Arc;
    use ut_core::Config;

    fn r(config: Config) -> Retriever {
        Retriever::new(Arc::new(config), Box::new(NoopProgress))
    }

    #[test]
    fn retry_backoff_uses_exact_wait_not_jitter() {
        // GNU retr.c:1355-1359：重试（count>1）用精确 --wait；抖动只
        // 作用于检索之间的等待（递归循环已实现）。
        let config = Config {
            wait: Some(std::time::Duration::from_secs(7)),
            random_wait: true,
            // Config 默认 wait_retry=Some(10s)（GNU init.c:479）——
            // 本用例验证 --wait 分支，显式清空。
            wait_retry: None,
            ..Default::default()
        };
        let retriever = r(config);
        assert_eq!(
            retriever.calculate_backoff(0),
            std::time::Duration::from_secs(7)
        );
        assert_eq!(
            retriever.calculate_backoff(3),
            std::time::Duration::from_secs(7)
        );
    }

    #[test]
    fn waitretry_linear_backoff_unchanged() {
        let config = Config {
            wait_retry: Some(std::time::Duration::from_secs(10)),
            ..Default::default()
        };
        let retriever = r(config);
        // count = attempt + 2：attempt 0 → 1s，attempt 2 → 3s，
        // 超过 waitretry 封顶 10s。
        assert_eq!(
            retriever.calculate_backoff(0),
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            retriever.calculate_backoff(2),
            std::time::Duration::from_secs(3)
        );
        assert_eq!(
            retriever.calculate_backoff(20),
            std::time::Duration::from_secs(10)
        );
    }
}
