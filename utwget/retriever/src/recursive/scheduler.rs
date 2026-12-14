//! 递归下载引擎的调度子模块（审查 4.2a 拆分）。
//!
//! `ActiveGuard`（并行 worker 活跃计数 RAII）、`WorkerShared`（共享
//! 状态）与 `run_worker_loop`（串行内联与并行 worker 的唯一主循环）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use log::{debug, warn};
use ut_core::url::ParsedUrl;
use ut_core::{Config, RobotParser};
use ut_html::css_extractor::CssExtractor;
use ut_html::html_extractor::HtmlExtractor;

use crate::retriever::Retriever;
use crate::types::RetrieveOutcome;
use crate::url_queue::{QueueEntry, UrlQueue};

use super::filters::passes_acc_rej_rules;
use super::robots::check_robots_parallel;
use super::{
    descend_and_enqueue_into, log_rejected_url_static, OutcomeKind, OutcomeSnapshot,
    SpiderOutcomeCallback,
};

/// RAII guard for the parallel-recursive `active_count` atomic: decrements
/// on drop, so EVERY exit path of the worker loop body (quota break,
/// visited/robots continue, retrieve error, normal completion) reliably
/// decrements the counter. A leak would keep active_count > 0 forever, and
/// all workers would then spin in the queue-empty wait loop instead of
/// exiting (process hang).
///
/// The matching INCREMENT does NOT happen here: it is performed inside the
/// queue-lock critical section together with the pop (see the worker loop).
/// Incrementing at guard-construction time left a window where the URL was
/// already popped but active_count was still 0, so another worker could
/// observe "queue empty && active_count == 0" and exit for good, losing
/// every URL the popped entry would have pushed (lost subtrees, review
/// bug#1).
///
/// 审查 §3.2：drop 时附带 `notify_all` ——活跃 worker 减员同样是等待方
/// 需要感知的事件（队列空但 active>0 的 worker 在等减员或 push）。
struct ActiveGuard<'a>(&'a AtomicUsize, Option<&'a Condvar>);

impl<'a> ActiveGuard<'a> {
    /// Wrap a counter whose increment ALREADY happened (atomically with the
    /// queue pop, under the queue lock). The guard only decrements on drop.
    fn adopted(counter: &'a AtomicUsize, cv: Option<&'a Condvar>) -> ActiveGuard<'a> {
        ActiveGuard(counter, cv)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
        if let Some(cv) = self.1 {
            cv.notify_all();
        }
    }
}

/// Test-only accessor exercising the private [`ActiveGuard`] from the
/// integration test suite (`tests/unit_tests/recursive_parallel.rs`).
/// Simulates the production sequence — increment (as the worker loop does
/// atomically with the pop) followed by a decrement-on-drop guard.
#[doc(hidden)]
pub fn test_guard(counter: &AtomicUsize) -> impl Drop + '_ {
    counter.fetch_add(1, Ordering::Relaxed);
    ActiveGuard::adopted(counter, None)
}

pub(super) struct WorkerShared {
    /// 共享 URL 队列（blacklist 去重 + 深度限制）。
    pub(super) queue: Arc<Mutex<UrlQueue>>,
    /// 队列条件变量：push/减员通知，消除忙轮询。
    pub(super) queue_cv: Arc<Condvar>,
    /// 正在处理 URL 的 worker 数（bug#1 不变量：自增与 pop 同临界区）。
    pub(super) active_count: Arc<AtomicUsize>,
    /// 任一下载失败 / 超过 --max-redirect / quota 触发 → Error。
    pub(super) error_flag: Arc<AtomicBool>,
    /// 至少一个 URL 被下载（含 304 命中，§3.2-L27）。
    pub(super) any_downloaded: Arc<AtomicBool>,
    /// 共享 robots.txt 内容（host:port → 内容/None）。
    pub(super) robots_store: Arc<Mutex<HashMap<String, Option<String>>>>,
    /// 共享 robots 解析器（装载所有 host 的规则）。
    pub(super) robots_parser: Arc<Mutex<RobotParser>>,
    /// 克隆到 worker 的配置（串行内联时即主 retriever 的配置）。
    pub(super) config: Arc<Config>,
    /// --no-parent 参照点（起始 URL）。
    pub(super) start_url_parsed: Arc<ParsedUrl>,
    /// 递归深度上限（--level）。
    pub(super) max_depth: Option<u32>,
    /// 重定向链上限（--max-redirect）。
    pub(super) max_redirect: u32,
    /// 审查 P1-2.2：检索间全局节流器——所有 worker 共享同一实例，
    /// 聚合请求率 = 1/wait（此前 per-worker sleep 是 N/wait）。
    pub(super) throttle: Arc<crate::throttle::RetrievalThrottle>,
}

/// 单个 worker 的主循环——串行（`num_workers == 1`，主线程内联执行，
/// 保留 CLI 进度显示）与并行（每线程一个 Retriever）唯一实现。
///
/// 调用方须已完成共享装配：`set_shared_registry`（跨 worker 去重）、
/// `set_shared_downloaded`（bug#2 会话配额）；并行 worker 另需
/// `adopt_session_context`（bug#4 会话共享）。
pub(super) fn run_worker_loop(
    retriever: &mut Retriever,
    html_extractor: &HtmlExtractor,
    css_extractor: &CssExtractor,
    shared: &WorkerShared,
    stats_bytes: Arc<AtomicU64>,
    stats_files: Arc<AtomicU64>,
    mut spider_cb: Option<&mut SpiderOutcomeCallback>,
) {
    loop {
        // Pop next URL from shared queue. The
        // active_count increment happens in the SAME
        // critical section as the pop (review bug#1):
        // incrementing later at guard-construction time
        // let another worker observe "queue empty &&
        // active_count == 0" between the two, exit for
        // good, and lose every URL the popped entry was
        // about to push (lost subtrees with -j >= 2).
        // Relaxed ordering suffices: the queue mutex's
        // release/acquire edge orders the increment
        // before any other worker's empty-queue
        // observation.
        // 审查 §3.2：pop 与等待在同一个锁上——队列为空
        // 且仍有活跃 worker 时在 Condvar 上等待 push/
        // 减员通知（250ms 超时兜底），替代旧 10ms 忙
        // 轮询。谓词在锁内复查，保持 bug#1 的不变量。
        let entry = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                match q.pop() {
                    Some(e) => {
                        shared.active_count.fetch_add(1, Ordering::Relaxed);
                        break Some(e);
                    }
                    None => {
                        if shared.active_count.load(Ordering::Relaxed) == 0 {
                            // No workers are processing;
                            // queue is truly done.
                            break None;
                        }
                        let (guard, _) = shared
                            .queue_cv
                            .wait_timeout(q, std::time::Duration::from_millis(250))
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        q = guard;
                    }
                }
            }
        };

        let Some(entry) = entry else {
            break;
        };

        // RAII guard: decrement on EVERY exit path of the
        // loop body (quota break, visited/robots continue,
        // retrieve error, normal completion). The previous
        // manual fetch_sub at the end of the loop was
        // skipped by three early-exit paths, permanently
        // inflating active_count and hanging all workers
        // in the queue-empty wait loop above. The matching
        // increment already happened atomically with the
        // pop; drop notifies waiters.
        let _active = ActiveGuard::adopted(&shared.active_count, Some(&shared.queue_cv));

        let url_str = entry.url.clone();

        // Check quota (session-wide total, review bug#2)
        if let Some(quota) = shared.config.quota {
            if retriever.session_downloaded() >= quota {
                warn!("quota exceeded, stopping");
                // 审查 §3.2-L28：quota 触发置 Error，
                // 与串行路径统一（wget QUOTEXC → exit 1）。
                shared.error_flag.store(true, Ordering::Relaxed);
                break;
            }
        }

        // Check if visited (download registry)
        if retriever.download_registry().is_visited(&url_str) {
            continue;
        }

        // Check robots (shared store + parser across
        // workers; fetch on first encounter per host:port)
        // 审查 §3.2-M6：与串行路径统一——start URL
        //（depth 0）豁免 robots（wget 只在
        // download_child 里查 robots）；重定向 target
        // 豁免重过滤（§3.2-M7）。此前并行路径对种子
        // URL 也查 robots，被禁时整个爬取静默空转。
        if entry.depth > 0
            && !entry.redirect_follow
            && !check_robots_parallel(
                &url_str,
                &shared.config,
                &shared.robots_store,
                &shared.robots_parser,
                retriever,
            )
        {
            debug!("URL not allowed by filter/robots: {}", url_str);
            log_rejected_url_static(&shared.config, &url_str, "not allowed by filter/robots");
            continue;
        }

        // Check accept/reject filters (-A/-R/--accept-regex/
        // --reject-regex/-D/-I/-X). P0 fix: the parallel
        // path previously skipped the CompositeFilter
        // entirely, so workers downloaded URLs the user
        // explicitly excluded. The sequential path applies
        // the same check; both mirror wget's
        // download_child filtering (recur.c:695-720).
        // The start URL (depth 0) and redirect targets
        // (§3.2-M7) are exempt, like wget.
        if entry.depth > 0
            && !entry.redirect_follow
            && !passes_acc_rej_rules(
                retriever.url_filter(),
                &url_str,
                entry.depth,
                &shared.config,
            )
        {
            debug!("URL filtered out: {}", url_str);
            log_rejected_url_static(
                &shared.config,
                &url_str,
                "filtered by accept/reject patterns",
            );
            continue;
        }

        // Download
        // 完全合一：此 match 是串行/并行唯一的 outcome 处理（spider
        // 模式不下钻 = 原串行语义；304 计入 any_downloaded = 两路
        // 统一后的 wget 语义）。
        let report = |cb: &mut Option<&mut SpiderOutcomeCallback>, snap: OutcomeSnapshot| {
            if let Some(cb) = cb.as_deref_mut() {
                cb(&snap.url, &snap);
            }
        };
        // 审查 P1-2.2：检索前等待到下一节拍——所有 worker 共享同一
        // 节流器，聚合请求率 = 1/wait（此前 per-worker sleep 在循环
        // 尾部，N 个 worker 各自独立等待，聚合率 ≈ N/wait）。
        // 被过滤/robots 拒绝的 URL 不检索，不消耗节拍。
        shared.throttle.acquire();
        match retriever.retrieve_new_chain_with_retry(&url_str) {
            Ok(RetrieveOutcome::Success(body_result)) => {
                shared.any_downloaded.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::Success,
                    },
                );
                // 架构 #7：累加下载统计
                stats_bytes.fetch_add(body_result.bytes_read, std::sync::atomic::Ordering::Relaxed);
                stats_files.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // 审查 §4.6-M14 补完：spider 模式与常规模式都下钻——
                // wget --spider 取回文档解析链接、逐个检查子 URL（body
                // 走内存）；此前不下钻使递归 spider 止步于种子 URL。
                if body_result.local_file.is_some() || body_result.body_mem.is_some() {
                    let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    descend_and_enqueue_into(
                        body_result.local_file.as_deref(),
                        body_result.body_mem.as_deref(),
                        &url_str,
                        &entry,
                        &mut q,
                        shared.max_depth,
                        &shared.config,
                        &shared.start_url_parsed,
                        html_extractor,
                        css_extractor,
                    );
                    // 唤醒等队列的 worker。
                    shared.queue_cv.notify_all();
                }
            }
            Ok(RetrieveOutcome::NotModified) => {
                // §3.2-L27/R5：304 计入 any_downloaded（wget
                // `-N --mirror` 全 304 → exit 0），并从本地副本下钻。
                shared.any_downloaded.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::NotModified,
                    },
                );
                let local = retriever.download_registry().get_local(&url_str).cloned();
                if let Some(lpath) = local {
                    let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    descend_and_enqueue_into(
                        Some(&lpath),
                        None,
                        &url_str,
                        &entry,
                        &mut q,
                        shared.max_depth,
                        &shared.config,
                        &shared.start_url_parsed,
                        html_extractor,
                        css_extractor,
                    );
                    shared.queue_cv.notify_all();
                }
            }
            Ok(RetrieveOutcome::Redirected(target)) => {
                let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                // Arch 6.3-4: count redirect hops and enforce
                // --max-redirect (a server returning an unbounded chain
                // of distinct redirect URLs would never terminate).
                let next_hops = entry.redirect_count + 1;
                if next_hops <= shared.max_redirect {
                    if !q.is_visited(&target) {
                        q.push(QueueEntry {
                            url: target,
                            referer: Some(url_str.clone()),
                            depth: entry.depth,
                            expect_html: entry.expect_html,
                            expect_css: entry.expect_css,
                            redirect_count: next_hops,
                            inline_requisite: false,
                            redirect_follow: true,
                        });
                        // 唤醒等队列的 worker。
                        shared.queue_cv.notify_all();
                    }
                } else {
                    warn!(
                        "max redirects ({}) exceeded following {} -- not re-queuing {}",
                        shared.max_redirect, url_str, target
                    );
                    shared.error_flag.store(true, Ordering::Relaxed);
                }
            }
            Ok(RetrieveOutcome::SpiderOnly) => {
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::SpiderOnly,
                    },
                );
                // 审查 §4.3-M6：-nc 命中已存在文件后仍下钻——GNU
                // recur.c 对 noclobber 命中的本地文件照常解析入队。
                // 此前 SpiderOnly 不提取链接，镜像/补抓场景被跳过页面
                // 的子链接不跟进；304 路径反而正确下钻，行为不对称。
                if let Some(local) = retriever.chain_output_path() {
                    if local.exists() {
                        let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                        descend_and_enqueue_into(
                            Some(&local),
                            None,
                            &url_str,
                            &entry,
                            &mut q,
                            shared.max_depth,
                            &shared.config,
                            &shared.start_url_parsed,
                            html_extractor,
                            css_extractor,
                        );
                        shared.queue_cv.notify_all();
                    }
                }
            }
            Err(e) => {
                warn!("error retrieving {}: {}", url_str, e);
                shared.error_flag.store(true, Ordering::Relaxed);
                report(
                    &mut spider_cb,
                    OutcomeSnapshot {
                        url: url_str.clone(),
                        outcome: OutcomeKind::Error(e.to_string()),
                    },
                );
            }
        }

        // _active guard drops here: active_count is
        // decremented AFTER all queue pushes so other
        // workers don't exit early.
    }
}
