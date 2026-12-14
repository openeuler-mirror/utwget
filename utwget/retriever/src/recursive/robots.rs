//! 递归下载的 robots.txt 检查（审查 4.2a 拆分）。
//!
//! `check_robots_parallel`（统一 worker 循环的 per-host:port 检查）
//! 与 `fetch_robots_content`（robots.txt 抓取，私有临时文件）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use log::warn;
use ut_core::url::ParsedUrl;
use ut_core::{Config, RobotParser, Scheme};

use crate::retriever::Retriever;
use crate::types::RetrieveOutcome;

// ============ Static helper functions for parallel recursive download ============

/// Fetch robots.txt content into a private temp file and read it back.
///
/// Shared by the sequential and parallel paths. The download is redirected
/// to an exclusively-created temp file via a scoped `output_document`
/// override, so robots.txt never lands in the output tree or in the
/// download registry's local-path map (GNU wget keeps it in a scratch file
/// and unlinks it, recur.c:761-772).
pub(super) fn fetch_robots_content(retriever: &mut Retriever, robots_url: &str) -> Option<String> {
    // Exclusively create the temp file to claim an unpredictable name —
    // no symlink-race window against a pre-planted path.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp =
        std::env::temp_dir().join(format!("utwget-robots-{}-{:x}", std::process::id(), nanos));
    if std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .is_err()
    {
        return None;
    }

    // Scoped output-document override (M9): route the sub-fetch to the
    // temp file, then restore the caller's setting unconditionally
    // (straight-line code — no early return between set and restore).
    let saved_doc = retriever.set_output_document(Some(tmp.clone()));
    let result = retriever.retrieve(robots_url);
    retriever.set_output_document(saved_doc);

    // 架构 C3：robots.txt 的内部抓取经 retrieve() 被注册进下载注册表
    // （register_download），而临时文件随后即被删除——页面若显式链接
    // robots.txt，--convert-links 会把该链接转换为指向已删除临时文件
    // 的相对路径。这里把注册项撤掉（wget 的 robots 抓取走独立的
    // res_fetch，从不进入 convert 流程）。
    retriever.registry().remove_download(robots_url);

    // Size cap (arch L3): robots.txt is network-sourced; a hostile server
    // must not be able to balloon memory with an unbounded file.
    const MAX_ROBOTS_SIZE: u64 = 16 * 1024 * 1024;
    let content = match std::fs::metadata(&tmp) {
        Ok(m) if m.len() > MAX_ROBOTS_SIZE => {
            log::warn!("robots.txt larger than {} bytes; ignoring", MAX_ROBOTS_SIZE);
            None
        }
        _ => std::fs::read_to_string(&tmp).ok(),
    };
    let _ = std::fs::remove_file(&tmp);
    match result {
        Ok(RetrieveOutcome::Success(_)) => content,
        _ => None,
    }
}

/// Robots.txt check shared by the unified worker loop (串行内联与并行
/// worker 均经此处检查——robots_store/parser 挂在 WorkerShared 上).
///
/// Robots content is stored per "host:port" (wget keys robots records by
/// host+port, recur.c res_get_specs). On the first URL for a host the
/// worker fetches robots.txt into a private temp file (never the output
/// tree) and loads it into the shared parser; path-specific rules are then
/// evaluated per URL. A concurrent first-encounter may fetch twice —
/// benign, the last write wins.
///
/// For FTP URLs robots checking is skipped. Returns `true` when robots
/// checking is disabled or no rule disallows the URL.
pub(super) fn check_robots_parallel(
    url: &str,
    config: &Config,
    store: &Arc<Mutex<HashMap<String, Option<String>>>>,
    parser: &Arc<Mutex<RobotParser>>,
    retriever: &mut Retriever,
) -> bool {
    let parsed = match ParsedUrl::parse(url) {
        Ok(p) => p,
        Err(_) => return true,
    };

    if parsed.scheme == Scheme::Ftp {
        return true;
    }

    if !config.recursive.use_robots {
        return true;
    }

    let host_lc = parsed.host.to_ascii_lowercase();
    let host_key = format!("{}:{}", host_lc, parsed.port);

    // Double-checked lazy fetch: avoid the network on the hot path.
    // 审查 §4.2-H3：needs_fetch 必须同时检查 TTL 过期——此前只查
    // contains_key，key 一旦插入不再刷新；运行超过 ROBOTS_CACHE_TTL
    // 的长爬取在过期后 is_allowed 恒返回 None → unwrap_or(true) →
    // robots 限制整体失效且永不恢复。TTL 过期后重新抓取。
    // 审查 P0-4：锁序统一为 store → parser——needs_fetch 块此前
    // 先锁 parser 再锁 store，更新块先锁 store 再锁 parser，两并行
    // worker 各持其一可互等（死锁窗口）。全库其余锁点无嵌套。
    let needs_fetch = {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        let p = parser.lock().unwrap_or_else(|e| e.into_inner());
        !s.contains_key(&host_key) || p.is_stale(&host_key)
    };
    if needs_fetch {
        let robots_url = format!(
            "{}://{}:{}/robots.txt",
            parsed.scheme.as_str(),
            host_lc,
            parsed.port
        );
        let content = fetch_robots_content(retriever, &robots_url);
        if content.is_none() {
            // 审查 §4.2-H3：刷新失败时显式警告（限制随之失效）。
            // 审查 P2-3.13：文案与实现对齐——失败条目插入 None 后
            // needs_fetch 恒为 false（contains_key 命中、is_stale 对
            // 缺失解析器恒 false），本会话内不再重试抓取（GNU res.c
            // 同语义：robots.txt 不可达 = 无限制且缓存空结果）；仅在
            // ROBOTS_CACHE_TTL 过期后由 is_stale 重新触发抓取。此前
            // 文案称 "until next successful fetch" 但实现无重取路径，
            // 误导读者。
            warn!(
                "robots.txt fetch failed for {}; robots restrictions lifted for this session (will retry after cache TTL expiry)",
                host_key
            );
        }
        // 锁序 store → parser（与 needs_fetch 块一致）。
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        let mut p = parser.lock().unwrap_or_else(|e| e.into_inner());
        p.invalidate(&host_key);
        if let Some(ref c) = content {
            p.load(&host_key, c);
        }
        s.insert(host_key.clone(), content);
    }

    parser
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_allowed(&host_key, url)
        .unwrap_or(true)
}
