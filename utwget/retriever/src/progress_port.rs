//! 下载进度事件端口（审查 §3.3 依赖倒置修复）。
//!
//! 此前 `ProgressDisplay` trait 与 `FinishStatus` 定义在 UI crate
//! （ut-progress），引擎持有并调用它——引擎层依赖 UI 层是依赖倒置
//! 方向的瑕疵：UI 的任何接口变更都波及引擎，且引擎测试被迫依赖
//! UI crate。现端口归引擎所有，由 ut-progress（或测试 mock）实现：
//!
//! - 引擎（ut-retriever）定义端口，不再依赖 ut-progress
//! - ut-progress 依赖 ut-retriever 并为其 4 种显示实现端口
//! - ut-progress re-export 端口类型，`ut_progress::ProgressDisplay`
//!   等既有调用路径保持稳定
//!
//! 终端机制（转义序列、TTY 检测、刷新节流）仍全部留在 ut-progress；
//! 引擎只见事件端口。引擎内部 worker 线程的静默进度用本模块的
//! [`NoopProgress`]（等价于 ut_progress::SilentProgress，无需 UI crate）。

use std::time::Duration;

/// 下载进度事件端口：引擎在下载各阶段调用，UI（ut-progress）实现。
///
/// 与端口迁移前的 ut-progress::ProgressDisplay 签名完全一致——
/// ut-progress 现实现本端口并 re-export，外部路径不变。
pub trait ProgressDisplay: Send {
    fn begin(&mut self, url: &str, total_size: Option<u64>, resume_from: Option<u64>);
    fn begin_with_output_path(
        &mut self,
        url: &str,
        _output_path: &str,
        total_size: Option<u64>,
        resume_from: Option<u64>,
    ) {
        self.begin(url, total_size, resume_from);
    }
    fn update(&mut self, downloaded: u64, elapsed: Duration);
    fn finish(&mut self, status: FinishStatus);
    fn set_redirected(&mut self, new_url: &str);
    fn reset(&mut self);
    fn is_interactive(&self) -> bool;
}

/// 下载终态事件。`NotModified(Some(...))` 携带 wget 风格的 -N 跳过文案
/// （"远程文件比本地文件 %s 更老 -- 不获取"）；`None` 使用默认文案。
#[derive(Debug)]
pub enum FinishStatus {
    Success {
        downloaded: u64,
        elapsed: Duration,
    },
    Error(String),
    AlreadyExists,
    /// 架构 #11：`None` 使用默认"已完整获取"文案；`Some` 携带
    /// wget 风格的 -N 跳过文案（"远程文件比本地文件 %s 更老 -- 不获取"）。
    NotModified(Option<String>),
    Redirected(String),
}

/// 人类可读的字节量格式化（`K`/`M`/`G`/`T`/`P`/`E`）。
///
/// 引擎与 UI 共用（引擎在 finalize 阶段输出长度摘要）——原定义在
/// ut-progress，随端口迁移到引擎侧，ut-progress re-export。
pub fn format_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["K", "M", "G", "T", "P", "E"];

    if bytes < 1024 {
        return format!("{}", bytes);
    }

    let mut value = bytes as f64 / 1024.0;
    let mut unit_idx = 0;
    while value >= 1024.0 && unit_idx < UNITS.len() - 1 {
        value /= 1024.0;
        unit_idx += 1;
    }

    if value < 1000.0 {
        format!("{:.2}{}", value, UNITS[unit_idx])
    } else {
        format!("{:.0}{}", value, UNITS[unit_idx])
    }
}

/// -N 跳过文案（服务器时间戳不比本地新）。引擎把它作为
/// `FinishStatus::NotModified` 的消息传出；原定义在 ut-progress 的
/// status 模块，随端口迁移到引擎侧（引擎是唯一生产者）。
pub fn timestamp_skip_line(local_path: &std::path::Path) -> String {
    let zh = std::env::var("LANG")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .starts_with("zh");
    if zh {
        format!(
            "远程文件比本地文件 {} 更老 -- 不获取。",
            local_path.display()
        )
    } else {
        format!(
            "Server file no newer than local file {} -- not retrieving.",
            local_path.display()
        )
    }
}

/// 引擎内部的静默进度（worker 线程 / 测试）：全部 no-op，等价于
/// ut_progress::SilentProgress——引擎不再为静默 worker 依赖 UI crate。
pub struct NoopProgress;

impl ProgressDisplay for NoopProgress {
    fn begin(&mut self, _url: &str, _total_size: Option<u64>, _resume_from: Option<u64>) {}
    fn update(&mut self, _downloaded: u64, _elapsed: Duration) {}
    fn finish(&mut self, _status: FinishStatus) {}
    fn set_redirected(&mut self, _new_url: &str) {}
    fn reset(&mut self) {}
    fn is_interactive(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_progress_is_silent() {
        let mut p = NoopProgress;
        p.begin("u", Some(1), None);
        p.update(1, Duration::from_secs(1));
        p.finish(FinishStatus::Success {
            downloaded: 1,
            elapsed: Duration::from_secs(1),
        });
        p.set_redirected("u2");
        p.reset();
        assert!(!p.is_interactive());
    }

    #[test]
    fn format_size_units() {
        assert_eq!(format_size(0), "0");
        assert_eq!(format_size(1024), "1.00K");
        assert_eq!(format_size(1536 * 1024), "1.50M");
    }
}
