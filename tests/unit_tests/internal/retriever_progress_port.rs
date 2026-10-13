//! retriever progress_port 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use ut_retriever::progress_port::*;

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
