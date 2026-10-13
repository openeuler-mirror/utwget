//! retriever wire 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod body_file_tests {
    use std::sync::Arc;
    use ut_core::url::ParsedUrl;
    use ut_retriever::Retriever;

    fn retriever_with(
        post_file: Option<std::path::PathBuf>,
        body_file: Option<std::path::PathBuf>,
    ) -> Retriever {
        let mut config = ut_core::Config::default();
        config.http.post_file = post_file;
        config.http.body_file = body_file;
        let progress = Box::new(ut_retriever::progress_port::NoopProgress);
        Retriever::new(Arc::new(config), progress)
    }

    /// 回归（审查 P0-5）：--post-file/--body-file 读取失败必须 fatal
    /// （GNU http.c:1999-2008 "BODY data file missing" → FILEBADFILE
    /// 终态）——此前仅 warn 后以无 body 发请求，POST 变 0 长度提交、
    /// 静默丢数据且退出码可能为 0。
    #[test]
    fn post_file_read_failure_is_fatal() {
        let r = retriever_with(Some("/nonexistent/utwget-p0-5-post.bin".into()), None);
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        let err = r
            .build_request_options(&url, None, None)
            .expect_err("post-file read failure must be fatal");
        let msg = err.to_string();
        assert!(
            msg.contains("POST data file"),
            "error must name the post file: {}",
            msg
        );
        assert!(
            msg.contains("missing"),
            "error must follow GNU wording: {}",
            msg
        );
    }

    #[test]
    fn body_file_read_failure_is_fatal() {
        let r = retriever_with(None, Some("/nonexistent/utwget-p0-5-body.bin".into()));
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        let err = r
            .build_request_options(&url, None, None)
            .expect_err("body-file read failure must be fatal");
        let msg = err.to_string();
        assert!(
            msg.contains("BODY data file"),
            "error must name the body file: {}",
            msg
        );
    }

    #[test]
    fn missing_body_file_ok_without_option() {
        // 未配置 body 文件时请求构造正常（回归防误伤）。
        let r = retriever_with(None, None);
        let url = ParsedUrl::parse("http://example.com/x").unwrap();
        assert!(r.build_request_options(&url, None, None).is_ok());
    }
}
