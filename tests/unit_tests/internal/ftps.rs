//! ftps 的 crate 内测试（审查 5 章收尾：迁移到 tests/）。

#[cfg(test)]
mod read_line_cap_tests {
    use ut_ftp::FtpsClient;
    use std::io::Write as _;

    /// 回归（审查 P1-2.5）：FTPS 明文阶段 read_line 补齐 8KB 单行
    /// 上限——恶意服务器发送超长欢迎行必须 ParseError 而非无限
    /// 累积耗尽内存（plain FTP 路径有 8KB cap，此前 FTPS 两条读取
    /// 路径都没有）。
    #[test]
    fn overlong_greeting_line_is_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let long_line = vec![b'A'; ut_ftp::command::MAX_FTP_LINE_LEN + 64];
            let _ = s.write_all(&long_line);
            let _ = s.flush();
            // 保持连接到客户端断开（避免 EOF 竞态掩盖上限触发）。
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        let mut client = FtpsClient::new();
        let err = client
            .connect_explicit("127.0.0.1", port)
            .expect_err("overlong greeting must be rejected");
        assert!(
            matches!(err, ut_ftp::FtpError::ParseError(ref m) if m.contains("too long")),
            "got: {:?}",
            err
        );
    }
}
