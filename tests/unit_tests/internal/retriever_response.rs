//! retriever response 的 crate 内测试。

#[cfg(test)]
mod quota_mid_transfer_tests {
    use ut_retriever::progress_port::NoopProgress;
    use ut_retriever::response::read_until_eof;
    use ut_retriever::types::RetrieveError;

    /// ——此前配额只在传输完成后检查，单个超大下载可整体超出
    /// --quota（文件已落盘）。
    #[test]
    fn quota_check_aborts_mid_transfer() {
        // read_until_eof polls the global stop flag; serialize with the stop
        // tests so an interrupt cannot preempt the quota abort.
        let _guard = ut_retriever::stop::test_flag_lock();
        let data = vec![0x41u8; 3 * 64 * 1024]; // 3 个 IO_BUFFER 块
        let mut reader = std::io::Cursor::new(data);
        let mut writer: Vec<u8> = Vec::new();
        let mut progress = NoopProgress;
        // 会话配额 100KB：首个 64KB 块后即超限中止。
        let quota = |received: u64| -> Result<(), RetrieveError> {
            if received >= 100 * 1024 {
                Err(RetrieveError::Quota)
            } else {
                Ok(())
            }
        };
        let err = match read_until_eof(
            &mut reader,
            &mut writer,
            &mut progress,
            0,
            Some(&quota),
            &ut_retriever::stop::StopToken::process_global(),
        ) {
            Err(RetrieveError::Quota) => true,
            _ => panic!("must abort mid-transfer with Quota, got a different outcome"),
        };
        assert!(err);
        assert!(
            writer.len() < 3 * 64 * 1024,
            "transfer must stop before the full body: {}",
            writer.len()
        );
    }

    #[test]
    fn quota_check_none_completes() {
        let data = vec![0x41u8; 64 * 1024];
        let mut reader = std::io::Cursor::new(data.clone());
        let mut writer: Vec<u8> = Vec::new();
        let mut progress = NoopProgress;
        let result = read_until_eof(
            &mut reader,
            &mut writer,
            &mut progress,
            0,
            None,
            &ut_retriever::stop::StopToken::process_global(),
        )
        .unwrap();
        assert_eq!(result.bytes as usize, data.len());
        assert_eq!(writer, data);
    }
}
