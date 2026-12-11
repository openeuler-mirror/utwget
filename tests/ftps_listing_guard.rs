//! 审查（安全详评）回归：FTP 路径的目录创建与 .listing 写入必须拒绝
//! 预埋符号链接（与 HTTP 输出路径的加固语义对齐）。
//!
//! 此前 FTP 路径用 fs::create_dir_all / fs::write（跟随符号链接）：
//! 多用户机器上预埋 `out/host -> ~/.ssh` 或 `.listing -> ~/.bashrc`
//! 可重定向整个下载树。修复后走 create_dir_all_nofollow /
//! open_output_file(O_NOFOLLOW)，fail-closed。
//!
//! FTP 与 FTPS 共用 download_ftp_listing / 目录创建代码，这里用内置
//! 纯文本协议的迷你 FTP fixture（无 TLS 依赖）驱动真实 Retriever 的
//! 目录下载分支：基线自定位 .listing 落盘路径，预埋符号链接后断言
//! fail-closed 且链接目标未被写穿。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ut_core::config::Config;
use ut_retriever::Retriever;

const FILE_CONTENT: &[u8] = b"FTP-LISTING-GUARD-CONTENT";
const LISTING: &str = "drwxr-xr-x   2 owner  group    4096 Jan 15 10:30 .\n\
                       -rw-r--r--   1 owner  group      25 Jan 15 10:30 data.txt\n";

// ============================================================================
// 迷你 FTP fixture：USER/PASS/TYPE/PWD/SIZE/MDTM/PASV/LIST/RETR/QUIT
// ============================================================================

fn read_ctrl_line(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut one = [0u8; 1];
    loop {
        match stream.read(&mut one) {
            Ok(0) => return Ok(String::new()),
            Ok(_) => {
                line.push(one[0]);
                if line.ends_with(b"\r\n") {
                    return Ok(String::from_utf8_lossy(&line)
                        .trim_end_matches(['\r', '\n'])
                        .to_string());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn send_ctrl(stream: &mut TcpStream, text: impl AsRef<[u8]>) -> std::io::Result<()> {
    stream.write_all(text.as_ref())?;
    stream.flush()
}

fn spawn_ftp_fixture(root: PathBuf, listing: String, done: Arc<AtomicBool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        listener.set_nonblocking(true).ok();
        while !done.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let root = root.clone();
                    let listing = listing.clone();
                    let done2 = done.clone();
                    std::thread::spawn(move || {
                        let _ = handle_ftp_conn(stream, root, listing, done2);
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    port
}

fn handle_ftp_conn(
    mut stream: TcpStream,
    root: PathBuf,
    listing: String,
    done: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
    send_ctrl(&mut stream, "220 utwget-ftp-fixture ready\r\n")?;
    let mut data_listener: Option<TcpListener> = None;
    loop {
        if done.load(Ordering::SeqCst) {
            return Ok(());
        }
        let cmd = read_ctrl_line(&mut stream)?;
        if cmd.is_empty() {
            return Ok(());
        }
        let (verb, arg) = match cmd.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.to_string()),
            None => (cmd.to_ascii_uppercase(), String::new()),
        };
        match verb.as_str() {
            "USER" => send_ctrl(&mut stream, "331 need password\r\n")?,
            "PASS" => send_ctrl(&mut stream, "230 logged in\r\n")?,
            "TYPE" => send_ctrl(&mut stream, "200 type set\r\n")?,
            "CWD" => {
                let target = root.join(arg.trim_start_matches('/'));
                if target.is_dir() {
                    send_ctrl(&mut stream, "250 ok\r\n")?;
                } else {
                    send_ctrl(&mut stream, "550 no such directory\r\n")?;
                }
            }
            "SIZE" => {
                let full = root.join(&arg);
                match std::fs::metadata(&full) {
                    Ok(md) => send_ctrl(&mut stream, format!("213 {}\r\n", md.len()))?,
                    Err(_) => send_ctrl(&mut stream, "550 no such file\r\n")?,
                }
            }
            "MDTM" => send_ctrl(&mut stream, "550 no MDTM\r\n")?,
            "PASV" => {
                let l = TcpListener::bind("127.0.0.1:0")?;
                let p = l.local_addr()?.port();
                data_listener = Some(l);
                send_ctrl(
                    &mut stream,
                    format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                        p / 256,
                        p % 256
                    ),
                )?;
            }
            "LIST" => {
                let listener = match data_listener.take() {
                    Some(l) => l,
                    None => {
                        send_ctrl(&mut stream, "425 no PASV\r\n")?;
                        continue;
                    }
                };
                send_ctrl(&mut stream, "150 ok\r\n")?;
                if let Ok((mut data, _)) = listener.accept() {
                    data.write_all(listing.as_bytes())?;
                }
                send_ctrl(&mut stream, "226 transfer complete\r\n")?;
            }
            "RETR" => {
                let listener = match data_listener.take() {
                    Some(l) => l,
                    None => {
                        send_ctrl(&mut stream, "425 no PASV\r\n")?;
                        continue;
                    }
                };
                let full = root.join(&arg);
                let payload = std::fs::read(&full).unwrap_or_default();
                send_ctrl(&mut stream, "150 ok\r\n")?;
                if let Ok((mut data, _)) = listener.accept() {
                    data.write_all(&payload)?;
                }
                send_ctrl(&mut stream, "226 transfer complete\r\n")?;
            }
            "QUIT" => {
                send_ctrl(&mut stream, "221 bye\r\n")?;
                return Ok(());
            }
            _ => send_ctrl(&mut stream, "502 not implemented\r\n")?,
        }
    }
}

// ============================================================================
// 测试
// ============================================================================

fn tmp_dir(tag: impl std::fmt::Display) -> PathBuf {
    let d = std::env::temp_dir().join(format!("utwget-ftp-guard-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn find_file_under(root: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().map(|n| n == name).unwrap_or(false) {
                return Some(path);
            }
        }
    }
    None
}

fn run_download(port: u16, out: &Path) -> Result<(), String> {
    let config = Config {
        tries: 1,
        quiet: true,
        dir_prefix: Some(out.to_path_buf()),
        recursive: ut_core::config::RecursiveConfig {
            enabled: true, // 目录 URL 需递归模式才走 LIST 分支
            ..Default::default()
        },
        ftp: ut_core::config::FtpConfig {
            remove_listing: false, // 保留 .listing 以便预埋符号链接
            ..Default::default()
        },
        timeout: Some(Duration::from_secs(15)),
        read_timeout: Some(Duration::from_secs(15)),
        ..Config::default()
    };
    let progress = ut_progress::create_progress_display(ut_core::ProgressStyle::Silent, true);
    let mut retriever = Retriever::new(Arc::new(config), progress);
    let url = format!("ftp://127.0.0.1:{}/", port);
    match retriever.retrieve_new_chain_with_retry(&url) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("{}", e)),
    }
}

struct Fixture {
    port: u16,
    done: Arc<AtomicBool>,
    root: PathBuf,
    out: PathBuf,
}

fn start_fixture(tag: &str) -> Fixture {
    let root = tmp_dir(tag);
    std::fs::write(root.join("data.txt"), FILE_CONTENT).unwrap();
    let out = tmp_dir(format!("{}-out", tag));
    let done = Arc::new(AtomicBool::new(false));
    let port = spawn_ftp_fixture(root.clone(), LISTING.to_string(), done.clone());
    Fixture {
        port,
        done,
        root,
        out,
    }
}

fn stop_fixture(f: Fixture) {
    f.done.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&f.root);
    let _ = std::fs::remove_dir_all(&f.out);
}

#[test]
fn ftp_listing_flow_downloads_directory_content() {
    // 基线：无预埋链接时，目录下载成功（驱动真实 LIST 分支）
    let f = start_fixture("base");
    run_download(f.port, &f.out).expect("baseline directory download must succeed");

    let listing_path =
        find_file_under(&f.out, ".listing").expect(".listing must be written under the output dir");
    let downloaded = listing_path.parent().unwrap().join("data.txt");
    assert_eq!(
        std::fs::read(&downloaded).unwrap_or_default(),
        FILE_CONTENT,
        "data.txt must be downloaded next to .listing"
    );
    stop_fixture(f);
}

#[test]
fn ftp_listing_write_refuses_pre_planted_symlink() {
    // 预埋 `.listing -> 外部文件`：写 .listing 必须 fail-closed，
    // 且绝不写穿链接目标
    let f = start_fixture("listing");
    run_download(f.port, &f.out).expect("baseline must succeed");
    let listing_path = find_file_under(&f.out, ".listing").expect(".listing present");
    let _ = std::fs::remove_file(&listing_path);

    let outside =
        std::env::temp_dir().join(format!("utwget-guard-target-{}.txt", std::process::id()));
    std::fs::write(&outside, b"ORIGINAL").unwrap();
    std::os::unix::fs::symlink(&outside, &listing_path).unwrap();

    let result = run_download(f.port, &f.out);

    let target_now = std::fs::read(&outside).unwrap_or_default();
    assert!(
        result.is_err(),
        "planted .listing symlink must fail the download"
    );
    assert_eq!(
        target_now, b"ORIGINAL",
        "symlink target must NOT be written through"
    );

    let _ = std::fs::remove_file(&listing_path);
    let _ = std::fs::remove_file(&outside);
    stop_fixture(f);
}

#[test]
fn ftp_output_dir_creation_refuses_pre_planted_symlink() {
    // 预埋 `主机目录 -> 外部目录`：create_dir_all 必须拒走符号链接
    let f = start_fixture("dir");
    run_download(f.port, &f.out).expect("baseline must succeed");
    let listing_path = find_file_under(&f.out, ".listing").expect(".listing present");
    let host_dir = listing_path.parent().unwrap().to_path_buf();
    let _ = std::fs::remove_file(&listing_path);
    std::fs::remove_dir_all(&host_dir).unwrap();

    let outside_dir = std::env::temp_dir().join(format!("utwget-guard-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outside_dir);
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::os::unix::fs::symlink(&outside_dir, &host_dir).unwrap();

    let result = run_download(f.port, &f.out);

    assert!(
        result.is_err(),
        "planted host-dir symlink must fail the download"
    );
    assert!(
        std::fs::read_dir(&outside_dir).unwrap().count() == 0,
        "symlink target dir must stay empty"
    );

    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&outside_dir);
    stop_fixture(f);
}
