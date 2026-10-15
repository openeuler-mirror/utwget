//! Broken-pipe handling: piping utwget's output into a consumer that closes
//! its end early (e.g. `| head`) must not abort the process with a panic
//! (exit code 101).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::http_server::{MockServer, Route};

fn utwget_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_utwget"))
}

#[test]
fn closed_stderr_pipe_does_not_panic() {
    let data = vec![b'x'; 16 * 1024 * 1024];
    let server = MockServer::start(
        vec![Route::ok("/big.bin", "application/octet-stream", &data)],
        4,
    );

    let mut child = Command::new(utwget_bin())
        .arg("-O")
        .arg("/dev/null")
        .arg(server.url("/big.bin"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn utwget");

    // Read a little, then close the read end so the child's next write to
    // stderr fails with EPIPE.
    let mut stderr = child.stderr.take().expect("stderr piped");
    let mut buf = [0u8; 64];
    let _ = stderr.read(&mut buf);
    drop(stderr);

    let status = child.wait().expect("wait for utwget");
    assert_ne!(
        status.code(),
        Some(101),
        "broken stderr pipe must not cause a panic (exit 101)"
    );
}
