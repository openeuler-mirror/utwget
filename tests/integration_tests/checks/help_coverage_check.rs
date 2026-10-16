//! Regression guard: the hand-written `--help` text must list every visible
//! (non-hidden) long option declared in `args.rs`, so the help and the clap
//! definition cannot drift apart.

use std::path::PathBuf;
use std::process::Command;

fn utwget_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_utwget"))
}

#[test]
fn help_lists_every_visible_option() {
    let out = Command::new(utwget_bin())
        .arg("--help")
        .output()
        .expect("failed to run utwget --help");
    let help =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);

    let tokens: std::collections::HashSet<&str> = help
        .split(|c: char| c.is_whitespace() || c == ',' || c == '=' || c == '(')
        .collect();

    let mut missing = Vec::new();
    for long in utwget_cli::args::visible_long_options() {
        let flag = format!("--{}", long);
        if !tokens.contains(flag.as_str()) {
            missing.push(long);
        }
    }
    missing.sort();
    assert!(
        missing.is_empty(),
        "--help does not document these visible options: {missing:?}"
    );
}
