//! Password acquisition: interactive prompt and --use-askpass helpers.
//!
//! Extracted from the monolithic `app.rs` (arch review 3.2): self-contained
//! credential-input helpers with no App dependencies.

use std::sync::atomic::{AtomicBool, Ordering};

/// Original terminal attributes while ECHO is disabled for the password
/// prompt (arch L2). Held in a process-lifetime cell so the signal handler
/// can access it without allocation; tcsetattr is async-signal-safe.
///
/// The cell is allocated on the first prompt and REUSED for every later
/// prompt (the previous implementation leaked one Box per prompt). It is
/// never freed — one `termios` (~60 bytes) per process is the documented
/// cost of lock-free signal-handler access. Prompts are serialized in the
/// CLI flow, so the in-place update in `stash_original_termios` cannot
/// race with a concurrent prompt.
#[cfg(unix)]
static SAVED_TERMIOS: std::sync::atomic::AtomicPtr<libc::termios> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(unix)]
static ECHO_DISABLED: AtomicBool = AtomicBool::new(false);

/// Store the ORIGINAL (echo-enabled) terminal attributes for the signal
/// handler. Allocates the shared cell once; later calls overwrite it.
#[cfg(unix)]
fn stash_original_termios(original: libc::termios) {
    use std::sync::atomic::{AtomicPtr, Ordering};

    let mut ptr = SAVED_TERMIOS.load(Ordering::SeqCst);
    if ptr.is_null() {
        let boxed = Box::into_raw(Box::new(original));
        match SAVED_TERMIOS.compare_exchange(
            std::ptr::null_mut(),
            boxed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return, // our allocation won
            Err(existing) => unsafe {
                // Lost the race (theoretical): reuse the winner's cell.
                drop(Box::from_raw(boxed));
                ptr = existing;
            },
        }
    }
    unsafe {
        (*ptr) = original;
    }
}

/// Restore terminal echo if a password prompt left it disabled.
///
/// Safe to call from a signal handler (no allocation; tcsetattr is
/// async-signal-safe) and from normal code paths (idempotent via the
/// ECHO_DISABLED flag).
#[cfg(unix)]
pub fn restore_terminal_echo() {
    if ECHO_DISABLED.swap(false, Ordering::SeqCst) {
        let ptr = SAVED_TERMIOS.load(Ordering::SeqCst);
        if !ptr.is_null() {
            // SAFETY: the cell is allocated once and never freed, and
            // tcsetattr is async-signal-safe. It holds the ORIGINAL
            // (echo-enabled) attributes: restoring from the signal handler
            // must re-enable echo, not leave the terminal in the
            // echo-disabled state (the previous implementation stashed the
            // already-modified copy, so Ctrl+C during the prompt left the
            // user's shell with echo off).
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, ptr);
            }
        }
    }
}

#[cfg(not(unix))]
pub fn restore_terminal_echo() {}

/// Prompt for password interactively from terminal.
///
/// Disables terminal echo on Unix platforms so the password is not displayed
/// as it is typed. Falls back to normal (echoing) input if terminal attributes
/// cannot be changed.
///
/// # Arguments
/// * `prompt` — The prompt string to display (e.g. "Password for user: ").
///
/// # Returns
/// The entered password, or `None` if input could not be read.
pub(crate) fn prompt_password(prompt: &str) -> Option<String> {
    use std::io::Write;

    // Write prompt to stderr
    let _ = std::io::stderr().write_all(prompt.as_bytes());
    let _ = std::io::stderr().flush();

    // Read password from stdin (without echo if possible)
    #[cfg(unix)]
    {
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // Get current terminal attributes
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) } == 0 {
            // Disable echo; stash the ORIGINAL attributes so a SIGINT
            // during the prompt can restore them (arch L2 — previously the
            // terminal stayed echo-off after Ctrl+C, leaving the user's
            // shell unreadable).
            let original = term;
            term.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) };
            stash_original_termios(original);
            ECHO_DISABLED.store(true, Ordering::SeqCst);

            let mut password = String::new();
            let result = std::io::stdin().read_line(&mut password);

            // Re-enable echo (restore the full original attribute set)
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &original) };
            ECHO_DISABLED.store(false, Ordering::SeqCst);

            // Print newline since echo was disabled
            let _ = std::io::stderr().write_all(b"\n");

            if result.is_ok() {
                return Some(password.trim().to_string());
            }
        }
    }

    // Fallback: read normally (echo will be visible)
    let mut password = String::new();
    if std::io::stdin().read_line(&mut password).is_ok() {
        Some(password.trim().to_string())
    } else {
        None
    }
}

/// Run external askpass program to get password.
///
/// Executes the askpass program and captures its stdout as the password.
/// The prompt string is passed as the first argument, matching GNU wget's
/// behavior (`argv[1] = question`).
///
/// # Arguments
/// * `program` — Path or name of the askpass executable.
/// * `prompt` — The prompt/question string passed to the program.
///
/// # Returns
/// The password text returned by the program, or `None` if the program could
/// not be run or returned a non-zero exit code.
pub(crate) fn run_askpass(program: &str, prompt: &str) -> Option<String> {
    use std::process::Command;

    let result = Command::new(program)
        .arg(prompt)
        .output()
        .ok()?;

    if result.status.success() {
        let password = String::from_utf8_lossy(&result.stdout);
        Some(password.trim().to_string())
    } else {
        None
    }
}

/// Resolve the askpass program and prompt string.
///
/// Implements GNU wget's `--use-askpass` resolution order:
/// 1. If `--use-askpass=COMMAND` was given an explicit value, use it.
/// 2. Otherwise, fall back to the `WGET_ASKPASS` environment variable.
/// 3. Then fall back to the `SSH_ASKPASS` environment variable.
///
/// Returns `Some(program)` if a program was resolved, or `None` (after
/// printing an error) if none of the sources yielded a value.
pub(crate) fn resolve_askpass(explicit: Option<&str>) -> Option<String> {
    if let Some(cmd) = explicit {
        if !cmd.is_empty() {
            return Some(cmd.to_string());
        }
    }
    if let Some(cmd) = std::env::var_os("WGET_ASKPASS") {
        if !cmd.is_empty() {
            return cmd.to_string_lossy().into_owned().into();
        }
    }
    if let Some(cmd) = std::env::var_os("SSH_ASKPASS") {
        if !cmd.is_empty() {
            return cmd.to_string_lossy().into_owned().into();
        }
    }
    eprintln!("use-askpass requires a string or either environment variable WGET_ASKPASS or SSH_ASKPASS to be set.");
    None
}
