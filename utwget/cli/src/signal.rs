use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Global flag indicating SIGINT was received (Ctrl+C).
pub static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Global flag indicating SIGHUP/SIGUSR1 was received (redirect output).
pub static SIGHUP_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Global flag indicating SIGTERM was received (graceful shutdown).
pub static SIGTERM_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Counter for SIGINT — after 2 presses, force-quit immediately.
pub static SIGINT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Install signal handlers for SIGINT, SIGTERM, SIGHUP, SIGUSR1.
///
/// This should be called once at program startup, before the main loop.
///
/// # Safety
///
/// Uses `libc::signal` which is unsafe. The signal handlers only set
/// atomic flags, which is async-signal-safe.
pub unsafe fn install_signal_handlers() {
    extern "C" fn handle_sigint(_: libc::c_int) {
        // If the user was mid --ask-password prompt, restore terminal echo
        // (tcsetattr is async-signal-safe; arch L2).
        crate::askpass::restore_terminal_echo();
        // 审查 P2-3.20：通知 retriever 的可中断 sleep（原子存储，
        // async-signal-safe）——长退避/节流在 Ctrl-C 后即时响应。
        ut_retriever::stop::request_stop();
        let count = SIGINT_COUNT.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            // First Ctrl+C: set flag, main loop will stop current download
            SIGINT_RECEIVED.store(true, Ordering::SeqCst);
        } else {
            // Second Ctrl+C: force immediate exit
            // We call _exit directly to avoid running destructors
            // that might hang (e.g., waiting for network I/O)
            unsafe {
                libc::_exit(130);
            }
        }
    }

    extern "C" fn handle_sigterm(_: libc::c_int) {
        crate::askpass::restore_terminal_echo();
        // 审查 P2-3.20：同 SIGINT。
        ut_retriever::stop::request_stop();
        SIGTERM_RECEIVED.store(true, Ordering::SeqCst);
    }

    extern "C" fn handle_sighup(_: libc::c_int) {
        crate::askpass::restore_terminal_echo();
        SIGHUP_RECEIVED.store(true, Ordering::SeqCst);
    }

    // Use sigaction for POSIX-correct signal handling (portable, no handler reset)
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = handle_sigint as usize;
    sa.sa_flags = libc::SA_RESTART;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());

    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = handle_sigterm as usize;
    sa.sa_flags = libc::SA_RESTART;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());

    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = handle_sighup as usize;
    sa.sa_flags = libc::SA_RESTART;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());

    // Ignore SIGPIPE (broken pipe) — write errors are handled in code
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = libc::SIG_IGN;
    libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut());

    // 审查 §6-I7：SIGWINCH → 进度条强制重绘（GNU main.c:2103-2105
    // 同语义——此前无处理，进度条不随终端 resize 重建；bar 每次
    // 重绘本就重查宽度，这里只负责绕过刷新节流）。
    extern "C" fn handle_sigwinch(_: libc::c_int) {
        ut_progress::request_resize();
    }
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = handle_sigwinch as usize;
    sa.sa_flags = libc::SA_RESTART;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(libc::SIGWINCH, &sa, std::ptr::null_mut());
}

/// Check if we should stop the current download (SIGINT or SIGTERM received).
pub fn should_stop() -> bool {
    SIGINT_RECEIVED.load(Ordering::SeqCst) || SIGTERM_RECEIVED.load(Ordering::SeqCst)
}

/// Check if output should be redirected to a log file (SIGHUP/SIGUSR1 received).
///
/// Consumed by `entry::reopen_log_on_sighup()` between URL iterations
/// (审查架构7：此前是接线好的死桩，SIGHUP 日志重开现已实现).
pub fn should_redirect_output() -> bool {
    SIGHUP_RECEIVED.load(Ordering::SeqCst)
}

/// Reset the SIGHUP flag after handling it.
pub fn reset_sighup() {
    SIGHUP_RECEIVED.store(false, Ordering::SeqCst);
}
