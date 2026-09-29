use std::os::unix::io::RawFd;

use crate::asciicinema::Recorder;
use crate::buffer::FlushBuffer;
use crate::rate_limit::RateLimiter;
use crate::signals::SignalState;

pub struct LoopConfig {
    pub user_stdin: RawFd,
    pub user_stdout: RawFd,
    pub pty_master: RawFd,
    pub signal_pipe: RawFd,
    pub shell_pid: libc::pid_t,
    /// Katagrapho writer child pid. When it exits, the event loop tears
    /// down the session immediately with `recording_failed = true` so
    /// we don't lose up to `latency` seconds of buffered output before
    /// the next flush fails.
    pub kata_pid: libc::pid_t,
    pub record_input: bool,
}

pub struct LoopResult {
    pub shell_exit_code: i32,
    pub recording_failed: bool,
    pub failure_reason: Option<String>,
    /// The loop ended because we caught SIGTERM/SIGINT/SIGHUP and forwarded
    /// it, not because the shell exited on its own. Drives `end_reason` in
    /// the audit trail — without it a killed session is journalled as "eof".
    pub terminated_by_signal: bool,
}

/// How long the shell gets to honour the SIGTERM we forwarded before we
/// SIGKILL it. SIGTERM is catchable and ignorable, so without a bound the
/// blocking waitpid at the end of `run` would wedge the proxy forever on a
/// shell that swallows it.
///
/// ponytail: 2s flat, polled at 50ms — it runs once per session at teardown
/// so the wakeups are free. Make it a config knob only if a real shell is
/// found needing longer to clean up.
const TERM_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

enum WriteError {
    BrokenPipe,
    Other,
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> Result<(), WriteError> {
    let mut offset = 0;
    while offset < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[offset..].as_ptr() as *const libc::c_void,
                data.len() - offset,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return if err.raw_os_error() == Some(libc::EPIPE)
                || err.raw_os_error() == Some(libc::EIO)
            {
                Err(WriteError::BrokenPipe)
            } else {
                Err(WriteError::Other)
            };
        }
        if n == 0 {
            return Err(WriteError::BrokenPipe);
        }
        offset += n as usize;
    }
    Ok(())
}

/// Drain all available output from `pty_master` and forward it to `user_stdout`
/// and the recorder, used before breaking on POLLHUP.
#[allow(clippy::collapsible_if)]
fn drain_pty(
    pty_master: RawFd,
    user_stdout: RawFd,
    writer: &mut FlushBuffer,
    recorder: &Recorder,
    recording_failed: &mut bool,
    failure_reason: &mut Option<String>,
) {
    let mut buf = [0u8; 65536];
    loop {
        let n = unsafe { libc::read(pty_master, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let data = &buf[..n as usize];
        // Record before forwarding, so a read that the writer rejects never
        // reaches the user. See the note in `run`'s POLLIN branch.
        if !*recording_failed {
            match recorder.write_output(writer, data) {
                Ok(_) => {
                    let _ = recorder.maybe_flush_chunk(writer);
                }
                Err(e) => {
                    *recording_failed = true;
                    *failure_reason = Some(e);
                    break;
                }
            }
        }
        if let Err(WriteError::BrokenPipe) = write_all_fd(user_stdout, data) {
            break;
        }
    }
}

/// Non-blocking waitpid for the katagrapho writer. Returns true if it exited.
fn kata_exited(kata_pid: libc::pid_t) -> bool {
    if kata_pid <= 0 {
        return false;
    }
    let mut status: libc::c_int = 0;
    let ret = unsafe { libc::waitpid(kata_pid, &mut status, libc::WNOHANG) };
    ret == kata_pid
}

/// Try to reap the shell process. Returns None if not yet exited.
fn reap_shell(shell_pid: libc::pid_t) -> Option<i32> {
    let mut status: libc::c_int = 0;
    let ret = unsafe { libc::waitpid(shell_pid, &mut status, libc::WNOHANG) };
    if ret > 0 {
        if libc::WIFEXITED(status) {
            Some(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Some(128 + libc::WTERMSIG(status))
        } else {
            Some(1)
        }
    } else {
        None
    }
}

/// Poll for the shell to exit for up to `grace`. Returns its exit code, or
/// None if it outlived the grace period and needs a SIGKILL.
fn wait_shell_grace(shell_pid: libc::pid_t, grace: std::time::Duration) -> Option<i32> {
    let deadline = std::time::Instant::now() + grace;
    loop {
        if let Some(code) = reap_shell(shell_pid) {
            return Some(code);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[allow(clippy::collapsible_if)]
pub fn run(
    cfg: &LoopConfig,
    signals: &SignalState,
    recorder: &Recorder,
    rate_limiter: &mut RateLimiter,
    writer: &mut FlushBuffer,
    extra: &mut dyn std::io::Write,
) -> LoopResult {
    let mut shell_exit_code: i32 = 0;
    let mut recording_failed = false;
    let mut failure_reason: Option<String> = None;
    let mut shell_exited = false;
    let mut terminated_by_signal = false;

    // pollfds[0] = user_stdin, pollfds[1] = pty_master, pollfds[2] = signal_pipe
    let mut pollfds = [
        libc::pollfd {
            fd: cfg.user_stdin,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cfg.pty_master,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cfg.signal_pipe,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    'event_loop: loop {
        // Reset revents before polling.
        for pfd in pollfds.iter_mut() {
            pfd.revents = 0;
        }

        let ret = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // Unexpected poll error — bail.
            break;
        }

        // --- Signal pipe (pollfds[2]) ---
        if pollfds[2].revents & libc::POLLIN != 0 {
            let (winch, chld, term) = signals.drain();

            if winch {
                // Propagate terminal resize to the PTY.
                if let Ok((cols, rows)) = crate::pty::get_terminal_size(cfg.user_stdin) {
                    let _ = crate::pty::set_terminal_size(cfg.pty_master, cols, rows);
                    if !recording_failed {
                        match recorder.write_resize(writer, cols, rows) {
                            Ok(bytes) => {
                                let _ = recorder.write_raw(extra, &bytes);
                                let _ = recorder.maybe_flush_chunk(writer);
                            }
                            Err(e) => {
                                recording_failed = true;
                                failure_reason = Some(e);
                                break 'event_loop;
                            }
                        }
                    }
                }
            }

            if chld {
                if let Some(code) = reap_shell(cfg.shell_pid) {
                    shell_exit_code = code;
                    shell_exited = true;
                }
                // Also check if the katagrapho writer has died. If it has,
                // fail the recording immediately — do not wait for the
                // buffer to fill.
                if !recording_failed && kata_exited(cfg.kata_pid) {
                    recording_failed = true;
                    failure_reason = Some("katagrapho writer exited unexpectedly".to_string());
                }
            }

            if term {
                // Forward SIGTERM to the shell's entire process group.
                unsafe {
                    libc::kill(-cfg.shell_pid, libc::SIGTERM);
                }
                // NOT shell_exited: SIGTERM is catchable and ignorable, so the
                // shell may well still be alive and attached to the PTY. The
                // teardown below is what actually makes sure it dies.
                terminated_by_signal = true;
            }

            if shell_exited || terminated_by_signal {
                break 'event_loop;
            }
        }

        // --- PTY master (pollfds[1]) ---
        // Check POLLHUP before POLLIN so we can drain and then break.
        if pollfds[1].revents & libc::POLLHUP != 0 {
            drain_pty(
                cfg.pty_master,
                cfg.user_stdout,
                writer,
                recorder,
                &mut recording_failed,
                &mut failure_reason,
            );
            // Mark that we still need to reap (blocking wait at end of loop).
            break 'event_loop;
        }

        if pollfds[1].revents & libc::POLLIN != 0 {
            let mut buf = [0u8; 65536];
            let n = unsafe {
                libc::read(
                    cfg.pty_master,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                // Shell exited or PTY closed.
                if !shell_exited {
                    if let Some(code) = reap_shell(cfg.shell_pid) {
                        shell_exit_code = code;
                        shell_exited = true;
                    }
                }
                break 'event_loop;
            }
            let data = &buf[..n as usize];
            // Hand the read to the recorder BEFORE showing it to the user. The
            // other order leaks the final read of every session that ends on a
            // recording failure — up to 64 KiB the user saw and no recording
            // ever will — and the recorded user can force that deterministically
            // by stalling katagrapho until the buffer cap trips.
            if !recording_failed {
                if rate_limiter.check(data.len()) {
                    match recorder.write_output(writer, data) {
                        Ok(bytes) => {
                            let _ = recorder.write_raw(extra, &bytes);
                            let _ = recorder.maybe_flush_chunk(writer);
                        }
                        Err(e) => {
                            recording_failed = true;
                            failure_reason = Some(e);
                            break 'event_loop;
                        }
                    }
                } else if recorder
                    .write_output(writer, b"[epitropos: output suppressed by rate limit]\r\n")
                    .is_ok()
                {
                    let _ = recorder.maybe_flush_chunk(writer);
                }
            }
            if let Err(WriteError::BrokenPipe) = write_all_fd(cfg.user_stdout, data) {
                break 'event_loop;
            }
        }

        // --- User stdin (pollfds[0]) ---
        if pollfds[0].revents & libc::POLLIN != 0 {
            let mut buf = [0u8; 65536];
            let n = unsafe {
                libc::read(
                    cfg.user_stdin,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n == 0 {
                // EOF / user disconnected.
                break 'event_loop;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break 'event_loop;
            }
            let data = &buf[..n as usize];
            let _ = write_all_fd(cfg.pty_master, data);
            if cfg.record_input && !recording_failed && rate_limiter.check(data.len()) {
                match recorder.write_input(writer, data) {
                    Ok(bytes) => {
                        let _ = recorder.write_raw(extra, &bytes);
                        let _ = recorder.maybe_flush_chunk(writer);
                    }
                    Err(e) => {
                        recording_failed = true;
                        failure_reason = Some(e);
                        break 'event_loop;
                    }
                }
            }
        }

        if writer.should_flush() {
            if let Err(e) = writer.flush() {
                if !recording_failed {
                    recording_failed = true;
                    failure_reason = Some(e);
                }
            }
        }

        // Recording has failed (katagrapho died, pipe/flush failure, or
        // backpressure exhausted the buffer). The session must NOT continue
        // unrecorded — break and let the teardown below kill the shell. This is
        // the invariant the whole product rests on: no unrecorded activity.
        if recording_failed {
            break 'event_loop;
        }
    }

    // If we broke out because recording failed (not a clean shell exit), the
    // shell is still alive and would otherwise run unrecorded — SIGKILL it (and
    // its group / PID namespace) so nothing survives, and so the blocking
    // waitpid below returns promptly instead of hanging on a live shell.
    if recording_failed && !shell_exited {
        crate::process::terminate_shell(cfg.shell_pid);
    } else if terminated_by_signal && !shell_exited {
        // We only *forwarded* SIGTERM. Give the shell a grace period to honour
        // it, then SIGKILL — the session must not outlive the proxy, and the
        // blocking waitpid below must not hang on a shell that ignores SIGTERM.
        match wait_shell_grace(cfg.shell_pid, TERM_GRACE) {
            Some(code) => {
                shell_exit_code = code;
                shell_exited = true;
            }
            None => crate::process::terminate_shell(cfg.shell_pid),
        }
    }

    // Blocking wait for shell if not yet reaped.
    if !shell_exited {
        let mut status: libc::c_int = 0;
        let ret = unsafe { libc::waitpid(cfg.shell_pid, &mut status, 0) };
        if ret > 0 {
            shell_exit_code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            };
        }
    }

    let _ = writer.flush();

    LoopResult {
        shell_exit_code,
        recording_failed,
        failure_reason,
        terminated_by_signal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asciicinema::Metadata;
    use crate::config::{Chunk, RateLimitAction};
    use crate::signals::{SIGCHLD_RECEIVED, SIGTERM_RECEIVED, SIGWINCH_RECEIVED, SignalState};
    use std::sync::atomic::Ordering;

    // Non-blocking: `SignalState::drain` reads the self-pipe until it drains,
    // which never returns on a blocking pipe whose write end is still open.
    fn pipe() -> (RawFd, RawFd) {
        let mut fds: [RawFd; 2] = [-1, -1];
        assert!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } == 0);
        (fds[0], fds[1])
    }

    /// No byte may reach the user that the recorder rejected. With the writer
    /// already unusable, the one PTY read the loop makes must fail the
    /// recording and be forwarded nowhere — not shown first and recorded never.
    #[test]
    fn output_the_recorder_rejects_never_reaches_the_user() {
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }

        let (stdin_r, stdin_w) = pipe();
        let (pty_r, pty_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let (sink_r, sink_w) = pipe();

        // One read's worth of PTY output, large enough that its base64 record
        // overruns FlushBuffer's 64 KiB capacity and forces a flush.
        let payload = vec![b'x'; 50_000];
        assert_eq!(
            unsafe {
                libc::write(
                    pty_w,
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                )
            },
            payload.len() as isize
        );

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: sink_w,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
        };
        let recorder = Recorder::new(
            Metadata {
                hostname: "test".into(),
                boot_id: String::new(),
                audit_session_id: None,
                recording_id: "t".into(),
                user: "t".into(),
                auth: Default::default(),
            },
            Chunk {
                max_bytes: usize::MAX,
                max_messages: u64::MAX,
                max_seconds: f64::MAX,
            },
        );
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        // An fd nobody opened: the flush fails EBADF, so the very first
        // write_output errors out.
        let mut writer = FlushBuffer::new(9999, 3600);
        let mut extra = std::io::sink();

        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        assert!(
            result.recording_failed,
            "writer error must fail the session"
        );

        let mut seen = [0u8; 4096];
        let n = unsafe { libc::read(sink_r, seen.as_mut_ptr() as *mut libc::c_void, seen.len()) };
        assert!(
            n <= 0,
            "{n} bytes of unrecorded PTY output were forwarded to the user"
        );

        std::mem::forget(signals);
        for fd in [stdin_r, stdin_w, pty_r, pty_w, sig_r, sig_w, sink_r, sink_w] {
            unsafe { libc::close(fd) };
        }
    }

    /// A shell that ignores SIGTERM must still be killed and reaped, and the
    /// session must be reported as signal-terminated with its real exit code —
    /// not as a clean "eof" exit 0 while the shell runs on unrecorded.
    #[test]
    fn sigterm_kills_and_reaps_a_shell_that_ignores_it() {
        // Fork a child that ignores SIGTERM and blocks forever.
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_IGN);
                loop {
                    libc::pause();
                }
            }
        }

        let (stdin_r, stdin_w) = pipe();
        let (pty_r, pty_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let (sink_r, sink_w) = pipe();

        // Arm the term flag and wake the loop through the self-pipe.
        SIGWINCH_RECEIVED.store(false, Ordering::Release);
        SIGCHLD_RECEIVED.store(false, Ordering::Release);
        SIGTERM_RECEIVED.store(true, Ordering::Release);
        assert_eq!(
            unsafe { libc::write(sig_w, b"T".as_ptr() as *const libc::c_void, 1) },
            1
        );

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: sink_w,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
        };
        let recorder = Recorder::new(
            Metadata {
                hostname: "test".into(),
                boot_id: String::new(),
                audit_session_id: None,
                recording_id: "t".into(),
                user: "t".into(),
                auth: Default::default(),
            },
            Chunk {
                max_bytes: 65536,
                max_messages: 256,
                max_seconds: 60.0,
            },
        );
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(sink_w, 10);
        let mut extra = std::io::sink();

        let start = std::time::Instant::now();
        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        let elapsed = start.elapsed();

        // Reaped, not left running, and not reported as a clean exit.
        assert!(result.terminated_by_signal, "end_reason would say \"eof\"");
        assert!(!result.recording_failed);
        assert_eq!(
            result.shell_exit_code,
            128 + libc::SIGKILL,
            "shell was not SIGKILLed after the grace period"
        );
        assert_eq!(
            unsafe { libc::kill(shell_pid, 0) },
            -1,
            "shell pid still exists after teardown"
        );
        assert!(
            elapsed < TERM_GRACE * 4,
            "teardown took {elapsed:?}, grace is {TERM_GRACE:?}"
        );

        std::mem::forget(signals);
        for fd in [stdin_r, stdin_w, pty_r, pty_w, sig_r, sig_w, sink_r, sink_w] {
            unsafe { libc::close(fd) };
        }
    }
}
