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
    /// The connection to epitropos-reaper, -1 without one. It must stay quiet
    /// for the whole session.
    pub reaper: RawFd,
}

pub struct LoopResult {
    pub shell_exit_code: i32,
    pub recording_failed: bool,
    pub failure_reason: Option<String>,
    /// The loop ended because we caught SIGTERM/SIGINT/SIGHUP and forwarded
    /// it, or because the client went away and we hung the shell up ourselves,
    /// not because the shell exited on its own. Drives `end_reason` in the
    /// audit trail — without it a killed session is journalled as "eof".
    pub terminated_by_signal: bool,
    /// epitropos-reaper hung up, failed or spoke out of turn: nothing follows
    /// the session's processes any more, so it was ended.
    pub reaper_lost: bool,
}

/// How long the shell gets to honour the SIGTERM we forwarded before we
/// SIGKILL it. SIGTERM is catchable and ignorable, so without a bound the
/// blocking waitpid at the end of `run` would wedge the proxy forever on a
/// shell that swallows it.
///
/// ponytail: 2s flat, polled at 50ms — it runs once per session at teardown
/// so the wakeups are free. Make it a config knob only if a real shell is
/// found needing longer to clean up.
pub(crate) const TERM_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

pub(crate) enum WriteError {
    BrokenPipe,
    Other,
}

pub(crate) fn write_all_fd(fd: RawFd, data: &[u8]) -> Result<(), WriteError> {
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

/// Forward what is already queued on `pty_master` to `user_stdout`, the
/// recorder and the live mirror. Used when the session is ending — the PTY hung
/// up, or the shell was reaped — so its last output is not dropped.
///
/// Never waits: the master is a blocking fd, and after the shell is gone a
/// background job can still hold the slave open.
///
/// ponytail: stops after 1 MiB. A PTY queues far less than that; the cap only
/// matters for a background job that keeps writing after the shell has exited.
#[allow(clippy::collapsible_if, clippy::too_many_arguments)]
fn drain_pty(
    pty_master: RawFd,
    user_stdout: RawFd,
    writer: &mut FlushBuffer,
    recorder: &Recorder,
    extra: &mut dyn std::io::Write,
    recording_failed: &mut bool,
    failure_reason: &mut Option<String>,
) {
    let mut buf = [0u8; 65536];
    let mut drained = 0usize;
    while drained < 1 << 20 {
        let mut ready = libc::pollfd {
            fd: pty_master,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut ready, 1, 0) } <= 0 || ready.revents & libc::POLLIN == 0 {
            break;
        }
        let n = unsafe { libc::read(pty_master, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let data = &buf[..n as usize];
        drained += data.len();
        // Record before forwarding, so a read that the writer rejects never
        // reaches the user. See the note in `run`'s POLLIN branch. Once the
        // recording has failed, read only to let the writers finish.
        if *recording_failed {
            continue;
        }
        match recorder.write_output(writer, data) {
            Ok(bytes) => {
                let _ = recorder.write_raw(extra, &bytes);
                let _ = recorder.maybe_flush_chunk(writer);
            }
            Err(e) => {
                *recording_failed = true;
                *failure_reason = Some(e);
                break;
            }
        }
        if let Err(WriteError::BrokenPipe) = write_all_fd(user_stdout, data) {
            break;
        }
    }
}

/// Tell the shell its input has ended, the way a terminal does: the EOF
/// character, which only means that while the line discipline is canonical.
///
/// ponytail: a closed pipe reports EOF to every read, a terminal's EOF
/// character ends exactly one (and after an unfinished line the first only
/// flushes it). A batch is queued, so the next 1024 reads see EOF; a reader
/// that has put the terminal in raw mode sees none. Sessions without a
/// terminal do not get here: they run in pipe_loop.
fn send_eof(pty_master: RawFd) {
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(pty_master, &mut t) } == 0 && t.c_lflag & libc::ICANON != 0 {
        // BSD ttys echo the EOF character ("^D\b\b"), Linux does not: queue the
        // batch with echo off so it stays out of the output on both.
        let mut quiet = t;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(pty_master, libc::TCSANOW, &quiet) };
        let _ = write_all_fd(pty_master, &[t.c_cc[libc::VEOF]; 1024]);
        unsafe { libc::tcsetattr(pty_master, libc::TCSANOW, &t) };
    }
}

/// Non-blocking waitpid for the katagrapho writer. Returns true if it exited.
pub(crate) fn kata_exited(kata_pid: libc::pid_t) -> bool {
    if kata_pid <= 0 {
        return false;
    }
    let mut status: libc::c_int = 0;
    let ret = unsafe { libc::waitpid(kata_pid, &mut status, libc::WNOHANG) };
    ret == kata_pid
}

/// Try to reap the shell process. Returns None if not yet exited.
pub(crate) fn reap_shell(shell_pid: libc::pid_t) -> Option<i32> {
    let mut status: libc::c_int = 0;
    let ret = unsafe { libc::waitpid(shell_pid, &mut status, libc::WNOHANG) };
    (ret > 0).then(|| exit_code(status))
}

pub(crate) fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// Wait for the shell to exit, for at most `grace` if given, and keep reading
/// the PTY meanwhile: nothing else does now, and the last close of the slave
/// waits for queued output to drain (OpenBSD: up to 5 s, ttywflush). Returns
/// the exit code, or None if the shell outlived the grace period (or cannot
/// be waited for).
#[allow(clippy::too_many_arguments)]
fn wait_shell(
    cfg: &LoopConfig,
    grace: Option<std::time::Duration>,
    writer: &mut FlushBuffer,
    recorder: &Recorder,
    extra: &mut dyn std::io::Write,
    recording_failed: &mut bool,
    failure_reason: &mut Option<String>,
) -> Option<i32> {
    let deadline = grace.map(|g| std::time::Instant::now() + g);
    loop {
        let mut status: libc::c_int = 0;
        match unsafe { libc::waitpid(cfg.shell_pid, &mut status, libc::WNOHANG) } {
            0 => {}
            r if r > 0 => return Some(exit_code(status)),
            _ => return None,
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return None;
        }
        let mut ready = libc::pollfd {
            fd: cfg.pty_master,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut ready, 1, 50) };
        if ready.revents & libc::POLLIN != 0 {
            drain_pty(
                cfg.pty_master,
                cfg.user_stdout,
                writer,
                recorder,
                extra,
                recording_failed,
                failure_reason,
            );
        }
        if ready.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            // Hung up: poll returns at once from now on.
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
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
    let mut reaper_lost = false;

    // pollfds[0] = user_stdin, pollfds[1] = pty_master, pollfds[2] = signal_pipe,
    // pollfds[3] = user_stdout, watched for errors only, pollfds[4] = reaper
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
        libc::pollfd {
            fd: cfg.user_stdout,
            events: 0,
            revents: 0,
        },
        libc::pollfd {
            fd: cfg.reaper,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // What poll reports for an fd whether or not it was asked for.
    const GONE: libc::c_short = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;

    'event_loop: loop {
        // Reset revents before polling.
        for pfd in pollfds.iter_mut() {
            pfd.revents = 0;
        }

        // Wake up for the flush deadline too. Buffered records must reach the
        // recorder within the configured latency even when the session then
        // goes quiet; an idle shell produces no event to flush on.
        let ret = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                writer.poll_timeout_ms(),
            )
        };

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
                    // Now, before the PTY branch below forwards a read unrecorded.
                    break 'event_loop;
                }
            }

            if term {
                // Forward SIGTERM to the shell's entire process group.
                crate::process::signal_as_user(-cfg.shell_pid, libc::SIGTERM);
                // NOT shell_exited: SIGTERM is catchable and ignorable, so the
                // shell may well still be alive and attached to the PTY. The
                // teardown below is what actually makes sure it dies.
                terminated_by_signal = true;
            }

            if shell_exited || terminated_by_signal {
                // The shell's exit and its last output often arrive together.
                // This branch runs first, so take the output before leaving or
                // it is neither shown nor recorded.
                if shell_exited && !recording_failed {
                    drain_pty(
                        cfg.pty_master,
                        cfg.user_stdout,
                        writer,
                        recorder,
                        extra,
                        &mut recording_failed,
                        &mut failure_reason,
                    );
                }
                break 'event_loop;
            }
        }

        // --- Reaper (pollfds[4]) ---
        // Data, EOF or an error: the session's processes are no longer
        // followed, so the session ends, as on a recording failure.
        if pollfds[4].revents != 0 {
            reaper_lost = true;
            break 'event_loop;
        }

        // --- PTY master (pollfds[1]) ---
        // Check POLLHUP before POLLIN so we can drain and then break.
        if pollfds[1].revents & GONE != 0 {
            drain_pty(
                cfg.pty_master,
                cfg.user_stdout,
                writer,
                recorder,
                extra,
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
                // The client is gone, as in the stdout check below.
                crate::process::signal_as_user(-cfg.shell_pid, libc::SIGHUP);
                terminated_by_signal = true;
                break 'event_loop;
            }
        }

        // --- User stdout (pollfds[3]) ---
        // Nobody is left to show the session to: the client's side of our
        // output is closed. Hang the shell up, as the terminal it no longer has
        // would have, and let the teardown below make sure it dies.
        // (Not POLLNVAL: an fd that was never open is not a client that left.)
        if pollfds[3].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            crate::process::signal_as_user(-cfg.shell_pid, libc::SIGHUP);
            terminated_by_signal = true;
            break 'event_loop;
        }

        // --- User stdin (pollfds[0]) ---
        let mut stdin_closed =
            pollfds[0].revents & libc::POLLIN == 0 && pollfds[0].revents & GONE != 0;
        if pollfds[0].revents & libc::POLLIN != 0 {
            let mut buf = [0u8; 65536];
            let n = unsafe {
                libc::read(
                    cfg.user_stdin,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break 'event_loop;
            }
            let data = &buf[..n as usize];
            stdin_closed = data.is_empty();
            if !data.is_empty() {
                let _ = write_all_fd(cfg.pty_master, data);
            }
            if !data.is_empty()
                && cfg.record_input
                && !recording_failed
                && rate_limiter.check(data.len())
            {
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
        if stdin_closed {
            // The input has ended; the session has not. `ssh host cmd </dev/null`
            // closes it at once and still wants the output and the exit status,
            // so keep relaying until the shell is done. Stop polling the fd — a
            // hung-up pipe is permanently ready, and polling it spins a core for
            // as long as the session lives — and pass the EOF on so a shell that
            // is reading its input finishes too.
            pollfds[0].fd = -1;
            send_eof(cfg.pty_master);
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
    if (recording_failed || reaper_lost) && !shell_exited {
        crate::process::terminate_shell(cfg.shell_pid);
    } else if terminated_by_signal && !shell_exited {
        // We only *forwarded* SIGTERM. Give the shell a grace period to honour
        // it, then SIGKILL — the session must not outlive the proxy, and the
        // wait below must not hang on a shell that ignores SIGTERM.
        match wait_shell(
            cfg,
            Some(TERM_GRACE),
            writer,
            recorder,
            extra,
            &mut recording_failed,
            &mut failure_reason,
        ) {
            Some(code) => {
                shell_exit_code = code;
                shell_exited = true;
            }
            None => crate::process::terminate_shell(cfg.shell_pid),
        }
    }

    if !shell_exited {
        if let Some(code) = wait_shell(
            cfg,
            None,
            writer,
            recorder,
            extra,
            &mut recording_failed,
            &mut failure_reason,
        ) {
            shell_exit_code = code;
        }
    }

    let _ = writer.flush();

    LoopResult {
        shell_exit_code,
        recording_failed,
        failure_reason,
        terminated_by_signal,
        reaper_lost,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::asciicinema::Metadata;
    use crate::config::{Chunk, RateLimitAction};
    use crate::signals::{SIGCHLD_RECEIVED, SIGTERM_RECEIVED, SIGWINCH_RECEIVED, SignalState};
    use std::sync::atomic::Ordering;

    // The signal flags are process-wide; tests that set them take turns, with
    // the tests in signals.rs too.
    use crate::signals::tests::TEST_LOCK as SIGNAL_FLAGS;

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
            reaper: -1,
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

    /// katagrapho is dead and PTY output waits in the same poll. None of it may
    /// reach the user, from the loop or from the teardown's waits.
    #[test]
    fn output_after_katagrapho_died_never_reaches_the_user() {
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        let kata_pid = unsafe { libc::fork() };
        assert!(kata_pid >= 0, "fork failed");
        if kata_pid == 0 {
            unsafe { libc::_exit(1) };
        }
        // Gone, but left for the loop to reap.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOWAIT;
        assert_eq!(
            unsafe { libc::waitid(libc::P_PID, kata_pid as libc::id_t, &mut info, flags) },
            0
        );

        let (stdin_r, stdin_w) = pipe();
        let (pty_r, pty_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let (sink_r, sink_w) = pipe();
        let (rec_r, rec_w) = pipe();
        let payload = [b'x'; 1000];
        assert_eq!(
            unsafe { libc::write(pty_w, payload.as_ptr().cast(), payload.len()) },
            payload.len() as isize
        );

        let _flags = SIGNAL_FLAGS.lock().unwrap_or_else(|e| e.into_inner());
        SIGWINCH_RECEIVED.store(false, Ordering::Release);
        SIGTERM_RECEIVED.store(false, Ordering::Release);
        SIGCHLD_RECEIVED.store(true, Ordering::Release);
        assert_eq!(unsafe { libc::write(sig_w, b"C".as_ptr().cast(), 1) }, 1);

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
            kata_pid,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(rec_w, 3600);
        let mut extra = std::io::sink();

        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        assert!(result.recording_failed);

        let mut seen = [0u8; 4096];
        let n = unsafe { libc::read(sink_r, seen.as_mut_ptr().cast(), seen.len()) };
        assert!(
            n <= 0,
            "{n} bytes of unrecorded PTY output were forwarded to the user"
        );

        std::mem::forget(signals);
        for fd in [
            stdin_r, stdin_w, pty_r, pty_w, sig_r, sig_w, sink_r, sink_w, rec_r, rec_w,
        ] {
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
        let _flags = SIGNAL_FLAGS.lock().unwrap_or_else(|e| e.into_inner());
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
            reaper: -1,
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

    fn test_recorder() -> Recorder {
        Recorder::new(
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
        )
    }

    fn thread_cpu() -> std::time::Duration {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    /// `ssh host cmd </dev/null`: the input is closed from the start, the
    /// command is not finished. The loop must not spin on the hung-up fd, must
    /// pass the EOF on to a shell that is reading its input, and must keep
    /// relaying output until the shell exits.
    #[test]
    fn closed_stdin_is_passed_on_as_eof_without_spinning() {
        let (mut master, mut slave): (RawFd, RawFd) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );

        // The "shell": read the terminal until EOF, dawdle, say so, exit 7.
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::close(master);
                libc::alarm(10); // never seeing EOF fails the test instead of hanging it
                let mut buf = [0u8; 64];
                while libc::read(slave, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) > 0 {}
                libc::usleep(300_000);
                libc::write(slave, b"done\n".as_ptr() as *const libc::c_void, 5);
                libc::_exit(7);
            }
        }
        unsafe { libc::close(slave) };

        let (stdin_r, stdin_w) = pipe();
        unsafe { libc::close(stdin_w) }; // the client closed its input
        let (sig_r, sig_w) = pipe();
        let (out_r, out_w) = pipe();
        let (sink_r, sink_w) = pipe();

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: out_w,
            pty_master: master,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(sink_w, 10);
        let mut extra = std::io::sink();

        let cpu = thread_cpu();
        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        let cpu = thread_cpu() - cpu;

        assert_eq!(result.shell_exit_code, 7, "the shell never saw EOF");
        assert!(!result.terminated_by_signal && !result.recording_failed);
        let mut seen = [0u8; 64];
        let n = unsafe { libc::read(out_r, seen.as_mut_ptr() as *mut libc::c_void, seen.len()) };
        assert!(
            n > 0 && seen[..n as usize].windows(4).any(|w| w == b"done"),
            "output after the input closed was not relayed"
        );
        // The shell sat idle for 300 ms. Polling the hung-up fd would have
        // burned all of it.
        assert!(
            cpu < std::time::Duration::from_millis(100),
            "the loop spun: {cpu:?} of CPU while waiting"
        );

        std::mem::forget(signals);
        for fd in [stdin_r, master, sig_r, sig_w, out_r, out_w, sink_r, sink_w] {
            unsafe { libc::close(fd) };
        }
    }

    /// A shell killed while its terminal output piles up must not hold the
    /// teardown: on OpenBSD the last close of the slave waits up to 5 s for
    /// queued output, so the waits have to keep reading the master.
    #[test]
    fn teardown_keeps_reading_the_pty_while_the_shell_dies() {
        let (mut master, mut slave): (RawFd, RawFd) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        // The "shell": its terminal's session leader, deaf to SIGTERM, writing
        // until killed.
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::close(master);
                libc::setsid();
                libc::ioctl(slave, libc::TIOCSCTTY as libc::c_ulong, 0);
                libc::signal(libc::SIGTERM, libc::SIG_IGN);
                libc::alarm(30);
                let junk = [b'x'; 4096];
                loop {
                    libc::write(slave, junk.as_ptr().cast(), junk.len());
                }
            }
        }
        unsafe { libc::close(slave) };

        let devnull = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY) };
        assert!(devnull >= 0);
        let (stdin_r, stdin_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let _flags = SIGNAL_FLAGS.lock().unwrap_or_else(|e| e.into_inner());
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
            user_stdout: devnull,
            pty_master: master,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000_000, 1_000_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(devnull, 10);
        let mut extra = std::io::sink();

        let start = std::time::Instant::now();
        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        let elapsed = start.elapsed();

        assert_eq!(result.shell_exit_code, 128 + libc::SIGKILL);
        assert!(
            elapsed < TERM_GRACE + std::time::Duration::from_secs(2),
            "teardown took {elapsed:?}"
        );

        std::mem::forget(signals);
        for fd in [stdin_r, stdin_w, master, sig_r, sig_w, devnull] {
            unsafe { libc::close(fd) };
        }
    }

    /// The client is gone (its end of our stdout is closed) while the shell
    /// sits idle. The session must end, not wait for output that will never be
    /// asked for.
    #[test]
    fn a_vanished_client_ends_the_session() {
        let (stdin_r, stdin_w) = pipe(); // input still open
        let (pty_r, pty_w) = pipe();
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::setpgid(0, 0); // its own group, as the real shell has
                libc::signal(libc::SIGHUP, libc::SIG_DFL); // not a nohup'ed runner's
                // Bounded: it holds the last write end of the fake PTY, so if
                // nobody hangs it up, its exit ends the loop and the test fails.
                libc::sleep(10);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::setpgid(shell_pid, shell_pid);
            libc::close(pty_w);
        }

        let (sig_r, sig_w) = pipe();
        let (out_r, out_w) = pipe();
        unsafe { libc::close(out_r) }; // nobody reads our output any more
        let (sink_r, sink_w) = pipe();

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: out_w,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(sink_w, 10);
        let mut extra = std::io::sink();

        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);

        assert!(result.terminated_by_signal, "end_reason would say \"eof\"");
        assert_eq!(
            result.shell_exit_code,
            128 + libc::SIGHUP,
            "the shell was not hung up"
        );
        assert_eq!(
            unsafe { libc::kill(shell_pid, 0) },
            -1,
            "shell pid still exists after teardown"
        );

        std::mem::forget(signals);
        for fd in [stdin_r, stdin_w, pty_r, sig_r, sig_w, out_w, sink_r, sink_w] {
            unsafe { libc::close(fd) };
        }
    }

    /// Output followed by silence: the buffered records must still reach the
    /// recorder once the flush latency has passed. Nothing else wakes the loop
    /// while the shell sits idle.
    #[test]
    fn buffered_output_is_flushed_while_the_session_is_idle() {
        let (stdin_r, stdin_w) = pipe();
        let (pty_r, pty_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let (out_r, out_w) = pipe();
        let (sink_r, sink_w) = pipe();

        // The "shell" says one thing, idles for 2.5 s, exits. It holds the only
        // other write end of the fake PTY, so its exit ends the loop.
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::write(pty_w, b"hello".as_ptr() as *const libc::c_void, 5);
                libc::usleep(2_500_000);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pty_w) };

        // 1.8 s in — past the 1 s latency, well before the shell exits — the
        // record must already be in the recorder's pipe.
        let early = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1800));
            let mut buf = [0u8; 4096];
            unsafe { libc::read(sink_r, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
        });

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: out_w,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(sink_w, 1);
        let mut extra = std::io::sink();

        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
        assert!(!result.recording_failed);
        assert!(
            early.join().unwrap() > 0,
            "nothing had been flushed 1.8 s after the output, with a 1 s latency"
        );

        std::mem::forget(signals);
        for fd in [
            stdin_r, stdin_w, pty_r, sig_r, sig_w, out_r, out_w, sink_r, sink_w,
        ] {
            unsafe { libc::close(fd) };
        }
    }

    /// The shell's last output and its exit arrive in the same wakeup, and the
    /// signal is handled first. The output must still be shown and recorded.
    #[test]
    fn output_queued_when_the_shell_exits_is_not_dropped() {
        let (stdin_r, stdin_w) = pipe();
        let (pty_r, pty_w) = pipe();
        let (sig_r, sig_w) = pipe();
        let (out_r, out_w) = pipe();
        let (sink_r, sink_w) = pipe();

        // The "shell" has written its last words and is already gone. The fake
        // PTY stays open on our side, so only the signal can end the loop.
        let shell_pid = unsafe { libc::fork() };
        assert!(shell_pid >= 0, "fork failed");
        if shell_pid == 0 {
            unsafe {
                libc::write(pty_w, b"last words".as_ptr() as *const libc::c_void, 10);
                libc::_exit(0);
            }
        }
        // Wait until it has exited, without reaping it: that is the loop's job.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    shell_pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            },
            0
        );

        let _flags = SIGNAL_FLAGS.lock().unwrap_or_else(|e| e.into_inner());
        SIGWINCH_RECEIVED.store(false, Ordering::Release);
        SIGTERM_RECEIVED.store(false, Ordering::Release);
        SIGCHLD_RECEIVED.store(true, Ordering::Release);
        assert_eq!(
            unsafe { libc::write(sig_w, b"C".as_ptr() as *const libc::c_void, 1) },
            1
        );

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: stdin_r,
            user_stdout: out_w,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            record_input: false,
            reaper: -1,
        };
        let recorder = test_recorder();
        let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
        let mut writer = FlushBuffer::new(sink_w, 10);
        let mut mirror: Vec<u8> = Vec::new();

        let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut mirror);
        assert!(!result.recording_failed && !result.terminated_by_signal);

        let mut seen = [0u8; 64];
        let n = unsafe { libc::read(out_r, seen.as_mut_ptr() as *mut libc::c_void, seen.len()) };
        assert_eq!(
            &seen[..n.max(0) as usize],
            b"last words",
            "not shown to the user"
        );
        let n = unsafe { libc::read(sink_r, seen.as_mut_ptr() as *mut libc::c_void, seen.len()) };
        assert!(n > 0, "not recorded");
        assert!(!mirror.is_empty(), "not in the live mirror");

        std::mem::forget(signals);
        for fd in [
            stdin_r, stdin_w, pty_r, pty_w, sig_r, sig_w, out_r, out_w, sink_r, sink_w,
        ] {
            unsafe { libc::close(fd) };
        }
    }

    /// A stand-in reaper connection, already hung up or out of step. The
    /// shutdown reaches the other end even if a child forked by another test
    /// holds a copy of ours.
    pub(crate) fn lost_reaper(hang_up: bool) -> RawFd {
        let mut sp: [RawFd; 2] = [-1, -1];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) },
            0
        );
        unsafe {
            if hang_up {
                libc::shutdown(sp[1], libc::SHUT_RDWR);
            } else {
                assert_eq!(libc::write(sp[1], b"x\n".as_ptr().cast(), 2), 2);
            }
            libc::close(sp[1]);
        }
        sp[0]
    }

    /// The reaper hangs up or says something mid-session: the session ends
    /// now, shell killed, not when the shell is done (here: SIGALRM in 5 s).
    #[test]
    fn losing_the_reaper_ends_the_session() {
        for hang_up in [true, false] {
            let (stdin_r, stdin_w) = pipe();
            let (pty_r, pty_w) = pipe();
            let (sig_r, sig_w) = pipe();
            let (sink_r, sink_w) = pipe();
            let (rec_r, rec_w) = pipe();
            let reaper = lost_reaper(hang_up);
            // Holds pty_w: the loop sees the PTY hang up when it dies.
            let shell_pid = unsafe { libc::fork() };
            assert!(shell_pid >= 0, "fork failed");
            if shell_pid == 0 {
                unsafe {
                    libc::alarm(5);
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe { libc::close(pty_w) };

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
                reaper,
            };
            let recorder = test_recorder();
            let mut rl = RateLimiter::new(1_000_000, 1_000_000, RateLimitAction::Pass);
            let mut writer = FlushBuffer::new(rec_w, 3600);
            let mut extra = std::io::sink();

            let start = std::time::Instant::now();
            let result = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut extra);
            assert!(
                result.reaper_lost,
                "hang_up={hang_up}: the reaper was not missed"
            );
            assert!(!result.recording_failed);
            assert_eq!(result.shell_exit_code, 128 + libc::SIGKILL);
            assert!(start.elapsed() < std::time::Duration::from_secs(3));

            std::mem::forget(signals);
            for fd in [
                stdin_r, stdin_w, pty_r, sig_r, sig_w, sink_r, sink_w, rec_r, rec_w, reaper,
            ] {
                unsafe { libc::close(fd) };
            }
        }
    }
}
