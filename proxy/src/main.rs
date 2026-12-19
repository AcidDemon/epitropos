mod asciicinema;
mod auth_meta;
mod backend;
mod buffer;
mod config;
mod env;
mod error;
mod event_loop;
mod journal;
mod kgv1;
mod log;
mod pipe_loop;
mod process;
mod pty;
mod rate_limit;
#[cfg(target_os = "openbsd")]
mod reaper;
mod sandbox;
#[cfg(target_os = "linux")]
mod seccomp;
mod session_id;
mod signals;
mod term_guard;
#[cfg(target_os = "linux")]
mod utmp;

use std::ffi::CString;
use std::os::unix::io::{FromRawFd, RawFd};

use crate::error::EpitroposError;
use config::FailMode;

// Pre-forked hook runner. Spawned before seccomp (OpenBSD: the recorder pledge)
// so the helper process can fork+exec without needing those in the sandbox.
struct HookRunner {
    pipe_write: RawFd,
    pid: libc::pid_t,
}

impl HookRunner {
    fn spawn(cfg: &config::Config, session_id: &str, username: &str) -> Option<Self> {
        let hook = &cfg.hooks.on_recording_failure;
        if hook.is_empty() {
            return None;
        }

        let mut fds: [RawFd; 2] = [-1, -1];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return None;
        }
        let (pipe_read, pipe_write) = (fds[0], fds[1]);

        let c_hook = match CString::new(hook.as_bytes()) {
            Ok(s) => s,
            Err(_) => {
                unsafe {
                    libc::close(pipe_read);
                    libc::close(pipe_write);
                }
                return None;
            }
        };
        let c_sid = CString::new(session_id).ok()?;
        let c_user = CString::new(username).ok()?;

        let pid = unsafe { libc::fork() };
        match pid {
            -1 => {
                unsafe {
                    libc::close(pipe_read);
                    libc::close(pipe_write);
                }
                None
            }
            0 => unsafe {
                libc::close(pipe_write);

                // Close all inherited FDs except pipe_read before dropping privs.
                if crate::pty::close_fds_above(3, Some(pipe_read)).is_err()
                    || crate::process::drop_to_real_user().is_err()
                    || sandbox::pledge("stdio exec").is_err()
                {
                    libc::_exit(1);
                }

                let mut reason_buf = [0u8; 256];
                let n = libc::read(
                    pipe_read,
                    reason_buf.as_mut_ptr() as *mut libc::c_void,
                    reason_buf.len(),
                );
                libc::close(pipe_read);

                if n <= 0 {
                    libc::_exit(0);
                }

                let reason = std::str::from_utf8(&reason_buf[..n as usize]).unwrap_or("unknown");
                let c_reason_flag = CString::new("--reason").unwrap();
                let c_reason = CString::new(reason).unwrap_or_default();
                let c_sid_flag = CString::new("--session-id").unwrap();
                let c_user_flag = CString::new("--username").unwrap();

                let argv: &[*const libc::c_char] = &[
                    c_hook.as_ptr(),
                    c_sid_flag.as_ptr(),
                    c_sid.as_ptr(),
                    c_user_flag.as_ptr(),
                    c_user.as_ptr(),
                    c_reason_flag.as_ptr(),
                    c_reason.as_ptr(),
                    std::ptr::null(),
                ];
                libc::execv(c_hook.as_ptr(), argv.as_ptr());
                libc::_exit(1);
            },
            child_pid => {
                unsafe { libc::close(pipe_read) };
                Some(HookRunner {
                    pipe_write,
                    pid: child_pid,
                })
            }
        }
    }

    fn trigger(&self, reason: &str) {
        let bytes = reason.as_bytes();
        let len = bytes.len().min(256);
        let mut offset = 0;
        while offset < len {
            let n = unsafe {
                libc::write(
                    self.pipe_write,
                    bytes[offset..].as_ptr() as *const libc::c_void,
                    len - offset,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            offset += n as usize;
        }
    }
}

impl Drop for HookRunner {
    fn drop(&mut self) {
        unsafe { libc::close(self.pipe_write) };
        wait_or_kill(self.pid, std::time::Duration::from_secs(5));
    }
}

/// Reap `pid`, giving it `timeout` to exit on its own before SIGKILL.
/// Returns false if it had to be killed. Never blocks forever: a child that
/// is wedged (hung filesystem) or stopped (`kill -STOP`) must not pin the
/// proxy, which still has teardown to do.
fn wait_or_kill(pid: libc::pid_t, timeout: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    let mut status: libc::c_int = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } != 0 {
            return true;
        }
        if start.elapsed() >= timeout {
            // A kill that fails (EPERM) would leave the wait below blocking forever.
            if process::signal_as_user(pid, libc::SIGKILL) == 0 {
                unsafe { libc::waitpid(pid, &mut status, 0) };
            }
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn main() {
    for arg in std::env::args().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!(
                "epitropos {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("EPITROPOS_GIT_COMMIT")
            );
            std::process::exit(0);
        }
    }
    // exit() outside run()'s scope: run() returns the shell's exit code so its
    // locals (terminal guard, hook runner) get their destructors first.
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("epitropos: {e}");
            std::process::exit(e.exit_code());
        }
    }
}

/// What the shell runs on: a PTY, or pipes when sshd gave the session no
/// terminal (ssh host cmd, scp, sftp, rsync, Ansible).
enum Io {
    Pty(pty::Pty),
    Pipes(pipe_loop::Pipes),
}

fn run() -> Result<i32, EpitroposError> {
    process::sanitize_std_fds();
    let pipe_mode = unsafe { libc::isatty(0) } != 1;
    process::verify_suid_context().map_err(EpitroposError::Privilege)?;
    let stashed_env = env::stash_shell_vars();
    // Capture SSH/PAM env vars BEFORE env::sanitize wipes them.
    let auth_meta_captured = auth_meta::AuthMeta::capture();
    env::sanitize();

    let cfg = config::load().map_err(EpitroposError::Config)?;
    let user = process::resolve_caller().map_err(EpitroposError::Privilege)?;

    // Nesting: flock-based audit session lock.
    // Fail-closed on lock errors: a silent fallback would create an
    // auditable gap exactly when /var/run/epitropos is unreachable.
    let audit_session_id = process::get_audit_session_id();
    let _session_lock =
        match process::check_nesting(audit_session_id).map_err(EpitroposError::Nesting)? {
            process::NestStatus::Outer(fd) => Some(fd),
            process::NestStatus::NoAuditSession => None,
            process::NestStatus::Nested => {
                let real_shell = cfg.shell.resolve(&user.username);
                log::nesting_skip(
                    &audit_session_id.map_or("none".into(), |id| id.to_string()),
                    &user.username,
                    "nested",
                );
                process::drop_to_real_user().map_err(EpitroposError::Privilege)?;
                exec_shell_path(real_shell).map_err(EpitroposError::from)?;
                unreachable!();
            }
        };

    let fail_mode = resolve_fail_mode(&cfg.fail_policy, &user.username);
    let session_id = session_id::generate()?;
    log::session_start(&session_id, &user.username);

    let hostname = asciicinema::get_hostname();
    let boot_id = asciicinema::get_boot_id();
    journal::session_start(
        &session_id,
        &user.username,
        &hostname,
        auth_meta_captured.ssh_client.as_deref().unwrap_or(""),
        audit_session_id,
    );

    // Shell resolution: argv0 symlink > config. Validate against allowlist.
    let real_shell = resolve_shell(&cfg, &user.username);

    // Decide PID-namespace isolation up front, before spawning anything, so a
    // hard deny costs nothing to unwind. Isolation missing is NOT a
    // recording failure, so the recording fail-policy does not apply: a
    // recorded-but-killable session still violates require_pid_isolation, so we
    // deny unconditionally rather than routing through the open/closed policy.
    #[cfg(target_os = "linux")]
    let ns_exec: Option<&str> = match process::resolve_isolation(
        std::path::Path::new(&cfg.general.ns_exec_path).exists(),
        cfg.general.require_pid_isolation,
    ) {
        process::IsolationDecision::Use => Some(cfg.general.ns_exec_path.as_str()),
        process::IsolationDecision::ProceedWithout => {
            eprintln!(
                "epitropos: ns-exec helper not found at {}, PID isolation DISABLED \
                 (require_pid_isolation=false) — the recorded user can see/signal the recorder",
                cfg.general.ns_exec_path
            );
            None
        }
        process::IsolationDecision::Deny => {
            return Err(EpitroposError::Privilege(format!(
                "PID isolation required but ns-exec helper unavailable at {}; \
                 refusing to start an unisolated (killable) recording session",
                cfg.general.ns_exec_path
            )));
        }
    };
    // No PID namespaces: the recorder takes itself out of the user's reach
    // with its real uid instead, unconditionally (process::isolate_recorder).
    #[cfg(target_os = "openbsd")]
    let ns_exec: Option<&str> = None;
    // Nor does anything kill the session's other processes at the end, set-id
    // and doas'd ones included, but the reaper. Without it, no login, whatever
    // fail_policy says, unless it is switched off: then the teardown kills
    // what the recorder can signal (process::kill_session).
    let sweep = cfg!(target_os = "openbsd") && !cfg.general.use_reaper;
    #[cfg(target_os = "openbsd")]
    let mut reaper = if sweep {
        process::SWEEP_SESSION.store(true, std::sync::atomic::Ordering::Relaxed);
        journal::session_warning(
            &session_id,
            &user.username,
            "reaper_off",
            "epitropos-reaper is off (general.use_reaper = false): \
             processes left at logout are not killed",
        );
        None
    } else {
        Some(reaper::Reaper::connect().map_err(EpitroposError::Privilege)?)
    };
    #[cfg(target_os = "openbsd")]
    let reaper_fd = reaper.as_ref().map_or(-1, |r| r.fd());
    #[cfg(target_os = "linux")]
    let reaper_fd = -1;

    // No live mirror for pipe sessions: their data is file transfers and what
    // Ansible pushes, secrets included.
    let live = cfg.live.enabled && !pipe_mode;
    sandbox_setup(&cfg, &real_shell, !pipe_mode, live, sweep).map_err(EpitroposError::Privilege)?;

    let recipient = if cfg.encryption.enabled {
        Some(cfg.encryption.recipient_file.as_str())
    } else {
        None
    };
    let (kata_pid, pipe_write) =
        match process::spawn_katagrapho(&cfg.general.katagrapho_path, &session_id, recipient) {
            Ok(v) => v,
            Err(reason) => {
                return handle_startup_failure(fail_mode, &real_shell, &reason)
                    .map(|()| 0)
                    .map_err(EpitroposError::from);
            }
        };

    let io = if pipe_mode {
        pipe_loop::Pipes::open().map(Io::Pipes)
    } else {
        pty::Pty::open().map(Io::Pty)
    };
    let mut io = match io {
        Ok(io) => io,
        Err(reason) => {
            unsafe {
                libc::kill(kata_pid, libc::SIGTERM);
                libc::close(pipe_write);
            }
            return handle_startup_failure(fail_mode, &real_shell, &reason)
                .map(|()| 0)
                .map_err(EpitroposError::from);
        }
    };

    let (cols, rows) = match &io {
        Io::Pty(pty) => {
            let (cols, rows) = pty::get_terminal_size(0).unwrap_or((80, 24));
            let _ = pty::set_terminal_size(pty.master, cols, rows);
            (cols, rows)
        }
        Io::Pipes(_) => (0, 0),
    };

    // Gate on the fd we actually write to: stdout may be redirected while the
    // login still has a terminal on stderr, and the notice has to reach it.
    if !cfg.notice.text.is_empty() && unsafe { libc::isatty(libc::STDERR_FILENO) } == 1 {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), cfg.notice.text.as_bytes());
    }

    let meta = asciicinema::Metadata {
        hostname: hostname.clone(),
        boot_id,
        audit_session_id,
        recording_id: session_id.clone(),
        user: user.username.clone(),
        auth: auth_meta_captured.clone(),
    };

    let recorder = asciicinema::Recorder::new(meta, cfg.chunk.clone());
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm".to_string());

    // Write header to pipe. Use dup to avoid ownership issues.
    let header_bytes = {
        let header_fd = unsafe { libc::dup(pipe_write) };
        if header_fd >= 0 {
            let mut file = unsafe { std::fs::File::from_raw_fd(header_fd) };
            recorder
                .write_header(
                    &mut file,
                    cols,
                    rows,
                    &real_shell,
                    &term,
                    if pipe_mode { "pipe" } else { "pty" },
                )
                .ok()
        } else {
            None
        }
    };

    let mut extra_writers: Vec<Box<dyn std::io::Write>> = Vec::new();
    for wc in &cfg.writers {
        let w: Box<dyn std::io::Write> = match wc {
            config::WriterConfig::Syslog { facility } => Box::new(backend::SyslogWriter::new(
                "epitropos",
                parse_syslog_facility(facility),
            )),
            config::WriterConfig::Journal { identifier } => {
                Box::new(backend::JournaldWriter::new(identifier))
            }
            config::WriterConfig::File { path } => match backend::FileWriter::new(path) {
                Ok(fw) => Box::new(fw),
                Err(e) => {
                    eprintln!("epitropos: backend {path}: {e}");
                    continue;
                }
            },
        };
        extra_writers.push(w);
    }
    if live {
        // Encrypted mirror: the proxy holds only the operator's public recipient
        // (config validated non-empty when live is enabled). Live viewing is
        // best-effort — a bad/unreadable recipient logs and skips the mirror
        // without affecting the recording.
        let live_path = std::path::Path::new(&cfg.live.directory).join(format!("{session_id}.age"));
        match std::fs::read_to_string(&cfg.live.recipient_file) {
            Ok(contents) => {
                let recipient = contents
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('#'))
                    .unwrap_or("");
                match backend::LiveMirror::create(&live_path, recipient) {
                    Ok(lm) => {
                        log::live_mirror_started(&session_id, live_path.display());
                        extra_writers.push(Box::new(lm));
                    }
                    Err(e) => eprintln!("epitropos: live mirror: {e}"),
                }
            }
            Err(e) => eprintln!(
                "epitropos: live mirror recipient {}: {e}",
                cfg.live.recipient_file
            ),
        }
    }
    let mut extra = backend::MultiWriter::new(extra_writers);
    if let Some(ref bytes) = header_bytes {
        let _ = recorder.write_raw(&mut extra, bytes);
    }

    #[cfg(target_os = "linux")]
    let slave_path = match &io {
        Io::Pty(pty) => Some(pty::slave_path(pty.master)?),
        Io::Pipes(_) => None,
    };
    let (stdio, terminal) = match &io {
        Io::Pty(pty) => ([pty.slave; 3], true),
        Io::Pipes(pipes) => (pipes.child, false),
    };
    let signal_state = signals::SignalState::setup()?;

    let command = detect_command();
    let shell_env = env::build_shell_env(&session_id, &stashed_env);
    #[cfg(target_os = "openbsd")]
    process::isolate_recorder().map_err(EpitroposError::Privilege)?;
    let shell_pid = process::spawn_shell(
        stdio,
        terminal,
        &real_shell,
        &shell_env,
        command.as_deref(),
        ns_exec,
        cfg.general.no_new_privileges,
        #[cfg(target_os = "openbsd")]
        reaper.as_mut(),
    )?;

    match &mut io {
        Io::Pty(pty) => unsafe {
            libc::close(pty.slave);
        },
        Io::Pipes(pipes) => pipes.close_child_ends(),
    }
    #[cfg(target_os = "linux")]
    if let Some(path) = &slave_path {
        utmp::add_entry(&user.username, path, shell_pid);
    }

    // Spawn hook runner BEFORE seccomp so it can fork+exec.
    let hook_runner = HookRunner::spawn(&cfg, &session_id, &user.username);

    #[cfg(target_os = "linux")]
    {
        // Proxy already runs as session-proxy (setuid). Just harden.
        process::harden_proxy()?;
        seccomp::install_filter();
    }
    #[cfg(target_os = "openbsd")]
    if let Err(e) = sandbox::pledge(&recorder_promises(!pipe_mode, live, sweep)) {
        process::terminate_shell(shell_pid);
        return Err(EpitroposError::Privilege(e));
    }

    // RAII: terminal is restored on drop, including on panic.
    let _term_guard = if !pipe_mode {
        Some(
            term_guard::TerminalGuard::enter_raw(0)
                .map_err(|e| EpitroposError::Privilege(format!("tcgetattr/tcsetattr: {e}")))?,
        )
    } else {
        None
    };

    let latency = cfg.general.latency.unwrap_or(10);
    let mut write_buf = buffer::FlushBuffer::new(pipe_write, latency);
    if let Some(max_bytes) = cfg.general.max_buffer_bytes {
        write_buf.set_max_size(max_bytes as usize);
    }
    let mut result = match &mut io {
        Io::Pty(pty) => {
            let loop_cfg = event_loop::LoopConfig {
                user_stdin: 0,
                user_stdout: 1,
                pty_master: pty.master,
                signal_pipe: signal_state.pipe_read,
                shell_pid,
                kata_pid,
                record_input: cfg.general.record_input,
                reaper: reaper_fd,
            };
            let mut rate_limiter = rate_limit::RateLimiter::new(
                cfg.limit.rate,
                cfg.limit.burst,
                cfg.limit.action.clone(),
            );
            event_loop::run(
                &loop_cfg,
                &signal_state,
                &recorder,
                &mut rate_limiter,
                &mut write_buf,
                &mut extra,
            )
        }
        // Input always recorded, never rate limited, nothing mirrored but the
        // header: see pipe_loop.
        Io::Pipes(pipes) => {
            let loop_cfg = pipe_loop::LoopConfig {
                user_stdin: 0,
                user_stdout: 1,
                user_stderr: 2,
                signal_pipe: signal_state.pipe_read,
                shell_pid,
                kata_pid,
                reaper: reaper_fd,
            };
            pipe_loop::run(&loop_cfg, pipes, &signal_state, &recorder, &mut write_buf)
        }
    };

    // The session is over: remove the live mirror, which is how a viewer learns
    // of it. First thing, so nothing in the teardown below can leave it behind.
    // LiveMirror::drop unlinks the file, and seccomp.rs allows exactly that
    // syscall. A proxy that is SIGKILLed never gets here; its mirror stays
    // until /run is cleared.
    drop(extra);

    // Closing the master first lets a leftover that has output queued die at
    // once: the last close of the slave waits up to 5 s for it to drain.
    #[cfg(target_os = "openbsd")]
    {
        drop(io);
        if let Some(r) = reaper.as_mut()
            && !result.reaper_lost
            && let Err(e) = r.end()
        {
            log::to_stderr(&format!("epitropos: {e}\n"));
            journal::session_warning(&session_id, &user.username, "reaper_end_failed", &e);
        }
    }

    // Commit any trailing records that hadn't yet crossed a chunk boundary,
    // and hand katagrapho everything still buffered. That and its exit below
    // share one 30s bound.
    let teardown = std::time::Instant::now() + std::time::Duration::from_secs(30);
    if let Err(e) = recorder.force_flush_chunk(&mut write_buf)
        && !result.recording_failed
    {
        result.recording_failed = true;
        result.failure_reason = Some(e);
    }

    // Restore the terminal before the teardown messages below, or they print
    // staircased in raw mode.
    drop(_term_guard);

    unsafe { libc::close(pipe_write) };
    // Bounded: katagrapho can be wedged sealing the final part (full/hung
    // filesystem) or stopped by the recorded user — it runs with their ruid.
    // Blocking here would strand the utmp entry and, worse, hold the audit
    // session flock, so the next login for that session id looks nested and
    // runs unrecorded. 30s is generous for a final seal; past that the tail is
    // already lost and the teardown below matters more.
    if !wait_or_kill(
        kata_pid,
        teardown.saturating_duration_since(std::time::Instant::now()),
    ) {
        log::to_stderr(
            "epitropos: katagrapho did not exit within 30s; killed (final part may be truncated)\n",
        );
    }

    if result.recording_failed {
        let reason = result.failure_reason.as_deref().unwrap_or("unknown");
        log::to_stderr(&format!("epitropos: recording failed: {reason}\n"));
        log::recording_interrupted(&session_id, &user.username, reason, recorder.elapsed_secs());
        if let Some(ref runner) = hook_runner {
            runner.trigger(reason);
        }
    }
    if result.reaper_lost {
        log::to_stderr("epitropos: lost epitropos-reaper; session ended\n");
        journal::session_warning(
            &session_id,
            &user.username,
            "reaper_lost",
            "epitropos-reaper hung up or failed mid-session; session ended",
        );
    }

    #[cfg(target_os = "linux")]
    if let Some(path) = &slave_path {
        utmp::remove_entry(path, shell_pid);
    }
    // _session_lock's OwnedFd drops when run() returns, releasing the flock.

    // Never a clean exit: the session was cut short.
    let exit_code = if result.reaper_lost {
        result.shell_exit_code.max(1)
    } else {
        result.shell_exit_code
    };
    let end_reason = if result.recording_failed {
        "recording_failed"
    } else if result.reaper_lost {
        "reaper_lost"
    } else if result.terminated_by_signal {
        "signal"
    } else {
        "eof"
    };
    journal::session_end(
        &session_id,
        &user.username,
        &hostname,
        recorder.elapsed_secs(),
        exit_code,
        end_reason,
        0, // total_bytes not tracked at the proxy level; manifest has the real number
    );

    log::session_end(
        &session_id,
        &user.username,
        recorder.elapsed_secs(),
        exit_code,
    );

    Ok(exit_code)
}

/// Until recorder_promises narrows them. pledge can only drop promises, so
/// this holds everything the recorder pledges too.
const SETUP_PROMISES: &str = "stdio rpath wpath cpath tty proc exec id";

/// The event loop and the teardown: tty for winsize and termios (pipe sessions
/// have no terminal, nor a live mirror), proc and id for
/// process::signal_as_user, cpath to unlink the live mirror in its unveiled
/// directory, ps for kill_session's sysctl without a reaper. The reaper socket
/// is already connected, so stdio covers it, its watch in the loops included.
#[cfg(target_os = "openbsd")]
fn recorder_promises(terminal: bool, live_mirror: bool, sweep: bool) -> String {
    let base = match (terminal, live_mirror) {
        (false, _) => "stdio proc id",
        (true, false) => "stdio tty proc id",
        (true, true) => "stdio tty proc id cpath",
    };
    if sweep {
        format!("{base} ps")
    } else {
        base.to_string()
    }
}

/// OpenBSD: everything the setup phase opens or execs, and the promises for
/// it, up to recorder_promises. No-op elsewhere.
fn sandbox_setup(
    cfg: &config::Config,
    real_shell: &str,
    terminal: bool,
    live: bool,
    sweep: bool,
) -> Result<(), String> {
    sandbox::unveil(&cfg.general.katagrapho_path, "x")?;
    sandbox::unveil(real_shell, "x")?;
    if !cfg.hooks.on_recording_failure.is_empty() {
        sandbox::unveil(&cfg.hooks.on_recording_failure, "x")?;
    }
    if terminal {
        sandbox::unveil("/dev/ptm", "rw")?;
    }
    if live {
        sandbox::unveil(&cfg.live.recipient_file, "r")?;
        sandbox::unveil(&cfg.live.directory, "wc")?;
    }
    for w in &cfg.writers {
        if let config::WriterConfig::File { path } = w {
            sandbox::unveil(path, "wc")?;
        }
    }
    if sweep {
        sandbox::pledge(&format!("{SETUP_PROMISES} ps"))
    } else {
        sandbox::pledge(SETUP_PROMISES)
    }
}

/// Resolve shell from argv0 symlink or config, validate against allowed shells.
fn resolve_shell(cfg: &config::Config, username: &str) -> String {
    if let Some(decoded) = decode_shell_from_argv0() {
        if !decoded.starts_with('/') {
            eprintln!("epitropos: ignoring non-absolute argv0 shell: {decoded}");
        } else if decoded.contains("..") {
            eprintln!("epitropos: ignoring argv0 shell with ..: {decoded}");
        } else {
            // Validate: must be the default shell or in the per-user map.
            let allowed =
                cfg.shell.default == decoded || cfg.shell.users.values().any(|s| s == &decoded);
            if allowed {
                return decoded;
            }
            eprintln!("epitropos: argv0 shell not in config allowlist: {decoded}");
        }
    }
    cfg.shell.resolve(username).to_string()
}

/// Groups hardcoded as always fail-closed. Operators can *extend* the
/// closed set via `closed_for_groups` but cannot remove these. Ensures
/// that a `default = "open"` + missing `closed_for_groups` operator
/// typo cannot let a root-equivalent identity log in unrecorded.
/// Groups not present on the host are silently ignored.
pub const ALWAYS_CLOSED_GROUPS: &[&str] = &["root", "wheel", "sudo", "admin"];

/// UIDs hardcoded as always fail-closed.
pub const ALWAYS_CLOSED_UIDS: &[u32] = &[0];

fn resolve_fail_mode(policy: &config::FailPolicy, username: &str) -> FailMode {
    resolve_fail_mode_with(policy, unsafe { libc::getuid() }, |group| {
        process::user_in_group(username, group)
    })
}

/// Group membership is injected so the precedence — which decides whether an
/// unrecordable session is denied or handed an unrecorded shell — is testable
/// without real host groups.
fn resolve_fail_mode_with(
    policy: &config::FailPolicy,
    uid: u32,
    in_group: impl Fn(&str) -> bool,
) -> FailMode {
    // Hardcoded UID check first (belt and braces — uid 0 should never
    // reach this code path because verify_suid_context refuses to run
    // as root, but defense in depth is cheap).
    if ALWAYS_CLOSED_UIDS.contains(&uid) {
        return FailMode::Closed;
    }
    // Hardcoded group check.
    for group in ALWAYS_CLOSED_GROUPS {
        if in_group(group) {
            return FailMode::Closed;
        }
    }
    // Operator-configurable lists.
    for group in &policy.closed_for_groups {
        if in_group(group) {
            return FailMode::Closed;
        }
    }
    for group in &policy.open_for_groups {
        if in_group(group) {
            return FailMode::Open;
        }
    }
    policy.default.clone()
}

fn handle_startup_failure(
    fail_mode: FailMode,
    real_shell: &str,
    reason: &str,
) -> Result<(), String> {
    match fail_mode {
        FailMode::Closed => Err(format!("recording failed: {reason}")),
        FailMode::Open => {
            eprintln!("epitropos: proceeding without recording ({reason})");
            process::drop_to_real_user()?;
            exec_shell_path(real_shell)?;
            unreachable!();
        }
    }
}

fn exec_shell_path(shell_path: &str) -> Result<(), String> {
    process::drop_to_real_user()?;
    let c_shell = CString::new(shell_path.as_bytes()).map_err(|_| "null byte in shell")?;
    let base = shell_path.rsplit('/').next().unwrap_or(shell_path);
    let c_argv0 = CString::new(format!("-{base}")).map_err(|_| "null byte in argv0")?;
    let argv: &[*const libc::c_char] = &[c_argv0.as_ptr(), std::ptr::null()];
    unsafe { libc::execv(c_shell.as_ptr(), argv.as_ptr()) };
    Err(format!("execv failed: {}", std::io::Error::last_os_error()))
}

fn decode_shell_from_argv0() -> Option<String> {
    let argv0 = std::env::args().next()?;
    let basename = argv0.rsplit('/').next().unwrap_or(&argv0);
    let idx = basename.find("-shell-")?;
    let encoded = &basename[idx + 7..];
    if encoded.is_empty() {
        return None;
    }
    let mut decoded = String::new();
    let mut chars = encoded.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    decoded.push(next);
                    chars.next();
                }
            }
            '-' => decoded.push('/'),
            _ => decoded.push(ch),
        }
    }
    Some(decoded)
}

fn parse_syslog_facility(s: &str) -> libc::c_int {
    match s {
        "auth" => libc::LOG_AUTH,
        "authpriv" => libc::LOG_AUTHPRIV,
        "local0" => libc::LOG_LOCAL0,
        "local1" => libc::LOG_LOCAL1,
        "local2" => libc::LOG_LOCAL2,
        "local3" => libc::LOG_LOCAL3,
        "local4" => libc::LOG_LOCAL4,
        "local5" => libc::LOG_LOCAL5,
        "local6" => libc::LOG_LOCAL6,
        "local7" => libc::LOG_LOCAL7,
        _ => libc::LOG_AUTHPRIV,
    }
}

fn detect_command() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "-c" {
        return Some(args[2..].join(" "));
    }
    std::env::var("SSH_ORIGINAL_COMMAND").ok()
}

#[cfg(test)]
mod fail_mode_tests {
    use super::*;

    fn policy(default: FailMode, open: &[&str], closed: &[&str]) -> config::FailPolicy {
        config::FailPolicy {
            default,
            open_for_groups: open.iter().map(|s| s.to_string()).collect(),
            closed_for_groups: closed.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Precedence, most binding first: hardcoded uids, hardcoded groups,
    /// `closed_for_groups`, `open_for_groups`, `default`.
    #[test]
    fn fail_mode_precedence() {
        let nobody = |_: &str| false;
        let member = |name: &'static str| move |g: &str| g == name;

        // uid 0 is closed however open the policy is.
        assert_eq!(
            resolve_fail_mode_with(&policy(FailMode::Open, &["wheel"], &[]), 0, nobody),
            FailMode::Closed,
            "uid 0"
        );
        // An operator cannot open up a hardcoded admin group.
        assert_eq!(
            resolve_fail_mode_with(
                &policy(FailMode::Open, &["wheel"], &[]),
                1000,
                member("wheel")
            ),
            FailMode::Closed,
            "wheel + open default"
        );
        // closed_for_groups outranks open_for_groups for a member of both.
        assert_eq!(
            resolve_fail_mode_with(
                &policy(FailMode::Open, &["guests"], &["guests"]),
                1000,
                member("guests")
            ),
            FailMode::Closed,
            "guests in both lists"
        );
        assert_eq!(
            resolve_fail_mode_with(
                &policy(FailMode::Closed, &["devs"], &[]),
                1000,
                member("devs")
            ),
            FailMode::Open,
            "open_for_groups only"
        );
        // No group matches: the configured default decides.
        assert_eq!(
            resolve_fail_mode_with(
                &policy(FailMode::Open, &["devs"], &["guests"]),
                1000,
                nobody
            ),
            FailMode::Open,
            "default open"
        );
        assert_eq!(
            resolve_fail_mode_with(
                &policy(FailMode::Closed, &["devs"], &["guests"]),
                1000,
                nobody
            ),
            FailMode::Closed,
            "default closed"
        );
    }
}

#[cfg(test)]
mod wait_tests {
    use super::*;

    /// A child that never exits on its own must be killed and reaped, not
    /// waited on forever.
    #[test]
    fn wait_or_kill_bounds_a_wedged_child() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // Child: block until killed. Only async-signal-safe calls here.
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        let start = std::time::Instant::now();
        let exited = wait_or_kill(pid, std::time::Duration::from_millis(100));
        assert!(!exited, "expected the wedged child to be killed");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "wait_or_kill blocked for {:?}",
            start.elapsed()
        );
        // Reaped: no child left to wait for.
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1,
            "child was not reaped"
        );
    }

    #[test]
    fn wait_or_kill_reaps_a_child_that_exits_on_its_own() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        assert!(wait_or_kill(pid, std::time::Duration::from_secs(5)));
    }
}
