//! The session when sshd gave it no terminal: ssh host cmd, scp, sftp, rsync,
//! Ansible. The command gets pipes instead of a PTY and every byte is recorded
//! on its way through, untranslated: "in" from the client, "out" and "err"
//! from the command. Recorded before it is forwarded, as in the PTY loop, and
//! never dropped or rate limited: when katagrapho falls behind, reading stops
//! until it has caught up.

use std::os::unix::io::RawFd;
use std::time::Instant;

use crate::asciicinema::Recorder;
use crate::buffer::FlushBuffer;
use crate::event_loop::{
    LoopResult, TERM_GRACE, WriteError, exit_code, kata_exited, reap_shell, write_all_fd,
};
use crate::signals::SignalState;

const READ_MAX: usize = 65536;
const READ_MIN: usize = 4096;

/// Records queued ahead of katagrapho, at most: what a dying katagrapho can
/// take with it after the client has seen it (a PTY session's is the whole
/// max_buffer_bytes). Throughput is katagrapho's either way.
const IN_FLIGHT: usize = 256 * 1024;

/// What is read from the pipes after the shell has exited, at most.
///
/// ponytail: as drain_pty. The shell's own output is in the pipes already;
/// only a leftover that keeps writing reaches the cap, and the teardown kills
/// it.
const DRAIN_MAX: usize = 1 << 20;

/// The command's stdin, stdout and stderr. Our ends are non-blocking; the
/// command's (`child`) go to spawn_shell and are closed once it has forked.
pub struct Pipes {
    pub stdin: RawFd,
    pub stdout: RawFd,
    pub stderr: RawFd,
    pub child: [RawFd; 3],
}

impl Pipes {
    pub fn open() -> Result<Self, String> {
        let pair = || {
            let mut fds: [RawFd; 2] = [-1, -1];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
                return Err(format!("pipe2 failed: {}", std::io::Error::last_os_error()));
            }
            Ok((fds[0], fds[1]))
        };
        let mut p = Pipes {
            stdin: -1,
            stdout: -1,
            stderr: -1,
            child: [-1; 3],
        };
        (p.child[0], p.stdin) = pair()?;
        (p.stdout, p.child[1]) = pair()?;
        (p.stderr, p.child[2]) = pair()?;
        for fd in [p.stdin, p.stdout, p.stderr] {
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
                return Err(format!(
                    "fcntl(O_NONBLOCK): {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(p)
    }

    /// After the fork: only the command holds its ends now.
    pub fn close_child_ends(&mut self) {
        for fd in &mut self.child {
            close_fd(fd);
        }
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.close_child_ends();
        for fd in [&mut self.stdin, &mut self.stdout, &mut self.stderr] {
            close_fd(fd);
        }
    }
}

fn close_fd(fd: &mut RawFd) {
    if *fd >= 0 {
        unsafe { libc::close(*fd) };
        *fd = -1;
    }
}

pub struct LoopConfig {
    pub user_stdin: RawFd,
    pub user_stdout: RawFd,
    pub user_stderr: RawFd,
    pub signal_pipe: RawFd,
    pub shell_pid: libc::pid_t,
    pub kata_pid: libc::pid_t,
    /// As in the PTY loop's LoopConfig.
    pub reaper: RawFd,
}

fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

fn would_block() -> bool {
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAGAIN | libc::EINTR)
    )
}

/// How much may be read so that its record still fits what the buffer can
/// take (base64 is 4/3, plus room for a chunk record). Then katagrapho falling
/// behind only holds the session up, it never trips the cap.
fn budget(writer: &FlushBuffer) -> usize {
    let room = writer
        .room()
        .min(IN_FLIGHT.saturating_sub(writer.pending()));
    (room.saturating_sub(1024) / 4 * 3).min(READ_MAX)
}

fn record(
    recorder: &Recorder,
    writer: &mut FlushBuffer,
    kind: &str,
    data: &[u8],
) -> Result<(), String> {
    recorder.write_data(writer, kind, data)?;
    let _ = recorder.maybe_flush_chunk(writer);
    Ok(())
}

pub fn run(
    cfg: &LoopConfig,
    pipes: &mut Pipes,
    signals: &SignalState,
    recorder: &Recorder,
    writer: &mut FlushBuffer,
) -> LoopResult {
    let mut status: Option<i32> = None;
    let mut recording_failed = false;
    let mut failure_reason: Option<String> = None;
    let mut terminated_by_signal = false;
    let mut reaper_lost = false;
    // The client's input the command has not taken yet. No more is read until
    // it has.
    let mut input: Vec<u8> = Vec::new();
    let mut input_done = false;
    let outputs = [
        (pipes.stdout, cfg.user_stdout, "out"),
        (pipes.stderr, cfg.user_stderr, "err"),
    ];
    let mut open = [true; 2];
    let mut client_gone = false;
    // A signal or the client wants the session over: a stalled katagrapho
    // must not keep the drain after the exit waiting.
    let mut stop = false;
    let mut grace: Option<Instant> = None;
    let mut killed = false;
    let mut drained = 0usize;
    let mut buf = vec![0u8; READ_MAX];

    'session: loop {
        let exited = status.is_some();
        let backlogged = budget(writer) < READ_MIN;
        let mut fds = [
            pollfd(cfg.signal_pipe, libc::POLLIN),
            pollfd(
                if backlogged || exited || input_done || client_gone || !input.is_empty() {
                    -1
                } else {
                    cfg.user_stdin
                },
                libc::POLLIN,
            ),
            pollfd(
                if input.is_empty() { -1 } else { pipes.stdin },
                libc::POLLOUT,
            ),
            pollfd(
                if open[0] && !backlogged {
                    pipes.stdout
                } else {
                    -1
                },
                libc::POLLIN,
            ),
            pollfd(
                if open[1] && !backlogged {
                    pipes.stderr
                } else {
                    -1
                },
                libc::POLLIN,
            ),
            pollfd(if backlogged { writer.fd() } else { -1 }, libc::POLLOUT),
            // Errors only: the client has gone.
            pollfd(if client_gone { -1 } else { cfg.user_stdout }, 0),
            pollfd(cfg.reaper, libc::POLLIN),
        ];
        let timeout = if exited && !backlogged {
            0
        } else {
            let mut t = writer.poll_timeout_ms();
            let mut cap = |ms: u128| {
                let ms = ms.min(3_600_000) as libc::c_int;
                if t < 0 || ms < t {
                    t = ms;
                }
            };
            if let Some(g) = grace {
                cap(g.saturating_duration_since(Instant::now()).as_millis() + 1);
            }
            // Its exit is near, and only the reap below would notice it
            // without a SIGCHLD (the unit tests have none).
            if killed || !open[0] && !open[1] {
                cap(100);
            }
            t
        };

        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } < 0 {
            if would_block() {
                continue;
            }
            break;
        }

        if fds[0].revents & libc::POLLIN != 0 {
            let (_, chld, term) = signals.drain();
            if chld && kata_exited(cfg.kata_pid) {
                recording_failed = true;
                failure_reason = Some("katagrapho writer exited unexpectedly".to_string());
                break;
            }
            if term {
                terminated_by_signal = true;
                stop = true;
                if status.is_none() {
                    crate::process::signal_as_user(-cfg.shell_pid, libc::SIGTERM);
                    grace.get_or_insert_with(|| Instant::now() + TERM_GRACE);
                }
            }
        }
        if fds[7].revents != 0 {
            // As in the PTY loop.
            reaper_lost = true;
            break;
        }
        if status.is_none() {
            status = reap_shell(cfg.shell_pid);
        }

        if fds[5].revents != 0
            && let Err(e) = writer.flush()
        {
            recording_failed = true;
            failure_reason = Some(e);
            break;
        }

        let mut quiet = !backlogged;
        for (i, &(from, to, kind)) in outputs.iter().enumerate() {
            if fds[3 + i].revents == 0 {
                continue;
            }
            quiet = false;
            let max = budget(writer);
            if max < READ_MIN {
                continue;
            }
            let n = unsafe { libc::read(from, buf.as_mut_ptr().cast(), max) };
            if n < 0 && would_block() {
                continue;
            }
            if n <= 0 {
                open[i] = false;
                continue;
            }
            let data = &buf[..n as usize];
            if exited {
                drained += data.len();
            }
            if let Err(e) = record(recorder, writer, kind, data) {
                recording_failed = true;
                failure_reason = Some(e);
                break 'session;
            }
            if !client_gone && let Err(WriteError::BrokenPipe) = write_all_fd(to, data) {
                client_gone = true;
            }
        }

        if fds[1].revents != 0 && budget(writer) >= READ_MIN {
            let max = budget(writer);
            let n = unsafe { libc::read(cfg.user_stdin, buf.as_mut_ptr().cast(), max) };
            if n > 0 {
                let data = &buf[..n as usize];
                if let Err(e) = record(recorder, writer, "in", data) {
                    recording_failed = true;
                    failure_reason = Some(e);
                    break;
                }
                input.extend_from_slice(data);
            } else if n == 0 || !would_block() {
                input_done = true;
            }
        }
        while !input.is_empty() {
            let n = unsafe { libc::write(pipes.stdin, input.as_ptr().cast(), input.len()) };
            if n > 0 {
                input.drain(..n as usize);
            } else if n < 0 && would_block() {
                break;
            } else {
                // The command closed its input: the rest goes nowhere.
                input.clear();
                input_done = true;
            }
        }
        if input_done && input.is_empty() {
            // EOF for the command; the session goes on.
            close_fd(&mut pipes.stdin);
        }

        if fds[6].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            client_gone = true;
        }
        if client_gone {
            stop = true;
            if status.is_none() && grace.is_none() && !killed {
                // Hang the command up, as a closed terminal would have.
                crate::process::signal_as_user(-cfg.shell_pid, libc::SIGHUP);
                terminated_by_signal = true;
                grace = Some(Instant::now() + TERM_GRACE);
            }
        }

        if writer.should_flush()
            && let Err(e) = writer.flush()
        {
            recording_failed = true;
            failure_reason = Some(e);
        }
        if recording_failed {
            break;
        }

        if status.is_none() && grace.is_some_and(|g| Instant::now() >= g) {
            crate::process::terminate_shell(cfg.shell_pid);
            grace = None;
            killed = true;
        }
        if exited && (quiet || drained >= DRAIN_MAX || stop && backlogged) {
            break;
        }
    }

    let shell_exit_code = status.unwrap_or_else(|| {
        // Nothing of this session may run on unrecorded.
        crate::process::terminate_shell(cfg.shell_pid);
        wait(cfg.shell_pid)
    });
    let _ = writer.flush();

    LoopResult {
        shell_exit_code,
        recording_failed,
        failure_reason,
        terminated_by_signal,
        reaper_lost,
    }
}

fn wait(pid: libc::pid_t) -> i32 {
    let mut st: libc::c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r == pid {
            return exit_code(st);
        }
        if r < 0 && !would_block() {
            return 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asciicinema::Metadata;
    use crate::config::Chunk;
    use base64::Engine;

    fn pipe() -> (RawFd, RawFd) {
        let mut fds: [RawFd; 2] = [-1, -1];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        (fds[0], fds[1])
    }

    /// Stops early if the reader goes away.
    fn write_all(fd: RawFd, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            let n = unsafe { libc::write(fd, data[off..].as_ptr().cast(), data.len() - off) };
            if n <= 0 {
                return;
            }
            off += n as usize;
        }
    }

    /// Fork the command on the pipes, in its own session as spawn_shell puts
    /// it. `body` runs in the child: async-signal-safe calls only.
    fn spawn(pipes: &mut Pipes, body: fn() -> i32) -> libc::pid_t {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                libc::setsid();
                for (i, fd) in pipes.child.iter().enumerate() {
                    libc::dup2(*fd, i as libc::c_int);
                }
                let _ = crate::pty::close_fds_above(3, None);
                libc::alarm(30);
                libc::_exit(body());
            }
        }
        pipes.close_child_ends();
        pid
    }

    fn cat() -> i32 {
        let mut b = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
            if n <= 0 {
                return if n == 0 { 0 } else { 1 };
            }
            let mut off = 0;
            while off < n as usize {
                let w = unsafe { libc::write(1, b[off..].as_ptr().cast(), n as usize - off) };
                if w <= 0 {
                    return 2;
                }
                off += w as usize;
            }
        }
    }

    enum Sink {
        Fast,
        /// Reads a little at a time: katagrapho falling behind.
        Slow,
        /// The recording has already failed.
        Broken,
    }

    struct Session {
        result: LoopResult,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        /// Data records, in order: (kind, decoded bytes).
        records: Vec<(String, Vec<u8>)>,
    }

    fn collect(fd: RawFd, slow: bool) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let mut b = vec![0u8; if slow { 4096 } else { 65536 }];
            // Every 8th read: OpenBSD rounds any sleep up to a 10 ms tick.
            for i in 0u32.. {
                let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) };
                if n <= 0 {
                    break;
                }
                all.extend_from_slice(&b[..n as usize]);
                if slow && i % 8 == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
            unsafe { libc::close(fd) };
            all
        })
    }

    /// Run the loop for `shell_pid` with `input` as everything the client
    /// sends, and gather what the client and the recorder get.
    fn session(
        pipes: &mut Pipes,
        shell_pid: libc::pid_t,
        input: Vec<u8>,
        sink: Sink,
        reaper: RawFd,
    ) -> Session {
        let (in_r, in_w) = pipe();
        let (out_r, out_w) = pipe();
        let (err_r, err_w) = pipe();
        let (rec_r, rec_w) = pipe();
        let (sig_r, sig_w) = pipe();
        // Non-blocking, as spawn_katagrapho leaves it.
        unsafe {
            let fl = libc::fcntl(rec_w, libc::F_GETFL);
            libc::fcntl(rec_w, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        let feeder = std::thread::spawn(move || {
            write_all(in_w, &input);
            unsafe { libc::close(in_w) };
        });
        let out = collect(out_r, false);
        let err = collect(err_r, false);

        let rec = collect(rec_r, matches!(sink, Sink::Slow));
        let mut writer = match sink {
            Sink::Broken => {
                // EBADF on the first flush, which 70 000 bytes force.
                let mut w = FlushBuffer::new(-1, 3600);
                let _ = std::io::Write::write_all(&mut w, &[b'x'; 70_000]);
                assert!(w.is_broken());
                w
            }
            _ => FlushBuffer::new(rec_w, 3600),
        };
        if matches!(sink, Sink::Slow) {
            writer.set_max_size(0); // floored at one flush window, 64 KiB
        }

        let signals = SignalState {
            pipe_read: sig_r,
            pipe_write: sig_w,
        };
        let cfg = LoopConfig {
            user_stdin: in_r,
            user_stdout: out_w,
            user_stderr: err_w,
            signal_pipe: sig_r,
            shell_pid,
            kata_pid: -1,
            reaper,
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
        let result = run(&cfg, pipes, &signals, &recorder, &mut writer);
        let _ = recorder.force_flush_chunk(&mut writer);
        std::mem::forget(signals);
        for fd in [in_r, out_w, err_w, rec_w, sig_r, sig_w] {
            unsafe { libc::close(fd) };
        }
        feeder.join().unwrap();

        let records = String::from_utf8(rec.join().unwrap())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter_map(|v| {
                let b = base64::engine::general_purpose::STANDARD
                    .decode(v["b"].as_str()?)
                    .unwrap();
                Some((v["kind"].as_str().unwrap().to_string(), b))
            })
            .collect();
        Session {
            result,
            stdout: out.join().unwrap(),
            stderr: err.join().unwrap(),
            records,
        }
    }

    fn stream(s: &Session, kind: &str) -> Vec<u8> {
        s.records
            .iter()
            .filter(|(k, _)| k == kind)
            .flat_map(|(_, b)| b.clone())
            .collect()
    }

    /// Every byte value, NULs and invalid UTF-8 included, arrives and is
    /// recorded exactly as sent, both ways. `cat` only exits once its input
    /// has ended, so the client's EOF must reach it (half-close).
    #[test]
    fn binary_data_passes_byte_exact_and_eof_reaches_the_command() {
        let mut payload: Vec<u8> = (0..=255u8).collect();
        payload.extend((0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
        assert!(payload.contains(&0) && std::str::from_utf8(&payload).is_err());

        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, cat);
        let s = session(&mut pipes, pid, payload.clone(), Sink::Fast, -1);

        assert!(!s.result.recording_failed && !s.result.terminated_by_signal);
        assert_eq!(s.result.shell_exit_code, 0, "cat never saw EOF");
        assert!(s.stdout == payload, "the client got other bytes");
        assert!(
            stream(&s, "in") == payload,
            "\"in\" differs from what was sent"
        );
        assert!(
            stream(&s, "out") == payload,
            "\"out\" differs from the output"
        );
        assert!(s.stderr.is_empty() && stream(&s, "err").is_empty());
    }

    /// stdout and stderr stay apart, in the order they were written, and the
    /// command's exit status is the session's.
    #[test]
    fn stderr_is_recorded_apart_and_in_order_and_the_exit_status_kept() {
        fn body() -> i32 {
            for (fd, b) in [(1, b"1"), (2, b"2"), (1, b"3"), (2, b"4")] {
                unsafe {
                    libc::write(fd, b.as_ptr().cast(), 1);
                    libc::usleep(100_000);
                }
            }
            3
        }
        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, body);
        let s = session(&mut pipes, pid, Vec::new(), Sink::Fast, -1);

        assert_eq!(s.result.shell_exit_code, 3);
        assert_eq!(s.stdout, b"13");
        assert_eq!(s.stderr, b"24");
        let got: Vec<(&str, &[u8])> = s
            .records
            .iter()
            .map(|(k, b)| (k.as_str(), b.as_slice()))
            .collect();
        assert_eq!(
            got,
            [
                ("out", &b"1"[..]),
                ("err", b"2"),
                ("out", b"3"),
                ("err", b"4")
            ]
        );
    }

    #[test]
    fn a_command_killed_by_a_signal_exits_128_plus_it() {
        fn body() -> i32 {
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            0
        }
        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, body);
        let s = session(&mut pipes, pid, Vec::new(), Sink::Fast, -1);
        assert_eq!(s.result.shell_exit_code, 128 + libc::SIGKILL);
    }

    /// The command stops reading and closes its input while the client still
    /// sends: the rest is not deliverable, and that is no failure.
    #[test]
    fn a_command_that_closes_its_input_early_is_no_failure() {
        fn body() -> i32 {
            let mut b = [0u8; 10];
            let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
            unsafe {
                libc::close(0);
                libc::write(1, b.as_ptr().cast(), n.max(0) as usize);
            }
            0
        }
        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, body);
        let s = session(&mut pipes, pid, vec![b'y'; 1 << 20], Sink::Fast, -1);
        assert!(!s.result.recording_failed && !s.result.terminated_by_signal);
        assert_eq!(s.result.shell_exit_code, 0);
        assert!(!s.stdout.is_empty() && s.stdout.iter().all(|&b| b == b'y'));
        assert_eq!(stream(&s, "out"), s.stdout);
    }

    /// katagrapho reads slowly and the buffer is at its smallest: 2 MiB each
    /// way must wait for it, not trip the cap and not lose a byte.
    #[test]
    fn a_slow_katagrapho_holds_the_data_back_instead_of_failing() {
        let payload: Vec<u8> = (0..2u32 << 20).map(|i| (i % 251) as u8).collect();
        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, cat);
        let s = session(&mut pipes, pid, payload.clone(), Sink::Slow, -1);

        assert!(!s.result.recording_failed, "{:?}", s.result.failure_reason);
        assert_eq!(s.result.shell_exit_code, 0);
        assert!(s.stdout == payload);
        assert!(stream(&s, "in") == payload && stream(&s, "out") == payload);
    }

    /// katagrapho takes nothing: reading stops once IN_FLIGHT is queued, long
    /// before the buffer's own cap.
    #[test]
    fn no_more_than_in_flight_waits_for_a_stalled_katagrapho() {
        let (r, w) = pipe();
        unsafe { libc::fcntl(w, libc::F_SETFL, libc::O_NONBLOCK) };
        while unsafe { libc::write(w, [0u8; 4096].as_ptr().cast(), 4096) } > 0 {}
        let mut writer = FlushBuffer::new(w, 3600);
        assert_eq!(budget(&writer), READ_MAX);
        std::io::Write::write_all(&mut writer, &vec![b'x'; IN_FLIGHT - 1024]).unwrap();
        assert!(budget(&writer) < READ_MIN, "{}", budget(&writer));
        unsafe {
            libc::close(r);
            libc::close(w);
        }
    }

    /// The recording has failed: the command's output must reach the client
    /// nowhere, and the command must not run on.
    #[test]
    fn output_the_recorder_rejects_never_reaches_the_client() {
        fn body() -> i32 {
            unsafe {
                libc::write(1, b"secret".as_ptr().cast(), 6);
                libc::sleep(20);
            }
            0
        }
        let mut pipes = Pipes::open().unwrap();
        let pid = spawn(&mut pipes, body);
        let s = session(&mut pipes, pid, Vec::new(), Sink::Broken, -1);

        assert!(s.result.recording_failed);
        assert!(s.stdout.is_empty(), "unrecorded output was forwarded");
        assert_eq!(s.result.shell_exit_code, 128 + libc::SIGKILL);
    }

    /// As the PTY loop's test: the command would run 5 s more.
    #[test]
    fn losing_the_reaper_ends_the_session() {
        fn body() -> i32 {
            unsafe { libc::sleep(5) };
            0
        }
        for hang_up in [true, false] {
            let reaper = crate::event_loop::tests::lost_reaper(hang_up);
            let mut pipes = Pipes::open().unwrap();
            let pid = spawn(&mut pipes, body);
            let start = Instant::now();
            let s = session(&mut pipes, pid, Vec::new(), Sink::Fast, reaper);
            assert!(
                s.result.reaper_lost,
                "hang_up={hang_up}: the reaper was not missed"
            );
            assert!(!s.result.recording_failed);
            assert_eq!(s.result.shell_exit_code, 128 + libc::SIGKILL);
            assert!(start.elapsed() < std::time::Duration::from_secs(3));
            unsafe { libc::close(reaper) };
        }
    }
}
