// Root daemon for epitropos on OpenBSD. It follows every process of a recorded
// session with kqueue (EVFILT_PROC, NOTE_TRACK) and kills what is left of the
// session at teardown, including processes that went root through doas or su.
// On Linux the PID namespace from epitropos-ns-exec does this job.
//
// Protocol, one connection per session, lines:
//   recorder -> "track <pid>"   pid must be the recorder's own child
//   reaper   -> "ok" | "no"
//   recorder -> "end"           (or EOF when the recorder dies)
//   reaper   -> "done"          after SIGHUP, GRACE, SIGKILL

#[cfg(target_os = "openbsd")]
mod sandbox;

#[cfg(not(target_os = "openbsd"))]
fn main() {
    eprintln!("epitropos-reaper: OpenBSD only");
    std::process::exit(1);
}

#[cfg(target_os = "openbsd")]
fn main() {
    reaper::main()
}

#[cfg(target_os = "openbsd")]
mod reaper {
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use libc::pid_t;

    use crate::sandbox;

    const SOCKET: &str = "/var/run/epitropos/reaper.sock";
    /// From SIGHUP to SIGKILL.
    const GRACE: Duration = Duration::from_secs(1);
    /// How long SIGKILLed processes get to be gone before "done" goes out anyway.
    const KILL_WAIT: Duration = Duration::from_secs(2);

    pub fn main() {
        let mut foreground = false;
        let mut account = String::from("_session-proxy");
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            match a.as_str() {
                "-d" => foreground = true,
                "-u" => account = args.next().unwrap_or_else(|| usage()),
                _ => usage(),
            }
        }
        let opt = libc::LOG_PID | libc::LOG_NDELAY | if foreground { libc::LOG_PERROR } else { 0 };
        unsafe { libc::openlog(c"epitropos-reaper".as_ptr(), opt, libc::LOG_AUTH) };
        if let Err(e) = run(foreground, &account) {
            log(libc::LOG_ERR, &e);
            std::process::exit(1);
        }
    }

    fn usage() -> ! {
        eprintln!("usage: epitropos-reaper [-d] [-u account]");
        std::process::exit(1);
    }

    fn run(foreground: bool, account: &str) -> Result<(), String> {
        let (uid, gid) = lookup(account)?;
        let dir = std::path::Path::new(SOCKET).parent().unwrap();
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        match std::fs::remove_file(SOCKET) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{SOCKET}: {e}"));
            }
            _ => {}
        }
        // Only the recorder's account may connect; the peer check below is the second lock.
        let old = unsafe { libc::umask(0o177) };
        let listener = UnixListener::bind(SOCKET);
        unsafe { libc::umask(old) };
        let listener = listener.map_err(|e| format!("bind {SOCKET}: {e}"))?;
        // lchown: if the directory is writable by others, a symlink swapped in
        // after bind must not get them one of root's files.
        std::os::unix::fs::lchown(SOCKET, Some(uid), Some(gid))
            .map_err(|e| format!("lchown {SOCKET}: {e}"))?;

        // Two fds per session (socket, kqueue).
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            rl.rlim_cur = rl.rlim_max;
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
        }
        if !foreground && unsafe { libc::daemon(0, 0) } != 0 {
            return Err(format!("daemon: {}", std::io::Error::last_os_error()));
        }

        // unix: accept, SO_PEERCRED. ps: sysctl kern.proc.pid. proc: kill and
        // EVFILT_PROC (filt_procattach demands it).
        sandbox::unveil("/", "")?;
        sandbox::pledge("stdio unix proc ps")?;
        log(
            libc::LOG_INFO,
            &format!("listening on {SOCKET} for {account}"),
        );

        for conn in listener.incoming() {
            match conn {
                Ok(conn) => accept(conn, uid),
                Err(e) => {
                    log(libc::LOG_ERR, &format!("accept: {e}"));
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Ok(())
    }

    fn accept(conn: UnixStream, service: libc::uid_t) {
        let Some((uid, pid)) = peer(&conn) else {
            log(libc::LOG_ERR, "SO_PEERCRED failed, connection dropped");
            return;
        };
        if uid != service {
            log(
                libc::LOG_WARNING,
                &format!("refused connection from uid {uid} pid {pid}"),
            );
            return;
        }
        // On failure the closure, and with it the connection, is dropped: the
        // recorder sees EOF and denies the login.
        if let Err(e) = std::thread::Builder::new()
            .stack_size(64 << 10)
            .spawn(move || session(conn, pid))
        {
            log(libc::LOG_ERR, &format!("recorder {pid}: no thread: {e}"));
        }
    }

    fn session(conn: UnixStream, recorder: pid_t) {
        // EOF first: the login ended before the shell was forked.
        let Some(line) = read_line(&conn) else {
            return;
        };
        let Some(pid) = line
            .strip_prefix("track ")
            .and_then(|p| p.parse::<pid_t>().ok())
            .filter(|&p| p > 1)
        else {
            log(
                libc::LOG_WARNING,
                &format!("recorder {recorder}: bad request {line:?}"),
            );
            let _ = reply(&conn, "no");
            return;
        };
        let kq = match follow(recorder, pid) {
            Ok(kq) => kq,
            Err(e) => {
                log(
                    libc::LOG_WARNING,
                    &format!("recorder {recorder}: refused to track {pid}: {e}"),
                );
                let _ = reply(&conn, "no");
                return;
            }
        };
        // One shot: after "ok" the only thing the recorder says is "end", or
        // it goes away. Anything else ends the session too.
        let fd = conn.as_raw_fd() as usize;
        if watch(&kq, fd, libc::EVFILT_READ, libc::EV_ONESHOT, 0).is_err()
            || reply(&conn, "ok").is_err()
        {
            return;
        }

        let mut tracked = HashSet::from([pid]);
        let ended = loop {
            let (readable, lost) = pump(&kq, &mut tracked, None);
            if lost {
                log(
                    libc::LOG_ALERT,
                    &format!(
                        "recorder {recorder}: lost track of a process (NOTE_TRACKERR), \
                         killing the session's {} processes",
                        tracked.len()
                    ),
                );
                signal(&tracked, libc::SIGKILL);
            }
            if readable {
                break read_line(&conn).as_deref() == Some("end");
            }
        };

        let (found, lost, left) = teardown(&kq, &mut tracked);
        if found > 0 {
            log(
                libc::LOG_NOTICE,
                &format!("recorder {recorder}: killed {found} processes left by the session"),
            );
        }
        if lost {
            log(
                libc::LOG_ALERT,
                &format!(
                    "recorder {recorder}: lost track of a process (NOTE_TRACKERR) at teardown"
                ),
            );
        }
        if left > 0 {
            log(
                libc::LOG_ERR,
                &format!(
                    "recorder {recorder}: {left} processes still there {KILL_WAIT:?} after SIGKILL"
                ),
            );
        }
        if ended {
            let _ = reply(&conn, "done");
        }
    }

    /// SIGHUP, GRACE, then SIGKILL until all are gone or KILL_WAIT is up.
    /// Returns (processes found, tracking failed, processes left).
    fn teardown(kq: &OwnedFd, tracked: &mut HashSet<pid_t>) -> (usize, bool, usize) {
        let mut lost = pump(kq, tracked, Some(Duration::ZERO)).1;
        let found = tracked.len();
        signal(tracked, libc::SIGHUP);
        let deadline = Instant::now() + GRACE;
        while !tracked.is_empty() {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            lost |= pump(kq, tracked, Some(left)).1;
        }
        let deadline = Instant::now() + KILL_WAIT;
        while !tracked.is_empty() && Instant::now() < deadline {
            signal(tracked, libc::SIGKILL);
            lost |= pump(kq, tracked, Some(Duration::from_millis(50))).1;
        }
        (found, lost, tracked.len())
    }

    /// Only pids still in the set: NOTE_EXIT takes a pid out before its parent
    /// can reap it, and every kill comes after the queue has been read.
    ///
    /// ponytail: a process that exits, is reaped and has its (random) pid
    /// reused between that read and the kill() gets the signal. Closing it
    /// needs a pidfd-like handle OpenBSD does not have.
    fn signal(tracked: &HashSet<pid_t>, sig: libc::c_int) {
        for &pid in tracked {
            unsafe { libc::kill(pid, sig) };
        }
    }

    /// Bookkeeping for one EVFILT_PROC event. True on NOTE_TRACKERR: a child
    /// was forked that the kernel could not attach to.
    fn note(tracked: &mut HashSet<pid_t>, ev: &libc::kevent) -> bool {
        let pid = ev.ident as pid_t;
        if ev.fflags & libc::NOTE_CHILD != 0 {
            tracked.insert(pid);
        }
        if ev.fflags & libc::NOTE_EXIT != 0 {
            tracked.remove(&pid);
        }
        ev.fflags & libc::NOTE_TRACKERR != 0
    }

    /// Wait up to `timeout` (None: forever) for events, then take every one
    /// that is queued. Returns (the recorder's socket is readable, NOTE_TRACKERR).
    fn pump(kq: &OwnedFd, tracked: &mut HashSet<pid_t>, timeout: Option<Duration>) -> (bool, bool) {
        let mut buf = [unsafe { std::mem::zeroed::<libc::kevent>() }; 32];
        let (mut readable, mut lost) = (false, false);
        let mut timeout = timeout;
        loop {
            let evs = wait(kq, &mut buf, timeout);
            let full = evs.len() == 32;
            for ev in evs {
                if ev.filter == libc::EVFILT_READ {
                    readable = true;
                } else {
                    lost |= note(tracked, ev);
                }
            }
            if !full {
                return (readable, lost);
            }
            timeout = Some(Duration::ZERO);
        }
    }

    /// The knote is attached before "ok" goes out, and the shell child blocks
    /// until then, so nothing it forks escapes.
    fn follow(recorder: pid_t, pid: pid_t) -> Result<OwnedFd, String> {
        if parent_of(pid) != Some(recorder) {
            return Err("not the recorder's child".into());
        }
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err(format!("kqueue: {}", std::io::Error::last_os_error()));
        }
        let kq = unsafe { OwnedFd::from_raw_fd(kq) };
        let notes = libc::NOTE_TRACK | libc::NOTE_EXIT | libc::NOTE_FORK;
        watch(&kq, pid as usize, libc::EVFILT_PROC, 0, notes)?;
        // The pid could have changed hands between the check and the attach.
        if parent_of(pid) != Some(recorder) {
            return Err("not the recorder's child after attaching".into());
        }
        Ok(kq)
    }

    fn watch(
        kq: &OwnedFd,
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
    ) -> Result<(), String> {
        let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
        ev.ident = ident;
        ev.filter = filter;
        ev.flags = libc::EV_ADD | flags;
        ev.fflags = fflags;
        let null = std::ptr::null_mut();
        if unsafe { libc::kevent(kq.as_raw_fd(), &ev, 1, null, 0, std::ptr::null()) } != 0 {
            return Err(format!("kevent: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn wait<'a>(
        kq: &OwnedFd,
        buf: &'a mut [libc::kevent],
        timeout: Option<Duration>,
    ) -> &'a [libc::kevent] {
        let ts = timeout.map(|d| libc::timespec {
            tv_sec: d.as_secs() as libc::time_t,
            tv_nsec: d.subsec_nanos() as libc::c_long,
        });
        let tsp = ts.as_ref().map_or(std::ptr::null(), |t| t as *const _);
        let n = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                buf.as_mut_ptr(),
                buf.len() as libc::c_int,
                tsp,
            )
        };
        &buf[..n.max(0) as usize]
    }

    fn parent_of(pid: pid_t) -> Option<pid_t> {
        let size = std::mem::size_of::<libc::kinfo_proc>();
        let mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid,
            size as libc::c_int,
            1,
        ];
        let mut kp: libc::kinfo_proc = unsafe { std::mem::zeroed() };
        let mut len = size;
        let kp_ptr = (&mut kp as *mut libc::kinfo_proc).cast();
        let rc =
            unsafe { libc::sysctl(mib.as_ptr(), 6, kp_ptr, &mut len, std::ptr::null_mut(), 0) };
        (rc == 0 && len == size).then_some(kp.p_ppid)
    }

    fn peer(conn: &UnixStream) -> Option<(libc::uid_t, pid_t)> {
        let mut cred: libc::sockpeercred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockpeercred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                conn.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::sockpeercred).cast(),
                &mut len,
            )
        };
        (rc == 0).then_some((cred.uid, cred.pid))
    }

    fn lookup(account: &str) -> Result<(libc::uid_t, libc::gid_t), String> {
        let c = CString::new(account).map_err(|_| "null byte in account")?;
        let pw = unsafe { libc::getpwnam(c.as_ptr()) };
        if pw.is_null() {
            return Err(format!("no account {account}"));
        }
        let pw = unsafe { &*pw };
        if pw.pw_uid == 0 {
            return Err("the recorder's account cannot be root".into());
        }
        Ok((pw.pw_uid, pw.pw_gid))
    }

    /// One short line, read a byte at a time so nothing sits in a buffer that
    /// kqueue cannot see.
    fn read_line(mut conn: &UnixStream) -> Option<String> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while line.len() < 64 {
            match conn.read(&mut b) {
                Ok(0) => return None,
                Ok(_) if b[0] == b'\n' => return String::from_utf8(line).ok(),
                Ok(_) => line.push(b[0]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        None
    }

    fn reply(mut conn: &UnixStream, msg: &str) -> std::io::Result<()> {
        conn.write_all(format!("{msg}\n").as_bytes())
    }

    fn log(pri: libc::c_int, msg: &str) {
        let c = CString::new(msg.replace('\0', "")).unwrap_or_default();
        unsafe { libc::syslog(pri, c"%s".as_ptr(), c.as_ptr()) };
    }
}
