use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use libc::{O_CLOEXEC, O_NONBLOCK};

pub static SIGWINCH_RECEIVED: AtomicBool = AtomicBool::new(false);
pub static SIGCHLD_RECEIVED: AtomicBool = AtomicBool::new(false);
pub static SIGTERM_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Write end of the self-pipe; set during `SignalState::setup()`.
static SIGNAL_PIPE_WRITE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Async-signal-safe handler: set the relevant flag and wake the event loop.
pub extern "C" fn signal_handler(sig: libc::c_int) {
    match sig {
        libc::SIGWINCH => {
            SIGWINCH_RECEIVED.store(true, Ordering::Release);
        }
        libc::SIGCHLD => {
            SIGCHLD_RECEIVED.store(true, Ordering::Release);
        }
        libc::SIGTERM | libc::SIGHUP | libc::SIGINT => {
            SIGTERM_RECEIVED.store(true, Ordering::Release);
        }
        _ => {}
    }
    // Write a single byte to wake any poll/select waiting on the read end.
    // EAGAIN is fine — the pipe already has a byte pending.
    let wfd = SIGNAL_PIPE_WRITE.load(Ordering::Acquire);
    if wfd >= 0 {
        let byte: u8 = sig as u8;
        unsafe {
            libc::write(wfd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

pub struct SignalState {
    pub pipe_read: RawFd,
    pub pipe_write: RawFd,
}

impl SignalState {
    /// Create the self-pipe and install signal handlers for SIGWINCH, SIGCHLD,
    /// SIGTERM, and SIGHUP.  SIGPIPE is set to SIG_IGN.
    pub fn setup() -> Result<Self, String> {
        let mut fds: [RawFd; 2] = [-1, -1];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } < 0 {
            return Err(format!("pipe2 failed: {}", std::io::Error::last_os_error()));
        }
        let (pipe_read, pipe_write) = (fds[0], fds[1]);

        // Publish the write end so the handler can use it.
        SIGNAL_PIPE_WRITE.store(pipe_write, Ordering::Release);

        // Install the handler for each signal we care about.
        for &sig in &[
            libc::SIGWINCH,
            libc::SIGCHLD,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGINT,
        ] {
            let sa = libc::sigaction {
                sa_sigaction: signal_handler as *const () as libc::sighandler_t,
                sa_mask: unsafe {
                    let mut mask = std::mem::zeroed();
                    libc::sigemptyset(&mut mask);
                    mask
                },
                sa_flags: libc::SA_RESTART,
                sa_restorer: None,
            };
            if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } < 0 {
                unsafe {
                    libc::close(pipe_read);
                    libc::close(pipe_write);
                }
                return Err(format!(
                    "sigaction({sig}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        // Ignore SIGPIPE so that writes to closed pipes return EPIPE instead
        // of killing the process.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }

        Ok(SignalState {
            pipe_read,
            pipe_write,
        })
    }

    /// Drain all pending bytes from the read end of the self-pipe, swap the
    /// atomic flags, and return `(winch, chld, term)`.
    pub fn drain(&self) -> (bool, bool, bool) {
        // Drain the pipe (non-blocking).
        let mut buf = [0u8; 64];
        loop {
            let n =
                unsafe { libc::read(self.pipe_read, buf.as_mut_ptr() as *mut libc::c_void, 64) };
            if n <= 0 {
                break;
            }
        }

        let winch = SIGWINCH_RECEIVED.swap(false, Ordering::AcqRel);
        let chld = SIGCHLD_RECEIVED.swap(false, Ordering::AcqRel);
        let term = SIGTERM_RECEIVED.swap(false, Ordering::AcqRel);
        (winch, chld, term)
    }
}

impl Drop for SignalState {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.pipe_read);
            libc::close(self.pipe_write);
        }
        SIGNAL_PIPE_WRITE.store(-1, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    // The SIG*_RECEIVED flags are process-global statics; these tests mutate
    // them, so they must not run concurrently. Serialize on a shared lock
    // (ignoring poisoning so one test's panic doesn't cascade into the other).
    /// The signal flags are process-wide: every test that sets or drains them,
    /// here or in the event loop's tests, holds this.
    pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn drain_returns_false_when_no_signals() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut fds: [RawFd; 2] = [-1, -1];
        unsafe { libc::pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) };

        SIGWINCH_RECEIVED.store(false, Ordering::Release);
        SIGCHLD_RECEIVED.store(false, Ordering::Release);
        SIGTERM_RECEIVED.store(false, Ordering::Release);

        let state = SignalState {
            pipe_read: fds[0],
            pipe_write: fds[1],
        };
        let (w, c, t) = state.drain();
        assert!(!w);
        assert!(!c);
        assert!(!t);

        std::mem::forget(state);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn drain_returns_and_clears_set_flags() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut fds: [RawFd; 2] = [-1, -1];
        unsafe { libc::pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) };

        SIGWINCH_RECEIVED.store(true, Ordering::Release);
        SIGCHLD_RECEIVED.store(false, Ordering::Release);
        SIGTERM_RECEIVED.store(true, Ordering::Release);

        let state = SignalState {
            pipe_read: fds[0],
            pipe_write: fds[1],
        };
        let (w, c, t) = state.drain();
        assert!(w);
        assert!(!c);
        assert!(t);

        // Flags cleared after drain
        let (w2, c2, t2) = state.drain();
        assert!(!w2);
        assert!(!c2);
        assert!(!t2);

        std::mem::forget(state);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }
}
