// Client of epitropos-reaper, the root daemon that follows every process of
// the session and kills what is left of it at teardown (OpenBSD's stand-in
// for the PID namespace). See reaper/src/main.rs for the protocol.

use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SOCKET: &str = "/var/run/epitropos/reaper.sock";

pub struct Reaper(UnixStream);

impl Reaper {
    /// Before the sandbox: connect needs the unix promise, the timeouts setsockopt.
    pub fn connect() -> Result<Self, String> {
        let s = UnixStream::connect(SOCKET).map_err(|e| format!("reaper {SOCKET}: {e}"))?;
        // Past the reaper's own teardown (GRACE + KILL_WAIT).
        let t = Some(Duration::from_secs(10));
        s.set_read_timeout(t)
            .and_then(|()| s.set_write_timeout(t))
            .map_err(|e| format!("reaper socket: {e}"))?;
        Ok(Reaper(s))
    }

    /// Hand the forked, still blocked shell over. Nothing but "ok" lets it run.
    pub fn track(&mut self, pid: libc::pid_t) -> Result<(), String> {
        match self.ask(&format!("track {pid}"))?.as_str() {
            "ok" => Ok(()),
            r => Err(format!("reaper refused the session: {r}")),
        }
    }

    /// For the session loops: after "ok" the reaper sends nothing until "end",
    /// so anything readable here means it is gone or out of step.
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// Kill what is left of the session; returns once the reaper is done.
    pub fn end(&mut self) -> Result<(), String> {
        match self.ask("end")?.as_str() {
            "done" => Ok(()),
            r => Err(format!("reaper: unexpected reply to end: {r}")),
        }
    }

    fn ask(&mut self, line: &str) -> Result<String, String> {
        self.0
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| format!("reaper: {e}"))?;
        let mut reply = Vec::new();
        let mut b = [0u8; 1];
        while reply.len() < 64 {
            match self.0.read(&mut b) {
                Ok(0) => return Err("reaper closed the connection".into()),
                Ok(_) if b[0] == b'\n' => return Ok(String::from_utf8_lossy(&reply).into()),
                Ok(_) => reply.push(b[0]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("reaper: {e}")),
            }
        }
        Err("reaper: reply too long".into())
    }
}
