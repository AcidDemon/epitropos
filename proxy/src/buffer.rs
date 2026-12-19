use std::io::Write;
use std::os::unix::io::RawFd;
use std::time::Instant;

/// Time-windowed write buffer with hard memory cap.
pub struct FlushBuffer {
    buf: Vec<u8>,
    fd: RawFd,
    capacity: usize,
    max_size: usize,
    latency_secs: u64,
    last_flush: Instant,
    broken: bool,
}

impl FlushBuffer {
    pub fn new(fd: RawFd, latency_secs: u64) -> Self {
        let capacity = 64 * 1024;
        let max_size = 4 * 1024 * 1024; // 4 MiB hard limit
        FlushBuffer {
            buf: Vec::with_capacity(capacity),
            fd,
            capacity,
            max_size,
            latency_secs,
            last_flush: Instant::now(),
            broken: false,
        }
    }

    /// Override the hard in-flight buffer cap (calibration knob). Floored
    /// at `capacity` so it can never be set below a single flush window.
    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size.max(self.capacity);
    }

    pub fn should_flush(&self) -> bool {
        !self.buf.is_empty() && self.last_flush.elapsed().as_secs() >= self.latency_secs
    }

    /// How long the event loop may sleep before the next flush is due, as a
    /// `poll` timeout in milliseconds: -1 (no limit) while nothing is buffered.
    /// Never under 50 ms, so a sink that keeps refusing the flush is retried at
    /// that pace instead of in a tight loop.
    pub fn poll_timeout_ms(&self) -> libc::c_int {
        if self.buf.is_empty() {
            return -1;
        }
        let due = std::time::Duration::from_secs(self.latency_secs);
        let left = due.saturating_sub(self.last_flush.elapsed());
        left.as_millis().clamp(50, 3_600_000) as libc::c_int + 1
    }

    /// How much more fits before the cap fails the recording. A pipe session
    /// reads no more than this allows and waits for `fd` to drain instead.
    pub fn room(&self) -> usize {
        self.max_size.saturating_sub(self.buf.len())
    }

    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    #[allow(dead_code)]
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    pub fn flush(&mut self) -> Result<(), String> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut offset = 0;
        while offset < self.buf.len() {
            let n = unsafe {
                libc::write(
                    self.fd,
                    self.buf[offset..].as_ptr() as *const libc::c_void,
                    self.buf.len() - offset,
                )
            };
            if n < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::EINTR) {
                    continue;
                }
                // Non-blocking write end full: katagrapho is stalled but alive.
                // Keep the unwritten remainder buffered and return Ok — do NOT
                // mark broken. Growth is bounded by `max_size` in `write()`,
                // which trips the backpressure valve if the stall persists.
                // (EAGAIN == EWOULDBLOCK on Linux.)
                if errno == Some(libc::EAGAIN) {
                    break;
                }
                self.buf.clear();
                self.broken = true;
                return Err("pipe write failed".to_string());
            }
            if n == 0 {
                self.buf.clear();
                self.broken = true;
                return Err("pipe write returned 0".to_string());
            }
            offset += n as usize;
        }
        // Drop the written prefix; retain any unwritten remainder (EAGAIN case)
        // so a stalled sink degrades to buffering rather than data loss.
        if offset > 0 {
            self.buf.drain(0..offset);
        }
        if self.buf.is_empty() {
            self.last_flush = Instant::now();
        }
        Ok(())
    }
}

impl Write for FlushBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.broken {
            return Err(std::io::Error::other("pipe broken"));
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.max_size {
            self.flush().map_err(std::io::Error::other)?;
            if self.buf.len() >= self.max_size {
                self.broken = true;
                return Err(std::io::Error::other(
                    "buffer overflow: katagrapho pipe stalled",
                ));
            }
        } else if self.buf.len() >= self.capacity {
            self.flush().map_err(std::io::Error::other)?;
        }
        Ok(data.len())
    }

    /// All of it, unlike the inherent flush, which stops when the sink is
    /// full: this one runs at session end, right before the write end is
    /// closed. Bounded like main's wait for katagrapho, which can be stalled.
    fn flush(&mut self) -> std::io::Result<()> {
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        loop {
            FlushBuffer::flush(self).map_err(std::io::Error::other)?;
            if self.buf.is_empty() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::other(format!(
                    "katagrapho took nothing for 30s: the last {} bytes of records are lost",
                    self.buf.len()
                )));
            }
            let mut p = libc::pollfd {
                fd: self.fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            unsafe { libc::poll(&mut p, 1, left.as_millis().min(1000) as libc::c_int) };
        }
    }
}

// ---------------------------------------------------------------------------
// ChunkTracker: decides chunk boundaries and computes a streaming SHA-256 over
// the records in the current chunk. Used by kgv1_writer to emit `chunk`
// records at flush boundaries.
// ---------------------------------------------------------------------------

use sha2::{Digest, Sha256};

use crate::config::Chunk as ChunkCfg;

pub struct ChunkTracker {
    cfg: ChunkCfg,
    seq: u64,
    bytes: u64,
    messages: u64,
    chunk_start: Instant,
    hasher: Sha256,
}

pub struct ChunkSummary {
    pub seq: u64,
    pub bytes: u64,
    pub messages: u64,
    pub elapsed: f64,
    pub sha256_hex: String,
}

impl ChunkTracker {
    pub fn new(cfg: ChunkCfg) -> Self {
        Self {
            cfg,
            seq: 0,
            bytes: 0,
            messages: 0,
            chunk_start: Instant::now(),
            hasher: Sha256::new(),
        }
    }

    /// Feed a serialized record (JSON line + trailing \n).
    pub fn record(&mut self, record_bytes: &[u8]) {
        self.bytes += record_bytes.len() as u64;
        self.messages += 1;
        self.hasher.update(record_bytes);
    }

    pub fn should_flush(&self) -> bool {
        if self.bytes >= self.cfg.max_bytes as u64 {
            return true;
        }
        if self.messages >= self.cfg.max_messages {
            return true;
        }
        if self.chunk_start.elapsed().as_secs_f64() >= self.cfg.max_seconds {
            return true;
        }
        false
    }

    pub fn finalize(&mut self) -> ChunkSummary {
        let digest = std::mem::take(&mut self.hasher).finalize();
        ChunkSummary {
            seq: self.seq,
            bytes: self.bytes,
            messages: self.messages,
            elapsed: self.chunk_start.elapsed().as_secs_f64(),
            sha256_hex: hex::encode(digest),
        }
    }

    pub fn reset(&mut self) {
        self.seq += 1;
        self.bytes = 0;
        self.messages = 0;
        self.chunk_start = Instant::now();
        self.hasher = Sha256::new();
    }

    pub fn message_count(&self) -> u64 {
        self.messages
    }
}

#[cfg(test)]
mod chunk_tracker_tests {
    use super::*;

    fn cfg(max_bytes: usize, max_messages: u64, max_seconds: f64) -> ChunkCfg {
        ChunkCfg {
            max_bytes,
            max_messages,
            max_seconds,
        }
    }

    #[test]
    fn flush_fires_on_message_count() {
        let mut t = ChunkTracker::new(cfg(usize::MAX, 3, f64::MAX));
        t.record(b"a\n");
        t.record(b"b\n");
        assert!(!t.should_flush());
        t.record(b"c\n");
        assert!(t.should_flush());
    }

    #[test]
    fn flush_fires_on_byte_count() {
        let mut t = ChunkTracker::new(cfg(10, u64::MAX, f64::MAX));
        t.record(b"hello\n");
        assert!(!t.should_flush());
        t.record(b"world\n");
        assert!(t.should_flush());
    }

    #[test]
    fn finalize_returns_running_hash_and_resets() {
        let mut t = ChunkTracker::new(cfg(usize::MAX, u64::MAX, f64::MAX));
        t.record(b"abc\n");
        let s1 = t.finalize();
        assert_eq!(s1.seq, 0);
        assert_eq!(s1.bytes, 4);
        assert_eq!(s1.messages, 1);
        let mut h = Sha256::new();
        h.update(b"abc\n");
        assert_eq!(s1.sha256_hex, hex::encode(h.finalize()));

        t.reset();
        assert_eq!(t.message_count(), 0);
        t.record(b"def\n");
        let s2 = t.finalize();
        assert_eq!(s2.seq, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_broken_on_closed_pipe() {
        let mut fds = [0i32; 2];
        unsafe { libc::pipe(fds.as_mut_ptr()) };
        let mut buf = FlushBuffer::new(fds[1], 60);
        unsafe { libc::close(fds[0]) }; // close read end

        let big = vec![0u8; 65 * 1024];
        let result = Write::write_all(&mut buf, &big);
        assert!(result.is_err() || buf.is_broken());

        unsafe { libc::close(fds[1]) };
    }

    #[test]
    fn rejects_writes_when_broken() {
        let mut fds = [0i32; 2];
        unsafe { libc::pipe(fds.as_mut_ptr()) };
        let mut buf = FlushBuffer::new(fds[1], 60);
        unsafe { libc::close(fds[0]) };

        let big = vec![0u8; 65 * 1024];
        let _ = Write::write_all(&mut buf, &big);

        // Subsequent writes should fail immediately
        let result = Write::write(&mut buf, b"hello");
        assert!(result.is_err());

        unsafe { libc::close(fds[1]) };
    }

    // Helper: pipe with a non-blocking write end and an open-but-undrained
    // read end — models a stalled-but-alive katagrapho.
    fn stalled_pipe() -> [i32; 2] {
        let mut fds = [0i32; 2];
        unsafe { libc::pipe(fds.as_mut_ptr()) };
        unsafe {
            let fl = libc::fcntl(fds[1], libc::F_GETFL);
            libc::fcntl(fds[1], libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        fds
    }

    #[test]
    fn nonblocking_stall_buffers_instead_of_breaking() {
        // A stalled-but-open katagrapho (pipe full, reader idle) must be
        // tolerated by buffering — NOT treated as a broken pipe — until the
        // hard max_size cap. Regression guard: previously the first
        // EAGAIN cleared the buffer and marked `broken`, freezing/failing early.
        let fds = stalled_pipe();
        let mut buf = FlushBuffer::new(fds[1], 60);

        // ~800 KiB: well past the 64 KiB kernel pipe, well below the 4 MiB cap.
        let chunk = vec![b'x'; 4096];
        for _ in 0..200 {
            Write::write_all(&mut buf, &chunk).expect("stall must buffer, not error");
        }
        assert!(
            !buf.is_broken(),
            "a stall below max_size must keep buffering, not break the pipe"
        );

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn nonblocking_stall_breaks_at_max_size() {
        // Past max_size with a permanently stalled pipe, the backpressure valve
        // must trip (broken/Err) rather than buffer unboundedly or hang.
        let fds = stalled_pipe();
        let mut buf = FlushBuffer::new(fds[1], 60);

        let chunk = vec![b'x'; 64 * 1024];
        let mut errored = false;
        for _ in 0..128 {
            // up to 8 MiB > 4 MiB cap
            if Write::write_all(&mut buf, &chunk).is_err() {
                errored = true;
                break;
            }
        }
        assert!(
            errored && buf.is_broken(),
            "the max_size backpressure valve must trip on a permanent stall"
        );

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    /// Session end: everything still buffered must reach a katagrapho that is
    /// behind, before the write end is closed. Stopping at the first EAGAIN
    /// lost the tail of big transfers.
    #[test]
    fn the_final_flush_waits_for_a_slow_sink() {
        let fds = stalled_pipe();
        let reader = std::thread::spawn(move || {
            let mut got = 0usize;
            let mut b = [0u8; 4096];
            for i in 0u32.. {
                if i % 8 == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                let n = unsafe { libc::read(fds[0], b.as_mut_ptr().cast(), b.len()) };
                if n <= 0 {
                    break;
                }
                got += n as usize;
            }
            got
        });
        let mut buf = FlushBuffer::new(fds[1], 60);
        let data = vec![b'x'; 1 << 20];
        Write::write_all(&mut buf, &data).unwrap();
        Write::flush(&mut buf).unwrap();
        unsafe { libc::close(fds[1]) };
        assert_eq!(reader.join().unwrap(), data.len());
        unsafe { libc::close(fds[0]) };
    }

    #[test]
    fn buffers_until_capacity() {
        let mut fds = [0i32; 2];
        unsafe { libc::pipe(fds.as_mut_ptr()) };
        let mut buf = FlushBuffer::new(fds[1], 60);

        // Write less than capacity — should stay buffered
        Write::write_all(&mut buf, b"hello").unwrap();
        assert!(!buf.buf.is_empty());

        // Explicit flush
        buf.flush().unwrap();
        assert!(buf.buf.is_empty());

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }
}
