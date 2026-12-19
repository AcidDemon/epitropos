//! Recording writer. The module is named `asciicinema` for historical
//! reasons (it used to emit asciicast v2). It now emits the
//! `katagrapho-v1` JSONL format defined in
//! `docs/superpowers/specs/2026-04-07-track-b-manifest-chain-and-format.md`.
//!
//! API surface (preserved from the v2 era):
//! - `Recorder::new(meta)` — construct with session metadata
//! - `write_header(w, cols, rows, shell, term, mode)` — write header to `w`,
//!   update the internal ChunkTracker, return the bytes for mirroring
//! - `write_output(w, data)` / `write_input(w, data)` — PTY event records
//! - `write_data(w, kind, data)` — any out/in/err record (pipe sessions)
//! - `write_resize(w, cols, rows)` — resize event
//! - `elapsed_secs()` — seconds since the recorder was created
//! - `write_raw(w, bytes)` — mirror already-serialized bytes to another
//!   writer without touching the chunk tracker
//! - `maybe_flush_chunk(w)` — emit a chunk record to `w` if the
//!   ChunkTracker says it's time
//! - `force_flush_chunk(w)` — unconditionally emit a trailing chunk
//!
//! ChunkTracker state lives behind RefCell so `&self` methods can
//! mutate it; the Recorder is not Send across threads, which is fine
//! because the event loop is single-threaded.

use std::cell::RefCell;
use std::io::Write;
use std::time::Instant;

use crate::auth_meta::AuthMeta;
use crate::buffer::ChunkTracker;
use crate::config::Chunk as ChunkCfg;
use crate::kgv1;

pub struct Metadata {
    pub hostname: String,
    pub boot_id: String,
    pub audit_session_id: Option<u32>,
    pub recording_id: String,
    pub user: String,
    pub auth: AuthMeta,
}

pub struct Recorder {
    start: Instant,
    meta: Metadata,
    chunks: RefCell<ChunkTracker>,
    started_unix: f64,
}

impl Recorder {
    pub fn new(meta: Metadata, chunk_cfg: ChunkCfg) -> Self {
        let started_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        Recorder {
            start: Instant::now(),
            meta,
            chunks: RefCell::new(ChunkTracker::new(chunk_cfg)),
            started_unix,
        }
    }

    pub fn elapsed_secs(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Serialize a header record, write it to `w`, update the chunk
    /// tracker, and return the raw bytes so the caller can mirror
    /// them to side-channel writers via `write_raw`.
    pub fn write_header(
        &self,
        w: &mut dyn Write,
        cols: u16,
        rows: u16,
        shell: &str,
        _term: &str,
        mode: &str,
    ) -> Result<Vec<u8>, String> {
        let h = kgv1::HeaderFields {
            session_id: &self.meta.recording_id,
            user: &self.meta.user,
            host: &self.meta.hostname,
            boot_id: &self.meta.boot_id,
            part: 0,
            prev_manifest_hash_link: None,
            started_unix: self.started_unix,
            cols,
            rows,
            mode,
            shell,
            epitropos_version: env!("CARGO_PKG_VERSION"),
            epitropos_commit: env!("EPITROPOS_GIT_COMMIT"),
            // epitropos never runs `katagrapho --version`, so it cannot know
            // these. The signed manifest carries the real values; anything
            // stamped here is a guess that contradicts the sidecar and hides
            // version skew behind a constant.
            // ponytail: left empty rather than removed — dropping the two
            // fields belongs in kgv1::HeaderFields.
            katagrapho_version: "",
            katagrapho_commit: "",
            audit_session_id: self.meta.audit_session_id,
            auth: &self.meta.auth,
        };
        let mut bytes = Vec::with_capacity(512);
        kgv1::write_header(&mut bytes, &h).map_err(|e| format!("serialize header: {e}"))?;
        w.write_all(&bytes)
            .map_err(|e| format!("write header: {e}"))?;
        self.chunks.borrow_mut().record(&bytes);
        Ok(bytes)
    }

    /// Write an `out` record to `w` and return the serialized bytes so
    /// the caller can mirror them to side-channel writers via `write_raw`.
    /// The ChunkTracker is updated exactly once.
    pub fn write_output(&self, w: &mut dyn Write, data: &[u8]) -> Result<Vec<u8>, String> {
        self.write_data(w, "out", data)
    }

    pub fn write_input(&self, w: &mut dyn Write, data: &[u8]) -> Result<Vec<u8>, String> {
        self.write_data(w, "in", data)
    }

    /// An "out", "in" or "err" record.
    pub fn write_data(
        &self,
        w: &mut dyn Write,
        kind: &str,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let t = self.elapsed_secs();
        let mut bytes = Vec::with_capacity(data.len() / 3 * 4 + 64);
        kgv1::write_data(&mut bytes, kind, t, data)
            .map_err(|e| format!("serialize {kind}: {e}"))?;
        w.write_all(&bytes)
            .map_err(|e| format!("write {kind}: {e}"))?;
        self.chunks.borrow_mut().record(&bytes);
        Ok(bytes)
    }

    pub fn write_resize(&self, w: &mut dyn Write, cols: u16, rows: u16) -> Result<Vec<u8>, String> {
        let t = self.elapsed_secs();
        let mut bytes = Vec::with_capacity(64);
        kgv1::write_resize(&mut bytes, t, cols, rows)
            .map_err(|e| format!("serialize resize: {e}"))?;
        w.write_all(&bytes)
            .map_err(|e| format!("write resize: {e}"))?;
        self.chunks.borrow_mut().record(&bytes);
        Ok(bytes)
    }

    /// Mirror already-serialized bytes to a side-channel writer. Does
    /// NOT update the chunk tracker — that state is owned by the
    /// primary writer channel.
    pub fn write_raw(&self, w: &mut dyn Write, bytes: &[u8]) -> Result<(), String> {
        w.write_all(bytes).map_err(|e| format!("write raw: {e}"))
    }

    /// If the ChunkTracker says a boundary has been hit, emit a
    /// `chunk` record into `w` and reset. Called by the event loop
    /// after each primary write.
    pub fn maybe_flush_chunk(&self, w: &mut dyn Write) -> Result<(), String> {
        let should = self.chunks.borrow().should_flush();
        if should {
            self.emit_chunk(w)?;
        }
        Ok(())
    }

    /// Session-end finalize: emit a trailing `chunk` record if any records have
    /// been written since the last boundary, then flush the writer so the chunk
    /// (its integrity seal) and any residual buffered records actually reach the
    /// sink. Without the flush the trailing chunk sits in the buffer and is lost
    /// when the pipe is closed.
    pub fn force_flush_chunk(&self, w: &mut dyn Write) -> Result<(), String> {
        if self.chunks.borrow().message_count() > 0 {
            self.emit_chunk(w)?;
        }
        w.flush()
            .map_err(|e| format!("flush at session end: {e}"))?;
        Ok(())
    }

    fn emit_chunk(&self, w: &mut dyn Write) -> Result<(), String> {
        let summary = self.chunks.borrow_mut().finalize();
        let mut bytes = Vec::with_capacity(256);
        kgv1::write_chunk(
            &mut bytes,
            summary.seq,
            summary.bytes,
            summary.messages,
            summary.elapsed,
            &summary.sha256_hex,
        )
        .map_err(|e| format!("serialize chunk: {e}"))?;
        w.write_all(&bytes)
            .map_err(|e| format!("write chunk: {e}"))?;
        // Chunk records are NOT recorded into the tracker.
        self.chunks.borrow_mut().reset();
        Ok(())
    }
}

pub fn get_hostname() -> String {
    let mut buf = [0u8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } != 0 {
        return "unknown".to_string();
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).trim().to_string()
}

/// Read boot_id from /proc/sys/kernel/random/boot_id.
#[cfg(target_os = "linux")]
pub fn get_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string()
}

/// No boot id on OpenBSD: the boot time's seconds stand in for it.
#[cfg(target_os = "openbsd")]
pub fn get_boot_id() -> String {
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::timeval>();
    let mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    let tv_ptr = (&mut tv as *mut libc::timeval).cast();
    if unsafe { libc::sysctl(mib.as_ptr(), 2, tv_ptr, &mut len, std::ptr::null_mut(), 0) } != 0 {
        return "unknown".to_string();
    }
    tv.tv_sec.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn test_meta() -> Metadata {
        Metadata {
            hostname: "testhost".to_string(),
            boot_id: "abc-123".to_string(),
            audit_session_id: Some(42),
            recording_id: "rec-001".to_string(),
            user: "alice".to_string(),
            auth: AuthMeta::default(),
        }
    }

    #[test]
    fn host_and_boot_id_are_known() {
        assert_ne!(get_hostname(), "unknown");
        let boot_id = get_boot_id();
        assert_ne!(boot_id, "unknown");
        #[cfg(target_os = "openbsd")]
        assert!(boot_id.parse::<u64>().is_ok(), "{boot_id}");
    }

    fn test_cfg() -> ChunkCfg {
        ChunkCfg {
            max_bytes: usize::MAX,
            max_messages: u64::MAX,
            max_seconds: f64::MAX,
        }
    }

    #[test]
    fn force_flush_chunk_delivers_trailing_chunk_to_sink() {
        use crate::buffer::FlushBuffer;
        // Session-end finalize must DELIVER the trailing chunk (its integrity
        // seal) to the sink, not leave it buffered to be lost when the pipe is
        // closed. Records here total well under the 64 KiB flush capacity,
        // so nothing reaches the pipe unless finalize flushes.
        let mut fds = [0i32; 2];
        unsafe { libc::pipe(fds.as_mut_ptr()) };

        let recorder = Recorder::new(test_meta(), test_cfg());
        let mut buf = FlushBuffer::new(fds[1], 60);
        recorder
            .write_header(&mut buf, 80, 24, "/bin/sh", "xterm", "pty")
            .unwrap();
        recorder.write_output(&mut buf, b"hello world").unwrap();

        // Exactly what main.rs does at session end, then closes the pipe.
        recorder.force_flush_chunk(&mut buf).unwrap();
        unsafe { libc::close(fds[1]) };

        // Drain the pipe and confirm a `chunk` record actually arrived.
        let mut out = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(fds[0], tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n as usize]);
        }
        unsafe { libc::close(fds[0]) };

        let text = String::from_utf8_lossy(&out);
        let has_chunk = text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["kind"] == "chunk");
        assert!(
            has_chunk,
            "trailing chunk must reach the sink at session end; pipe contents:\n{text}"
        );
    }

    #[test]
    fn header_is_kgv1_format() {
        let r = Recorder::new(test_meta(), test_cfg());
        let mut buf = Vec::new();
        r.write_header(&mut buf, 80, 24, "/bin/bash", "xterm", "pty")
            .unwrap();
        let s = String::from_utf8(buf).unwrap();
        let v: Value = serde_json::from_str(s.trim()).unwrap();
        assert_eq!(v["kind"], "header");
        assert_eq!(v["v"], "katagrapho-v1");
        assert_eq!(v["cols"], 80);
        assert_eq!(v["rows"], 24);
        assert_eq!(v["mode"], "pty");
        assert_eq!(v["session_id"], "rec-001");
        assert_eq!(v["user"], "alice");
        // The header must not assert a katagrapho version epitropos cannot
        // know — the signed manifest is the only source for that.
        assert_eq!(v["katagrapho_version"], "");
        assert_eq!(v["katagrapho_commit"], "");
    }

    #[test]
    fn output_event_is_kgv1_out_with_base64() {
        let r = Recorder::new(test_meta(), test_cfg());
        let mut buf = Vec::new();
        r.write_output(&mut buf, b"hello").unwrap();
        let s = String::from_utf8(buf).unwrap();
        let v: Value = serde_json::from_str(s.trim()).unwrap();
        assert_eq!(v["kind"], "out");
        assert_eq!(v["b"], "aGVsbG8=");
    }

    #[test]
    fn resize_event_has_cols_rows() {
        let r = Recorder::new(test_meta(), test_cfg());
        let mut buf = Vec::new();
        r.write_resize(&mut buf, 120, 40).unwrap();
        let v: Value = serde_json::from_str(String::from_utf8(buf).unwrap().trim()).unwrap();
        assert_eq!(v["kind"], "resize");
        assert_eq!(v["cols"], 120);
        assert_eq!(v["rows"], 40);
    }

    #[test]
    fn force_flush_emits_trailing_chunk() {
        let r = Recorder::new(test_meta(), test_cfg());
        let mut buf = Vec::new();
        r.write_header(&mut buf, 80, 24, "/bin/sh", "xterm", "pty")
            .unwrap();
        r.write_output(&mut buf, b"hi").unwrap();
        r.force_flush_chunk(&mut buf).unwrap();
        let s = String::from_utf8(buf).unwrap();
        let last_line = s.trim().lines().last().unwrap();
        let v: Value = serde_json::from_str(last_line).unwrap();
        assert_eq!(v["kind"], "chunk");
        assert_eq!(v["messages"], 2);
    }

    #[test]
    fn maybe_flush_fires_at_message_threshold() {
        let mut cfg = test_cfg();
        cfg.max_messages = 2;
        let r = Recorder::new(test_meta(), cfg);
        let mut buf = Vec::new();
        r.write_header(&mut buf, 80, 24, "/bin/sh", "xterm", "pty")
            .unwrap();
        r.maybe_flush_chunk(&mut buf).unwrap();
        // Only 1 record so far → no chunk.
        assert!(!String::from_utf8_lossy(&buf).contains("\"kind\":\"chunk\""));
        r.write_output(&mut buf, b"x").unwrap();
        r.maybe_flush_chunk(&mut buf).unwrap();
        // 2 records → chunk should have fired.
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains("\"kind\":\"chunk\""));
    }
}
