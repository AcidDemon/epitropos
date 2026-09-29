//! The correlate-sign-write-chain flow, shared by the CLI (`analyze`) and the
//! watcher daemon (`serve`).

use std::path::{Path, PathBuf};

use crate::chain::{self, ChainLock, ChainPaths};
use crate::correlate::correlate;
use crate::error::AuditError;
use crate::events::PrivilegeEventsSidecar;
use crate::manifest::Manifest;
use crate::parse;
use crate::signing::KeyPair;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn commit() -> &'static str {
    option_env!("EPITROPOS_AUDIT_GIT_COMMIT").unwrap_or("dev")
}

/// Correlate `audit_log_path` to the recording named by `manifest_path`, sign
/// the sidecar, write it, and advance the per-host chain (under the chain lock).
pub fn run_once(
    manifest_path: &Path,
    audit_log_path: &Path,
    key: &KeyPair,
    chain_head: &Path,
    out: Option<PathBuf>,
) -> Result<PrivilegeEventsSidecar, AuditError> {
    let manifest = Manifest::load(manifest_path)?;
    let audit_text = read_audit_log(audit_log_path, manifest.started - ROTATION_SLACK)?;
    let audit_events = parse::parse(&audit_text);

    let chain_paths = ChainPaths::new(chain_head.to_path_buf());
    let _lock = ChainLock::acquire(&chain_paths)?;
    let prev = chain::read_head(&chain_paths)?;

    let mut sidecar = correlate(
        &manifest,
        &audit_events,
        VERSION,
        commit(),
        now_secs(),
        &prev,
    )?;
    sidecar.sign(key)?;

    let out = out.unwrap_or_else(|| default_out(manifest_path));
    sidecar.write_to(&out)?;
    chain::write_head(&chain_paths, &sidecar.this_events_hash)?;
    Ok(sidecar)
}

/// Slack (seconds) on the rotation cut-off. correlate's own window slack is
/// smaller; be generous here, reading one extra rotated file is cheap and the
/// cost of cutting one short is silently missing escalations.
const ROTATION_SLACK: f64 = 60.0;

/// Read the audit log AND the rotated siblings that can still hold in-window
/// records. auditd rotates at `max_log_file` (8 MB by default) into
/// `audit.log.1..N`, so the live file alone holds only the tail of a long
/// session — and a sidecar signed from it would omit the earlier escalations
/// with nothing in the file saying so. `.1` is the newest rotation, so stop at
/// the first one auditd closed before the recording started.
///
/// ponytail: whatever auditd already discarded past `num_logs` is unrecoverable
/// here; upgrade path is reading the audit source over netlink (audispd) rather
/// than the file.
fn read_audit_log(path: &Path, since: f64) -> Result<String, AuditError> {
    let mut text = std::fs::read_to_string(path)?;
    for n in 1.. {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".{n}"));
        let rotated = PathBuf::from(name);
        let Ok(meta) = std::fs::metadata(&rotated) else {
            break; // no such rotation — end of the chain
        };
        // mtime is when auditd closed the file, i.e. its last record's time. An
        // unreadable mtime reads the file: completeness beats a cheap skip.
        let closed_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(f64::MAX, |d| d.as_secs_f64());
        if closed_at < since {
            break;
        }
        text.push('\n');
        text.push_str(&std::fs::read_to_string(&rotated)?);
    }
    Ok(text)
}

/// `<recording>.privileges.json`: strip the manifest's `.manifest.json` suffix.
pub fn default_out(manifest_path: &Path) -> PathBuf {
    let s = manifest_path.to_string_lossy();
    let recording = s.strip_suffix(".manifest.json").unwrap_or(&s);
    PathBuf::from(format!("{recording}.privileges.json"))
}

fn now_secs() -> f64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    crate::events::round_ms(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const ROTATED: &str = concat!(
        "type=SYSCALL msg=audit(1712500007.100:500): arch=c000003e syscall=59 success=yes ",
        "exit=0 auid=1000 uid=1000 euid=0 ses=42 comm=\"su\" exe=\"/usr/bin/su\" tty=pts0\n",
        "type=EXECVE msg=audit(1712500007.100:500): argc=2 a0=\"su\" a1=\"-\"\n",
    );

    const MANIFEST: &str = concat!(
        r#"{"session_id":"S1","part":0,"host":"h","boot_id":"b1","#,
        r#""audit_session_id":42,"started":1712500000.0,"ended":1712500100.0}"#,
    );

    /// auditd rotated mid-session: the escalation is in audit.log.1 and the live
    /// audit.log is empty. The signed sidecar must still carry it.
    #[test]
    fn correlates_events_from_a_rotated_audit_log() {
        let dir = tempdir().unwrap();
        let manifest = dir.path().join("rec.manifest.json");
        std::fs::write(&manifest, MANIFEST).unwrap();
        let log = dir.path().join("audit.log");
        std::fs::write(&log, "").unwrap();
        std::fs::write(dir.path().join("audit.log.1"), ROTATED).unwrap();

        let key = KeyPair::generate_to(&dir.path().join("k"), &dir.path().join("k.pub")).unwrap();
        let sc = run_once(&manifest, &log, &key, &dir.path().join("head.hash"), None).unwrap();
        assert_eq!(sc.events.len(), 1, "rotated-away escalation must be joined");
        assert_eq!(sc.events[0].command, "su -");
    }
}
