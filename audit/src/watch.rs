//! Inotify-driven daemon: when katagrapho finalizes a recording (its
//! `.manifest.json` lands), correlate the local audit trail and write the
//! `<recording>.privileges.json` sidecar. Runs on the RECORDING host reading
//! the local `audit.log` (the sudo/su events happen here) rather than
//! decrypting recordings on the collector. Linux kernel audit only: elsewhere
//! just the shared handler builds, so the workspace still compiles.

#![allow(dead_code)]

#[cfg(target_os = "linux")]
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::analyze::{self, default_out};
use crate::error::AuditError;
use crate::events::PrivilegeEventsSidecar;
use crate::manifest::Manifest;
use crate::signing::KeyPair;

pub struct WatchConfig {
    pub recordings_dir: PathBuf,
    pub audit_log: PathBuf,
    pub chain_head: PathBuf,
}

#[cfg(target_os = "linux")]
pub fn serve(cfg: &WatchConfig, key: &KeyPair) -> Result<(), AuditError> {
    let mut inotify = Inotify::init().map_err(AuditError::Io)?;
    // MOVED_TO because katagrapho writes the manifest via tmp+rename; CREATE to
    // pick up new sender/user subdirectories; CLOSE_WRITE for good measure.
    let mask = WatchMask::CLOSE_WRITE | WatchMask::MOVED_TO | WatchMask::CREATE;
    let mut wd_paths: HashMap<WatchDescriptor, PathBuf> = HashMap::new();

    watch_tree(&mut inotify, &cfg.recordings_dir, mask, &mut wd_paths, true)?;
    scan_tree(cfg, key, &cfg.recordings_dir); // backfill existing recordings

    eprintln!("epitropos-audit: watching {}", cfg.recordings_dir.display());
    let mut buffer = [0; 4096];
    loop {
        let events = inotify
            .read_events_blocking(&mut buffer)
            .map_err(AuditError::Io)?;
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let mut manifests: Vec<PathBuf> = Vec::new();
        for ev in events {
            let Some(dir) = wd_paths.get(&ev.wd).cloned() else {
                continue;
            };
            let Some(name) = ev.name else { continue };
            let child = dir.join(name.to_string_lossy().as_ref());
            if ev.mask.contains(EventMask::ISDIR) {
                new_dirs.push(child);
            } else if name.to_string_lossy().ends_with(".manifest.json") {
                manifests.push(child);
            }
        }
        for d in new_dirs {
            let _ = watch_tree(&mut inotify, &d, mask, &mut wd_paths, false);
            scan_tree(cfg, key, &d);
        }
        for m in manifests {
            if m.exists() {
                handle_manifest(cfg, key, &m);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn watch_tree(
    inotify: &mut Inotify,
    dir: &Path,
    mask: WatchMask,
    wd_paths: &mut HashMap<WatchDescriptor, PathBuf>,
    fatal: bool,
) -> Result<(), AuditError> {
    match inotify.watches().add(dir, mask) {
        Ok(wd) => {
            wd_paths.insert(wd, dir.to_path_buf());
        }
        Err(e) => {
            eprintln!("epitropos-audit: cannot watch {}: {e}", dir.display());
            if fatal {
                return Err(AuditError::Io(e));
            }
            return Ok(());
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = watch_tree(inotify, &p, mask, wd_paths, false);
            }
        }
    }
    Ok(())
}

fn scan_tree(cfg: &WatchConfig, key: &KeyPair, dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_tree(cfg, key, &p);
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".manifest.json"))
        {
            handle_manifest(cfg, key, &p);
        }
    }
}

fn handle_manifest(cfg: &WatchConfig, key: &KeyPair, manifest_path: &Path) {
    // idempotent, but an existing sidecar is a CLAIM, not proof: the recording
    // dirs are group-writable, and a stub dropped next to a recording would
    // otherwise suppress its analysis forever — invisibly, since neither hash
    // chain links a sidecar that was never written. Skip only what verifies
    // under our own key and names this recording; re-analyze anything else.
    let out = default_out(manifest_path);
    if out.exists() {
        match verify_existing(&out, manifest_path, key) {
            Ok(()) => return,
            Err(e) => eprintln!(
                "epitropos-audit: {} does not verify ({e}) — re-analyzing",
                out.display()
            ),
        }
    }
    match analyze::run_once(manifest_path, &cfg.audit_log, key, &cfg.chain_head, None) {
        Ok(sc) => eprintln!(
            "epitropos-audit: wrote sidecar for {} ({} events)",
            sc.session_id,
            sc.events.len()
        ),
        // an unjoinable recording (null audit_session_id / boot_id) is expected
        // and not fatal — log at low volume and move on.
        Err(AuditError::Correlate(msg)) => {
            eprintln!("epitropos-audit: skip {}: {msg}", manifest_path.display())
        }
        Err(e) => eprintln!("epitropos-audit: {} failed: {e}", manifest_path.display()),
    }
}

/// An existing sidecar we may skip: signed by us, over its own content, and
/// about this very recording.
fn verify_existing(out: &Path, manifest_path: &Path, key: &KeyPair) -> Result<(), AuditError> {
    let sidecar = PrivilegeEventsSidecar::load_from(out)?;
    sidecar.verify(&key.public_bytes())?;
    let manifest = Manifest::load(manifest_path)?;
    if sidecar.session_id != manifest.session_id || sidecar.part != manifest.part {
        return Err(AuditError::Verify(format!(
            "sidecar is for {}/{}, manifest is {}/{}",
            sidecar.session_id, sidecar.part, manifest.session_id, manifest.part
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::GENESIS_PREV;
    use tempfile::tempdir;

    const MANIFEST: &str = concat!(
        r#"{"session_id":"S1","part":0,"host":"h","boot_id":"b1","#,
        r#""audit_session_id":42,"started":1712500000.0,"ended":1712500100.0}"#,
    );

    const AUDIT: &str = concat!(
        "type=SYSCALL msg=audit(1712500007.100:500): arch=c000003e syscall=59 success=yes ",
        "exit=0 auid=1000 uid=1000 euid=0 ses=42 comm=\"su\" exe=\"/usr/bin/su\" tty=pts0\n",
        "type=EXECVE msg=audit(1712500007.100:500): argc=2 a0=\"su\" a1=\"-\"\n",
    );

    /// Anyone with write access to the recording dir can drop a well-formed but
    /// unsigned sidecar. That must not suppress the real analysis.
    #[test]
    fn unverified_sidecar_does_not_suppress_analysis() {
        let dir = tempdir().unwrap();
        let manifest = dir.path().join("rec.manifest.json");
        std::fs::write(&manifest, MANIFEST).unwrap();
        let audit_log = dir.path().join("audit.log");
        std::fs::write(&audit_log, AUDIT).unwrap();
        let stub = format!(
            concat!(
                r#"{{"v":"epitropos-audit-events-v1","session_id":"S1","part":0,"#,
                r#""audit_version":"0","audit_commit":"x","boot_id":"b1","#,
                r#""audit_session_id":42,"analyzed_at":0.0,"events":[],"#,
                r#""prev_events_hash":"{g}","this_events_hash":"{g}","#,
                r#""key_id":"","signature":""}}"#,
            ),
            g = GENESIS_PREV
        );
        std::fs::write(default_out(&manifest), stub).unwrap();

        let key = KeyPair::generate_to(&dir.path().join("k"), &dir.path().join("k.pub")).unwrap();
        let cfg = WatchConfig {
            recordings_dir: dir.path().to_path_buf(),
            audit_log,
            chain_head: dir.path().join("head.hash"),
        };
        handle_manifest(&cfg, &key, &manifest);

        let sc = PrivilegeEventsSidecar::load_from(&default_out(&manifest)).unwrap();
        sc.verify(&key.public_bytes())
            .expect("stub replaced by a signed sidecar");
        assert_eq!(
            sc.events.len(),
            1,
            "the escalation must not stay suppressed"
        );
    }
}
