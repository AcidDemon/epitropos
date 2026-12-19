//! Polling discovery of new .manifest.json files.

#![allow(dead_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::Config;
use crate::engine::{self, AnalysisContext, ManifestHeader};
use crate::error::SentinelError;
use crate::rules::RuleSet;
use crate::signing::KeyPair;

// The forwarder pushes every few minutes, so this adds little latency.
const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Rescan the store forever, analyzing every manifest without an events
/// sidecar. A manifest that fails is retried only after a restart.
///
/// ponytail: each pass stats every manifest's sidecar, O(recordings) per
/// POLL_INTERVAL; move to kqueue/inotify per directory if the store gets big
/// enough for that to show.
pub fn watch_and_analyze(
    cfg: &Config,
    rules: &RuleSet,
    age_identity: &str,
    signing: &KeyPair,
) -> Result<(), SentinelError> {
    std::fs::read_dir(&cfg.storage.dir).map_err(SentinelError::Io)?;
    let mut failed = HashSet::new();
    loop {
        scan_tree(
            cfg,
            rules,
            age_identity,
            signing,
            &cfg.storage.dir,
            &mut failed,
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Recursively analyze every recording under `dir` that has a manifest but no
/// events sidecar yet and has not failed before.
fn scan_tree(
    cfg: &Config,
    rules: &RuleSet,
    identity: &str,
    signing: &KeyPair,
    dir: &Path,
    failed: &mut HashSet<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_tree(cfg, rules, identity, signing, &p, failed);
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".manifest.json"))
        {
            let recording = strip_manifest_suffix(&p);
            let sidecar = engine::sidecar_path_for(&recording);
            if !sidecar.exists()
                && !failed.contains(&p)
                && !handle_manifest(cfg, rules, identity, signing, &p)
            {
                failed.insert(p);
            }
        }
    }
}

fn strip_manifest_suffix(manifest_path: &Path) -> PathBuf {
    let s = manifest_path.as_os_str().to_string_lossy().to_string();
    if let Some(stripped) = s.strip_suffix(".manifest.json") {
        return PathBuf::from(stripped);
    }
    manifest_path.to_path_buf()
}

fn handle_manifest(
    cfg: &Config,
    rules: &RuleSet,
    identity: &str,
    signing: &KeyPair,
    manifest_path: &Path,
) -> bool {
    let recording = strip_manifest_suffix(manifest_path);
    if !recording.exists() {
        eprintln!(
            "epitropos-sentinel: recording missing for {}",
            manifest_path.display()
        );
        return false;
    }

    let header = match read_manifest_header(manifest_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("epitropos-sentinel: skip {}: {e}", manifest_path.display());
            return false;
        }
    };

    let ctx = AnalysisContext {
        cfg,
        rules,
        age_identity: identity,
        signing,
        emit_journal: cfg.journal.enabled,
    };

    match engine::analyze_recording(&ctx, &recording, &header, false) {
        Ok(p) => eprintln!(
            "epitropos-sentinel: analyzed {} -> {}",
            recording.display(),
            p.display()
        ),
        Err(SentinelError::Events(msg)) if msg.contains("already exists") => {}
        Err(e) => {
            eprintln!(
                "epitropos-sentinel: analyze {} failed: {e}",
                recording.display()
            );
            return false;
        }
    }
    true
}

fn read_manifest_header(path: &Path) -> Result<ManifestHeader, SentinelError> {
    let bytes = std::fs::read(path)
        .map_err(|e| SentinelError::Events(format!("read {}: {e}", path.display())))?;
    let v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| SentinelError::Events(format!("parse: {e}")))?;
    Ok(ManifestHeader {
        session_id: v["session_id"].as_str().unwrap_or("").to_string(),
        user: v["user"].as_str().unwrap_or("").to_string(),
        host: v["host"].as_str().unwrap_or("").to_string(),
        part: v["part"].as_u64().unwrap_or(0) as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn scan_skips_analyzed_and_remembers_failures() {
        let dir = tempdir().unwrap();
        let rules_path = dir.path().join("rules.toml");
        std::fs::write(&rules_path, "rules = []\n").unwrap();
        let rules = RuleSet::load(&rules_path).unwrap();
        let signing = KeyPair::generate_to(
            &dir.path().join("signing.key"),
            &dir.path().join("signing.pub"),
        )
        .unwrap();
        let store = dir.path().join("store/u");
        std::fs::create_dir_all(&store).unwrap();
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().join("store");
        cfg.chain.head_path = dir.path().join("head.hash");

        // analyzed before: its sidecar exists
        std::fs::write(store.join("a.kgv1.age"), b"x").unwrap();
        std::fs::write(store.join("a.kgv1.age.manifest.json"), b"{}").unwrap();
        std::fs::write(engine::sidecar_path_for(&store.join("a.kgv1.age")), b"{}").unwrap();
        // broken: the recording is not age
        let broken = store.join("b.kgv1.age.manifest.json");
        std::fs::write(store.join("b.kgv1.age"), b"not age").unwrap();
        std::fs::write(&broken, b"{}").unwrap();

        let mut failed = HashSet::new();
        scan_tree(
            &cfg,
            &rules,
            "AGE-SECRET-KEY-X",
            &signing,
            &cfg.storage.dir,
            &mut failed,
        );
        assert_eq!(failed, HashSet::from([broken]));
        assert!(!cfg.chain.head_path.exists());
    }
}
