//! Per-host head pointer for events sidecars.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

use crate::error::SentinelError;
use crate::events::GENESIS_PREV;

/// Result of walking the events-sidecar hash chain from the head to genesis.
#[derive(Debug)]
pub struct ChainWalk {
    pub links_traversed: usize,
}

/// Walk the sidecar chain from `head` back to `GENESIS_PREV`, following each
/// `this_events_hash -> prev_events_hash` link in `links` (one entry per
/// verified sidecar). A hash absent from `links` is a sidecar that was deleted
/// or moved out of the tree — the chain is broken and a detection may have been
/// erased. Pure + testable; the fs enumeration lives in the caller.
pub fn walk_chain(head: &str, links: &HashMap<String, String>) -> Result<ChainWalk, SentinelError> {
    let mut current = head.to_string();
    let mut seen: HashSet<String> = HashSet::new();
    let mut n = 0usize;
    while current != GENESIS_PREV {
        if !seen.insert(current.clone()) {
            return Err(SentinelError::Chain(format!(
                "chain cycle detected at {current}"
            )));
        }
        match links.get(&current) {
            Some(prev) => {
                current.clone_from(prev);
                n += 1;
            }
            None => {
                return Err(SentinelError::Chain(format!(
                    "broken chain: sidecar {current} is missing (deleted or moved)"
                )));
            }
        }
    }
    Ok(ChainWalk { links_traversed: n })
}

pub struct ChainPaths {
    pub head: PathBuf,
    pub lock: PathBuf,
    pub tmp: PathBuf,
}

impl ChainPaths {
    pub fn new(head: PathBuf) -> Self {
        let lock = head.with_extension("lock");
        let tmp = head.with_extension("tmp");
        Self { head, lock, tmp }
    }
}

pub struct ChainLock {
    file: fs::File,
}

impl ChainLock {
    pub fn acquire(paths: &ChainPaths) -> Result<Self, SentinelError> {
        // is_dir first: under unveil the directory may be readable but not
        // creatable, and mkdir then fails with EACCES rather than EEXIST.
        if let Some(parent) = paths.lock.parent()
            && !parent.is_dir()
        {
            fs::create_dir_all(parent).map_err(|e| SentinelError::Chain(format!("mkdir: {e}")))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&paths.lock)
            .map_err(|e| SentinelError::Chain(format!("open lock: {e}")))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(SentinelError::Chain(format!(
                "flock: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { file })
    }
}

impl Drop for ChainLock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

pub fn read_head(paths: &ChainPaths) -> Result<String, SentinelError> {
    if !paths.head.exists() {
        return Ok(GENESIS_PREV.to_string());
    }
    let s = fs::read_to_string(&paths.head)
        .map_err(|e| SentinelError::Chain(format!("read head: {e}")))?;
    let t = s.trim();
    if t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SentinelError::Chain(format!("head not 64 hex: {t:?}")));
    }
    Ok(t.to_string())
}

pub fn write_head(paths: &ChainPaths, hex: &str) -> Result<(), SentinelError> {
    if hex.len() != 64 {
        return Err(SentinelError::Chain("hash not 64 hex".into()));
    }
    let tmp = &paths.tmp;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| SentinelError::Chain(format!("open tmp: {e}")))?;
    f.write_all(hex.as_bytes())
        .map_err(|e| SentinelError::Chain(format!("write: {e}")))?;
    f.sync_all()
        .map_err(|e| SentinelError::Chain(format!("fsync: {e}")))?;
    drop(f);
    fs::rename(tmp, &paths.head).map_err(|e| SentinelError::Chain(format!("rename: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn genesis_when_missing() {
        let dir = tempdir().unwrap();
        let c = ChainPaths::new(dir.path().join("head.hash"));
        assert_eq!(read_head(&c).unwrap(), GENESIS_PREV);
    }

    #[test]
    fn write_read_round_trip() {
        let dir = tempdir().unwrap();
        let c = ChainPaths::new(dir.path().join("head.hash"));
        let h = "a".repeat(64);
        write_head(&c, &h).unwrap();
        assert_eq!(read_head(&c).unwrap(), h);
    }

    #[test]
    fn reject_bad_length() {
        let dir = tempdir().unwrap();
        let c = ChainPaths::new(dir.path().join("head.hash"));
        assert!(write_head(&c, "deadbeef").is_err());
    }

    fn chain_links(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(t, p)| (t.to_string(), p.to_string()))
            .collect()
    }

    #[test]
    fn walk_chain_intact_reaches_genesis() {
        // genesis <- s1 <- s2 <- s3 (head)
        let links = chain_links(&[("s1", GENESIS_PREV), ("s2", "s1"), ("s3", "s2")]);
        let w = walk_chain("s3", &links).unwrap();
        assert_eq!(w.links_traversed, 3);
    }

    #[test]
    fn walk_chain_detects_deleted_sidecar() {
        // s2 deleted: head s3 -> s2 (missing from the map)
        let links = chain_links(&[("s1", GENESIS_PREV), ("s3", "s2")]);
        let err = walk_chain("s3", &links).unwrap_err();
        assert!(
            format!("{err:?}").contains("s2"),
            "error must name the missing sidecar hash, got: {err:?}"
        );
    }

    #[test]
    fn walk_chain_empty_head_is_genesis() {
        let w = walk_chain(GENESIS_PREV, &HashMap::new()).unwrap();
        assert_eq!(w.links_traversed, 0);
    }

    #[test]
    fn walk_chain_detects_cycle() {
        let links = chain_links(&[("a", "b"), ("b", "a")]);
        assert!(walk_chain("a", &links).is_err());
    }
}
