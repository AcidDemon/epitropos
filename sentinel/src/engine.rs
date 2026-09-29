//! Per-session orchestration: decrypt → match → emit journald + write events sidecar.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::chain::{self, ChainLock, ChainPaths};
use crate::config::Config;
use crate::decrypt::iterate_records;
use crate::error::SentinelError;
use crate::events::{EVENTS_VERSION, EventRecord, EventsSidecar};
use crate::journal::{self, MatchEvent};
use crate::rules::{RuleSet, SessionMatcher};
use crate::signing::KeyPair;

pub struct AnalysisContext<'a> {
    pub cfg: &'a Config,
    pub rules: &'a RuleSet,
    pub age_identity: &'a str,
    pub signing: &'a KeyPair,
    pub emit_journal: bool,
}

pub struct ManifestHeader {
    pub session_id: String,
    pub user: String,
    pub host: String,
    pub part: u32,
}

pub fn analyze_recording(
    ctx: &AnalysisContext,
    recording_path: &Path,
    manifest: &ManifestHeader,
    force: bool,
) -> Result<PathBuf, SentinelError> {
    let sidecar_path = sidecar_path_for(recording_path);
    if sidecar_path.exists() && !force {
        return Err(SentinelError::Events(format!(
            "events sidecar already exists at {} (use --force to overwrite)",
            sidecar_path.display()
        )));
    }

    // One matcher per stream, never one shared. On an interactive PTY each
    // keystroke is an `in` record immediately followed by the tty's echo as an
    // `out` record, so a single rolling buffer reads `ssuuddoo  llss` and
    // `\bsudo\s+` never matches: turning record_input on would blind content
    // detection instead of widening it.
    //
    // ponytail: two matchers means two cooldown maps, so an echoed command is
    // reported once per stream. Sharing one cooldown and tagging each event
    // with its stream needs an events-sidecar schema bump; do it then.
    let new_matcher = || {
        SessionMatcher::new(
            ctx.rules,
            ctx.cfg.cooldown.per_rule_per_session_seconds,
            ctx.cfg.context.before_chars,
            ctx.cfg.context.after_chars,
        )
    };
    let mut out_matcher = new_matcher();
    let mut in_matcher = new_matcher();

    let mut events: Vec<EventRecord> = Vec::new();

    iterate_records(recording_path, ctx.age_identity, |rec| {
        let matcher = match rec.kind.as_str() {
            "out" => &mut out_matcher,
            "in" => &mut in_matcher,
            _ => return Ok(()),
        };
        if let Some(ref text) = rec.data {
            let hits = matcher.feed(rec.t, text);
            for h in hits {
                if ctx.emit_journal {
                    journal::emit_match(&MatchEvent {
                        rule_id: &h.rule_id,
                        severity: &h.severity,
                        category: &h.category,
                        session_id: &manifest.session_id,
                        part: manifest.part,
                        user: &manifest.user,
                        host: &manifest.host,
                        t: h.session_time,
                        matched_text: &h.matched_text,
                    });
                }
                events.push(EventRecord {
                    t: h.session_time,
                    rule_id: h.rule_id,
                    severity: h.severity,
                    category: h.category,
                    description: h.description,
                    matched_text: h.matched_text,
                    context: h.context,
                });
            }
        }
        Ok(())
    })?;

    let chain_paths = ChainPaths::new(ctx.cfg.chain.head_path.clone());
    let _lock = ChainLock::acquire(&chain_paths)?;
    let prev = chain::read_head(&chain_paths)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    let mut sidecar = EventsSidecar {
        v: EVENTS_VERSION.into(),
        session_id: manifest.session_id.clone(),
        part: manifest.part,
        sentinel_version: env!("CARGO_PKG_VERSION").into(),
        sentinel_commit: option_env!("EPITROPOS_SENTINEL_GIT_COMMIT")
            .unwrap_or("unknown")
            .into(),
        rules_file_sha256: ctx.rules.source_sha256.clone(),
        analyzed_at: now_unix,
        events,
        prev_events_hash: prev,
        this_events_hash: String::new(),
        key_id: String::new(),
        signature: String::new(),
    };
    sidecar.sign(ctx.signing)?;
    sidecar.write_to(&sidecar_path)?;

    chain::write_head(&chain_paths, &sidecar.this_events_hash)?;

    Ok(sidecar_path)
}

pub fn sidecar_path_for(recording: &Path) -> PathBuf {
    let mut s = recording.as_os_str().to_os_string();
    s.push(".events.json");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventsSidecar;
    use std::io::Write;
    use tempfile::tempdir;

    /// Test-local base64 (events.rs has the production copy; the matching
    /// decoder is decrypt.rs::decode_base64).
    fn b64(bytes: &[u8]) -> String {
        const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            let n = u32::from_be_bytes([0, chunk[0], b1, b2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPH[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// Write an age-encrypted kgv1 recording of `(kind, t, text)` records.
    fn write_recording(
        path: &Path,
        recipient: &age::x25519::Recipient,
        recs: &[(&str, f64, &str)],
    ) {
        let mut jsonl = String::new();
        for (kind, t, text) in recs {
            jsonl.push_str(&format!(
                "{{\"kind\":\"{kind}\",\"t\":{t},\"b\":\"{}\"}}\n",
                b64(text.as_bytes())
            ));
        }
        let enc =
            age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
                .unwrap();
        let mut buf = Vec::new();
        let mut w = enc.wrap_output(&mut buf).unwrap();
        w.write_all(jsonl.as_bytes()).unwrap();
        w.finish().unwrap();
        std::fs::write(path, buf).unwrap();
    }

    /// An interactive PTY interleaves each keystroke with its echo. Both
    /// streams must stay readable: one shared buffer would spell `ssuuddoo`.
    #[test]
    fn echoed_typing_still_matches_when_input_is_recorded() {
        let dir = tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        use age::secrecy::ExposeSecret;
        let identity_str = identity.to_string().expose_secret().to_string();

        let mut recs: Vec<(String, f64, String)> = Vec::new();
        for (i, ch) in "sudo rm -rf /".chars().enumerate() {
            let t = i as f64 * 0.1;
            recs.push(("in".into(), t, ch.to_string()));
            recs.push(("out".into(), t, ch.to_string()));
        }
        let recs: Vec<(&str, f64, &str)> = recs
            .iter()
            .map(|(k, t, d)| (k.as_str(), *t, d.as_str()))
            .collect();
        let recording = dir.path().join("session.cast.age");
        write_recording(&recording, &identity.to_public(), &recs);

        let rules_path = dir.path().join("rules.toml");
        std::fs::write(
            &rules_path,
            "[[rules]]\nid = \"sudo\"\nseverity = \"high\"\ncategory = \"privilege\"\n\
             description = \"sudo\"\npatterns = [\"\\\\bsudo\\\\s+\"]\n",
        )
        .unwrap();
        let rules = RuleSet::load(&rules_path).unwrap();
        let signing = KeyPair::generate_to(
            &dir.path().join("signing.key"),
            &dir.path().join("signing.pub"),
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        cfg.chain.head_path = dir.path().join("head.hash");
        let ctx = AnalysisContext {
            cfg: &cfg,
            rules: &rules,
            age_identity: &identity_str,
            signing: &signing,
            emit_journal: false,
        };
        let header = ManifestHeader {
            session_id: "s1".into(),
            user: "u".into(),
            host: "h".into(),
            part: 0,
        };

        let out = analyze_recording(&ctx, &recording, &header, false).unwrap();
        let sc = EventsSidecar::load_from(&out).unwrap();
        let hit = sc
            .events
            .iter()
            .find(|e| e.rule_id == "sudo")
            .unwrap_or_else(|| panic!("no sudo event in {:?}", sc.events));
        assert_eq!(hit.matched_text, "sudo ");
    }
}
