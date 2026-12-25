//! epitropos-forward — ships recordings to a collector.
//!
//! Subcommands:
//!   enroll --collector <addr> --token <t> --expect-fingerprint <fp>
//!   push [--once]
//!   status

use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "sandbox.rs"]
mod sandbox;

const STATE_DIR: &str = "/var/lib/epitropos-forward";
const DEFAULT_HEAD_LOG: &str = "/var/lib/katagrapho/head.hash.log";
const SIGNING_PUB: &str = "/var/lib/katagrapho/signing.pub";
const DEFAULT_RECORDING_ROOT: &str = "/var/log/ssh-sessions";

/// OpenBSD: the files enroll and push touch, and the network. DNS only when
/// the collector is not an IP literal, such as 127.0.0.1:8444.
fn sandbox_forward(collector: &str) -> Result<(), String> {
    sandbox::unveil(STATE_DIR, "rwc")?;
    sandbox::unveil(DEFAULT_HEAD_LOG, "r")?;
    sandbox::unveil(SIGNING_PUB, "r")?;
    sandbox::unveil(DEFAULT_RECORDING_ROOT, "r")?;
    let host = collector.rsplit_once(':').map_or(collector, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_ok() {
        sandbox::pledge("stdio rpath wpath cpath inet")
    } else {
        sandbox::pledge("stdio rpath wpath cpath inet dns")
    }
}

fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } != 0 {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..len]).trim().to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    for arg in args.iter().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!(
                "epitropos-forward {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("EPITROPOS_GIT_COMMIT")
            );
            std::process::exit(0);
        }
    }

    if args.len() < 2 {
        print_usage();
        std::process::exit(64);
    }

    let result = match args[1].as_str() {
        "enroll" => cmd_enroll(&args[2..]),
        "push" => cmd_push(&args[2..]),
        "status" => cmd_status(&args[2..]),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            eprintln!("epitropos-forward: unknown subcommand: {other}");
            print_usage();
            std::process::exit(64);
        }
    };

    if let Err(e) = result {
        eprintln!("epitropos-forward: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    eprintln!(
        "Usage: epitropos-forward <command>\n\
         \n\
         Commands:\n\
           enroll --collector <addr:port> --token <t> --expect-fingerprint <fp>\n\
           push   [--once]\n\
           status\n\
           --version"
    );
}

fn find_flag(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

// ---------------------------------------------------------------------------
// Enroll
// ---------------------------------------------------------------------------

// --- mTLS client ---

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Pins the collector's (self-signed) server cert by SHA-256 fingerprint,
/// matching the enrollment `--expect-fingerprint` trust model.
#[derive(Debug)]
struct PinnedServerVerifier {
    expected_fp: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let fp = sha256_hex(end_entity.as_ref());
        if fp.eq_ignore_ascii_case(&self.expected_fp) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "collector cert fingerprint mismatch (expected {}, got {fp})",
                self.expected_fp
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a ureq agent that pins the collector cert to `expected_collector_fp`
/// (hex SHA-256) and presents this sender's client cert (mTLS), for both enroll
/// and push.
fn build_agent(expected_collector_fp: &str) -> Result<ureq::Agent, String> {
    let cert_pem = fs::read(PathBuf::from(STATE_DIR).join("cert.pem"))
        .map_err(|e| format!("read cert: {e}"))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert: {e}"))?;
    let key_pem =
        fs::read(PathBuf::from(STATE_DIR).join("key.pem")).map_err(|e| format!("read key: {e}"))?;
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|e| format!("parse key: {e}"))?
        .ok_or("no private key in key.pem")?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedServerVerifier {
        expected_fp: expected_collector_fp.to_lowercase(),
        provider: provider.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("client auth cert: {e}"))?;
    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(config))
        .build())
}

fn cmd_enroll(args: &[String]) -> Result<(), String> {
    let collector = find_flag(args, "--collector").ok_or("--collector <addr:port> required")?;
    let token = find_flag(args, "--token").ok_or("--token required")?;
    let expect_fp =
        find_flag(args, "--expect-fingerprint").ok_or("--expect-fingerprint required")?;

    // Before unveil: a directory created after it would stay hidden.
    fs::create_dir_all(STATE_DIR).map_err(|e| format!("mkdir {STATE_DIR}: {e}"))?;
    sandbox_forward(&collector)?;

    // Generate sender TLS cert if it doesn't exist.
    let cert_path = PathBuf::from(STATE_DIR).join("cert.pem");
    let key_path = PathBuf::from(STATE_DIR).join("key.pem");
    if !cert_path.exists() {
        eprintln!("Generating sender TLS certificate...");
        let hostname = hostname().unwrap_or_else(|| "localhost".into());
        generate_self_signed(&cert_path, &key_path, &hostname)?;
    }

    let tls_cert_pem = fs::read_to_string(&cert_path).map_err(|e| format!("read cert: {e}"))?;

    // Read katagrapho signing.pub.
    let signing_pub = fs::read(SIGNING_PUB).map_err(|e| format!("read signing.pub: {e}"))?;
    if signing_pub.len() != 32 {
        return Err(format!(
            "signing.pub must be 32 bytes, got {}",
            signing_pub.len()
        ));
    }

    let sender_name = hostname().unwrap_or_else(|| "unknown".into());

    let expect_fp_clean = expect_fp
        .strip_prefix("SHA256:")
        .unwrap_or(&expect_fp)
        .to_string();
    let url = format!("https://{collector}/v1/enroll");
    eprintln!("Connecting to {url}...");

    let body = serde_json::json!({
        "sender_name": sender_name,
        "token": token,
        "tls_cert_pem": tls_cert_pem,
        "signing_pub_hex": hex::encode(&signing_pub),
    });

    // mTLS: pin the collector cert to the expected fingerprint and present our
    // client cert (the collector binds it as proof of possession).
    let agent = build_agent(&expect_fp_clean)?;
    let resp = agent
        .post(&url)
        .send_json(&body)
        .map_err(|e| format!("POST enroll: {e}"))?;

    let resp_status = resp.status();
    if resp_status != 200 {
        let body_str = resp.into_string().unwrap_or_default();
        return Err(format!("enroll failed (HTTP {resp_status}): {body_str}"));
    }

    let resp_json: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("parse response: {e}"))?;

    // Verify fingerprint.
    let collector_fp = resp_json["collector_fingerprint_sha256"]
        .as_str()
        .unwrap_or("");
    if collector_fp != expect_fp_clean.as_str() {
        return Err(format!(
            "fingerprint mismatch! expected {expect_fp_clean}, got {collector_fp}"
        ));
    }

    // Pin collector cert.
    let collector_cert_pem = resp_json["collector_tls_cert_pem"].as_str().unwrap_or("");
    fs::write(
        PathBuf::from(STATE_DIR).join("collector.pem"),
        collector_cert_pem,
    )
    .map_err(|e| format!("write collector.pem: {e}"))?;

    // Save collector address for push.
    fs::write(PathBuf::from(STATE_DIR).join("collector_addr"), &collector)
        .map_err(|e| format!("write collector_addr: {e}"))?;

    eprintln!("Enrolled as \"{sender_name}\".");
    Ok(())
}

fn generate_self_signed(cert_path: &Path, key_path: &Path, cn: &str) -> Result<(), String> {
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|e| format!("keygen: {e}"))?;
    let mut params =
        rcgen::CertificateParams::new(vec![cn.to_string()]).map_err(|e| format!("params: {e}"))?;
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + time::Duration::days(365 * 10);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("sign: {e}"))?;
    write_pem(key_path, key_pair.serialize_pem().as_bytes(), 0o400)?;
    write_pem(cert_path, cert.pem().as_bytes(), 0o444)?;
    Ok(())
}

fn write_pem(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    let tmp = path.with_extension("pem.tmp");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("open: {e}"))?;
    f.write_all(data).map_err(|e| format!("write: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync: {e}"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Push
// ---------------------------------------------------------------------------

/// Katagrapho names recordings `{sid}.part{N}{suffix}` where the suffix is
/// configurable (default `.cast.age`), so derive the real filename by scanning
/// the user dir instead of hardcoding a suffix. Sidecars are excluded.
fn find_recording(user_dir: &Path, session_id: &str, part: u32) -> Option<String> {
    // Trailing '.' keeps part1 from matching part10 (katagrapho enforces
    // suffixes start with '.').
    let prefix = format!("{session_id}.part{part}.");
    fs::read_dir(user_dir)
        .ok()?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            n.starts_with(&prefix)
                && !n.ends_with(".manifest.json")
                && !n.ends_with(".events.json")
                && !n.ends_with(".privileges.json")
        })
        // min() makes the pick deterministic if several suffixes ever coexist
        .min()
}

/// How many head-log lines are shipped: up to the one whose manifest hash (the
/// fifth field, in the legacy and the signed line alike) is `last_shipped`.
fn shipped_lines(lines: &[&str], last_shipped: &str) -> usize {
    lines
        .iter()
        .position(|l| l.split_whitespace().nth(4) == Some(last_shipped))
        .map_or(0, |i| i + 1)
}

/// Exit codes push uses so the operator (and the timer's OnFailure) can tell a
/// transient outage from something retrying will never fix. 1 stays "retry me".
const EXIT_PERMANENT: i32 = 3;
const EXIT_CHAIN_GAP: i32 = 4;

/// True only for statuses that mean the collector's head now includes this
/// entry, so last_shipped may move past it. 409 is deliberately NOT one: the
/// collector answers 409 from exactly one place ("different recording already
/// stored") and it stores nothing and never advances its head there, so
/// advancing ours would jump a chain link and 412 every later entry. A real
/// duplicate retry comes back 200 with "idempotent": true.
fn status_advances_cursor(status: u16) -> bool {
    status == 200
}

/// Operator wording for a 4xx verdict. 401 is the exception to "permanent":
/// the collector also answers 401 when IT fails to read our signing.pub, which
/// is a disk/mount problem on its side that clears, so do not assert more
/// certainty than the status code carries.
fn reject_wording(status: u16) -> (&'static str, &'static str) {
    if status == 401 {
        (
            "REJECTED",
            "The collector refused our identity. Usually enrollment (re-enroll this sender);\n  \
             it also answers 401 when it cannot read our signing.pub, which clears on its own.\n  \
             The timer retries on the next tick either way.",
        )
    } else {
        (
            "PERMANENT REJECT",
            "The collector will not accept this entry; retrying cannot help.",
        )
    }
}

/// ureq 2 returns every status >= 400 as `Error::Status`, which would send
/// each collector verdict down the transport-error path and retry it forever.
/// Hand those back as responses; only real transport failures stay errors.
fn http_response(
    r: Result<ureq::Response, ureq::Error>,
) -> Result<ureq::Response, Box<ureq::Error>> {
    match r {
        Ok(r) | Err(ureq::Error::Status(_, r)) => Ok(r),
        Err(e) => Err(Box::new(e)),
    }
}

/// Resolve the recording + manifest sidecar for one head-log entry, or say why
/// not. Returns Err rather than None on purpose: the caller must stop, never
/// skip forward (see `stop_chain_gap`).
fn resolve_recording(user_dir: &Path, session_id: &str, part: u32) -> Result<String, String> {
    // Read the dir first so EACCES reports as itself — find_recording's
    // read_dir(..).ok()? collapses it into "not found", and "the file is gone"
    // and "the forwarder cannot read it" need different operator responses.
    fs::read_dir(user_dir).map_err(|e| format!("read {}: {e}", user_dir.display()))?;
    let name = find_recording(user_dir, session_id, part).ok_or_else(|| {
        format!(
            "no recording for {session_id} part {part} in {}",
            user_dir.display()
        )
    })?;
    if !user_dir.join(format!("{name}.manifest.json")).exists() {
        return Err(format!("missing manifest sidecar for {name}"));
    }
    Ok(name)
}

/// katagrapho signs prev_manifest_hash from the local chain head, so the head
/// log is a strict total order and the collector 412s anything out of sequence.
/// Skipping an entry therefore poisons every later one — stop loudly instead.
fn stop_chain_gap(detail: &str) -> ! {
    eprintln!("epitropos-forward: CHAIN GAP: {detail}");
    eprintln!(
        "  The next entry's prev_manifest_hash points at this one, so shipping past it\n  \
         makes the collector reject everything after it (HTTP 412). last_shipped was NOT\n  \
         advanced. Restore the recording, or reset this sender's head on the collector,\n  \
         then re-run. Retrying on the timer will not clear this."
    );
    std::process::exit(EXIT_CHAIN_GAP)
}

fn cmd_push(_args: &[String]) -> Result<(), String> {
    let head_log = PathBuf::from(DEFAULT_HEAD_LOG);
    let recording_root = PathBuf::from(DEFAULT_RECORDING_ROOT);
    let last_shipped_path = PathBuf::from(STATE_DIR).join("last_shipped.hash");

    if !PathBuf::from(STATE_DIR).join("collector.pem").exists() {
        return Err("not enrolled — run `epitropos-forward enroll` first".into());
    }
    if !head_log.exists() {
        eprintln!("No head.hash.log yet; nothing to ship.");
        return Ok(());
    }

    let last_shipped = if last_shipped_path.exists() {
        fs::read_to_string(&last_shipped_path)
            .map_err(|e| format!("read last_shipped: {e}"))?
            .trim()
            .to_string()
    } else {
        "0".repeat(64)
    };

    let log_content = fs::read_to_string(&head_log).map_err(|e| format!("read head log: {e}"))?;
    let lines: Vec<&str> = log_content.lines().collect();

    let pending = &lines[shipped_lines(&lines, &last_shipped)..];
    if pending.is_empty() {
        eprintln!("Nothing to ship.");
        return Ok(());
    }
    eprintln!("{} pending entries.", pending.len());

    let collector_addr = fs::read_to_string(PathBuf::from(STATE_DIR).join("collector_addr"))
        .unwrap_or_else(|_| "localhost:8443".into())
        .trim()
        .to_string();
    sandbox_forward(&collector_addr)?;

    // Pin the collector cert saved at enrollment and present our client cert.
    let collector_pem = fs::read(PathBuf::from(STATE_DIR).join("collector.pem"))
        .map_err(|e| format!("read collector.pem: {e}"))?;
    let collector_certs: Vec<_> = rustls_pemfile::certs(&mut &collector_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse collector.pem: {e}"))?;
    let collector_der = collector_certs
        .first()
        .ok_or("collector.pem contains no certificate")?;
    let agent = build_agent(&sha256_hex(collector_der.as_ref()))?;

    let mut shipped = 0;
    for line in pending.iter().take(16) {
        if line.trim().is_empty() {
            continue; // blank line carries no chain link
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            stop_chain_gap(&format!("malformed head log line: {line}"));
        }
        let (user, session_id, part_str, manifest_hash) = (parts[1], parts[2], parts[3], parts[4]);
        let Ok(part) = part_str.parse::<u32>() else {
            stop_chain_gap(&format!("unparseable part number {part_str:?} in: {line}"));
        };

        let user_dir = recording_root.join(user);
        let rec_name = match resolve_recording(&user_dir, session_id, part) {
            Ok(n) => n,
            Err(e) => stop_chain_gap(&e),
        };
        let rec_path = user_dir.join(&rec_name);
        let sidecar_path = user_dir.join(format!("{rec_name}.manifest.json"));

        let sidecar_bytes = fs::read(&sidecar_path).map_err(|e| format!("read sidecar: {e}"))?;
        let recording_bytes = fs::read(&rec_path).map_err(|e| format!("read recording: {e}"))?;

        let manifest_len = sidecar_bytes.len() as u32;
        let mut body = Vec::with_capacity(4 + sidecar_bytes.len() + recording_bytes.len());
        body.extend_from_slice(&manifest_len.to_be_bytes());
        body.extend_from_slice(&sidecar_bytes);
        body.extend_from_slice(&recording_bytes);

        let url = format!("https://{collector_addr}/v1/sessions/{session_id}/parts/{part}");
        eprintln!("Pushing {session_id} part {part}...");

        let resp = http_response(
            agent
                .post(&url)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(&body),
        );
        match resp {
            Ok(r) if status_advances_cursor(r.status()) => {
                eprintln!("  OK ({})", r.status());
            }
            Ok(r) if r.status() == 409 => {
                let b = r.into_string().unwrap_or_default();
                eprintln!(
                    "epitropos-forward: CONFLICT: a DIFFERENT recording is already stored for \
                     {session_id} part {part} (HTTP 409): {b}"
                );
                eprintln!(
                    "  The collector kept its copy and did NOT advance its head, so last_shipped\n  \
                     was NOT advanced either. Either two hosts enrolled under one sender name, or\n  \
                     this recording was rewritten locally after it was first shipped. Compare the\n  \
                     local file's sha256 against the stored one before touching either side; do\n  \
                     not delete the collector's copy to make this go away."
                );
                std::process::exit(EXIT_PERMANENT);
            }
            Ok(r) if r.status() == 412 => {
                let b = r.into_string().unwrap_or_default();
                stop_chain_gap(&format!(
                    "collector rejected {session_id} part {part} out of sequence (HTTP 412): {b}"
                ));
            }
            Ok(r) if (400..500).contains(&r.status()) => {
                // A 4xx is a verdict, not an outage: the same bytes will be
                // rejected forever, so exiting 1 would look like a flapping
                // collector on every timer tick.
                let st = r.status();
                let b = r.into_string().unwrap_or_default();
                let (label, advice) = reject_wording(st);
                eprintln!("epitropos-forward: {label}: {session_id} part {part} (HTTP {st}): {b}");
                eprintln!("  {advice}");
                std::process::exit(EXIT_PERMANENT);
            }
            Ok(r) => {
                let st = r.status();
                let b = r.into_string().unwrap_or_default();
                return Err(format!("push failed, will retry (HTTP {st}): {b}"));
            }
            Err(e) => return Err(format!("push failed, will retry: {e}")),
        }

        // Best-effort: ship the authoritative privilege-events sidecar if the
        // epitropos-audit daemon has already produced it. Timing: it is produced
        // on manifest arrival, so it usually exists by this tick. ponytail: no
        // re-ship if it lands after this entry advances — robust backfill deferred.
        let priv_path = user_dir.join(format!("{rec_name}.privileges.json"));
        if priv_path.exists() {
            match fs::read(&priv_path) {
                Ok(priv_bytes) => {
                    let purl = format!(
                        "https://{collector_addr}/v1/sessions/{session_id}/parts/{part}/privileges"
                    );
                    match agent
                        .post(&purl)
                        .set("Content-Type", "application/json")
                        .send_bytes(&priv_bytes)
                    {
                        Ok(r) if r.status() == 200 => eprintln!("  privileges OK"),
                        Ok(r) => eprintln!("  privileges push HTTP {}", r.status()),
                        Err(e) => eprintln!("  privileges push failed: {e}"),
                    }
                }
                Err(e) => eprintln!("  read privileges sidecar: {e}"),
            }
        }

        let tmp = last_shipped_path.with_extension("tmp");
        fs::write(&tmp, manifest_hash).map_err(|e| format!("write: {e}"))?;
        fs::rename(&tmp, &last_shipped_path).map_err(|e| format!("rename: {e}"))?;
        shipped += 1;
    }

    eprintln!("Shipped {shipped} entries.");
    Ok(())
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

fn cmd_status(_args: &[String]) -> Result<(), String> {
    let head_log = PathBuf::from(DEFAULT_HEAD_LOG);
    let last_shipped_path = PathBuf::from(STATE_DIR).join("last_shipped.hash");

    println!(
        "Enrollment:  {}",
        if PathBuf::from(STATE_DIR).join("collector.pem").exists() {
            "yes"
        } else {
            "no"
        }
    );

    let total = if head_log.exists() {
        fs::read_to_string(&head_log)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    } else {
        0
    };

    let last = if last_shipped_path.exists() {
        fs::read_to_string(&last_shipped_path)
            .unwrap_or_default()
            .trim()
            .to_string()
    } else {
        "0".repeat(64)
    };

    let c = fs::read_to_string(&head_log).unwrap_or_default();
    let shipped = shipped_lines(&c.lines().collect::<Vec<_>>(), &last);

    println!("Total:   {total}");
    println!("Shipped: {shipped}");
    println!("Pending: {}", total.saturating_sub(shipped));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    /// katagrapho's signed lines end in log_prev, log_hash and a signature, so
    /// the manifest hash is not at the end; a cursor that missed it restarted
    /// every push at line 0 and never got past the first 16 entries.
    #[test]
    fn resume_cursor_finds_signed_and_legacy_lines() {
        let h = |i: usize| format!("{i:064x}");
        let mut log = vec![format!("2026-12-13T00:00:00Z u s0 0 {}", h(100))];
        for i in 1..17 {
            log.push(format!(
                "2026-12-13T00:00:00Z u s{i} 0 {} {} {} c2ln",
                h(100 + i),
                h(200 + i),
                h(300 + i)
            ));
        }
        let lines: Vec<&str> = log.iter().map(String::as_str).collect();
        assert_eq!(shipped_lines(&lines, &"0".repeat(64)), 0);
        assert_eq!(shipped_lines(&lines, &h(100)), 1);
        assert_eq!(shipped_lines(&lines, &h(116)), 17);
        assert_eq!(
            shipped_lines(&lines, &h(116 + 200)),
            0,
            "log_hash is no cursor"
        );
    }

    #[test]
    fn find_recording_derives_real_suffix_and_skips_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "s1.part0.cast.age",
            "s1.part0.cast.age.manifest.json",
            "s1.part0.cast.age.events.json",
            "s1.part0.cast.age.privileges.json",
            "s1.part10.cast.age",
        ] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        assert_eq!(
            find_recording(dir.path(), "s1", 0).as_deref(),
            Some("s1.part0.cast.age")
        );
        // part1 must not match part10; part10 resolves to its own file.
        assert_eq!(find_recording(dir.path(), "s1", 1), None);
        assert_eq!(
            find_recording(dir.path(), "s1", 10).as_deref(),
            Some("s1.part10.cast.age")
        );
    }

    #[test]
    fn resolve_recording_stops_instead_of_skipping_forward() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("alice");
        fs::create_dir(&user).unwrap();

        // Every unusable state must be an Err the caller stops on. If any of
        // these came back as "skip this entry", last_shipped would jump a chain
        // link and the collector would 412 every later entry forever.
        assert!(resolve_recording(&user, "s1", 0).is_err(), "no recording");
        fs::write(user.join("s1.part0.cast.age"), b"x").unwrap();
        assert!(resolve_recording(&user, "s1", 0).is_err(), "no sidecar");
        assert!(
            resolve_recording(&dir.path().join("bob"), "s1", 0).is_err(),
            "unreadable user dir"
        );

        fs::write(user.join("s1.part0.cast.age.manifest.json"), b"{}").unwrap();
        assert_eq!(
            resolve_recording(&user, "s1", 0).unwrap(),
            "s1.part0.cast.age"
        );
    }

    #[test]
    fn only_200_advances_last_shipped() {
        assert!(status_advances_cursor(200));
        // 409 means "a different recording is already stored": the collector
        // kept nothing and its head did not move. Advancing past it jumps a
        // chain link and every later entry 412s against a stale head.
        assert!(!status_advances_cursor(409));
        for st in [400, 401, 412, 422, 500, 503] {
            assert!(!status_advances_cursor(st), "{st} must not advance");
        }

        // 401 can be the collector failing to read its own copy of our
        // signing.pub, which clears; don't promise permanence.
        let (label, advice) = reject_wording(401);
        assert_ne!(label, "PERMANENT REJECT");
        assert!(!advice.contains("cannot help"));
        assert_eq!(reject_wording(403).0, "PERMANENT REJECT");
    }

    #[test]
    fn collector_rejections_reach_the_status_arms() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for status in [
                "409 Conflict",
                "412 Precondition Failed",
                "503 Service Unavailable",
            ] {
                let (mut s, _) = listener.accept().unwrap();
                // Drain the whole request (headers, then the one-byte body):
                // closing with unread bytes resets the connection.
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.ends_with(b"\r\n\r\nx") {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0, "client closed early");
                    req.extend_from_slice(&buf[..n]);
                }
                let body = "nope";
                write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let agent = ureq::AgentBuilder::new().build();
        for want in [409, 412, 503] {
            let r = http_response(agent.post(&format!("http://{addr}/")).send_bytes(b"x"))
                .unwrap_or_else(|e| panic!("HTTP {want} came back as a transport error: {e}"));
            assert_eq!(r.status(), want);
            assert_eq!(r.into_string().unwrap(), "nope");
        }
        server.join().unwrap();

        // Nothing listening any more: that must stay an error so the timer retries.
        assert!(http_response(agent.post(&format!("http://{addr}/")).send_bytes(b"x")).is_err());
    }

    #[test]
    fn pinned_server_verifier_matches_only_expected_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("c.pem");
        let key = dir.path().join("k.pem");
        generate_self_signed(&cert, &key, "collector").unwrap();
        let pem = fs::read(&cert).unwrap();
        let certs: Vec<_> = rustls_pemfile::certs(&mut &pem[..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let der = &certs[0];
        let fp = sha256_hex(der.as_ref());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let sn = rustls::pki_types::ServerName::try_from("collector").unwrap();
        let now = rustls::pki_types::UnixTime::now();

        // Matching fingerprint -> accepted.
        let good = PinnedServerVerifier {
            expected_fp: fp,
            provider: provider.clone(),
        };
        assert!(good.verify_server_cert(der, &[], &sn, &[], now).is_ok());

        // Any other fingerprint -> rejected (a MITM's cert is refused).
        let bad = PinnedServerVerifier {
            expected_fp: "deadbeef".into(),
            provider,
        };
        assert!(bad.verify_server_cert(der, &[], &sn, &[], now).is_err());
    }
}
