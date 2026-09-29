//! Axum router: /v1/health, /v1/enroll, /v1/sessions/{id}/parts/{part}.

#![allow(dead_code)]

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::chain::{self, ChainLock, SenderChain};
use crate::config::Config;
use crate::enroll::{self, EnrollmentDir, ValidateResult};
use crate::storage::{self, SenderDirs};
use crate::tls::PinnedCerts;
use crate::verify;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub pinned: PinnedCerts,
    pub enroll_secret: Arc<Vec<u8>>,
    pub collector_cert_pem: Arc<String>,
    pub collector_fingerprint_hex: Arc<String>,
}

/// SHA-256 hex fingerprint of the mTLS peer (client) certificate for the
/// current connection, or `None` if no client cert was presented. Injected as a
/// per-connection request extension by the TLS accept loop.
#[derive(Clone, Default)]
pub struct PeerFingerprint(pub Option<String>);

pub fn router(state: AppState) -> Router {
    // Read limits before `state` is moved into the router.
    let max_body = state.cfg.storage.max_upload_bytes as usize;
    let timeout = std::time::Duration::from_secs(state.cfg.listen.request_timeout_seconds);
    let concurrency = state.cfg.listen.max_concurrent_requests;

    // The push routes take `Bytes`, so reaching the handler means the whole
    // body is already resident. Authenticate in a layer instead: it runs
    // before extraction, so an unenrolled peer is answered 401 without the
    // collector buffering max_upload_bytes x max_concurrent_requests of it.
    let push = Router::new()
        .route("/v1/sessions/{session_id}/parts/{part}", post(push_handler))
        .route(
            "/v1/sessions/{session_id}/parts/{part}/privileges",
            post(privileges_handler),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_enrolled_peer,
        ));

    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/enroll", post(enroll_handler))
        .merge(push)
        // Bound resource use: cap the body (the configured max_upload_bytes is
        // now authoritative, replacing axum's silent 2 MiB default), drop
        // slow/stuck requests, and limit in-flight concurrency.
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
        .layer(tower::limit::ConcurrencyLimitLayer::new(concurrency))
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

/// Reject a push from a peer that is not an enrolled sender, before any
/// extractor touches the request body. Reads the fingerprint straight off the
/// extensions so a missing `PeerFingerprint` (no TLS accept loop, i.e. a test
/// or a future plaintext path) fails closed instead of erroring 500.
/// `authed_sender` re-checks in the handler; that is the gate of record for
/// direct calls, this one only keeps the bytes out of RAM.
async fn require_enrolled_peer(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, (StatusCode, String)> {
    let fp = req
        .extensions()
        .get::<PeerFingerprint>()
        .and_then(|p| p.0.clone())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "client certificate required".to_string(),
        ))?;
    if find_sender_by_fingerprint(&state.cfg.storage.dir, &fp).is_none() {
        return Err((StatusCode::UNAUTHORIZED, "client cert not enrolled".into()));
    }
    Ok(next.run(req).await)
}

// --- Enrollment ---

#[derive(Deserialize, Clone)]
struct EnrollBody {
    sender_name: String,
    token: String,
    tls_cert_pem: String,
    signing_pub_hex: String,
}

#[derive(Serialize, Debug)]
struct EnrollResponse {
    collector_tls_cert_pem: String,
    collector_fingerprint_sha256: String,
}

async fn enroll_handler(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerFingerprint>,
    Json(body): Json<EnrollBody>,
) -> Result<Json<EnrollResponse>, (StatusCode, String)> {
    // Run blocking filesystem operations in a spawn_blocking task.
    let state2 = state.clone();
    tokio::task::spawn_blocking(move || enroll_blocking(state2, peer.0, body))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

fn enroll_blocking(
    state: AppState,
    peer_fingerprint: Option<String>,
    body: EnrollBody,
) -> Result<Json<EnrollResponse>, (StatusCode, String)> {
    let edir = EnrollmentDir::under(&state.cfg.storage.dir);

    // Serialize validate -> burn -> write under an exclusive lock so a
    // single-use token cannot be consumed by two concurrent requests (both
    // would otherwise pass validation before either burns).
    let _lock = edir
        .lock_exclusive()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Validate the token.
    let validated = enroll::validate_token(&state.enroll_secret, &edir, &body.token)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match validated {
        ValidateResult::Ok { sender_name } => {
            if sender_name != body.sender_name {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "token does not belong to this sender_name".into(),
                ));
            }
        }
        ValidateResult::Expired => {
            return Err((StatusCode::UNAUTHORIZED, "token expired".into()));
        }
        ValidateResult::AlreadyBurned => {
            return Err((StatusCode::UNAUTHORIZED, "token already used".into()));
        }
        ValidateResult::NotPending | ValidateResult::BadMac | ValidateResult::Malformed => {
            return Err((StatusCode::UNAUTHORIZED, "invalid token".into()));
        }
    }

    // Parse the sender's TLS cert.
    let tls_cert_ders: Vec<_> = rustls_pemfile::certs(&mut body.tls_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("cert pem: {e}")))?;
    if tls_cert_ders.len() != 1 {
        return Err((StatusCode::BAD_REQUEST, "expected exactly one cert".into()));
    }
    let cert_der = &tls_cert_ders[0];

    // Proof of possession: the enrolling cert must equal the cert presented in
    // the TLS handshake, which proves the client holds its private key. This
    // rejects registering a cert the client does not control.
    let cert_fp = crate::tls::fingerprint_hex(cert_der.as_ref());
    if peer_fingerprint.as_deref() != Some(cert_fp.as_str()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "enrollment cert must be presented as the TLS client certificate".into(),
        ));
    }

    // Parse signing pubkey.
    let signing_pub = hex::decode(&body.signing_pub_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("signing pub hex: {e}")))?;
    if signing_pub.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "signing pub must be 32 bytes".into(),
        ));
    }

    // Create sender dir (fails if already enrolled with different cert).
    let sender = SenderDirs::under(&state.cfg.storage.dir, &body.sender_name)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if sender.root.exists() {
        return Err((StatusCode::CONFLICT, "sender already enrolled".into()));
    }

    // Burn the token BEFORE writing any sender state: once all checks pass we
    // commit the single use atomically, so a crash mid-write cannot leave a
    // reusable token. (Conflicts above return without burning, so a wasted
    // enrollment attempt does not consume the token.)
    let mut h = Sha256::new();
    h.update(body.token.as_bytes());
    let token_hash = hex::encode(h.finalize());
    enroll::burn(&edir, &token_hash)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sender
        .ensure_created()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Write sender state.
    storage::put_atomic(&sender.cert_pem, body.tls_cert_pem.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let fp_hex = crate::tls::fingerprint_hex(cert_der.as_ref());
    storage::put_atomic(&sender.cert_fingerprint, fp_hex.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    storage::put_atomic(&sender.signing_pub, &signing_pub)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Keep the (currently unread) pinned set in step with disk — see
    // `tls::PinnedCerts`. Authentication is the cert.fingerprint lookup above.
    state.pinned.add_der(cert_der.as_ref());

    Ok(Json(EnrollResponse {
        collector_tls_cert_pem: state.collector_cert_pem.to_string(),
        collector_fingerprint_sha256: state.collector_fingerprint_hex.to_string(),
    }))
}

// --- Push ---

async fn push_handler(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerFingerprint>,
    AxumPath((session_id, part)): AxumPath<(String, u32)>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Run blocking filesystem + crypto ops in spawn_blocking.
    tokio::task::spawn_blocking(move || push_blocking(state, peer.0, session_id, part, body))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

// --- Privilege-events sidecar push (epitropos-audit) ---
//
// Separate, backward-compatible endpoint: ships the authoritative
// `<recording>.privileges.json` sidecar. Body = the raw sidecar JSON. The
// recording must already be stored (the sidecar attaches to it). Bound to the
// authenticated sender; the sidecar is itself ed25519-signed and offline-
// verifiable (`epitropos-audit verify`).
// ponytail: collector-side signature verification would need a 2nd pinned
// pubkey at enrollment — deferred; the mTLS sender binding + offline verify hold.
async fn privileges_handler(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerFingerprint>,
    AxumPath((session_id, part)): AxumPath<(String, u32)>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    tokio::task::spawn_blocking(move || privileges_blocking(state, peer.0, session_id, part, body))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

fn privileges_blocking(
    state: AppState,
    peer_fingerprint: Option<String>,
    session_id: String,
    part: u32,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let sender = authed_sender(&state, peer_fingerprint, &session_id)?;

    // The sidecar must describe the URL's session/part and be an audit sidecar.
    let doc: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("parse privileges json: {e}"),
        )
    })?;
    if doc.get("v").and_then(|v| v.as_str()) != Some("epitropos-audit-events-v1") {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "not an epitropos-audit sidecar".into(),
        ));
    }
    if doc.get("session_id").and_then(|v| v.as_str()) != Some(session_id.as_str())
        || doc.get("part").and_then(|v| v.as_u64()) != Some(part as u64)
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "session/part mismatch with URL".into(),
        ));
    }

    // Locate the already-stored recording (user isn't in the URL; scan the
    // sender's users for the session/part file).
    let rec_name = format!("{session_id}.part{part}.kgv1.age");
    let rec_path = std::fs::read_dir(&sender.recordings)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join(&rec_name))
        .find(|p| p.exists())
        .ok_or((StatusCode::NOT_FOUND, "recording not stored yet".into()))?;

    // Belt and braces: read_dir only ever yields children of sender.recordings,
    // but the sidecar is the authoritative privilege record — never derive its
    // path from something outside this sender's tree.
    if !rec_path.starts_with(&sender.recordings) {
        return Err((StatusCode::BAD_REQUEST, "path escapes sender root".into()));
    }

    let priv_path = std::path::PathBuf::from(format!("{}.privileges.json", rec_path.display()));
    storage::put_atomic(&priv_path, body.as_ref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "stored": true })))
}

fn push_blocking(
    state: AppState,
    peer_fingerprint: Option<String>,
    session_id: String,
    part: u32,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Identify the sender from the presented mTLS client cert. The TLS layer
    // accepts any well-formed cert (see tls.rs) — this lookup IS the
    // authentication. O(senders) directory reads with no
    // crypto — this replaces trial-verifying the manifest against every
    // enrolled key, which was an unauthenticated CPU-amplification DoS. The
    // manifest must then still verify against THIS sender's signing key below,
    // binding the transport identity to the signing identity. Gate first: an
    // unauthenticated client must not reach the parser or the hasher.
    let sender = authed_sender(&state, peer_fingerprint, &session_id)?;

    // Parse the framed body: u32 BE manifest_len | manifest_json | recording_bytes
    if body.len() < 4 {
        return Err((StatusCode::BAD_REQUEST, "body too short".into()));
    }
    let manifest_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    // The manifest carries one entry per flushed chunk, so its size scales with
    // the part (katagrapho rotates parts at 512 MiB). Bound it by the same
    // configured body cap rather than a constant that a normal-sized part
    // already blows past — a 400 here wedges the strict chain permanently.
    let manifest_cap = state.cfg.storage.max_upload_bytes.min(8 << 20) as usize;
    if manifest_len > manifest_cap || 4 + manifest_len > body.len() {
        return Err((StatusCode::BAD_REQUEST, "invalid manifest length".into()));
    }
    let manifest_bytes = &body[4..4 + manifest_len];
    let recording_bytes = &body[4 + manifest_len..];

    // Parse manifest.
    let manifest = verify::parse_manifest(manifest_bytes)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    // Validate URL matches manifest.
    if manifest.session_id != session_id || manifest.part != part {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "session/part mismatch with URL".into(),
        ));
    }

    // Verify manifest signature.
    let signing_pub_bytes = std::fs::read(&sender.signing_pub)
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("read signing.pub: {e}")))?;
    if signing_pub_bytes.len() != 32 {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "bad signing.pub on disk".into(),
        ));
    }
    let mut pub_arr = [0u8; 32];
    pub_arr.copy_from_slice(&signing_pub_bytes);
    manifest
        .verify(&pub_arr)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    // Verify recording SHA-256.
    let mut h = Sha256::new();
    h.update(recording_bytes);
    let computed_hash = hex::encode(h.finalize());
    if computed_hash != manifest.recording_sha256 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "recording sha256 mismatch".into(),
        ));
    }

    // Per-sender chain lock.
    let chain_obj = SenderChain::under(&sender.root);
    let _lock = ChainLock::acquire(&chain_obj)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let current_head = chain::read_head(&chain_obj)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Compute recording + sidecar paths.
    let (rec_path, sidecar_path) =
        storage::recording_paths(&sender, &manifest.user, &manifest.session_id, manifest.part)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Idempotency: if recording already stored with same hash, this is a retry.
    if rec_path.exists() {
        let existing_hash = sha256_file_hex(&rec_path);
        if existing_hash != manifest.recording_sha256 {
            return Err((
                StatusCode::CONFLICT,
                "different recording already stored".into(),
            ));
        }
        // A crash (or ENOSPC on the sidecar) between the recording write and
        // strict_advance leaves the recording on disk with the head still at
        // part N-1. Finish the commit on the retry instead of answering with
        // the stale head: the forwarder would treat that 200 as shipped, and
        // part N+1 would then 412 against the un-advanced head forever.
        if current_head == manifest.prev_manifest_hash
            && current_head != manifest.this_manifest_hash
        {
            storage::put_atomic(&sidecar_path, manifest_bytes)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            advance_and_log(&chain_obj, &current_head, &manifest)?;
            return Ok(Json(serde_json::json!({
                "stored": true,
                "head_hash": manifest.this_manifest_hash,
                "idempotent": true
            })));
        }
        return Ok(Json(serde_json::json!({
            "stored": true,
            "head_hash": current_head,
            "idempotent": true
        })));
    }

    // Strict chain: prev must match current head.
    if manifest.prev_manifest_hash != current_head {
        return Err((
            StatusCode::PRECONDITION_FAILED,
            format!(
                "chain gap: collector head {} != manifest prev {}",
                current_head, manifest.prev_manifest_hash
            ),
        ));
    }

    // Write recording + sidecar atomically.
    storage::put_atomic(&rec_path, recording_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    storage::put_atomic(&sidecar_path, manifest_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Advance chain.
    advance_and_log(&chain_obj, &current_head, &manifest)?;

    Ok(Json(serde_json::json!({
        "stored": true,
        "head_hash": manifest.this_manifest_hash,
    })))
}

/// Commit a stored part to the chain: strict advance then log. Caller must
/// hold the `ChainLock`.
fn advance_and_log(
    chain_obj: &SenderChain,
    current_head: &str,
    manifest: &verify::Manifest,
) -> Result<(), (StatusCode, String)> {
    chain::strict_advance(chain_obj, current_head, &manifest.this_manifest_hash)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    chain::append_log(
        chain_obj,
        &format!("{now}"),
        &manifest.user,
        &manifest.session_id,
        manifest.part,
        &manifest.this_manifest_hash,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Shared gate for both push endpoints: authenticate the mTLS peer against the
/// enrolled senders, then reject a path-param `session_id` that is not a safe
/// filename. Both handlers land the URL's session_id in a filesystem path, and
/// axum percent-decodes path params, so `..%2F` arrives as a real traversal.
fn authed_sender(
    state: &AppState,
    peer_fingerprint: Option<String>,
    session_id: &str,
) -> Result<SenderDirs, (StatusCode, String)> {
    let peer_fingerprint = peer_fingerprint.ok_or((
        StatusCode::UNAUTHORIZED,
        "client certificate required".into(),
    ))?;
    let sender_name = find_sender_by_fingerprint(&state.cfg.storage.dir, &peer_fingerprint)
        .ok_or((StatusCode::UNAUTHORIZED, "client cert not enrolled".into()))?;
    if !storage::is_safe_name(session_id) {
        return Err((StatusCode::BAD_REQUEST, "unsafe session_id".into()));
    }
    SenderDirs::under(&state.cfg.storage.dir, &sender_name)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

/// Resolve the enrolled sender whose stored cert fingerprint equals `fp_hex`.
/// This is the collector's only authentication check — the TLS verifier
/// accepts any well-formed cert so that an enrolling sender can present its
/// own. Directory reads only, no crypto, so it is not an attacker-triggerable
/// signature loop. Do not simplify it away.
fn find_sender_by_fingerprint(storage_dir: &std::path::Path, fp_hex: &str) -> Option<String> {
    // An empty presented fingerprint must never authenticate: a truncated write
    // or a half-finished enrollment leaves a blank cert.fingerprint, and blank
    // == blank would hand that sender's identity to a client with no cert.
    if fp_hex.trim().is_empty() {
        return None;
    }
    let senders_dir = storage_dir.join("senders");
    for entry in std::fs::read_dir(&senders_dir).ok()?.flatten() {
        let fp_path = entry.path().join("cert.fingerprint");
        if let Ok(stored) = std::fs::read_to_string(&fp_path)
            && stored.trim() == fp_hex
        {
            return Some(entry.file_name().to_string_lossy().into_owned());
        }
    }
    None
}

fn sha256_file_hex(path: &std::path::Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    fn state_with(cfg: Config, secret: Vec<u8>) -> AppState {
        AppState {
            cfg: Arc::new(cfg),
            pinned: PinnedCerts::new(),
            enroll_secret: Arc::new(secret),
            collector_cert_pem: Arc::new("collector-cert".into()),
            collector_fingerprint_hex: Arc::new("fp".into()),
        }
    }

    /// The gate must answer before the body is buffered. Proof: the body is
    /// far over `max_upload_bytes`, so if the request reached `push_handler`'s
    /// `Bytes` extractor at all the answer would be 413, not 401.
    #[tokio::test]
    async fn unauthenticated_push_is_rejected_before_the_body_is_read() {
        use tower::ServiceExt;

        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        cfg.storage.max_upload_bytes = 16;

        for uri in [
            "/v1/sessions/s1/parts/0",
            "/v1/sessions/s1/parts/0/privileges",
        ] {
            let req = axum::http::Request::post(uri)
                .extension(PeerFingerprint(None))
                .body(axum::body::Body::from(vec![0u8; 4096]))
                .unwrap();
            let resp = router(state_with(cfg.clone(), vec![7u8; 32]))
                .oneshot(req)
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{uri}: unauthenticated push must 401 before the body is read"
            );
        }
    }

    #[test]
    fn enroll_token_is_single_use() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        let secret = vec![7u8; 32];

        let edir = EnrollmentDir::under(&cfg.storage.dir);
        edir.ensure_created().unwrap();
        let gt = enroll::generate_token(&secret, "sender-a", 3600).unwrap();
        enroll::write_pending(&edir, &gt.token_hash_hex, "sender-a", gt.expires_at).unwrap();

        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        crate::tls::generate_self_signed(&cert, &key, "sender-a").unwrap();
        let cert_pem = std::fs::read_to_string(&cert).unwrap();
        // The cert the sender presents in the TLS handshake == the one it enrolls.
        let cert_fp = crate::tls::fingerprint_hex(&crate::tls::read_cert_der(&cert).unwrap());

        let state = state_with(cfg, secret);
        let body = || EnrollBody {
            sender_name: "sender-a".into(),
            token: gt.token.clone(),
            tls_cert_pem: cert_pem.clone(),
            signing_pub_hex: hex::encode([9u8; 32]),
        };

        // First enroll succeeds; the token is burned before any state write.
        assert!(enroll_blocking(state.clone(), Some(cert_fp.clone()), body()).is_ok());
        // The same token cannot be reused.
        let (code, _) = enroll_blocking(state.clone(), Some(cert_fp), body()).unwrap_err();
        assert_eq!(
            code,
            StatusCode::UNAUTHORIZED,
            "reused token must be rejected"
        );
    }

    #[test]
    fn enroll_requires_cert_presented_in_handshake() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        let secret = vec![7u8; 32];

        let edir = EnrollmentDir::under(&cfg.storage.dir);
        edir.ensure_created().unwrap();
        let gt = enroll::generate_token(&secret, "sender-a", 3600).unwrap();
        enroll::write_pending(&edir, &gt.token_hash_hex, "sender-a", gt.expires_at).unwrap();

        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        crate::tls::generate_self_signed(&cert, &key, "sender-a").unwrap();
        let cert_pem = std::fs::read_to_string(&cert).unwrap();

        let state = state_with(cfg, secret);
        let body = EnrollBody {
            sender_name: "sender-a".into(),
            token: gt.token.clone(),
            tls_cert_pem: cert_pem,
            signing_pub_hex: hex::encode([9u8; 32]),
        };

        // No client cert presented, or a cert that doesn't match the enrolling
        // cert -> rejected (no proof the enroller holds the key).
        let (code, _) = enroll_blocking(state.clone(), None, body.clone()).unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
        let (code, _) = enroll_blocking(state, Some("deadbeef".into()), body).unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn find_sender_by_fingerprint_matches_enrolled_only() {
        let dir = tempdir().unwrap();
        let alice = dir.path().join("senders/alice");
        std::fs::create_dir_all(&alice).unwrap();
        std::fs::write(alice.join("cert.fingerprint"), "abc123\n").unwrap();
        assert_eq!(
            find_sender_by_fingerprint(dir.path(), "abc123").as_deref(),
            Some("alice")
        );
        assert_eq!(find_sender_by_fingerprint(dir.path(), "deadbeef"), None);

        // A blank cert.fingerprint (truncated write / half-done enrollment)
        // must not match a client that presented no fingerprint at all.
        let bob = dir.path().join("senders/bob");
        std::fs::create_dir_all(&bob).unwrap();
        std::fs::write(bob.join("cert.fingerprint"), " \n").unwrap();
        assert_eq!(find_sender_by_fingerprint(dir.path(), ""), None);
        assert_eq!(find_sender_by_fingerprint(dir.path(), "  "), None);
    }

    fn state_at(dir: &std::path::Path) -> AppState {
        let mut cfg = Config::default();
        cfg.storage.dir = dir.to_path_buf();
        state_with(cfg, vec![0u8; 32])
    }

    /// Put a sender on disk the way a completed enrollment would: pinned cert
    /// fingerprint + ed25519 signing pubkey. Returns its signing key.
    fn enroll_on_disk(storage_dir: &std::path::Path, name: &str, fp: &str) -> SigningKey {
        let sender = SenderDirs::under(storage_dir, name).unwrap();
        sender.ensure_created().unwrap();
        std::fs::write(&sender.cert_fingerprint, format!("{fp}\n")).unwrap();
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        std::fs::write(&sender.signing_pub, sk.verifying_key().to_bytes()).unwrap();
        sk
    }

    /// Frame a signed push body: u32 BE manifest_len | manifest_json | recording.
    fn signed_body(sk: &SigningKey, session_id: &str, part: u32, prev: &str, rec: &[u8]) -> Bytes {
        let mut h = Sha256::new();
        h.update(rec);
        let mut doc = serde_json::json!({
            "v": "katagrapho-manifest-v1",
            "session_id": session_id,
            "part": part,
            "user": "alice",
            "host": "nyx",
            "boot_id": "00000000-0000-0000-0000-000000000000",
            "audit_session_id": 42,
            "started": 1.0,
            "ended": 2.0,
            "katagrapho_version": "0.3.0",
            "katagrapho_commit": "deadbee",
            "epitropos_version": "0.1.0",
            "epitropos_commit": "cafebab",
            "recording_file": format!("{session_id}.part{part}.kgv1.age"),
            "recording_size": rec.len(),
            "recording_sha256": hex::encode(h.finalize()),
            "chunks": [],
            "end_reason": "eof",
            "exit_code": 0,
            "prev_manifest_hash": prev,
        });
        // Hash the parsed manifest so the digest matches the collector's own
        // canonicalization, then sign it.
        let digest = verify::parse_manifest(&serde_json::to_vec(&doc).unwrap())
            .unwrap()
            .compute_hash()
            .unwrap();
        doc["this_manifest_hash"] = hex::encode(digest).into();
        doc["signature"] = verify::test_base64_encode(&sk.sign(&digest).to_bytes()).into();

        let m = serde_json::to_vec(&doc).unwrap();
        let mut out = (m.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&m);
        out.extend_from_slice(rec);
        Bytes::from(out)
    }

    #[test]
    fn push_requires_an_enrolled_client_cert() {
        let dir = tempdir().unwrap();
        let state = state_at(dir.path());
        enroll_on_disk(&state.cfg.storage.dir, "alice", "abc123");

        // No client certificate presented at all. Pin the message too: a 401
        // alone also passes if the None gate is gone and the empty fingerprint
        // simply fails the enrolment lookup instead.
        let (code, msg) =
            push_blocking(state.clone(), None, "s1".into(), 0, Bytes::new()).unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
        assert!(msg.contains("client certificate required"), "{msg}");
        // A certificate that is not any enrolled sender's pinned fingerprint.
        let (code, _) = push_blocking(state, Some("deadbeef".into()), "s1".into(), 0, Bytes::new())
            .unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn privileges_requires_an_enrolled_client_cert() {
        let dir = tempdir().unwrap();
        let state = state_at(dir.path());
        enroll_on_disk(&state.cfg.storage.dir, "alice", "abc123");

        let (code, msg) =
            privileges_blocking(state.clone(), None, "s1".into(), 0, Bytes::new()).unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
        assert!(msg.contains("client certificate required"), "{msg}");
        let (code, _) =
            privileges_blocking(state, Some("deadbeef".into()), "s1".into(), 0, Bytes::new())
                .unwrap_err();
        assert_eq!(code, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn traversal_in_session_id_is_rejected() {
        let dir = tempdir().unwrap();
        let state = state_at(dir.path());
        enroll_on_disk(&state.cfg.storage.dir, "alice", "abc123");

        // axum percent-decodes path params, so `..%2F..%2F` reaches the handler
        // as a real traversal. Enrolled sender alice must not be able to aim a
        // sidecar at bob's tree.
        let evil = "../../bob/recordings/bob/s9";
        let body = Bytes::from(
            serde_json::json!({
                "v": "epitropos-audit-events-v1",
                "session_id": evil,
                "part": 0,
            })
            .to_string(),
        );
        let (code, msg) =
            privileges_blocking(state.clone(), Some("abc123".into()), evil.into(), 0, body)
                .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(msg.contains("unsafe session_id"), "got {msg:?}");

        let (code, msg) =
            push_blocking(state, Some("abc123".into()), evil.into(), 0, Bytes::new()).unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(msg.contains("unsafe session_id"), "got {msg:?}");
    }

    #[test]
    fn stalled_chain_is_repaired_on_idempotent_repush() {
        let dir = tempdir().unwrap();
        let state = state_at(dir.path());
        let sk = enroll_on_disk(&state.cfg.storage.dir, "alice", "abc123");
        let sender = SenderDirs::under(&state.cfg.storage.dir, "alice").unwrap();
        let chain_obj = SenderChain::under(&sender.root);

        // The crash window: the recording landed but head.hash never advanced
        // (ENOSPC on the sidecar, or an OOM kill, right after the rec write).
        let rec = b"encrypted-part-0";
        let (rec_path, _) = storage::recording_paths(&sender, "alice", "s1", 0).unwrap();
        storage::put_atomic(&rec_path, rec).unwrap();
        assert_eq!(chain::read_head(&chain_obj).unwrap(), chain::GENESIS_PREV);

        // The forwarder retries: the retry must finish the commit, not answer
        // with the stale head.
        let body = signed_body(&sk, "s1", 0, chain::GENESIS_PREV, rec);
        let resp = push_blocking(state.clone(), Some("abc123".into()), "s1".into(), 0, body)
            .unwrap()
            .0;
        let head = resp["head_hash"].as_str().unwrap().to_string();
        assert_ne!(head, chain::GENESIS_PREV, "head must have advanced");
        assert_eq!(chain::read_head(&chain_obj).unwrap(), head);

        // Part 1 now chains onto it instead of 412-ing forever.
        let body1 = signed_body(&sk, "s1", 1, &head, b"encrypted-part-1");
        let resp = push_blocking(state, Some("abc123".into()), "s1".into(), 1, body1)
            .unwrap()
            .0;
        assert_eq!(resp["stored"], true);
    }

    #[test]
    fn manifest_cap_follows_the_configured_upload_limit() {
        // A ~474-chunk manifest (~30 MiB of recorded output) used to 400 against
        // a hardcoded 64 KiB cap while katagrapho rotates parts at 512 MiB.
        let dir = tempdir().unwrap();
        let state = state_at(dir.path());
        let sk = enroll_on_disk(&state.cfg.storage.dir, "alice", "abc123");

        let mut body = signed_body(&sk, "s1", 0, chain::GENESIS_PREV, b"rec").to_vec();
        let manifest_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        // Pad the manifest past the old constant without changing the framing
        // arithmetic: the length check must pass, the parse must be what fails.
        // Pad the manifest past the old 64 KiB constant with trailing
        // whitespace, which JSON ignores: only the length check can reject it.
        let pad = 70_000usize.saturating_sub(manifest_len);
        let at = 4 + manifest_len;
        body.splice(at..at, vec![b' '; pad]);
        body[..4].copy_from_slice(&((manifest_len + pad) as u32).to_be_bytes());

        let res = push_blocking(
            state,
            Some("abc123".into()),
            "s1".into(),
            0,
            Bytes::from(body),
        );
        assert!(res.is_ok(), "70 KiB manifest rejected: {:?}", res.err());
    }

    #[tokio::test]
    async fn body_over_configured_limit_is_rejected() {
        use tower::ServiceExt;
        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        cfg.storage.max_upload_bytes = 50; // authoritative, not axum's 2 MiB default
        // The TLS loop injects the peer fingerprint per connection; supply one
        // here, and enrol it, so the request clears the auth gate and reaches
        // the body-limit layer (an unenrolled peer 401s before the body).
        let sender = dir.path().join("senders/host-a");
        std::fs::create_dir_all(&sender).unwrap();
        std::fs::write(sender.join("cert.fingerprint"), "testfp").unwrap();
        let app = router(state_with(cfg, vec![0u8; 32]))
            .layer(Extension(PeerFingerprint(Some("testfp".into()))));

        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/sessions/s/parts/0")
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::from(vec![0u8; 100]))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
