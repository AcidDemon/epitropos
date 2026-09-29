//! TLS utilities and a ClientCertVerifier that accepts any well-formed
//! client cert, plus fingerprint helpers used by the HTTP layer.
//!
//! Security model — identity is enforced in the HTTP layer, NOT here:
//! - `client_auth_mandatory = false` so the /v1/enroll endpoint works
//!   without a client cert.
//! - `verify_client_cert` accepts any well-formed cert. It has to: a
//!   sender enrolls by presenting the very cert it is about to register,
//!   which by definition is not yet known to the collector.
//! - The accept loop hashes the presented peer cert and injects the
//!   fingerprint into every request; the push routes reject a request
//!   whose fingerprint is absent or not an enrolled sender, and enroll
//!   requires the registered cert to equal the presented one.
//! - So an unknown cert completes the handshake and is rejected with 401
//!   by the HTTP gate. There is no handshake-level allowlist.
//!
//! TLS handshake signatures are delegated to ring via rustls's crypto
//! provider, so we don't reimplement any signature math.

#![allow(dead_code)]

use rcgen::{CertificateParams, KeyPair as RcgenKeyPair};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Debug;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::error::CollectorError;

/// Compute SHA-256 fingerprint of raw DER bytes, return as hex string.
pub fn fingerprint_hex(der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(der);
    hex::encode(h.finalize())
}

/// Shared enrolled-cert fingerprint set, populated at startup and on each
/// enrollment. Nothing reads it: authentication is a `cert.fingerprint`
/// lookup on disk in the HTTP gate, which is also what survives a restart.
// ponytail: vestigial, kept only because `main.rs` still builds and threads it.
// Upgrade path: drop the field from `AppState`/`server_config` and the
// startup scan in `main.rs`, then delete this type.
#[derive(Clone, Default, Debug)]
pub struct PinnedCerts {
    inner: Arc<RwLock<HashSet<String>>>,
}

impl PinnedCerts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_der(&self, cert_der: &[u8]) {
        let fp = fingerprint_hex(cert_der);
        self.inner.write().unwrap().insert(fp);
    }

    pub fn contains_der(&self, cert_der: &[u8]) -> bool {
        let fp = fingerprint_hex(cert_der);
        self.inner.read().unwrap().contains(&fp)
    }

    pub fn add_hex(&self, fp_hex: &str) {
        self.inner.write().unwrap().insert(fp_hex.to_string());
    }

    pub fn remove_hex(&self, fp_hex: &str) {
        self.inner.write().unwrap().remove(fp_hex);
    }
}

/// Client-cert verifier that accepts any well-formed cert: a sender must be
/// able to present a not-yet-enrolled cert in order to enroll it. Identity is
/// enforced in the HTTP gate (see `server::router`), not here.
///
/// If no client cert is offered the handshake still succeeds —
/// `client_auth_mandatory` returns false — and the gate answers 401.
#[derive(Debug)]
pub struct PinnedClientVerifier {
    pinned: PinnedCerts,
    schemes: Vec<SignatureScheme>,
}

impl PinnedClientVerifier {
    pub fn new(pinned: PinnedCerts) -> Arc<Self> {
        let provider = rustls::crypto::ring::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Arc::new(Self { pinned, schemes })
    }
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        // false: enrollment endpoint needs to work without a client cert.
        // Push endpoints check for a cert in the handler and reject if absent.
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Empty: we don't hint which CAs the client should use (self-signed).
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        // Accept any well-formed client cert at the TLS layer; identity is
        // enforced in the handlers, which have request context the TLS layer
        // lacks: push requires the peer cert's fingerprint to be an enrolled
        // sender, and enroll binds the presented cert (proving the enroller
        // holds its key) gated by a single-use token. This lets a not-yet-
        // enrolled sender present its cert during enrollment.
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        // Delegate signature verification to ring via rustls's crypto provider.
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Build a rustls `ServerConfig` that presents the collector's cert/key and
/// offers — but does not require — client auth, so the enroll endpoint works
/// without a cert. `PinnedClientVerifier` accepts any well-formed client cert;
/// the push routes reject an unenrolled fingerprint with 401. `pinned` is
/// unused, see `PinnedCerts`.
pub fn server_config(
    cert_path: &Path,
    key_path: &Path,
    pinned: PinnedCerts,
) -> Result<rustls::ServerConfig, CollectorError> {
    let certs = load_cert_chain(cert_path)?;
    let key = load_private_key(key_path)?;
    let verifier = PinnedClientVerifier::new(pinned);
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CollectorError::Tls(format!("protocol versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| CollectorError::Tls(format!("server config: {e}")))
}

fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, CollectorError> {
    let pem =
        fs::read(path).map_err(|e| CollectorError::Tls(format!("read {}: {e}", path.display())))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CollectorError::Tls(format!("parse certs: {e}")))?;
    if certs.is_empty() {
        return Err(CollectorError::Tls("no certs in PEM".into()));
    }
    Ok(certs)
}

fn load_private_key(
    path: &Path,
) -> Result<rustls::pki_types::PrivateKeyDer<'static>, CollectorError> {
    let pem =
        fs::read(path).map_err(|e| CollectorError::Tls(format!("read {}: {e}", path.display())))?;
    rustls_pemfile::private_key(&mut &pem[..])
        .map_err(|e| CollectorError::Tls(format!("parse key: {e}")))?
        .ok_or_else(|| CollectorError::Tls("no private key in PEM".into()))
}

/// Generate a self-signed ed25519 cert + key via rcgen.
pub fn generate_self_signed(
    cert_path: &Path,
    key_path: &Path,
    cn: &str,
) -> Result<(), CollectorError> {
    let key_pair = RcgenKeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| CollectorError::Tls(format!("keygen: {e}")))?;

    let mut params = CertificateParams::new(vec![cn.to_string()])
        .map_err(|e| CollectorError::Tls(format!("cert params: {e}")))?;
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + time::Duration::days(365 * 10);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CollectorError::Tls(format!("self-sign: {e}")))?;

    write_pem(key_path, key_pair.serialize_pem().as_bytes(), 0o400)?;
    write_pem(cert_path, cert.pem().as_bytes(), 0o444)?;

    Ok(())
}

fn write_pem(path: &Path, data: &[u8], mode: u32) -> Result<(), CollectorError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CollectorError::Tls(format!("mkdir {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("pem.tmp");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| CollectorError::Tls(format!("open {}: {e}", tmp.display())))?;
    f.write_all(data)
        .map_err(|e| CollectorError::Tls(format!("write: {e}")))?;
    f.sync_all()
        .map_err(|e| CollectorError::Tls(format!("fsync: {e}")))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| CollectorError::Tls(format!("rename: {e}")))?;
    Ok(())
}

/// Read a PEM cert file, return the first cert's DER bytes.
pub fn read_cert_der(path: &Path) -> Result<Vec<u8>, CollectorError> {
    let pem =
        fs::read(path).map_err(|e| CollectorError::Tls(format!("read {}: {e}", path.display())))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CollectorError::Tls(format!("parse cert: {e}")))?;
    if certs.is_empty() {
        return Err(CollectorError::Tls("no certs in PEM".into()));
    }
    Ok(certs[0].to_vec())
}

/// Read a PEM cert file as a string (for enrollment response).
pub fn read_cert_pem(path: &Path) -> Result<String, CollectorError> {
    fs::read_to_string(path)
        .map_err(|e| CollectorError::Tls(format!("read {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generate_self_signed_creates_files() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        generate_self_signed(&cert, &key, "test.local").unwrap();
        assert!(cert.exists());
        assert!(key.exists());
        let der = read_cert_der(&cert).unwrap();
        assert!(!der.is_empty());
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let data = b"some cert der bytes";
        assert_eq!(fingerprint_hex(data), fingerprint_hex(data));
        assert_eq!(fingerprint_hex(data).len(), 64);
    }

    #[test]
    fn pinned_certs_add_contains_remove() {
        let p = PinnedCerts::new();
        let der = b"fake-der";
        assert!(!p.contains_der(der));
        p.add_der(der);
        assert!(p.contains_der(der));
        let fp = fingerprint_hex(der);
        p.remove_hex(&fp);
        assert!(!p.contains_der(der));
    }

    #[test]
    fn verify_client_cert_accepts_any_valid_cert() {
        // The TLS layer accepts any well-formed client cert; identity is
        // enforced in the handlers (enrolled-fingerprint check on push, cert
        // binding on enroll), so a not-yet-enrolled sender can present its cert.
        let dir = tempdir().unwrap();
        let cert = dir.path().join("c.pem");
        let key = dir.path().join("k.pem");
        generate_self_signed(&cert, &key, "sender").unwrap();
        let der = read_cert_der(&cert).unwrap();

        let verifier = PinnedClientVerifier::new(PinnedCerts::new());
        let cert_der = CertificateDer::from(der);
        assert!(
            verifier
                .verify_client_cert(&cert_der, &[], UnixTime::now())
                .is_ok()
        );
    }

    #[test]
    fn server_config_builds_from_generated_cert() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("c.pem");
        let key = dir.path().join("k.pem");
        generate_self_signed(&cert, &key, "collector").unwrap();
        let cfg = server_config(&cert, &key, PinnedCerts::new());
        assert!(cfg.is_ok(), "server config should build: {:?}", cfg.err());
    }
}
