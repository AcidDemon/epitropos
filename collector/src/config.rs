use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::CollectorError;

const DEFAULT_STORAGE_DIR: &str = "/var/lib/epitropos-collector";
const DEFAULT_LISTEN_ADDRESS: &str = "127.0.0.1";
const DEFAULT_LISTEN_PORT: u16 = 8443;
const DEFAULT_MAX_UPLOAD_BYTES: u64 = 1 << 30; // 1 GiB
const DEFAULT_TOKEN_TTL_SECONDS: u64 = 900;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Config {
    #[serde(default)]
    pub listen: Listen,
    #[serde(default)]
    pub storage: Storage,
    #[serde(default)]
    pub enrollment: Enrollment,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default)]
    pub log: Log,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Listen {
    #[serde(default = "Listen::default_address")]
    pub address: String,
    #[serde(default = "Listen::default_port")]
    pub port: u16,
    /// Per-request timeout in seconds; a slow/stuck request is dropped so it
    /// cannot tie up a worker indefinitely.
    #[serde(default = "Listen::default_request_timeout")]
    pub request_timeout_seconds: u64,
    /// Maximum number of requests handled concurrently; excess requests queue,
    /// bounding worker/memory use under load.
    #[serde(default = "Listen::default_max_concurrency")]
    pub max_concurrent_requests: usize,
}

impl Listen {
    fn default_address() -> String {
        DEFAULT_LISTEN_ADDRESS.into()
    }
    fn default_port() -> u16 {
        DEFAULT_LISTEN_PORT
    }
    fn default_request_timeout() -> u64 {
        60
    }
    fn default_max_concurrency() -> usize {
        64
    }
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            address: Self::default_address(),
            port: Self::default_port(),
            request_timeout_seconds: Self::default_request_timeout(),
            max_concurrent_requests: Self::default_max_concurrency(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Storage {
    #[serde(default = "Storage::default_dir")]
    pub dir: PathBuf,
    #[serde(default = "Storage::default_max_upload")]
    pub max_upload_bytes: u64,
}

impl Storage {
    fn default_dir() -> PathBuf {
        PathBuf::from(DEFAULT_STORAGE_DIR)
    }
    fn default_max_upload() -> u64 {
        DEFAULT_MAX_UPLOAD_BYTES
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            dir: Self::default_dir(),
            max_upload_bytes: Self::default_max_upload(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Enrollment {
    #[serde(default = "Enrollment::default_ttl")]
    pub token_ttl_seconds: u64,
}

impl Enrollment {
    fn default_ttl() -> u64 {
        DEFAULT_TOKEN_TTL_SECONDS
    }
}

impl Default for Enrollment {
    fn default() -> Self {
        Self {
            token_ttl_seconds: Self::default_ttl(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Tls {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Log {
    #[serde(default = "Log::default_level")]
    pub level: String,
}

impl Log {
    fn default_level() -> String {
        "info".into()
    }
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: Self::default_level(),
        }
    }
}

#[allow(dead_code)]
impl Config {
    pub fn load(path: &Path) -> Result<Self, CollectorError> {
        let s = fs::read_to_string(path)
            .map_err(|e| CollectorError::Config(format!("read {}: {e}", path.display())))?;
        toml::from_str(&s).map_err(|e| CollectorError::Config(format!("parse: {e}")))
    }

    pub fn tls_cert_path(&self) -> PathBuf {
        self.tls
            .cert_path
            .clone()
            .unwrap_or_else(|| self.storage.dir.join("tls/cert.pem"))
    }

    pub fn tls_key_path(&self) -> PathBuf {
        self.tls
            .key_path
            .clone()
            .unwrap_or_else(|| self.storage.dir.join("tls/key.pem"))
    }

    pub fn enroll_secret_path(&self) -> PathBuf {
        self.storage.dir.join("tls/enroll.secret")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_apply_when_empty() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.listen.address, "127.0.0.1");
        assert_eq!(cfg.listen.port, DEFAULT_LISTEN_PORT);
        assert_eq!(cfg.storage.dir, PathBuf::from(DEFAULT_STORAGE_DIR));
        assert_eq!(cfg.enrollment.token_ttl_seconds, DEFAULT_TOKEN_TTL_SECONDS);
    }

    #[test]
    fn rejects_unknown_top_level() {
        let toml_str = r#"
[bogus]
key = 1
"#;
        assert!(toml::from_str::<Config>(toml_str).is_err());
    }

    #[test]
    fn rejects_unknown_subkey() {
        let toml_str = r#"
[storage]
dir = "/tmp/foo"
bogus = 1
"#;
        assert!(toml::from_str::<Config>(toml_str).is_err());
    }

    #[test]
    fn rejects_unenforced_max_pending_tokens() {
        // The knob was never read by anything (nothing counts or sweeps
        // enrollments/pending/), and deny_unknown_fields makes operators
        // believe a schema. Better a startup error than a silent lie.
        let toml_str = r#"
[enrollment]
max_pending_tokens = 10
"#;
        assert!(toml::from_str::<Config>(toml_str).is_err());
    }

    #[test]
    fn overrides_apply() {
        let toml_str = r#"
[listen]
port = 9999

[enrollment]
token_ttl_seconds = 60
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.listen.port, 9999);
        assert_eq!(cfg.enrollment.token_ttl_seconds, 60);
    }
}
