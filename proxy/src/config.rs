use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub shell: Shell,
    pub encryption: Encryption,
    pub fail_policy: FailPolicy,
    #[serde(default)]
    pub limit: RateLimit,
    #[serde(default)]
    pub writers: Vec<WriterConfig>,
    #[serde(default)]
    pub notice: Notice,
    #[serde(default)]
    pub hooks: Hooks,
    #[serde(default)]
    pub chunk: Chunk,
    #[serde(default)]
    pub live: Live,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    #[serde(default = "Chunk::default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "Chunk::default_max_messages")]
    pub max_messages: u64,
    #[serde(default = "Chunk::default_max_seconds")]
    pub max_seconds: f64,
}

impl Chunk {
    fn default_max_bytes() -> usize {
        65536
    }
    fn default_max_messages() -> u64 {
        256
    }
    fn default_max_seconds() -> f64 {
        10.0
    }
}

impl Default for Chunk {
    fn default() -> Self {
        Self {
            max_bytes: Self::default_max_bytes(),
            max_messages: Self::default_max_messages(),
            max_seconds: Self::default_max_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum WriterConfig {
    Syslog {
        #[serde(default = "WriterConfig::default_facility")]
        facility: String,
    },
    Journal {
        #[serde(default = "WriterConfig::default_ident")]
        identifier: String,
    },
    File {
        path: String,
    },
}

impl WriterConfig {
    fn default_facility() -> String {
        "authpriv".to_string()
    }
    fn default_ident() -> String {
        "epitropos".to_string()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    #[serde(default = "RateLimit::default_rate")]
    pub rate: u64,
    #[serde(default = "RateLimit::default_burst")]
    pub burst: u64,
    #[serde(default)]
    pub action: RateLimitAction,
}

impl RateLimit {
    fn default_rate() -> u64 {
        16384
    }
    fn default_burst() -> u64 {
        32768
    }
}

impl Default for RateLimit {
    fn default() -> Self {
        RateLimit {
            rate: Self::default_rate(),
            burst: Self::default_burst(),
            action: RateLimitAction::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RateLimitAction {
    #[default]
    Pass,
    Drop,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    #[serde(default = "Notice::default_text")]
    pub text: String,
}

impl Notice {
    fn default_text() -> String {
        "\nATTENTION! Your session is being recorded!\n\n".to_string()
    }
}

impl Default for Notice {
    fn default() -> Self {
        Notice {
            text: Self::default_text(),
        }
    }
}

/// Shell configuration — maps users to their real shell.
/// epitropos replaces the user's login shell, so it needs to know
/// which shell to actually spawn.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shell {
    /// Default shell for all recorded users.
    pub default: String,
    /// Per-user shell overrides. Key = username, value = shell path.
    #[serde(default)]
    pub users: std::collections::HashMap<String, String>,
}

impl Shell {
    /// Resolve the real shell for a given username.
    pub fn resolve(&self, username: &str) -> &str {
        self.users
            .get(username)
            .map(|s| s.as_str())
            .unwrap_or(&self.default)
    }

    fn validate(&self) -> Result<(), String> {
        validate_shell_path("shell.default", &self.default)?;
        for (user, path) in &self.users {
            validate_shell_path(&format!("shell.users.{user}"), path)?;
        }
        Ok(())
    }
}

fn validate_shell_path(field: &str, path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("{field}: shell path must be absolute: {path}"));
    }
    if path.contains("..") {
        return Err(format!("{field}: shell path must not contain '..': {path}"));
    }
    // A set-id "shell" is epitropos itself (or a link to it): exec'ing it as
    // the real shell would recurse forever.
    if let Ok(m) = std::fs::metadata(path)
        && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o6000 != 0
    {
        return Err(format!("{field}: shell must not be set-id: {path}"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct General {
    pub katagrapho_path: String,
    /// Ignored on OpenBSD, as is require_pid_isolation: there the recorder
    /// always isolates itself and denies the session if it cannot.
    #[serde(default = "General::default_ns_exec_path")]
    #[cfg_attr(target_os = "openbsd", allow(dead_code))]
    pub ns_exec_path: String,
    /// Require PID-namespace isolation of the recorded shell. When true
    /// (default) and the ns-exec helper is unavailable, the session is denied
    /// rather than run unisolated — an unisolated session lets the recorded
    /// user see and signal the recorder. Set false only on hosts that cannot
    /// provide PID namespaces, accepting that trade-off.
    #[serde(default = "General::default_require_pid_isolation")]
    #[cfg_attr(target_os = "openbsd", allow(dead_code))]
    pub require_pid_isolation: bool,
    /// Forbid the recorded shell from ever gaining privileges: the ns-exec
    /// helper sets the no-new-privileges flag, so sudo, su and other setuid
    /// programs stop working in the session. Off by default — privileged work
    /// is what the recorder is for. A jump host that must not escalate sets it.
    #[serde(default)]
    pub no_new_privileges: bool,
    /// OpenBSD only. true (default): every session is handed to
    /// epitropos-reaper, which kills what is left of it at logout; no reaper,
    /// no login, and losing it mid-session ends the session. false: the reaper
    /// is never contacted, and processes left at logout are not killed (a
    /// forced teardown of a shell still running kills what the recorder can
    /// signal in its session). Ignored on Linux, where the PID namespace of
    /// epitropos-ns-exec does this job.
    #[serde(default = "General::default_use_reaper")]
    pub use_reaper: bool,
    /// PTY sessions only: a session without a terminal (scp, sftp, ssh host
    /// cmd) always records its input.
    #[serde(default)]
    pub record_input: bool,
    pub latency: Option<u64>,
    /// Hard cap on the in-flight write buffer before a persistent katagrapho
    /// stall trips the backpressure valve (fails the recording rather than
    /// freezing the session). Also the maximum in-flight data-loss window on
    /// abrupt sink death — calibration knob. Defaults to 4 MiB when unset.
    pub max_buffer_bytes: Option<u64>,
}

impl General {
    fn default_ns_exec_path() -> String {
        "/run/wrappers/bin/epitropos-ns-exec".to_string()
    }

    fn default_require_pid_isolation() -> bool {
        true
    }

    fn default_use_reaper() -> bool {
        true
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encryption {
    #[serde(default)]
    pub recipient_file: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailPolicy {
    pub default: FailMode,
    #[serde(default)]
    pub open_for_groups: Vec<String>,
    #[serde(default)]
    pub closed_for_groups: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum FailMode {
    Closed,
    Open,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    #[serde(default)]
    pub on_recording_failure: String,
}

/// Live session viewing. When enabled, the proxy writes a mirror of the session
/// to the live directory, encrypted per-record to the operator recipient in
/// `recipient_file` — only a viewer holding the matching age identity can read
/// it. `recipient_file` is required when `enabled`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Live {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "Live::default_directory")]
    pub directory: String,
    /// Path to the dedicated live-viewer age PUBLIC recipient (`age1...`).
    /// Distinct from the archive/recording recipient, so "watch live" is a
    /// separate capability from "decrypt the archive".
    #[serde(default)]
    pub recipient_file: String,
}

impl Live {
    fn default_directory() -> String {
        #[cfg(target_os = "linux")]
        return "/run/epitropos/live".to_string();
        #[cfg(target_os = "openbsd")]
        return "/var/run/epitropos/live".to_string();
    }
}

impl Default for Live {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: Self::default_directory(),
            recipient_file: String::new(),
        }
    }
}

impl Config {
    fn validate(&self) -> Result<(), String> {
        self.shell.validate()?;
        // Fail closed: an enabled live mirror must have a recipient, or it would
        // fall back to writing plaintext / fail obscurely at runtime.
        if self.live.enabled && self.live.recipient_file.trim().is_empty() {
            return Err("live.enabled = true requires live.recipient_file".to_string());
        }
        // Same for the archive recipient. An empty path reaches katagrapho as
        // `--recipient-file ""`: the exec succeeds, so the proxy believes
        // recording started, and katagrapho then exits — under the default
        // fail-closed policy every login on the host dies a second in, with no
        // config error to point at.
        if self.encryption.enabled && self.encryption.recipient_file.trim().is_empty() {
            return Err("encryption.enabled = true requires encryption.recipient_file".to_string());
        }
        #[cfg(target_os = "openbsd")]
        {
            if self.general.no_new_privileges {
                return Err(
                    "general.no_new_privileges = true is not supported on OpenBSD, \
                            which has no no-new-privileges flag; set it to false"
                        .to_string(),
                );
            }
            if self
                .writers
                .iter()
                .any(|w| matches!(w, WriterConfig::Journal { .. }))
            {
                return Err(
                    "writers: type = \"journal\" is Linux-only; use type = \"syslog\"".to_string(),
                );
            }
        }
        Ok(())
    }
}

const CONFIG_PATH: &str = "/etc/epitropos/config.toml";

pub fn load() -> Result<Config, String> {
    load_from(CONFIG_PATH)
}

pub fn load_from(path: &str) -> Result<Config, String> {
    let contents =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read config '{path}': {e}"))?;
    let cfg: Config =
        toml::from_str(&contents).map_err(|e| format!("invalid config '{path}': {e}"))?;
    cfg.validate()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_config() {
        let toml = r#"
[general]
katagrapho_path = "/usr/local/bin/katagrapho"
ns_exec_path = "/usr/local/bin/epitropos-ns-exec"
record_input = true

[shell]
default = "/bin/bash"
[shell.users]
alice = "/bin/zsh"
bob = "/bin/fish"

[encryption]
enabled = true
recipient_file = "/etc/epitropos/recipients.txt"

[fail_policy]
default = "closed"
open_for_groups = ["wheel", "admins"]
closed_for_groups = ["guests"]

[hooks]
on_recording_failure = "/usr/local/bin/notify-failure"
"#;

        let cfg: Config = toml::from_str(toml).expect("should parse full config");

        assert_eq!(cfg.general.katagrapho_path, "/usr/local/bin/katagrapho");
        assert_eq!(cfg.general.ns_exec_path, "/usr/local/bin/epitropos-ns-exec");
        assert!(cfg.general.record_input);

        assert_eq!(cfg.shell.default, "/bin/bash");
        assert_eq!(cfg.shell.resolve("alice"), "/bin/zsh");
        assert_eq!(cfg.shell.resolve("bob"), "/bin/fish");
        assert_eq!(cfg.shell.resolve("unknown"), "/bin/bash");

        assert_eq!(
            cfg.encryption.recipient_file,
            "/etc/epitropos/recipients.txt"
        );

        assert_eq!(cfg.fail_policy.default, FailMode::Closed);
        assert_eq!(cfg.fail_policy.open_for_groups, vec!["wheel", "admins"]);
        assert_eq!(cfg.fail_policy.closed_for_groups, vec!["guests"]);

        assert_eq!(
            cfg.hooks.on_recording_failure,
            "/usr/local/bin/notify-failure"
        );
    }

    #[test]
    fn parse_minimal_config() {
        let toml = r#"
[general]
katagrapho_path = "/usr/bin/katagrapho"

[shell]
default = "/bin/sh"

[encryption]
recipient_file = "/etc/epitropos/recipients.txt"

[fail_policy]
default = "open"
"#;

        let cfg: Config = toml::from_str(toml).expect("should parse minimal config");

        assert_eq!(cfg.general.katagrapho_path, "/usr/bin/katagrapho");
        assert_eq!(
            cfg.general.ns_exec_path,
            "/run/wrappers/bin/epitropos-ns-exec"
        );
        // Security-critical default: PID isolation is required unless the
        // operator explicitly opts out. Must not silently regress to false.
        assert!(cfg.general.require_pid_isolation);
        // Same for the reaper: required unless switched off explicitly.
        assert!(cfg.general.use_reaper);
        assert!(!cfg.general.record_input);

        assert_eq!(cfg.shell.default, "/bin/sh");
        assert!(cfg.shell.users.is_empty());
        assert_eq!(cfg.shell.resolve("anyone"), "/bin/sh");

        assert_eq!(
            cfg.encryption.recipient_file,
            "/etc/epitropos/recipients.txt"
        );

        assert_eq!(cfg.fail_policy.default, FailMode::Open);
        assert!(cfg.fail_policy.open_for_groups.is_empty());
        assert!(cfg.fail_policy.closed_for_groups.is_empty());

        assert_eq!(cfg.hooks.on_recording_failure, "");
    }

    /// An enabled recipient-consuming section with no recipient path must be a
    /// config error, not a host-wide lockout an hour later: an empty path is
    /// handed to katagrapho as `--recipient-file ""`, which execs fine and then
    /// exits, killing every recorded login under the fail-closed default.
    #[test]
    fn enabled_encryption_without_recipient_is_rejected() {
        let base = r#"
[general]
katagrapho_path = "/usr/bin/katagrapho"

[shell]
default = "/bin/sh"

[fail_policy]
default = "closed"
"#;
        let with = |section: &str| {
            toml::from_str::<Config>(&format!("{base}{section}"))
                .expect("should parse")
                .validate()
        };

        assert_eq!(
            with("[encryption]\nenabled = true\n").unwrap_err(),
            "encryption.enabled = true requires encryption.recipient_file"
        );
        assert_eq!(
            with("[encryption]\nenabled = true\nrecipient_file = \"   \"\n").unwrap_err(),
            "encryption.enabled = true requires encryption.recipient_file"
        );
        // The live mirror's recipient is under the same rule.
        assert_eq!(
            with("[encryption]\n\n[live]\nenabled = true\n").unwrap_err(),
            "live.enabled = true requires live.recipient_file"
        );
        // Disabled needs no recipient; enabled with one is fine.
        assert!(with("[encryption]\n").is_ok());
        assert!(with("[encryption]\nenabled = true\nrecipient_file = \"/etc/r.txt\"\n").is_ok());
    }

    /// epitropos itself as the real shell would exec itself forever.
    #[test]
    fn set_id_shell_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sh = dir.path().join("sh");
        std::fs::write(&sh, b"").unwrap();
        let path = sh.to_str().unwrap();
        assert!(validate_shell_path("shell.default", path).is_ok());
        // Nix's build sandbox refuses set-id modes outright.
        if std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o4755)).is_err() {
            return;
        }
        assert!(validate_shell_path("shell.default", path).is_err());
    }

    #[cfg(target_os = "openbsd")]
    #[test]
    fn linux_only_settings_are_rejected() {
        let with = |general: &str, rest: &str| {
            toml::from_str::<Config>(&format!(
                "[general]\nkatagrapho_path = \"/k\"\n{general}\n[shell]\ndefault = \"/bin/sh\"\n\
                 [encryption]\n[fail_policy]\ndefault = \"closed\"\n{rest}"
            ))
            .expect("should parse")
            .validate()
        };
        assert!(with("", "").is_ok());
        assert!(with("no_new_privileges = true", "").is_err());
        assert!(with("", "[[writers]]\ntype = \"journal\"\n").is_err());
        assert!(with("", "[[writers]]\ntype = \"syslog\"\n").is_ok());
    }

    #[test]
    fn use_reaper_is_a_bool_in_general() {
        let with = |general: &str| {
            toml::from_str::<Config>(&format!(
                "[general]\nkatagrapho_path = \"/k\"\n{general}\n[shell]\ndefault = \"/bin/sh\"\n\
                 [encryption]\n[fail_policy]\ndefault = \"closed\"\n"
            ))
            .map(|c| c.general.use_reaper)
        };
        assert!(with("").unwrap());
        assert!(with("use_reaper = true").unwrap());
        assert!(!with("use_reaper = false").unwrap());
        // Only a TOML bool, and no near-miss key is taken for it.
        assert!(with("use_reaper = \"false\"").is_err());
        assert!(with("use_reaper = 0").is_err());
        assert!(with("usereaper = false").is_err());
    }

    #[test]
    fn unknown_top_level_section_is_rejected() {
        let toml_str = r#"
[general]
katagrapho_path = "/usr/bin/katagrapho"

[shell]
default = "/bin/sh"

[encryption]

[fail_policy]
default = "closed"

[bogusSection]
something = 1
"#;
        let result = toml::from_str::<Config>(toml_str);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("bogusSection") || msg.contains("unknown field"),
            "expected unknown-field error, got: {msg}"
        );
    }

    #[test]
    fn unknown_field_in_failpolicy_is_rejected() {
        let toml_str = r#"
[general]
katagrapho_path = "/usr/bin/katagrapho"

[shell]
default = "/bin/sh"

[encryption]

[fail_policy]
default = "closed"
typoedField = 1
"#;
        let result = toml::from_str::<Config>(toml_str);
        assert!(result.is_err());
    }
}
