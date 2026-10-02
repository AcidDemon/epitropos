# Default rule set of services.epitropos-sentinel. Patterns are Rust regexes
# matched against session output, so they see what was typed (as echoed) and
# what was printed alike. Keep them specific: a rule that fires on ordinary
# admin work trains people to ignore the score.
[
  {
    id = "priv_esc_sudo_su";
    severity = "high";
    category = "privilege_escalation";
    description = "User invoked sudo, su, or doas";
    patterns = [
      "\\bsudo\\s+"
      "\\bsu\\s+-"
      "\\bdoas\\s+"
    ];
  }
  {
    id = "sensitive_file_read";
    severity = "high";
    category = "data_access";
    description = "Read of a known-sensitive file";
    patterns = [
      "(cat|less|more|head|tail)\\s+/etc/shadow"
      "(cat|less|more)\\s+/etc/sudoers"
      "(cat|less|more)\\s+[^\\s]*\\.ssh/id_(rsa|ed25519|ecdsa)\\b"
    ];
  }
  {
    id = "reverse_shell";
    severity = "critical";
    category = "c2";
    description = "Reverse shell pattern";
    patterns = [
      "\\bnc(at)?\\s+(-\\w+\\s+)*-e\\s+"
      "bash\\s+-i\\s+>&\\s*/dev/tcp/"
    ];
  }
  {
    id = "download_to_shell";
    severity = "critical";
    category = "malware_download";
    description = "Download piped straight into an interpreter";
    patterns = [
      "\\b(curl|wget)\\s+[^|\\n]*\\|\\s*(sudo\\s+)?(bash|sh|zsh|python3?)\\b"
    ];
  }
  {
    id = "base64_to_shell";
    severity = "high";
    category = "obfuscation";
    description = "Base64-decoded text executed";
    patterns = [
      "base64\\s+(-d|--decode)[^|\\n]*\\|\\s*(bash|sh|zsh)\\b"
    ];
  }
  {
    id = "audit_tampering";
    severity = "critical";
    category = "defense_evasion";
    description = "Audit or logging switched off, or shell history wiped";
    patterns = [
      "systemctl\\s+(stop|disable|mask)\\s+(auditd|systemd-journald|rsyslog)"
      "\\bauditctl\\s+-e\\s*0"
      "\\bhistory\\s+-c\\b"
      "\\bunset\\s+HISTFILE\\b"
    ];
  }
  {
    id = "permission_weakening";
    severity = "medium";
    category = "defense_evasion";
    description = "World-writable mode, or ownership change under /etc";
    patterns = [
      "chmod\\s+(-R\\s+)?0?777\\b"
      "chown\\s+(-R\\s+)?\\S+\\s+/etc/"
    ];
  }
  {
    id = "account_change";
    severity = "medium";
    category = "persistence";
    description = "Local account or authorised key changed";
    patterns = [
      "\\b(useradd|usermod|userdel|adduser|deluser)\\s+"
      "\\bpasswd\\s+\\S+"
      ">>?\\s*\\S*authorized_keys\\b"
    ];
  }
]
