# NixOS module for epitropos-audit — the authoritative privilege-event feed.
# Runs on RECORDING hosts (where sudo/su happen), alongside the katagrapho
# recorder + epitropos-forward. Enables the kernel audit source, then runs a
# daemon that writes a signed `<recording>.privileges.json` sidecar as each
# recording finalizes; epitropos-forward ships it to the collector.
#
# Consumed as: imports = [ inputs.epitropos.nixosModules.audit ];
#
# NOT deployment-verified in this groundwork. Two host-specific details to tune,
# flagged inline below: (1) the audit-log read permission, (2) write access to
# katagrapho's recording directories.
flakeSelf:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.epitropos-audit;
  inherit (lib) mkEnableOption mkOption mkIf types literalExpression;

  auditctl = lib.getExe' pkgs.audit "auditctl";

  # Arm the watches, then verify the loaded ruleset. Idempotent: a rebuild that
  # restarts this unit re-runs it against a ruleset that already has the rules,
  # where auditctl exits non-zero with "Rule exists". The post-condition is what
  # matters — the rule is loaded — so accept it either way and let anything else
  # (locked ruleset -e 2, denied auditctl, moved wrapper path) still fail under
  # `set -eu`. The whole-ruleset grep at the end is the real gate.
  rulesScript = pkgs.writeShellScript "epitropos-audit-rules" ''
    set -eu
    for tool in sudo su doas; do
      p="/run/wrappers/bin/$tool"
      [ -e "$p" ] || continue
      ${auditctl} -w "$p" -p x -k epitropos_privesc \
        || ${auditctl} -l | ${lib.getExe' pkgs.gnugrep "grep"} -qF -- "-w $p"
    done
    ${auditctl} -l \
      | ${lib.getExe' pkgs.gnugrep "grep"} -q epitropos_privesc
  '';
in
{
  options.services.epitropos-audit = {
    enable = mkEnableOption "epitropos authoritative privilege-event feed";

    package = mkOption {
      type = types.package;
      default = flakeSelf.packages.${pkgs.stdenv.hostPlatform.system}.epitropos-audit;
      defaultText = literalExpression "inputs.epitropos.packages.\${system}.epitropos-audit";
      description = "The epitropos-audit package to use.";
    };

    recordingsDir = mkOption {
      type = types.path;
      default = "/var/log/ssh-sessions";
      description = "katagrapho recording root to watch for finalized manifests.";
    };

    auditLog = mkOption {
      type = types.path;
      default = "/var/log/audit/audit.log";
      description = "Linux audit log the feed reads privilege events from.";
    };

    stateDir = mkOption {
      type = types.path;
      default = "/var/lib/epitropos-audit";
      readOnly = true;
      description = "Signing key + hash-chain head for the audit feed.";
    };

    manageAuditRules = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Enable Linux auditd and install execute-watch rules for sudo/su/doas.
        Set false if you manage the audit subsystem elsewhere.
      '';
    };
  };

  config = mkIf cfg.enable {

    environment.systemPackages = [ cfg.package ];

    # (1) THE EVENT SOURCE — none exists in epitropos otherwise. Watch execution
    # of the privilege tools; each fires SYSCALL(+EXECVE) records carrying ses=
    # (== the recording's audit_session_id). NixOS wraps setuid binaries under
    # /run/wrappers/bin. Enable the auditd daemon (writes audit.log) + the
    # kernel audit=1 baseline; the watches themselves are loaded LATE (below).
    security.auditd.enable = mkIf cfg.manageAuditRules true;
    security.audit.enable = mkIf cfg.manageAuditRules true;

    # NixOS's audit-rules-nixos.service runs Before=sysinit.target — far too
    # early for a `-w /run/wrappers/bin/sudo` watch, since the setuid wrappers
    # are not created until suid-sgid-wrappers.service later in boot. auditctl
    # silently fails to attach a watch on a path that doesn't exist yet, so the
    # rules would never appear. Load them once the wrappers exist instead.
    systemd.services.epitropos-audit-rules = mkIf cfg.manageAuditRules {
      description = "Load epitropos privilege-escalation audit watches";
      wantedBy = [ "multi-user.target" ];
      after = [ "suid-sgid-wrappers.service" "audit-rules-nixos.service" ];
      wants = [ "suid-sgid-wrappers.service" ];
      # audit-rules-nixos.service flushes the WHOLE ruleset in ExecStopPost
      # (`auditctl -e 0` then `auditctl -D`), so every nixos-rebuild that
      # restarts it takes our watches with it. partOf restarts us with it, which
      # closes the common case the recheck timer below would otherwise only
      # notice up to 5 minutes later.
      partOf = [ "audit-rules-nixos.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # The watches are path-scoped to these three wrappers, and
        # audit/src/parse.rs only classifies those names — pkexec,
        # `systemd-run --uid=0` and `machinectl shell` are outside the feed
        # entirely. A sidecar with `events: []` therefore means "nothing this
        # feed watches happened", never "no privilege escalation happened".
        # It must never mean "the source was never armed" either: no `|| true`
        # here, and the loaded ruleset is verified before the unit reports
        # success, so a locked ruleset (-e 2), a denied auditctl or a moved
        # wrapper path leaves this unit failed — and epitropos-audit.service
        # requires it, so the daemon never signs evidence from a dead source.
        ExecStart = rulesScript;
      };
    };

    # The unit above is boot-time only: RemainAfterExit keeps it 'active' even
    # after a runtime `auditctl -D`, and the daemon would go on signing
    # `events: []` sidecars with nothing red. Re-run the same idempotent script
    # periodically — it re-arms a disarmed ruleset and fails loudly if it
    # cannot. A separate unit because `systemctl start` on the RemainAfterExit
    # oneshot is a no-op.
    # ponytail: 5-minute blind window; upgrade path is an immutable ruleset
    # (`auditctl -e 2`) or reading the audit source over netlink, both of which
    # remove the need to poll.
    systemd.services.epitropos-audit-rules-recheck = mkIf cfg.manageAuditRules {
      description = "Re-verify epitropos privilege-escalation audit watches";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = rulesScript;
      };
    };
    systemd.timers.epitropos-audit-rules-recheck = mkIf cfg.manageAuditRules {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "5min";
        OnUnitActiveSec = "5min";
      };
    };

    # The join key (audit_session_id) only exists if pam_loginuid ran at login.
    # systemd-logind + the sshd PAM stack set it on NixOS; assert it isn't
    # disabled so the feed does not silently produce unjoinable (null-ses)
    # recordings.
    assertions = [
      {
        assertion = !(config.security.pam.services ? sshd)
          || config.security.pam.services.sshd.setLoginUid or true;
        message = "epitropos-audit: sshd PAM must set loginuid (pam_loginuid) or audit_session_id is null and events cannot be joined to recordings.";
      }
    ];

    warnings = [
      ''
        services.epitropos-audit: the feed runs with CAP_DAC_OVERRIDE and is
        therefore filesystem-root-equivalent apart from the paths hidden by
        InaccessiblePaths — it can rewrite or delete any finalized recording.
        The service whose job is making privilege use non-repudiable is, until
        this lands, the one principal able to forge it. Removing the capability
        needs katagrapho's storageDir and its per-user directories to be
        group-writable (2770, group katagrapho-readers); this user is already in
        that group. Track it before relying on the feed in an investigation.
      ''
    ]
    # With manageAuditRules = false both arming and the Requires= that gates the
    # daemon on it disappear. Say exactly what stops being true rather than
    # asserting — the option exists so an operator CAN own the ruleset.
    ++ lib.optional (!cfg.manageAuditRules) ''
      services.epitropos-audit: manageAuditRules = false — this module neither
      loads nor verifies the kernel audit watches, and the daemon no longer
      requires an arming unit. Nothing will go red if the source is unarmed, so
      an `events: []` sidecar can now mean "never armed" instead of "nothing
      happened". You own loading `-w /run/wrappers/bin/{sudo,su,doas} -p x -k
      epitropos_privesc` and keeping it loaded.
    '';

    users.users.epitropos-audit = {
      isSystemUser = true;
      group = "epitropos-audit";
      description = "Epitropos authoritative privilege-event feed";
      home = "/var/empty";
      shell = "/run/current-system/sw/bin/nologin";
      # (2) WRITE the sidecar next to the recording: the feed must write into
      # katagrapho's per-user recording dirs. The clean way is a shared group —
      # add this user to katagrapho's group and make katagrapho's per-user dirs
      # group-writable (2770). Until katagrapho does that, CAP_DAC_OVERRIDE below
      # is the groundwork shortcut. Track the configured group, not a hardcoded
      # name. katagrapho-readers is the group that actually owns the recording
      # corpus (storageDir is 2750 <user>:katagrapho-readers), so it is the one
      # the 2770 flip will make writable — join it now so that flip is the only
      # remaining step.
      extraGroups = [
        (config.services.katagrapho.group or "ssh-sessions")
        "katagrapho-readers"
      ];
    };
    users.groups.epitropos-audit = { };

    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 epitropos-audit epitropos-audit -"
    ];

    systemd.services.epitropos-audit-keygen = {
      description = "Generate epitropos-audit ed25519 signing key (first boot)";
      wantedBy = [ "multi-user.target" ];
      after = [ "local-fs.target" ];
      unitConfig.ConditionPathExists = "!${cfg.stateDir}/signing.key";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe cfg.package} keygen --key ${cfg.stateDir}/signing.key --pub ${cfg.stateDir}/signing.pub";
        User = "epitropos-audit";
        Group = "epitropos-audit";
        RemainAfterExit = true;
      };
    };

    systemd.services.epitropos-audit = {
      description = "Epitropos authoritative privilege-event feed";
      wantedBy = [ "multi-user.target" ];
      # Requires= the rules unit, not just After=: an unarmed source must stop
      # the daemon rather than let it sign empty sidecars.
      after = [ "auditd.service" "epitropos-audit-keygen.service" ]
        ++ lib.optional cfg.manageAuditRules "epitropos-audit-rules.service";
      requires = [ "epitropos-audit-keygen.service" ]
        ++ lib.optional cfg.manageAuditRules "epitropos-audit-rules.service";
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.escapeShellArgs [
          (lib.getExe cfg.package)
          "serve"
          "--recordings" (toString cfg.recordingsDir)
          "--audit-log" (toString cfg.auditLog)
          "--key" "${cfg.stateDir}/signing.key"
          "--pub" "${cfg.stateDir}/signing.pub"
          "--chain-head" "${cfg.stateDir}/head.hash"
        ];
        User = "epitropos-audit";
        Group = "epitropos-audit";
        Restart = "on-failure";
        RestartSec = 5;

        # Read the audit log (root:root 0600) + write sidecars into katagrapho's
        # dirs, which are 2750 katagrapho:katagrapho-readers — group-READABLE,
        # not group-writable, so the group above is not enough to write yet.
        # CAP_DAC_OVERRIDE covers both; CAP_DAC_READ_SEARCH was redundant under
        # it and is gone. This capability is filesystem-root-equivalent (see the
        # warning below) — drop it once katagrapho's dirs are 2770, and read the
        # audit source over netlink (CAP_AUDIT_READ) instead of the log file.
        AmbientCapabilities = [ "CAP_DAC_OVERRIDE" ];
        CapabilityBoundingSet = [ "CAP_DAC_OVERRIDE" ];

        # Hardening (mirrors the collector module).
        ProtectSystem = "strict";
        ReadOnlyPaths = [ (toString cfg.auditLog) ];
        ReadWritePaths = [ (toString cfg.stateDir) (toString cfg.recordingsDir) ];
        # CAP_DAC_OVERRIDE bypasses DAC, but not the mount namespace: these are
        # gone from the daemon's view entirely. Chief among them katagrapho's
        # 0400 signing.key — the key the whole manifest/chain integrity model
        # rests on, which this daemon otherwise parses attacker-influenced
        # audit.log argv while holding the right to read. `-` prefix: optional.
        # The whole katagrapho state dir, not just its key: the daemon reads
        # nothing there (recordings live in storageDir, /var/log/ssh-sessions,
        # which is readOnly in katagrapho's module), so hiding head.hash and
        # signing.pub alongside the key costs nothing. /etc/ssh likewise — the
        # host keys stay readable to a CAP_DAC_OVERRIDE holder otherwise, and
        # the daemon speaks no SSH. Whole dir, not a glob: systemd does not
        # expand globs here.
        InaccessiblePaths = [
          "-/var/lib/katagrapho"
          "-/etc/ssh"
          "-/etc/shadow"
          "-/etc/age"
          "-/run/agenix"
          "-/run/secrets"
        ];
        PrivateDevices = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        RestrictRealtime = true;
      };
    };
  };
}
