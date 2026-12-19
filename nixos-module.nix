# NixOS module for epitropos.
# Consumed as: imports = [ inputs.epitropos.nixosModules.default ];
flakeSelf:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.epitropos;
  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    types
    literalExpression
    ;

  tomlFormat = pkgs.formats.toml { };

  # katagrapho only accepts recipient files under /etc/katagrapho, /etc/age,
  # or /etc/epitropos — checked lexically on the configured path, with no
  # canonicalization (see katagrapho src/main.rs recipient_path_allowed), so
  # an /etc symlink into the store is accepted but a store path is not.
  # A path-literal recipientFile is copied into the nix store, which katagrapho
  # rejects at session start — and with the default closed fail policy that
  # denies every recorded login. Install store paths
  # into /etc/epitropos and point the config there; non-store paths (already
  # under /etc, or provisioned at runtime) pass through unchanged.
  recipientInStore =
    cfg.encryption.recipientFile != null
    && lib.hasPrefix "${builtins.storeDir}/" (toString cfg.encryption.recipientFile);
  recipientPath =
    if cfg.encryption.recipientFile == null then
      ""
    else if recipientInStore then
      "/etc/epitropos/recording-recipients"
    else
      toString cfg.encryption.recipientFile;

  configFile = tomlFormat.generate "epitropos-config.toml" {
    general = {
      katagrapho_path = "/run/wrappers/bin/katagrapho";
      record_input = cfg.recordInput;
      ns_exec_path = "/run/wrappers/bin/epitropos-ns-exec";
      require_pid_isolation = cfg.requirePidIsolation;
      no_new_privileges = cfg.noNewPrivileges;
    };
    shell = {
      default = cfg.shell.default;
      users = cfg.shell.users;
    };
    encryption = {
      enabled = cfg.encryption.enable;
      recipient_file = recipientPath;
    };
    fail_policy = {
      default = cfg.failPolicy.default;
      open_for_groups = cfg.failPolicy.openForGroups;
      closed_for_groups = cfg.failPolicy.closedForGroups;
    };
    notice = {
      text = cfg.noticeText;
    };
    hooks = {
      on_recording_failure = if cfg.onRecordingFailure != null then cfg.onRecordingFailure else "";
    };
    chunk = {
      max_bytes = cfg.chunk.maxBytes;
      max_messages = cfg.chunk.maxMessages;
      max_seconds = cfg.chunk.maxSeconds;
    };
    live = {
      enabled = cfg.live.enable;
      directory = "/run/epitropos/live";
      recipient_file = if cfg.live.recipientFile != null then cfg.live.recipientFile else "";
    };
  };
in
{
  options.services.epitropos = {
    enable = mkEnableOption "epitropos session recording proxy";

    package = mkOption {
      type = types.package;
      default = flakeSelf.packages.${pkgs.stdenv.hostPlatform.system}.epitropos;
      defaultText = literalExpression "inputs.epitropos.packages.\${system}.epitropos";
      description = "The epitropos package to use.";
    };

    proxyUser = mkOption {
      type = types.str;
      default = "session-proxy";
      description = "System user for the privilege drop target.";
    };

    proxyGroup = mkOption {
      type = types.str;
      default = "session-proxy";
      description = "System group for the privilege drop target.";
    };

    # Users whose shell should be replaced with epitropos.
    recordUsers = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        List of usernames whose login shell will be replaced with epitropos.
        Their real shell is preserved in the epitropos config and spawned
        inside the recording PTY proxy.
      '';
    };

    shell = {
      default = mkOption {
        type = types.str;
        default = "/run/current-system/sw/bin/bash";
        description = "Default real shell for recorded users.";
      };

      users = mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = ''
          Per-user real shell overrides. Automatically populated from
          users' configured shells when recordUsers is set, but can be
          extended manually.
        '';
      };
    };

    failPolicy = {
      default = mkOption {
        type = types.enum [
          "closed"
          "open"
        ];
        default = "closed";
        description = ''
          Default fail policy when epitropos cannot record a session.
          "closed" denies the session; "open" allows it through unrecorded.
        '';
      };

      openForGroups = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Groups for which the fail policy is overridden to open.";
      };

      closedForGroups = mkOption {
        type = types.listOf types.str;
        default = [ "wheel" ];
        description = "Groups for which the fail policy is overridden to closed.";
      };
    };

    encryption = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Whether to encrypt recordings with age.";
      };

      recipientFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "Path to file containing the age public key(s) used to encrypt recordings.";
      };
    };

    recordInput = mkOption {
      type = types.bool;
      default = false;
      description = "Whether to record terminal input in addition to output. Sessions without a terminal (scp, sftp, ssh host cmd) always record their input.";
    };

    noNewPrivileges = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Forbid the recorded shell from gaining privileges. The isolation helper
        then sets the kernel's no-new-privileges flag on the session, so sudo,
        su and every other setuid or file-capability program refuse to run in
        it. Off by default: recording privileged work is the point. Turn it on
        for a jump host whose users must only hop onward and never escalate.
        Needs {option}`requirePidIsolation`; an unisolated shell is not covered.
      '';
    };

    requirePidIsolation = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Require PID-namespace isolation of the recorded shell. When true
        (the default) and the epitropos-ns-exec helper is unavailable, a
        session is denied rather than started unisolated — an unisolated
        session lets the recorded user see and signal (kill) the recorder.
        Set to false only on hosts that cannot provide PID namespaces,
        accepting that the recorder becomes visible and killable from within
        the session.
      '';
    };

    noticeText = mkOption {
      type = types.str;
      default = "\nATTENTION! Your session is being recorded!\n\n";
      description = ''
        Banner printed once before the shell starts. Written verbatim, so
        include real newlines (as here) for spacing around the prompt; the
        proxy does not interpret C-style escapes. Set to "" to disable the
        banner entirely.
      '';
    };

    onRecordingFailure = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Optional path to a script/binary invoked when a recording fails.";
    };

    chunk = {
      maxBytes = mkOption {
        type = types.int;
        default = 65536;
        description = "Max bytes per chunk before forcing a boundary.";
      };
      maxMessages = mkOption {
        type = types.int;
        default = 256;
        description = "Max messages per chunk before forcing a boundary.";
      };
      maxSeconds = mkOption {
        type = types.float;
        default = 10.0;
        description = "Max elapsed seconds per chunk before forcing a boundary.";
      };
    };

    forward = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Enable the timer that ships recordings to a collector. The collector
          address, its pinned certificate and the enrolment token are NOT set
          here: they come from a one-time manual

            epitropos-forward enroll --collector HOST:PORT --token … \
              --expect-fingerprint …

          on the host, which writes them into /var/lib/epitropos-forward.
          Until that has run, every push fails in the journal — there is
          deliberately no module option mirroring the address, because a
          setting that looks wired but is not is how an operator ends up
          believing recordings are off-host when they are not.
        '';
      };

      pushIntervalSeconds = mkOption {
        type = types.int;
        default = 300;
        description = "How often the push timer fires (seconds).";
      };
    };

    live = {
      enable = mkEnableOption ''
        live session viewing. The live mirror is encrypted per-record to the
        operator recipient in live.recipientFile; only a viewer holding the
        matching age identity can read it, so possessing the identity — not a
        Unix group — is the access control. Requires live.recipientFile
      '';

      package = mkOption {
        type = types.package;
        default = flakeSelf.packages.${pkgs.stdenv.hostPlatform.system}.epitropos-live;
        defaultText = literalExpression "inputs.epitropos.packages.\${system}.epitropos-live";
        description = "The epitropos-live package to use.";
      };

      recipientFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = ''
          Path to the dedicated live-viewer age PUBLIC recipient (age1...).
          Distinct from encryption.recipientFile so that "watch live sessions"
          is a separate capability from "decrypt the archive". Required when
          live.enable is true. The matching secret identity is provisioned to
          operators out of band (agenix/sops, never in the Nix store) and passed
          to epitropos-live via --identity or EPITROPOS_LIVE_IDENTITY.
        '';
      };
    };
  };

  config = mkIf cfg.enable {

    # Enrolment is mandatory and manual, so the CLI has to be reachable.
    environment.systemPackages = [ cfg.package ];

    assertions = [
      {
        assertion = config.services.katagrapho.enable or false;
        message = "epitropos requires services.katagrapho.enable = true for session recording storage.";
      }
      {
        assertion = !cfg.live.enable || cfg.live.recipientFile != null;
        message = "services.epitropos.live.enable requires services.epitropos.live.recipientFile (the operator's age public recipient).";
      }
      {
        # enable defaults true, recipientFile defaults null: that pair renders
        # recipient_file = "" into the TOML, which no loader rejects, so the
        # proxy starts and katagrapho exits on the empty path at session start.
        # Closed fail policy then denies every recorded login on a host that
        # evaluated clean.
        assertion = !cfg.encryption.enable || cfg.encryption.recipientFile != null;
        message = "epitropos: services.epitropos.encryption.enable is true (the default) but encryption.recipientFile is null; recordings would be encrypted to nobody and every recorded session would fail. Set encryption.recipientFile, or encryption.enable = false.";
      }
      {
        # Same lockout, reached from the other side: a secret-manager path like
        # /run/agenix/... evaluates and deploys fine, then fails katagrapho's
        # allowlist at the first login. Store paths are fine — the activation
        # script below copies them into /etc/epitropos.
        assertion =
          cfg.encryption.recipientFile == null
          || recipientInStore
          || (
            # katagrapho rejects any `..` component too, so /etc/epitropos/../run/…
            # would pass hasPrefix here and still lock the host out at login.
            !lib.hasInfix "/../" (toString cfg.encryption.recipientFile)
            && lib.any (d: lib.hasPrefix d (toString cfg.encryption.recipientFile)) [
              "/etc/katagrapho/"
              "/etc/age/"
              "/etc/epitropos/"
            ]
          );
        message = "epitropos: services.epitropos.encryption.recipientFile = \"${toString cfg.encryption.recipientFile}\" is not a path katagrapho will accept. It checks the configured path lexically — no canonicalization, so an /etc symlink into the nix store is fine — and requires it under /etc/katagrapho, /etc/age or /etc/epitropos with no \"..\" component, so runtime secret dirs (/run/agenix, /run/secrets) are rejected at session start and — under the default closed fail policy — deny every recorded login. Use a nix store path (age recipients are public keys; this module copies it to /etc/epitropos/recording-recipients) or have your secret manager place the file under one of those three directories.";
      }
      {
        # internal-sftp runs inside sshd and never execs the user's login
        # shell, so sftp/scp sessions would bypass recording entirely.
        # The default external sftp-server goes through the shell wrapper.
        # NOT `config.services.openssh.sftpServerExecutable or ""`: `or` only
        # catches a MISSING attribute. The option is always declared, and on a
        # host that never touches openssh it is declared with no value, so
        # forcing it throws "was accessed but has no value defined" and takes
        # the whole system eval down — masking the recipientFile assertions
        # above with a stack trace instead of their actionable message. `||` is
        # lazy, so gating on openssh.enable never forces the option when sshd
        # is off. Do not "simplify" this back to `or`.
        assertion =
          !(config.services.openssh.enable or false)
          || config.services.openssh.sftpServerExecutable != "internal-sftp";
        message = "epitropos: services.openssh.sftpServerExecutable = \"internal-sftp\" bypasses session recording (sftp never execs the login shell); use the default external sftp-server.";
      }
    ];

    users.groups = {
      ${cfg.proxyGroup}.members = cfg.recordUsers;
    } // lib.optionalAttrs cfg.forward.enable {
      epitropos-forward = { };
    };

    users.users = {
      ${cfg.proxyUser} = {
        isSystemUser = true;
        group = cfg.proxyGroup;
        description = "Epitropos session proxy (privilege drop target)";
        home = "/var/empty";
        shell = "/run/current-system/sw/bin/nologin";
      };
    } // lib.genAttrs cfg.recordUsers (_username: {
      shell = lib.mkForce "/run/wrappers/bin/epitropos";
    }) // lib.optionalAttrs cfg.forward.enable {
      epitropos-forward = {
        isSystemUser = true;
        group = "epitropos-forward";
        description = "Epitropos recording shipper";
        home = "/var/empty";
        shell = "/run/current-system/sw/bin/nologin";
        extraGroups = [ "katagrapho-readers" ];
      };
    };

    security.wrappers = {
      epitropos = {
        source = lib.getExe cfg.package;
        owner = cfg.proxyUser;
        # setgid the katagrapho group so the proxy can exec the katagrapho
        # wrapper, which is 0550 <katagrapho.user>:<katagrapho.group>. setuid
        # moves euid only — the process keeps the recorded user's supplementary
        # groups — so a group on the session-proxy account would never reach
        # spawn_katagrapho. This grants no read on the corpus: that is
        # katagrapho-readers. Track katagrapho's configured group, never a
        # hardcoded name, so renaming it cannot lock the proxy out of exec.
        group = config.services.katagrapho.group or "ssh-sessions";
        setuid = true;
        setgid = true;
        # o+x replaces the proxyGroup gate the group field used to provide.
        # The recorded users are still in proxyGroup, which is what gates
        # epitropos-ns-exec below.
        permissions = "u+rx,g+rx,o+x";
      };
      epitropos-ns-exec = {
        source = "${cfg.package}/bin/epitropos-ns-exec";
        owner = "root";
        group = cfg.proxyGroup;
        # +ep required: unshare(2) needs CAP_SYS_ADMIN in effective set.
        # Binary drops all caps immediately after unshare+fork.
        capabilities = "cap_sys_admin+ep";
        setuid = false;
        permissions = "u+rx,g+rx,o-rwx";
      };
    } // lib.optionalAttrs cfg.live.enable {
      # Not setuid and no longer group-gated: the mirror is encrypted, so
      # running the viewer without the operator age identity yields nothing.
      # Access control is the identity, not who may execute this launcher.
      epitropos-live = {
        source = "${cfg.live.package}/bin/epitropos-live";
        owner = "root";
        group = cfg.proxyGroup;
        setuid = false;
        permissions = "u+rx,g+rx,o+rx";
      };
    };

    environment.etc."epitropos/config.toml" = {
      source = configFile;
      mode = "0440";
      user = cfg.proxyUser;
      group = cfg.proxyGroup;
    };

    # Give the store-path recipient an address under /etc/epitropos, which is
    # what the generated config points at. katagrapho only accepts recipient
    # paths under /etc/katagrapho, /etc/age or /etc/epitropos, and it checks
    # the CONFIGURED path lexically — it does NOT canonicalize, precisely so
    # that /etc symlinks into the immutable store keep working — so the bare
    # store path is what it would reject, not the symlink. Under a closed fail
    # policy that rejection denies every recorded login.
    # ponytail: an environment.etc symlink would pass the same lexical check;
    # this stays a copy because 0444 with no symlink to follow is one less
    # thing to reason about. Fold it into environment.etc if the activation
    # script ever becomes a maintenance cost.
    # Age recipients are public keys, so 0444 is fine, and katagrapho reads it
    # as session-writer (not the proxy group).
    # Runs after the `etc` activation so /etc/epitropos exists.
    system.activationScripts.epitroposRecipient = mkIf recipientInStore {
      deps = [ "etc" ];
      text = ''
        install -Dm0444 ${lib.escapeShellArg (toString cfg.encryption.recipientFile)} \
          /etc/epitropos/recording-recipients
      '';
    };

    # The assertions above catch a null recipient and a path katagrapho would
    # reject, but not the third shape: a perfectly acceptable /etc/age path that
    # simply never gets provisioned. That host evaluates clean, boots green with
    # every unit active, and — under the default closed policy — denies the
    # first recorded login with nothing red to point at. Make it red at boot.
    systemd.services.epitropos-recipient-check =
      mkIf (cfg.encryption.enable && cfg.encryption.recipientFile != null)
        {
          description = "Verify the epitropos age recipient file is present";
          wantedBy = [ "multi-user.target" ];
          before = [ "sshd.service" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            # ponytail: existence + non-empty, as root. katagrapho reads the
            # file as its own user, so this does not prove readability; if a
            # mode/ACL mistake ever causes the same lockout, run the test under
            # runuser -u <katagrapho's configured user> instead.
            ExecStart = lib.escapeShellArgs [
              "${pkgs.coreutils}/bin/test"
              "-s"
              recipientPath
            ];
          };
        };

    systemd.tmpfiles.rules = [
      # setgid (2xxx) so root-written PAM stash files inherit proxyGroup and the
      # proxy can group-read the handoff; no r or w for group/other so recorded
      # users (all in proxyGroup) cannot list or drop files here — this dir holds
      # the PAM stash and the session.<audit-session-id>.lock files that gate
      # nesting detection (proxy/src/process.rs), and a user who could create one
      # could pre-seed their own lock and be misdetected as nested, i.e.
      # unrecorded. The proxy accesses as owner (proxyUser). Symlink-race writes
      # are prevented by O_NOFOLLOW|O_EXCL in pam_epitropos.c, independent of
      # this ownership.
      # o+x, NOT the former 2700: /var/run is /run, so this rule and the parent
      # of the live dir below are the same inode, and 2700 made /run/epitropos
      # untraversable for everyone but the proxy — which silently emptied the
      # live tap for theatron (its own user) and for the deliberately o+rx
      # epitropos-live wrapper. x without r is traverse-only: reaching
      # /run/epitropos/live still works, enumerating this dir does not.
      "d /run/epitropos 2711 ${cfg.proxyUser} ${cfg.proxyGroup} -"
    ] ++ lib.optionals cfg.forward.enable [
      "d /var/lib/epitropos-forward 0750 epitropos-forward epitropos-forward -"
    ] ++ lib.optionals cfg.live.enable [
      # World-traversable so any operator holding the age identity can read the
      # encrypted mirror; the ciphertext (0644) is the only thing on disk, so
      # the ACL is not the confidentiality boundary. Local users can see session
      # ids (filenames) + sizes/mtimes but not content.
      "d /run/epitropos/live 0755 ${cfg.proxyUser} ${cfg.proxyGroup} -"
    ];

    systemd.services.epitropos-forward-push = lib.mkIf cfg.forward.enable {
      description = "Ship session recordings to collector";
      # Skip until enrolled, rather than failing on every tick from first boot.
      unitConfig.ConditionPathExists = "/var/lib/epitropos-forward/collector.pem";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/epitropos-forward push --once";
        User = "epitropos-forward";
        Group = "epitropos-forward";
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/epitropos-forward" ];
        ReadOnlyPaths = [
          "/var/lib/katagrapho"
          "/var/log/ssh-sessions"
        ];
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
        PrivateDevices = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
      };
    };

    systemd.timers.epitropos-forward-push = lib.mkIf cfg.forward.enable {
      description = "Timer for recording shipment";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnUnitActiveSec = "${toString cfg.forward.pushIntervalSeconds}s";
        OnBootSec = "60s";
        Persistent = true;
      };
    };

  };
}
