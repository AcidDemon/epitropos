flakeSelf:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.epitropos-sentinel;
  collector = config.services.epitropos-collector;
  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    types
    ;

  toml = pkgs.formats.toml { };
  stateDir = "/var/lib/epitropos-sentinel";
  ownIdentity = cfg.ageIdentityFile == null;

  rulesFile = toml.generate "sentinel-rules.toml" { rules = cfg.rules ++ cfg.extraRules; };
  configFile = toml.generate "sentinel.toml" {
    storage.dir = cfg.storageDir;
    keys = {
      age_identity = if ownIdentity then "${stateDir}/sentinel.key" else cfg.ageIdentityFile;
      signing_key = "${stateDir}/signing.key";
      signing_pub = "${stateDir}/signing.pub";
    };
    rules = {
      path = "${rulesFile}";
      # the file is a store path: a new rule set is a new unit, not a reload
      reload_on_change = false;
    };
    chain.head_path = "${stateDir}/head.hash";
  };

  rule = types.submodule {
    options = {
      id = mkOption {
        type = types.str;
        description = "Stable identifier, recorded with every finding.";
      };
      severity = mkOption {
        type = types.enum [
          "critical"
          "high"
          "medium"
          "low"
          "info"
        ];
        description = "How much a match weighs in a viewer's risk score.";
      };
      category = mkOption {
        type = types.str;
        description = "Grouping shown next to the finding, e.g. privilege_escalation.";
      };
      description = mkOption {
        type = types.str;
        description = "What a match means, in one line.";
      };
      patterns = mkOption {
        type = types.listOf types.str;
        description = "Regular expressions (Rust regex syntax) matched against session output.";
      };
    };
  };
in
{
  options.services.epitropos-sentinel = {
    enable = mkEnableOption ''
      the epitropos sentinel: a rule-based scan of every recording that reaches
      the collector on this host. Findings are written next to the recording as
      a signed `.events.json` sidecar
    '';

    package = mkOption {
      type = types.package;
      default = flakeSelf.packages.${pkgs.stdenv.hostPlatform.system}.epitropos-sentinel;
      description = "The epitropos-sentinel package.";
    };

    storageDir = mkOption {
      type = types.str;
      default = collector.storageDir;
      defaultText = lib.literalExpression "config.services.epitropos-collector.storageDir";
      description = "The collector store to watch.";
    };

    ageIdentityFile = mkOption {
      # str, not path: a path literal would be copied into the world-readable store.
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/sentinel-age-identity";
      description = ''
        An age identity that can decrypt the recordings, readable by the
        collector's user. It must be a recipient on every recording host.

        With `null` the sentinel generates its own on first start, in
        ${stateDir}/sentinel.key; the service log then prints the public key,
        which has to be added to the recorders' recipients before anything can
        be scanned. Recordings made before that stay unscanned.
      '';
    };

    rules = mkOption {
      type = types.listOf rule;
      # one file for the module and for the sentinel's own tests
      default = (builtins.fromTOML (builtins.readFile ./sentinel/default-rules.toml)).rules;
      defaultText = lib.literalExpression "the rules in sentinel/default-rules.toml";
      description = ''
        The rule set. The default covers the usual suspects; replace it to take
        full control, or leave it and add to {option}`extraRules`.
      '';
    };

    extraRules = mkOption {
      type = types.listOf rule;
      default = [ ];
      description = "Rules added to {option}`rules`.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = collector.enable;
        message = ''
          services.epitropos-sentinel scans the collector's store and writes its
          findings there as the collector's user: enable
          services.epitropos-collector on this host as well.
        '';
      }
    ];

    # analyze / verify / verify-chain / list-rules for the operator
    environment.systemPackages = [ cfg.package ];
    environment.etc."epitropos-sentinel/sentinel.toml".source = configFile;

    systemd.services.epitropos-sentinel = {
      description = "Epitropos sentinel: rule-based scan of collected session recordings";
      wantedBy = [ "multi-user.target" ];
      after = [ "epitropos-collector.service" ];
      serviceConfig = {
        Type = "simple";
        # The signing key is the sentinel's own, made once. The age identity is
        # too, unless one is handed in — then it must not be touched.
        ExecStartPre = pkgs.writeShellScript "epitropos-sentinel-keys" ''
          [ -e ${stateDir}/signing.key ] || exec ${lib.getExe cfg.package} keygen \
            --config ${configFile} ${lib.optionalString (!ownIdentity) "--signing-only"}
        '';
        ExecStart = "${lib.getExe cfg.package} serve --config ${configFile}";
        # Sidecars go next to the recordings, which only the collector may write.
        User = "epitropos-collector";
        Group = "epitropos-collector";
        StateDirectory = "epitropos-sentinel";
        StateDirectoryMode = "0750";
        Restart = "on-failure";
        RestartSec = 5;

        # Hardening (as the collector)
        ProtectSystem = "strict";
        ReadWritePaths = [ cfg.storageDir ];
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
        PrivateNetwork = true; # it reads files and writes files
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
      };
    };
  };
}
