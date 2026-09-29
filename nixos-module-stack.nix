# The whole stack, from one pin.
#
# epitropos and katagrapho cannot be deployed from different commits: the proxy
# wrapper is setgid config.services.katagrapho.group and execs katagrapho's
# setuid wrapper, so a mismatched pair locks every recorded user out of the
# host. Two production outages came from a deploy repo that locked the two
# flakes side by side and updated only one.
#
# This module removes the possibility rather than documenting it: katagrapho
# comes from *epitropos's own* flake.lock. A consumer has one input, so there is
# no second lock entry to lag. The first assertion below is the tripwire for a
# stray second input coming back.
#
# Consumed as: imports = [ inputs.epitropos.nixosModules.stack ];
{
  self,
  katagrapho,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.session-recording;
  inherit (lib)
    mkIf
    mkEnableOption
    mkOption
    types
    ;

  encrypt = cfg.ageRecipients != [ ];

  pinnedKatagrapho = katagrapho.packages.${pkgs.stdenv.hostPlatform.system}.katagrapho;

  # One file, both halves. katagrapho takes it for its own assertion; epitropos
  # writes the path into config.toml and — because this is a store path —
  # installs a real copy at /etc/epitropos/recording-recipients, since
  # katagrapho checks the configured path lexically and only accepts /etc.
  recipientFile = pkgs.writeText "age-recipients" (
    lib.concatStringsSep "\n" cfg.ageRecipients + "\n"
  );

  # ponytail: prefix sniff, not a parser. age plugin recipients are
  # age1<plugin>1…, and yubikey is the only plugin deployed. Ceiling: a second
  # plugin (age1se1, age1tpm1…) needs a line here. Upgrade path, if that ever
  # happens: map prefix -> package instead of one optional.
  plugins = lib.optional (
    lib.any (lib.hasPrefix "age1yubikey1") cfg.ageRecipients
  ) pkgs.age-plugin-yubikey;
in
{
  # Four option surfaces, one import. Option defaults are lazy, so the collector
  # and the audit feed cost nothing on a host that leaves them off.
  imports = [
    self.nixosModules.epitropos
    self.nixosModules.collector
    self.nixosModules.audit
    katagrapho.nixosModules.katagrapho
  ];

  options.services.session-recording = {
    enable = mkEnableOption "recorded login shells (epitropos + katagrapho, as one unit)";

    ageRecipients = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "age1yubikey1qtkly5zgk75f7fnwkvru2pcaxps2s6z9pxj4r2lygsr3cnm0wfazzr3rvvu" ];
      description = ''
        age public keys recordings are encrypted to. The empty list disables
        encryption and warns. This is the only umbrella option besides `enable`,
        because it is the only value the two halves must agree on; everything
        else is set on services.epitropos / services.katagrapho /
        services.epitropos-collector / services.epitropos-audit directly, all of
        which this module imports.
      '';
    };
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          # Tripwire for the outage. Not gated on this module's enable: the skew
          # hurts anyone running katagrapho at all, however they turned it on.
          assertion =
            !config.services.katagrapho.enable
            || config.services.katagrapho.package.outPath == pinnedKatagrapho.outPath;
          message = ''
            services.katagrapho.package is not the katagrapho epitropos pins and
            VM-tests against.

              in use: ${config.services.katagrapho.package.outPath}
              pinned: ${pinnedKatagrapho.outPath}

            Recording is fail-closed, so a mismatched epitropos/katagrapho pair
            denies every recorded login — this is the skew that took hosts down
            twice. Delete the separate `katagrapho` flake input and let
            epitropos's lock carry it (`nix flake update epitropos` moves both).
          '';
        }
      ];

      warnings = lib.optional (cfg.enable && !encrypt) (
        "services.session-recording: no ageRecipients set — session recordings "
        + "are stored in plaintext."
      );
    }

    (mkIf cfg.enable {
      services.katagrapho = {
        enable = true;
        encryption = {
          required = encrypt;
          recipientFile = mkIf encrypt recipientFile;
          inherit plugins;
        };
      };

      services.epitropos = {
        enable = true;
        encryption = {
          enable = encrypt;
          recipientFile = mkIf encrypt recipientFile;
        };
      };

      # epitropos is the login shell and execs setuid wrappers (itself, then
      # katagrapho); sshd's RestrictSUIDSGID kills that. Forced here and not in
      # nixos-module.nix so the plain module stays a library that overrides
      # nothing — this one is the opinionated "deploy the stack" surface.
      # Gated on openssh so a console-only recorder does not get a half-declared
      # sshd.service and an orphan /etc/pam.d/sshd.
      systemd.services.sshd = mkIf config.services.openssh.enable {
        serviceConfig.RestrictSUIDSGID = lib.mkForce false;
      };

      security.pam.services.sshd.rules.session.tty-audit =
        mkIf config.services.openssh.enable
          {
            order = 99999;
            control = "required";
            modulePath = "pam_tty_audit.so";
            args = [ "enable=*" ];
          };
    })
  ];
}
