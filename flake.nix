{
  description = "epitropos: PTY-proxy for tamper-proof session recording via PAM";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    katagrapho = {
      url = "github:AcidDemon/katagrapho";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      katagrapho,
      ...
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

      rustToolchainFor = pkgs: pkgs.rust-bin.stable.latest.minimal;

      mkCraneLib =
        pkgs:
        let
          rustToolchain = rustToolchainFor pkgs;
        in
        (crane.mkLib pkgs).overrideToolchain rustToolchain;

      workspaceCommonArgs = pkgs: {
        src = (mkCraneLib pkgs).cleanCargoSource ./.;
        strictDeps = true;
        RUSTFLAGS = builtins.concatStringsSep " " [
          "-C link-arg=-Wl,-z,relro,-z,now"
          "-C panic=abort"
        ];
      };

      mkEpitropos =
        pkgs:
        let
          craneLib = mkCraneLib pkgs;
          common = workspaceCommonArgs pkgs // {
            pname = "epitropos";
            version = "0.1.0";
          };
          cargoArtifacts = craneLib.buildDepsOnly (
            common // { doCheck = false; }
          );
        in
        craneLib.buildPackage (
          common
          // {
            inherit cargoArtifacts;
            doCheck = false;
            cargoExtraArgs = "-p epitropos";
            meta = {
              description = "PTY-proxy for tamper-proof session recording via PAM";
              license = pkgs.lib.licenses.mit;
              platforms = pkgs.lib.platforms.linux;
              mainProgram = "epitropos";
            };
          }
        );

      mkEpitroposCollector =
        pkgs:
        let
          craneLib = mkCraneLib pkgs;
          common = workspaceCommonArgs pkgs // {
            pname = "epitropos-collector";
            version = "0.1.0";
          };
          cargoArtifacts = craneLib.buildDepsOnly (
            common // { doCheck = false; }
          );
        in
        craneLib.buildPackage (
          common
          // {
            inherit cargoArtifacts;
            doCheck = false;
            cargoExtraArgs = "-p epitropos-collector";
            meta = {
              description = "Off-host collector for epitropos session recordings";
              license = pkgs.lib.licenses.mit;
              platforms = pkgs.lib.platforms.linux;
              mainProgram = "epitropos-collector";
            };
          }
        );

      mkEpitroposLive =
        pkgs:
        let
          craneLib = mkCraneLib pkgs;
          common = workspaceCommonArgs pkgs // {
            pname = "epitropos-live";
            version = "0.1.0";
          };
          cargoArtifacts = craneLib.buildDepsOnly (
            common // { doCheck = false; }
          );
        in
        craneLib.buildPackage (
          common
          // {
            inherit cargoArtifacts;
            doCheck = false;
            cargoExtraArgs = "-p epitropos-live";
            meta = {
              description = "Live session viewer for epitropos recordings";
              license = pkgs.lib.licenses.mit;
              platforms = pkgs.lib.platforms.linux;
              mainProgram = "epitropos-live";
            };
          }
        );

      mkEpitroposAudit =
        pkgs:
        let
          craneLib = mkCraneLib pkgs;
          common = workspaceCommonArgs pkgs // {
            pname = "epitropos-audit";
            version = "0.1.0";
          };
          cargoArtifacts = craneLib.buildDepsOnly (
            common // { doCheck = false; }
          );
        in
        craneLib.buildPackage (
          common
          // {
            inherit cargoArtifacts;
            doCheck = false;
            cargoExtraArgs = "-p epitropos-audit";
            meta = {
              description = "Authoritative privilege-event feed for epitropos recordings";
              license = pkgs.lib.licenses.mit;
              platforms = pkgs.lib.platforms.linux;
              mainProgram = "epitropos-audit";
            };
          }
        );

      mkEpitroposSentinel =
        pkgs:
        let
          craneLib = mkCraneLib pkgs;
          common = workspaceCommonArgs pkgs // {
            pname = "epitropos-sentinel";
            version = "0.1.0";
          };
          cargoArtifacts = craneLib.buildDepsOnly (
            common // { doCheck = false; }
          );
        in
        craneLib.buildPackage (
          common
          // {
            inherit cargoArtifacts;
            doCheck = false;
            cargoExtraArgs = "-p epitropos-sentinel";
            meta = {
              description = "Rule-based scan of collected epitropos recordings";
              license = pkgs.lib.licenses.mit;
              platforms = pkgs.lib.platforms.linux;
              mainProgram = "epitropos-sentinel";
            };
          }
        );
    in
    {
      packages = forAllSystems (system: rec {
        epitropos = mkEpitropos (pkgsFor system);
        epitropos-collector = mkEpitroposCollector (pkgsFor system);
        epitropos-live = mkEpitroposLive (pkgsFor system);
        epitropos-audit = mkEpitroposAudit (pkgsFor system);
        epitropos-sentinel = mkEpitroposSentinel (pkgsFor system);
        default = epitropos;
      });

      nixosModules = {
        # `default` stays epitropos-alone on purpose: every already-deployed
        # consumer of nixosModules.default keeps meaning exactly what it meant.
        # New deployments import `stack`.
        default = self.nixosModules.epitropos;
        epitropos = import ./nixos-module.nix self;
        collector = import ./nixos-module-collector.nix self;
        audit = import ./nixos-module-audit.nix self;
        sentinel = import ./nixos-module-sentinel.nix self;
        stack = import ./nixos-module-stack.nix { inherit self katagrapho; };
      };

      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          # minimal lacks rustfmt/clippy, which the fmt and clippy checks need.
          rustToolchain = (rustToolchainFor pkgs).override {
            extensions = [
              "rustfmt"
              "clippy"
            ];
          };
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
          src = craneLib.cleanCargoSource ./.;
          checkArgs = {
            inherit src;
            pname = "epitropos";
            version = "0.1.0";
            strictDeps = true;
          };
          checkArtifacts = craneLib.buildDepsOnly checkArgs;
        in
        {
          package = self.packages.${system}.default;

          clippy = craneLib.cargoClippy (
            checkArgs
            // {
              cargoArtifacts = checkArtifacts;
              cargoClippyExtraArgs = "-- --deny warnings";
            }
          );

          fmt = craneLib.cargoFmt {
            inherit src;
            pname = "epitropos";
            version = "0.1.0";
          };

          tests = craneLib.cargoTest (checkArgs // { cargoArtifacts = checkArtifacts; });

          # pam/ is C, so cleanCargoSource filters it out of every check above:
          # until this existed, nothing in the repo would have reported a
          # compile error in a shared object that gets dlopen'd into the PAM
          # stack as root. The Makefile's -Werror carries the rest.
          pam-module = pkgs.stdenv.mkDerivation {
            pname = "pam_epitropos";
            version = "0.1.0";
            src = ./pam;
            buildInputs = [ pkgs.pam ];
            installPhase = "install -Dm444 pam_epitropos.so $out/lib/security/pam_epitropos.so";
          };

          vm-test = import ./tests/vm-proxy.nix {
            inherit pkgs;
            katagraphoFlake = katagrapho;
            epitroposFlake = self;
          };

          vm-audit-test = import ./tests/vm-audit.nix {
            inherit pkgs;
            katagraphoFlake = katagrapho;
            epitroposFlake = self;
          };

          vm-yubikey-test = import ./tests/vm-yubikey.nix {
            inherit pkgs;
            katagraphoFlake = katagrapho;
            epitroposFlake = self;
          };

          # Eval-only (seconds, builds nothing): the deploy contract, plus the
          # lockout assertions in nixos-module.nix. Those assertions exist to
          # turn two real outages into a build error, and until this check
          # existed nothing in the repo noticed when one of them stopped firing.
          stack-eval =
            let
              mk =
                extra:
                nixpkgs.lib.nixosSystem {
                  inherit system;
                  modules = [
                    self.nixosModules.stack
                    {
                      boot.loader.grub.enable = false;
                      fileSystems."/" = {
                        device = "none";
                        fsType = "tmpfs";
                      };
                      system.stateVersion = "25.05";
                    }
                    extra
                  ];
                };
              broken = s: builtins.filter (a: !a.assertion) s.config.assertions;
              fires =
                s: needle:
                builtins.any (a: nixpkgs.lib.hasInfix needle a.message) (broken s);

              good = mk {
                services.openssh.enable = true;
                services.session-recording = {
                  enable = true;
                  ageRecipients = [
                    "age1yubikey1qtkly5zgk75f7fnwkvru2pcaxps2s6z9pxj4r2lygsr3cnm0wfazzr3rvvu"
                  ];
                };
              };
              # Same, with NO sshd. Guards the sftpServerExecutable assertion:
              # that option is declared with no value when sshd is off, and
              # forcing it throws — `or` does not catch a throwing option, only
              # a missing attribute, so this must stay a lazy `||`.
              noSshd = mk {
                services.session-recording.enable = true;
                services.epitropos.encryption.enable = false;
                services.katagrapho.encryption.required = false;
              };
              # The two lockout shapes, reached from each side.
              nullRecipient = mk {
                services.epitropos.enable = true;
                services.katagrapho.enable = true;
              };
              runtimeSecretPath = mk {
                services.epitropos = {
                  enable = true;
                  encryption.recipientFile = "/run/agenix/recording-recipients";
                };
                services.katagrapho.enable = true;
              };
              parentRef = mk {
                services.epitropos = {
                  enable = true;
                  encryption.recipientFile = "/etc/epitropos/../run/agenix/r";
                };
                services.katagrapho.enable = true;
              };
              skewed = mk {
                services.session-recording.enable = true;
                services.katagrapho.package =
                  katagrapho.packages.${system}.katagrapho.overrideAttrs
                    (_: {
                      pname = "katagrapho-from-a-stale-lock";
                    });
              };
            in
            # The stack composes, and both halves read one recipient file.
            assert broken good == [ ];
            assert
              good.config.services.katagrapho.encryption.recipientFile
              == good.config.services.epitropos.encryption.recipientFile;
            assert good.config.services.katagrapho.encryption.plugins == [ pkgs.age-plugin-yubikey ];
            assert good.config.security.wrappers.epitropos.group == good.config.services.katagrapho.group;
            assert good.config.systemd.services.sshd.serviceConfig.RestrictSUIDSGID == false;
            # A console-only recorder evaluates, and grows no sshd.
            assert broken noSshd == [ ];
            assert !(noSshd.config.systemd.services ? sshd);
            # Each lockout shape is caught at eval, with its own message.
            assert fires nullRecipient "encrypted to nobody";
            assert fires runtimeSecretPath "not a path katagrapho will accept";
            assert fires parentRef "not a path katagrapho will accept";
            # Version skew is loud, and is the only thing that fires.
            assert builtins.length (broken skewed) == 1;
            assert fires skewed "not the katagrapho epitropos pins";
            pkgs.runCommand "epitropos-stack-eval" { } "touch $out";
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          rustToolchain = (pkgs.rust-bin.stable.latest.default).override {
            extensions = [
              "rust-src"
              "rust-analyzer"
              "clippy"
            ];
          };
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = [ rustToolchain ];
          };
        }
      );
    };
}
