# Handover to the katagrapho session (2026-09-29)

Two findings from the epitropos audit land in katagrapho. That repo was owned by
another session during this pass, so nothing here was applied — it is a request,
not a diff.

Most of what the audit originally raised against katagrapho has **already been
fixed by that session**, in the seven commits after `4f6ce8e`:

| audit finding | status |
|---|---|
| `z` vs `Z` — tmpfiles migration never recursed | fixed in `9b0e63c` |
| `encryption.recipientFile` was a dead option | fixed — `nixos-module.nix:155` now asserts on the epitropos option that is actually consumed |
| retention deletes recordings the chain still needs | fixed in `9b0e63c`, and it was worse than the audit said |
| manifest canonicalization varied with a cargo feature | fixed in `2c6d43b` |
| `stream.rs` hard-errored on an unknown record kind | fixed — unknown kinds now forward-compatible, malformed records still rejected |

## 1. Push. This is the blocker.

`origin/main` is at `4f6ce8e`. Local `main` is **7 commits ahead and unpushed**:

```
331c451 docs: rewrite the README against the code
6c294f2 build: real provenance in manifests, run the tests, check hardening and the module
9b0e63c fix(nixos): stop retention from destroying the chain; recurse the migration
8d03eea fix(keygen): repair key ownership instead of skipping, and honour the config
d3815da fix(verify): walk the chain as one path, verify the log, find unsigned recordings
499d338 feat(chain): sign and chain head.hash.log; harden the recorder
2c6d43b fix(manifest): make the canonical form independent of a cargo feature
```

epitropos pins katagrapho by revision, so until these are pushed epitropos
cannot lock them and no host can deploy them. `9b0e63c` matters most: its own
message says that with the shipped defaults, `katagrapho-verify --check-chain`
failed permanently on every host from day 91 onward, because retention deleted
the manifests that *are* the chain while `head.hash` survived pointing at a
deleted tip.

This is the same shape as both production lockouts — code fixed in one repo,
invisible to the other because the lock could not move. The
`epitropos.nixosModules.stack` work in this repo removes the *consumer's* half
of that problem; it cannot remove this half.

After the push, on the epitropos side:

```
cd ~/Workspace/repos/epitropos
nix flake update katagrapho
nix build .#checks.x86_64-linux.stack-eval        # catches option-surface drift at eval
nix flake check                                    # runs the three VM tests, needs KVM
```

## 2. Per-user recording dirs need mode 2770

`nixos-module.nix:204` is still:

```nix
"d ${cfg.storageDir} 2750 ${cfg.user} katagrapho-readers -"
```

Group `r-x`, no `w`. That single missing bit is why `epitropos-audit` still runs
with `CAP_DAC_OVERRIDE`: it has to write a `.privileges.json` sidecar next to
each recording, and group membership alone cannot.

The cost of leaving it: `epitropos-audit` parses attacker-influenced content
(audit.log `EXECVE` records carry user-controlled argv) and, with
`CAP_DAC_OVERRIDE` plus `recordingsDir` in `ReadWritePaths`, can rewrite or
delete any finalized recording. The service whose job is making privilege use
non-repudiable is the one principal able to forge it.

This pass closed the *read* half of that in
`epitropos/nixos-module-audit.nix` — dropped `CAP_DAC_READ_SEARCH`, added
`PrivateDevices=true` (load-bearing: without a private `/dev`, a
`CAP_DAC_OVERRIDE` holder reads `/dev/sda` and lifts katagrapho's signing key
straight off the block device) and `InaccessiblePaths` over
`/var/lib/katagrapho` and the host SSH keys. The write half stays open and
carries a `warnings` entry saying so.

Asked for:

```nix
"d ${cfg.storageDir} 2770 ${cfg.user} katagrapho-readers -"
```

and the matching `Z` line already recurses, so existing trees migrate on the
next boot. Once that lands, `CAP_DAC_OVERRIDE` comes out of
`nixos-module-audit.nix` and the `warnings` entry goes with it.

Worth weighing rather than accepting blind: 2770 also lets every member of
`katagrapho-readers` write into the corpus, not just the audit daemon. If that
group is wider than the audit feed, a dedicated group shared between katagrapho
and `epitropos-audit` is the tighter answer and costs one more group.
