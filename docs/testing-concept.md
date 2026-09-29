# Testing concept — epitropos + katagrapho + theatron-v2

THE ORGANISING IDEA

Every assertion goes at the cheapest layer that can actually falsify it. A layer earns its cost only by proving something the layer below structurally cannot: a kernel behaviour, a real TLS handshake, a real terminal emulator, a booted production module.

Today the pyramid is upside down. There are 143 + 58 + 40 unit tests, zero HTTP-level tests, zero browser tests, and three nixosTests of which two partly assert against fixtures they wrote themselves. The expensive layer exists; the cheap middle does not. So almost all of the work below is filling the middle, and almost none of it needs KVM.

Three rules decide where a test goes.

1. A test counts only if it can fail. `collector/src/server.rs:518` is named `enroll_requires_cert_presented_in_handshake` and performs no handshake — the fingerprint is a function argument. `proxy/src/seccomp.rs` has four tests, all of which inspect a `Vec<i64>` and none of which execute the BPF program. `katagrapho/src/chain.rs:189` passes with the `flock()` call deleted. Those are not gaps in coverage, they are coverage that lies, which is worse. Each one gets replaced by a test that executes the thing.

2. The three programs are coupled by data formats, not by APIs: the kgv1 stream, manifest v1, the per-host hash chain, the collector store layout. There are four independent implementations of the manifest format (`katagrapho/src/manifest.rs`, `epitropos/collector/src/verify.rs`, `theatron-v2/backend/src/seal.rs`, and `web/src/replay.ts` for the stream). So one real sealed recording, produced by the shipping epitropos+katagrapho pair, gets committed as a golden artifact, and every implementation parses it at unit speed. theatron has never parsed a byte katagrapho produced — `backend/tests/verify.rs` signs with theatron's own `Manifest::compute_hash` and its ciphertext is the literal string `AGE-FAKE::S-intact::0`. The golden closes that in five seconds instead of in a ten-minute VM.

3. Version skew is deleted, not detected. `nixfiles/flake.lock` currently holds two katagrapho nodes: `katagrapho` at `3611f91e` (what epitropos built and tested against) and `katagrapho_2` at `4f6ce8e1` (what `services.katagrapho` actually deploys), because `parts/hosts.nix` imports both flakes as independent top-level inputs. That is the exact mechanism of both lockouts. One line, `inputs.epitropos.inputs.katagrapho.follows = "katagrapho"`, makes the skew inexpressible. A test that merely notices skew is strictly weaker.

THE LAYERS

L0, hygiene. Four one-line flake edits. Production link flags in `checkArgs` so tests compile the shape that ships. `-- --test-threads=1` so a green `cargo test` is not scheduling luck. `checks.web` so the SPA compiles at all — right now 5,551 lines of TypeScript are in no check. `npm test` so `web/tests/*.test.ts` stop being green-by-vacuum.

`-C panic=abort` is deliberately NOT added to `checkArgs`. libtest links `panic_unwind`; adding it reds the check outright. The abort shape is covered where it can be: the browser check boots the real release binary and asserts it did not exit 134.

L1, unit. Only where a false green exists today. Four tests for `proxy/src/event_loop.rs` (373 lines, zero tests, five `recording_failed = true` sites of which one is covered). One fork-and-SIGSYS test for `proxy/src/seccomp.rs`. One rename-delivery test for `sentinel/src/watcher.rs`. One contention test for `katagrapho/src/chain.rs`. Four hostile-stdin one-liners for `katagrapho/src/stream.rs`. Two sidecar-signature tests in theatron that currently have no implementation behind them — the test is the forcing function, because `SealBadge.tsx` already tells the operator the feed is "ed25519-signed, hash-chained" and nothing verifies a signature on it.

L2, in-process integration. This layer does not exist at all and holds the most per line. `theatron-v2/backend/tests/routes.rs` drives the real axum router through `tower::ServiceExt::oneshot`: eight session routes by four identities, asserting the status and that the out-of-scope host string never appears in the body. `rbac.rs` has six excellent tests and is proven nowhere to be invoked; deleting any `.filter(|s| op.can_read(&s.host))` from `server.rs` today passes all 40 tests. `epitropos/collector/tests/tls.rs` does a real three-way handshake test after `serve_tls_conn` moves 25 lines out of `main.rs` into the lib; the `hyper`/`hyper-util` client dev-deps for it are already in `collector/Cargo.toml` and referenced by zero lines of Rust. `katagrapho/tests/integration.rs` gets its first test that writes a byte to stdin.

L2.5, the golden. One real recorded session, copied out of the epitropos VM test, committed, parsed by katagrapho's verifier binary, theatron's `index::scan`, and the TypeScript `parseKgv1Parts` under node.

L3, browser. One Playwright spec, three assertions, no KVM, no npm dependency added.

L4, VM. The existing three, with their lies fixed, plus `vm-collector`.

L5, the composed stack. One three-node nixosTest in nixfiles, entered through the production wrapper module, nightly.

WHAT THIS DELIBERATELY IS NOT

No test framework is added anywhere a present one covers the job. No fixture factory. No page-object model. Two runners total in the SPA, both one line of config: esbuild+node for pure functions (already a transitive dependency of vite, and both existing test files document that exact command in their own headers), Playwright for the browser. Chromium does not go inside a nixosTest node: re-proving a DOM assertion in a 4 GB VM doubles the selector-maintenance surface to learn nothing the two-minute check did not already say.
## Layers

| layer | lives in | runs how | asserts what | runtime |
|---|---|---|---|---|
| L0 hygiene | all three flakes | `nix flake check` (`clippy`, `fmt`, `tests`, `web`) | code compiles with production link flags; tests are serial so green is not scheduling luck; the SPA type-checks and builds; `web/tests/*.test.ts` actually execute | 1-5 min cold, <1 min warm |
| L1 unit | `epitropos/proxy/src/{event_loop,seccomp}.rs`, `epitropos/sentinel/src/watcher.rs`, `katagrapho/src/{chain,stream}.rs`, `theatron-v2/backend/src/{sentinel,privileges,passkeys}.rs` | `cargo test` inside `checks.tests` | recording failure tears the session down on all five arms; the seccomp BPF actually kills a denied syscall; inotify sees a `rename(2)` delivery; `flock` really serializes the chain; hostile stdin degrades instead of aborting; an unsigned/tampered sidecar surfaces no events | <60 s per repo |
| L2 in-process integration | `theatron-v2/backend/tests/routes.rs`, `epitropos/collector/tests/tls.rs`, `katagrapho/tests/integration.rs` | `cargo test` inside `checks.tests` | every session route filters by host scope and enforces MFA step-up; only a client whose cert was enrolled in a real TLS handshake can enroll or push; the katagrapho binary can actually record a session | ~15 s total |
| L2.5 golden contract | `katagrapho/tests/golden/v1/`, `theatron-v2/backend/tests/golden/v1/`, `theatron-v2/web/tests/golden.test.ts` | `cargo test` + `npm test` | one real sealed recording, produced by the shipping pair, still verifies in katagrapho, indexes `Intact` in theatron, and parses in the TypeScript replay code | ~5 s per repo |
| L3 browser | `theatron-v2/web/tests/e2e/replay.spec.ts` | `checks.e2e-browser` (plain derivation, headless chromium, no KVM) | ciphertext fetched over HTTP, decrypted with `age-encryption` in the page, stitched across two parts, rendered by xterm; the age identity is never transmitted; a hostile OSC sequence cannot retitle the viewer; the release binary did not SIGABRT | ~90 s |
| L4 VM, per repo | `epitropos/tests/vm-{proxy,audit,yubikey,collector}.nix` | `nix build .#checks.<sys>.vm-*` (needs KVM) | privilege drop, PID-namespace hiding, fail-closed teardown, a recorded user cannot tamper with or cross-read evidence, breakglass still works while recording is broken, real auditd join, mTLS forward to a real collector | 3-6 min each |
| L5 composed stack | `nixfiles/tests/vm-stack.nix` | `nix build .#checks.<sys>.vm-stack` on a KVM runner, nightly | the deployed pair, entered through `security.session-recording`, records → seals → forwards → is readable by theatron's unix user → reports `intact` through the API; tamper flips the verdict; a bricked recorder does not brick the host | 8-12 min |
## Per repository

EPITROPOS (/home/acid/Workspace/repos/epitropos)

flake.nix
- `checkArgs`: add `RUSTFLAGS = "-C link-arg=-Wl,-z,relro,-z,now"`. Not `-C panic=abort` — libtest needs unwind.
- `checks.tests`: add `cargoTestExtraArgs = "-- --test-threads=1"`. Closes `proxy/src/process.rs:635` (forks inside the threaded harness) and the collector lib-test hang. 143 sub-second tests, serial costs nothing.
- new `checks.collector-module-eval`: `nixosModules.collector` is defined at flake.nix:179 and imported by nothing, anywhere. 157 lines of systemd/tmpfiles/keygen ship entirely unevaluated. Eval-only check, no KVM, runs in this sandbox.
- new `checks.vm-collector-test` importing `./tests/vm-collector.nix`.
- new top-level `lib = forAllSystems (system: { vmTests = { katagraphoFlake }: {...}; })`. The three `tests/*.nix` already take `{ pkgs, katagraphoFlake, epitroposFlake }`; the flake just exports no `lib`. This is what lets nixfiles run vm-proxy against its own pins.

proxy/src/event_loop.rs — new `#[cfg(test)] mod tests`, four tests. This is the single highest-value hour in the stack. `LoopConfig` (line 8) is plain `RawFd`s and `LoopResult` (line 22) carries `recording_failed` + `failure_reason`, so the tests need no fixture, no mock and no refactor.

proxy/src/seccomp.rs — one fork test asserting `WIFSIGNALED`/`SIGSYS` after `install_filter()`, one asserting `write(2)` still works. Belongs in the serialized set.

collector/src/server.rs — move `serve_tls_conn` here from `collector/src/main.rs:237-261` (25 lines, it only uses `tls::fingerprint_hex` and `server::PeerFingerprint`, both already in the lib) and make it `pub`.

collector/tests/tls.rs — new. Real listener, three connections. No new dependency: `hyper` (client) and `hyper-util` (client-legacy) are already dev-deps and unreferenced.

sentinel/src/watcher.rs — one test that delivers a manifest by `rename(2)`, never create-in-place. The mask at line 27 is `CLOSE_WRITE | MOVED_TO | CREATE`; dropping `MOVED_TO` silently disables live analysis on every multi-host deployment and all 23 sentinel tests stay green.

tests/vm-proxy.nix
- inside the ssh command that already runs: `! rm -f`, `! : >` on the user's own `.cast.age`, `! cat` another user's directory. 48 assertions today and not one tries this.
- copy the produced tree out with `copy_from_vm` so this test is also the golden producer.
- in the existing F1 subtest, add a `breakglass` user not in `recordUsers` and assert it can still log in after the proxy died.
- new final destructive subtest: `mv /etc/epitropos/recording-recipients /tmp/`, then ssh must fail and journal `reason=`, then breakglass must still succeed.
- fix the stale `test ! -L` assertion, which now pins katagrapho's pre-`aa20652` canonicalize design.

tests/vm-audit.nix
- add `system.etc.overlay.enable = false;` to `nodes.host`. It is the only VM node still running with the overlay, which is the exact drift that produced the incident.
- delete the hand-printf'd manifest and the `: > {rec}` empty recording. Log in as the already-defined recorded `testuser`, run `sudo -n id`, point the daemon at the manifest katagrapho actually wrote. This is strictly less test code than what is there now.
- the file currently sets `recipientFile = "/etc/age/recipients.txt"` and never creates it: that broken condition is instantiated in CI and asserted on by nothing.

tests/vm-collector.nix — new, two nodes. First evaluation `nixosModules.collector` has ever had, and the first joint test of mutual pinning.

KATAGRAPHO (/home/acid/Workspace/repos/katagrapho)

Note: this crate has no `[lib]` target — three `[[bin]]`s only (`katagrapho`, `katagrapho-verify`, `katagrapho-keygen`). So everything in `tests/` must go through the binaries via `assert_cmd`, which is already a dev-dependency. That is a feature here: it tests what ships.

flake.nix
- `checkArgs`: `RUSTFLAGS = "-C link-arg=-Wl,-z,relro,-z,now"`.
- `checks.tests`: `cargoTestExtraArgs = "-- --test-threads=1"`. Closes `src/main.rs:1219` `sanitize_environment_removes_all_vars`, which removes every env var from a process whose sibling tests run in parallel threads.
- `checkArgs`: `KATAGRAPHO_STORAGE_DIR = "/tmp/katagrapho-test-store"`. The hook exists at `src/main.rs:35` as an `option_env!` and is referenced by exactly one line: its own definition.

tests/integration.rs — one test that pipes a 4-record kgv1 stream into the binary with `--no-encrypt`. All 7 existing tests stop at argv validation and none writes a byte to stdin, so a fully green `nix flake check` here is compatible with a binary that cannot record at all.

tests/golden.rs + tests/golden/v1/ — new. Runs `katagrapho-verify` over a committed real sidecar and pins the manifest key set.

src/chain.rs — one test holding a `ChainLock` while a second thread tries to acquire. `flock` is per open file description, so two `open()`s in one process do contend. Today `lock_acquire_release_round_trip` passes with the `flock` call deleted entirely.

src/stream.rs — four one-liners: `b"\xff\n"`, `b"{not json}\n"`, a stream with no header, a second header record. A PTY emits arbitrary bytes and the threat model names a hostile recorded user; `next_event` reads into a `String` via `read_line` at lines 90-93, so one invalid byte aborts the whole recording.

THEATRON-V2 (/home/acid/Workspace/repos/theatron-v2)

flake.nix
- `checkArgs`: `RUSTFLAGS = "-C link-arg=-Wl,-z,relro,-z,now"`.
- `checks.tests`: `cargoTestExtraArgs = "-- --test-threads=1"` for consistency.
- new `checks.web = self.packages.${system}.theatron-web;` — `checks.package` resolves to `packages.default` = `theatron-backend`, so today the SPA can fail `tsc -b` and `nix flake check` stays green.
- `mkTheatronWeb`: `doCheck = true; checkPhase = "npm test";`.
- new `checks.e2e-browser`.
- `checks.module-eval`: flip it off `auth = "dev"; allowInsecureDevAuth = true` onto the OIDC production shape. Right now the header-trusting door (`backend/src/auth.rs`, `dev_headers`) is the only configuration this module ever evaluates.

backend/src/server.rs — split `pub fn router(state: AppState) -> Router` out of `serve` (the `Router::new()…with_state(state)` block, lines 100-137). Three lines. `AppState` is already `pub` with `pub` fields, and `Store::open_memory()` already exists at `store.rs:262`, so `routes.rs` needs nothing else.

backend/Cargo.toml — add `tower = "0.5"` to `[dev-dependencies]` (currently only `tempfile`).

backend/tests/routes.rs — new, ~90 lines. The whole authorization surface at once.

backend/tests/golden.rs + backend/tests/golden/v1/ — new. Replaces the meaning of `verify.rs:274` `golden_vector_matches_upstream`, which is a hardcoded JSON string plus a hardcoded pubkey hex and cannot fail when katagrapho drifts.

backend/src/sentinel.rs, backend/src/privileges.rs — one test each: build a signed sidecar, flip one byte, assert no events surface. `ed25519-dalek` and `sha2` are already dependencies of the crate. The verification code does not exist yet; these tests are what forces it. Until then, walk back the "ed25519-signed, hash-chained" copy in `web/src/components/SealBadge.tsx` and `AuditLogPage.tsx`, which claims verification nothing performs.

backend/src/passkeys.rs — 15 lines on the `PENDING_TTL` map alone: put, take, assert `None` on the second take; an entry past the TTL is `None`. 635 lines, zero tests, and it is an authentication-bypass surface.

web/package.json — add `"test"` and `"test:e2e"` scripts. No new devDependency: esbuild is already present transitively via vite, `@playwright/test` comes from the nixpkgs wrapper.

web/vite.config.ts — add a `preview.proxy` block mirroring the `server.proxy` that is already there, so `vite preview` is a single origin like nginx in production.

web/tests/replay.test.ts — three rows for `parseIdentity` (bare key, full identity file with comments, garbage → null).

web/tests/golden.test.ts, web/playwright.config.ts, web/tests/e2e/replay.spec.ts — new.

NIXFILES (/home/acid/Workspace/repos/nixfiles)

flake.nix
- `inputs.epitropos.inputs.katagrapho.follows = "katagrapho";` — one line, the whole skew class.
- add a `theatron` input. There is none today (`grep -rn theatron` over the repo returns nothing), and the composed test needs `theatron.nixosModules.theatron`.

parts/deploy.nix — it assigns `flake.checks` directly via `builtins.mapAttrs`. New checks merge into that attrset. Do not add a `perSystem.checks` block: flake-parts will conflict with the direct `flake.checks` assignment.

tests/vm-stack.nix — new, three nodes, entered through `flake.modules.nixos.security_session-recording`.
## Browser automation (theatron-v2)

RUNNER: Playwright, via the nixpkgs `playwright-test` package. NOT as an npm devDependency.

Verified in this sandbox against the repos' nixpkgs:

  $ nix eval --raw nixpkgs#playwright-test.outPath
  /nix/store/af6fw5p9sxczh50fq2gj9bvbvdfl2w3n-playwright-test-1.63.0

and its `bin/playwright` is a bash wrapper whose body is, verbatim:

  NODE_PATH='/nix/store/af6fw5p9…-playwright-test-1.63.0/lib/node_modules'$NODE_PATH
  export NODE_PATH
  export PLAYWRIGHT_BROWSERS_PATH=${PLAYWRIGHT_BROWSERS_PATH-'/nix/store/3av8irm8x5vvrqhkbp5l22dpc5m8fsg9-playwright-browsers'}
  exec node …/@playwright/test/cli.js "$@"

Two consequences that decide the whole design. First, a spec file anywhere on disk can `import { test, expect } from "@playwright/test"` and it resolves, because NODE_PATH points into the store. So `@playwright/test` never enters `web/package.json`: no `npmDepsHash` churn, no version pinned against nixpkgs forever, no change to the shipped SPA closure. Second, PLAYWRIGHT_BROWSERS_PATH is already set to a store path.

THE BROWSER PROBLEM, AND HOW IT IS SOLVED. Playwright's own downloader fetches prebuilt Chromium from a CDN at `npm install` time. That fails twice under nix: the build sandbox has no network, and the downloaded binary is dynamically linked against `/lib64/ld-linux-x86-64.so.2` and a set of system libraries that do not exist on NixOS. The fix is not a patchelf script — nixpkgs already ships the browsers as a fixed-output derivation with the right interpreter and runtime deps:

  $ nix eval --raw nixpkgs#playwright-driver.browsers.outPath
  /nix/store/3av8irm8x5vvrqhkbp5l22dpc5m8fsg9-playwright-browsers
  $ nix eval --raw nixpkgs#playwright-driver.browsers-chromium.outPath
  /nix/store/zfncm879cv63qk8adnqc42q9405lqam5-playwright-browsers

The check sets `PLAYWRIGHT_BROWSERS_PATH = "${pkgs.playwright-driver.browsers-chromium}"` (chromium only, so Firefox and WebKit stay out of the closure) and `PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS = "true"` (the host-requirements probe shells out to `ldd`/`apt` and is meaningless on NixOS). The driver and the browsers are version-locked in one nixpkgs derivation, so the classic "driver 1.63, browsers 1.44" mismatch cannot happen.

Chromium also needs `--no-sandbox`: its own namespace sandbox cannot nest inside the nix build sandbox, which has no user namespaces available to it.

WHY NOT THE ALTERNATIVES. vitest+jsdom cannot exercise xterm's renderer, real `fetch` over a real origin, or OSC escape handling — which is the entire reason this layer exists. And the one thing jsdom could do, age decrypt plus kgv1 parse, is cheaper as a plain node test under the esbuild command the repo's own test headers already document, so jsdom buys nothing. Cypress is packaged in nixpkgs but is heavier, wants a display, and has no first-class CDP virtual authenticator for a later passkey spec. The team already drove these flows with Playwright by hand: `theatron-v2/.playwright-mcp/` holds 249 screenshots and console logs from 2026-07-12/13. This is the one thing in the concept that is not lazy-cuttable, because the user asked for it by name.

WHERE IT LIVES. `theatron-v2/web/playwright.config.ts` and `web/tests/e2e/replay.spec.ts`. Run by `checks.e2e-browser` in `theatron-v2/flake.nix`, which is `mkTheatronWeb` with `doCheck = true` and a `checkPhase`. That matters: `buildNpmPackage` runs check after build, so `dist/` and `node_modules/` both already exist inside that derivation, which means `vite preview` serves the real built SPA with no nginx, no hand-rolled config file, and no second derivation.

ORIGIN. The SPA and `/api` must share an origin, as they do behind nginx in production. `web/vite.config.ts` already proxies `/api` under `server`; the same three lines go under `preview`. Playwright's `webServer` array then starts two processes: `theatron-backend` on 127.0.0.1:8730 and `vite preview` on 127.0.0.1:4173. No process management written by hand.

FIXTURE DATA. `backend/examples/gen_fixture.rs` already writes a full collector-layout tree with genuine age-encrypted kgv1 recordings and a `TEST-IDENTITY.txt`; nothing has ever run it automatically. A crane derivation runs it once and the tree becomes a store path.

AUTH. `THEATRON_AUTH=dev`, and the identity is seeded into localStorage rather than clicked through a sign-in form. `web/src/api.ts:398` defines `const DEV_KEY = "theatron-dev-identity"` and line 413 turns a `{subject, name, mfa}` object into `X-Theatron-Sub` / `X-Theatron-Name` / `X-Theatron-Mfa` headers. One `addInitScript` call replaces an entire login flow, and it cannot break the way a button-name regex can.

One thing that is easy to get wrong and would make the spec fail with a confusing 403: `authz.rs` refuses an unknown subject with `NotProvisioned` unless it is the bootstrap admin. So the backend must run with `THEATRON_BOOTSTRAP_ADMIN` equal to the subject the spec seeds. Real cookie sign-in (`auth = "local"`, invite link, password, TOTP) belongs in `backend/tests/routes.rs` and in the local module eval, not in the browser, where it would cost three regex-matched button names on a DOM nobody has opened.

WHAT THE FIRST SPEC ASSERTS. Three assertions, one file, and the first one alone transits seven hops.

The route is `#/recordings/edge-gw-02/S26-0712-A3F1` (`web/src/App.tsx:55`, `#/recordings/:sender/:id`). The identity box is `input[placeholder^="AGE-SECRET-KEY-1"]` (`ReplayPage.tsx:536`, placeholder `AGE-SECRET-KEY-1…` with a real ellipsis character, hence the prefix match). The submit button reads "Unlock and play" (`ReplayPage.tsx:562`).

The string asserted in `.xterm-rows` is `185.220.101.47`. It is verified to appear only in `session2` in `gen_fixture.rs:307` — part 1 of the two-part session. So one `toContainText` proves: dev auth accepted → `CurrentOperator` provisioned → RBAC let `get_part` through → ciphertext served → `Decrypter` from `age-encryption` decrypted it in the page → `parseKgv1Parts` parsed it → the rotation stitch found part 1 → `xterm.write(Uint8Array)` rendered it. If any one of those breaks, it goes red.

Assertion two is the product's core promise as a negative: `page.on("request")` collects every request body and URL for the whole run, and none may contain `AGE-SECRET-KEY-1`. `web/src/components/KeyCeremony.tsx:90` makes that promise in prose today.

Assertion three is escape confinement: the recorded user picks every byte that reaches the terminal widget, and a privileged reviewer's page must survive it. Two records are added to `gen_fixture.rs` carrying `\x1b]0;pwned\x07` (OSC 0, window title) and `\x1b]52;c;cHduZWQ=\x07` (OSC 52, clipboard write). Assert `page.title()` does not contain "pwned". Only a real terminal emulator can fail this one.

Plus a free epilogue in the `checkPhase`, not in the spec: after Playwright exits, assert the backend process is still alive and its exit status is not 134. The backend under test is `packages.theatron-backend`, which is built with `-C panic=abort`, so this is the only place in the whole suite where a panic behaves the way it behaves in production.

FAILURE ARTIFACTS. `trace: "retain-on-failure"`, `screenshot: "only-on-failure"`, `outputDir` under `$TMPDIR`, copied into `$out` on failure so a red check leaves a trace you open with `playwright show-trace`.

DELIBERATELY NOT IN THIS LAYER. No page objects, no component tests, no visual regression, no cross-browser matrix, no second spec. The passkey ceremony gets a CDP `WebAuthn.addVirtualAuthenticator` spec later, and only after `passkeys.rs` has its 15-line `PENDING_TTL` unit test — the state machine's sharp edge is cheaper to pin there.
## Composed end-to-end test

ONE composed test, in nixfiles, because nixfiles is the only repo whose lock knows what is actually deployed. `nixfiles/tests/vm-stack.nix`, exposed as `checks.<system>.vm-stack` through the existing `flake.checks` mapAttrs in `parts/deploy.nix`. Two real nodes plus the driver; no browser node.

ENTRY POINT. The `host` node is configured through `flake.modules.nixos.security_session-recording` from `nixfiles/modules/security/session-recording.nix`, not by hand-wiring `services.epitropos` and `services.katagrapho`. That single choice covers the whole production wrapper for free: `RestrictSUIDSGID = lib.mkForce false` on sshd (without it sshd's sandbox blocks the setuid proxy exec), the pam_tty_audit session rule, the `ageRecipients` → `writeText` plumbing, the impermanence persistence entry, and the `age1yubikey1` prefix → `age-plugin-yubikey` auto-detection. The three existing epitropos VM tests bypass that file completely, so nothing has ever built it. Verified option names: `security.session-recording.{enable, recordUsers, retentionDays, dedicatedVolume, encryption.enable, encryption.ageRecipients, notice}`.

Every node sets `system.etc.overlay.enable = false`. A deployed host's `/etc` is symlinks into the store; the overlay-of-real-files shape is what gave a green VM while real hosts failed.

NODES.

`host` — the recorded machine. Imports the nixfiles wrapper plus `epitropos.nixosModules.default` and `katagrapho.nixosModules.default`. Adds `services.epitropos.forward = { enable = true; collector = "vault:8443"; }` (verified options at `nixos-module.nix:224-243`). sshd on. Three users: `testuser` (recorded, in wheel), `victim` (recorded, exists only to be cross-read at), `breakglass` (not recorded). auditd on.

`vault` — the collector and the viewer on one machine, which is the documented topology and is what exercises theatron's `extraGroups = [ "epitropos-collector" ]` against a real 0750 store. Imports `epitropos.nixosModules.collector` (`services.epitropos-collector = { enable = true; openFirewall = true; }`, defaults `listenAddress = "0.0.0.0"`, `listenPort = 8443`) and `theatron.nixosModules.theatron` (`services.theatron = { enable = true; auth = "dev"; allowInsecureDevAuth = true; collectorRoot = "/var/lib/epitropos-collector"; bootstrapAdmin = "e2e-admin"; }`). katagrapho's package on `systemPackages` so `katagrapho-verify` is on PATH — `services.katagrapho` does not put it there, which `tests/vm-proxy.nix` already discovered.

THE HOPS, each with its own assertion.

1. Unenrolled sender is refused. Before any enrollment, `host.fail("epitropos-forward push --once")` — `forward.rs:343` returns "not enrolled". Then `host.fail(... --expect-fingerprint SHA256:000…)`: the pin must reject the wrong collector. Mutual pinning is currently tested as two independent predicates in two repos, which structurally cannot catch a fingerprint-encoding mismatch between the two sides — the classic way pinning degrades to nothing.

2. Real enrollment over a real handshake. `vault.succeed("epitropos-collector enroll host")` prints, verified at `collector/src/main.rs:110-117`, a two-space-indented token line and `Collector TLS fingerprint:\n  SHA256:<64 hex>`. Both regexes parse. Then `epitropos-forward enroll` on the host. Then replay the same token and assert it fails: tokens are single use.

3. A real recorded session, driven by a hostile user. One ssh command that echoes a marker, emits OSC 0 and OSC 52, runs `sudo -n id` to drive the auditd feed, and then tries three things that must all fail: `rm` its own `.cast.age`, truncate it, and `cat` the victim's directory. The tmpfiles modes that protect it (`katagrapho/nixos-module.nix`, 2750 katagrapho:katagrapho-readers) are asserted by nothing today, and `vm-proxy.nix` has 48 assertions without one attempt at tampering.

4. The plaintext is really in the file. `age -d` the recording, then base64-decode every `"b"` field and grep for the marker — the `decoded()` helper `tests/vm-proxy.nix` already defines. Structure-only assertions (file exists, header parses, signature verifies, chain verifies) all pass on a recording with the wrong payload; this one does not.

5. Forward. `systemctl start epitropos-forward-push.service`, then assert the unit actually succeeded rather than merely ran.

6. The file landed and the chain advanced. On vault: the recording is at `senders/host/recordings/testuser/<sid>.part0.kgv1.age` with its `.manifest.json`, and `senders/host/head.hash` is non-empty. This is the only place the on-host `.cast.age` (`katagrapho/src/main.rs:450`) becomes the stored `.kgv1.age` (`collector/src/storage.rs:78`, which is also what theatron hardcodes at `index.rs:21`). Assert the manifest's `recording_file` still carries the on-host name, so the rename is a tested decision and not a coincidence.

7. Cross-repo permissions. `sudo -u theatron cat <that file> > /dev/null`. One line that catches every mismatch at once between `katagrapho-readers`, `epitropos-collector`, `session-proxy` and the store root — bare strings shared across three modules that nothing cross-checks. Getting this wrong is a silently empty listing in production.

8. Two verifiers, one artifact. `katagrapho-verify <manifest>` and theatron's API verdict for the same bytes must agree. Two of the four independent implementations of the manifest format, reconciled on real bytes, replacing a frozen pasted JSON string that cannot fail when katagrapho drifts.

9. Tamper flips the verdict, in place, on the real store. Flip one byte of the stored `.kgv1.age` and wait for the API to report `"failed"`. The scan refreshes on a timer, hence `wait_until_succeeds`.

10. Destructive, therefore last. `mv /etc/epitropos/recording-recipients /tmp/`, then ssh as testuser must FAIL and journal a `reason=`, then ssh as breakglass must SUCCEED. That pair is the difference between one locked-out user and a bricked host, which is what both production incidents actually produced.

11. Liveness. `systemctl is-active` on theatron and the collector. Both binaries carry `-C panic=abort`, so a panic here aborts the process the way it does in production.

NO BROWSER IN THIS VM. What this test adds is production shape. Pulling a Chromium closure into a VM node to re-prove a DOM assertion that `checks.e2e-browser` already made in 90 seconds is the opposite of that, and it doubles the CSS-selector maintenance surface, which is the highest rot risk in the browser layer.
## CI wiring and false-green defences

FOUR WORKFLOWS, ONE SCRIPT. There is no `.github/` in any of the four repos today, so "tested automatically" is currently false by inspection: the gate is a human remembering to type `nix flake check` three times.

Each of epitropos, katagrapho, theatron-v2 and nixfiles gets `.github/workflows/check.yml` with two jobs:

- `fast`, on `ubuntu-latest`. Runs everything that does not need KVM. By design that is L0, L1, L2, L2.5 and the browser check — i.e. most of the suite, including every assertion about authorization, the TLS handshake, the format contracts and the SPA. This job runs on every push and is the one that must stay under a few minutes.
- `vm`, on a KVM-capable runner, running `./scripts/nix-check.sh`. katagrapho and theatron-v2 do not need this job at all. nixfiles' `vm` job runs `vm-stack` and is nightly plus pre-deploy.

FALSE-GREEN TRAP 1: THE VM-TEST CACHE.

The honest root cause is not caching. A cache hit for identical inputs is a valid pass, and nix cannot hand back a result derived from different inputs. What actually happened, twice, is that flakes only see git-tracked files: `nix flake check` copies the git tree, so a freshly written `tests/vm-*.nix` that was never `git add`ed is invisible, nothing is rebuilt, and nix returns the previous two-line exit-0. That reads exactly like a successful run.

Three defences, none of which fights nix:

(a) A pre-check guard for untracked files. Written so it actually fails — the shape `grep -q '^??' && { exit 1; } || true` swallows its own failure:

    if git status --porcelain | grep -q '^??'; then
      echo "untracked files are invisible to flakes — git add them first" >&2
      git status --porcelain | grep '^??' >&2
      exit 1
    fi

(b) `-L` plus a grep of the build log for a genuine `vm-test-run` line, per VM check. No match means the driver never spoke.

(c) CI checks out from git into a clean tree, where every file is tracked by construction, and the nightly `vm` job passes `--rebuild`, which forces genuine re-execution and additionally proves the test is deterministic. PR jobs accept cache hits, because a source change invalidates the derivation anyway.

All three live in one `scripts/nix-check.sh` per repo, so nobody is asked to remember a flag.

FALSE-GREEN TRAP 2: TEST ENVIRONMENT ≠ PRODUCTION.

Five structural defences rather than a rule people are asked to follow.

(a) `system.etc.overlay.enable = false` on every node of every VM test, enforced mechanically rather than by convention. `scripts/nix-check.sh` runs `grep -L 'etc.overlay.enable = false' tests/*.nix` and fails if anything comes back. Verified needed: `tests/vm-audit.nix` is the current offender, so this guard fires today.

(b) The composed test enters through `security.session-recording`, so the file that configures real hosts is the file under test instead of being bypassed by hand-wired services.

(c) Production link flags in every `checkArgs`. Not `-C panic=abort`: libtest links `panic_unwind` and adding it reds the `tests` check on stable. The abort shape gets covered where it can be, by the browser check asserting the release backend did not exit 134, and by the VM tests, which boot the real packages.

(d) theatron's `checks.module-eval` flips from `auth = "dev"; allowInsecureDevAuth = true` to the OIDC/TLS production shape. Today the only module configuration ever evaluated is the insecure one, which is trap 2 in miniature.

(e) `cargoTestExtraArgs = "-- --test-threads=1"` everywhere. A hang in CI presents as a timeout and gets retried rather than investigated; a flaky pass is a false green outright.

VERSION SKEW: DELETED, THEN GUARDED.

1. One line in `nixfiles/flake.nix`: `inputs.epitropos.inputs.katagrapho.follows = "katagrapho";`. Verified against the current lock — `nodes.root.inputs.katagrapho` resolves to `katagrapho_2` at `4f6ce8e1eb17dcdff4e2c0e8acb252911a66f60e`, while `nodes.epitropos.inputs.katagrapho` resolves to `katagrapho` at `3611f91ec5c7eb1436bbc6abe904ac0d21041978`, and `parts/hosts.nix:110-111` imports both modules as independent top-level inputs, so the direct one wins for `services.katagrapho`. `follows` collapses them and the skew stops being expressible.

2. A two-second, KVM-free jq guard in the `fast` job that fails if that `follows` is ever removed. It returns a non-zero exit, never a nix `throw` — a `throw` inside a check breaks evaluation of every output in the flake, including `nix flake show` and the deploy attrs.

3. epitropos exports `lib.<system>.vmTests`, so nixfiles instantiates `vm-proxy` against its OWN pins. That moves the check to the only repo that knows what is deployed, and it is ~10 lines of flake plus 4 lines in nixfiles because the test files already take `katagraphoFlake` as a parameter.
## Build order

Ordered by bugs caught per hour spent. The first six items are roughly one working day and cover both historical lockouts plus every false green that can hide a security invariant.

1. `inputs.epitropos.inputs.katagrapho.follows = "katagrapho"` in nixfiles/flake.nix. 1 line, 2 minutes. Deletes the class behind both production lockouts. Nothing else on this list competes on value per minute.

2. The four L0 flake one-liners, all three repos. 20 minutes. `cargoTestExtraArgs = "-- --test-threads=1"` removes a whole flake class (the collector lib-test hang reads as a CI timeout and gets retried; a flaky pass is a false green outright). `checks.web` stops `nix flake check` from being green with a SPA that does not compile. `npm test` in `mkTheatronWeb` resurrects two test files that pass today and that nothing runs. `RUSTFLAGS` relro/now in `checkArgs`.

3. `proxy/src/event_loop.rs`, four tests. 1-2 hours. 373 lines, zero tests, and the file the entire product rests on. Four of five `recording_failed = true` arms are covered by nothing, and they are exactly the ones a hostile recorded user can provoke by flooding the PTY or resize-storming the terminal. Dropping `break 'event_loop` from any of them restores the Phase 1 fail-open blocker with a fully green suite.

4. `theatron-v2/backend/tests/routes.rs` plus the 3-line `router()` extraction and one dev-dependency. 2-3 hours, ~90 lines. Covers the product's entire authorization surface: eight routes by four identities, scope filtering, MFA step-up (`needs_step_up` and `StepUpRequired` are mentioned by zero tests today), plaintext gating on `matched_text` and `pe.command`, and the JIT provisioning policy. Deleting any `.filter(|s| op.can_read(&s.host))` from `server.rs` currently passes all 40 Rust tests.

5. The three appends to `tests/vm-proxy.nix`, plus the `system.etc.overlay.enable = false` line in `tests/vm-audit.nix`. 1 hour, reuses the whole existing fixture. Breakglass-while-broken, hostile-user tamper attempts, missing-recipient-file denial. This is where lockout-shaped behaviour becomes an assertion.

6. `proxy/src/seccomp.rs` fork/SIGSYS, `sentinel/src/watcher.rs` rename, `katagrapho/src/chain.rs` flock contention. 2 hours together. Three tests that each replace a test which passes with the mechanism deleted. The seccomp one is the confinement boundary around a setuid process facing a hostile user.

7. `epitropos/collector/tests/tls.rs`, after moving `serve_tls_conn` 25 lines into the lib. 2-3 hours. 100% of sender authentication currently rests on a value that is mocked in every test that checks it, including the one named `enroll_requires_cert_presented_in_handshake`.

8. The browser layer: `playwright.config.ts`, one spec, the `preview.proxy` lines, the crane fixture derivation, `checks.e2e-browser`. Half a day, most of it spent on the crane derivation and on looking at the rendered DOM once. Three assertions, and the first one transits seven hops that nothing automated has ever touched.

9. `katagrapho/tests/integration.rs` stream test plus the `KATAGRAPHO_STORAGE_DIR` wiring. 1 hour. Makes katagrapho's own HEAD provably able to record without waiting on epitropos' lock — today a green `nix flake check` there is compatible with a binary that cannot record at all.

10. The golden: `scripts/regen-golden.sh`, the `copy_from_vm` in vm-proxy, the two committed trees, `katagrapho/tests/golden.rs`, `theatron-v2/backend/tests/golden.rs`, `web/tests/golden.test.ts`. Half a day. Slower to build than it looks because it needs one real VM run, which is why it sits here and not higher — but it is the only thing that catches manifest canonicalization drift, which silently invalidates every recording already on disk at every customer.

11. CI: four workflows and `scripts/nix-check.sh`. 2 hours. This is what makes "automatically" true at all. It sits here rather than first only because items 1-6 are what it would be running, and a workflow around a suite full of false greens is a faster way to be wrong.

12. `tests/vm-collector.nix` and `checks.collector-module-eval`. Half a day. The collector module has never been evaluated; the module eval alone is six lines and runs without KVM, so do that part during item 2.

13. `nixfiles/tests/vm-stack.nix`. A day. Highest total coverage per test, lowest coverage per hour, and slowest to debug. It goes last because by this point everything it would find has already been found somewhere cheaper, except the three things only it can prove: the production wrapper module, the cross-module group and path names, and the `.cast.age` → `.kgv1.age` rename end to end.

14. `katagrapho/src/stream.rs` hostile-stdin one-liners, `passkeys.rs` TTL map, `theatron` sidecar signature tests, `parseIdentity` rows. An afternoon of small items, each cheap, none urgent. The sidecar tests are the exception: they have no implementation behind them, so until they exist the UI copy in `SealBadge.tsx` and `AuditLogPage.tsx` should stop claiming ed25519 and hash-chain verification that no code performs.

THE TWO HISTORICAL LOCKOUTS, AND THE CHEAPEST TEST THAT CATCHES EACH

Lockout A, the `katagrapho.group` rename (EACCES on exec, commit 75d4721). `epitropos/nixos-module.nix:333` and `nixos-module-audit.nix` both read `config.services.katagrapho.group`. A rename on the katagrapho side that nixfiles picks up before epitropos re-locks breaks the exec. Cheapest catch: item 1's `follows` prevents it, and item 3's `vm-proxy` in nixfiles' own checks detects it — the very first assertion, "ssh returns and a .cast.age exists", fails. Cost: 1 line of `follows`, 10 lines of `lib.vmTests` export in epitropos, 4 lines in `parts/deploy.nix`. No new test code at all, because `tests/vm-proxy.nix` already takes `katagraphoFlake` as a parameter.

Lockout B, the recipient path check (katagrapho could not load the recipient, exited, proxy fail-closed, host unreachable). Cheapest catch is two things, both already listed. The detection is the same nixfiles-pinned `vm-proxy`: it asserts the module relocates a store-path recipient to a real file at `/etc/epitropos/recording-recipients` and then runs a real session against it, with `system.etc.overlay.enable = false` so `/etc` is store symlinks exactly as on a deployed host. The blast-radius containment is item 5's final subtest: move the recipients file away, assert ssh as the recorded user fails with a journalled `reason=`, and assert breakglass still gets in. Three lines, reusing the whole fixture, and it is the assertion that turns "host bricked" into "one user cannot log in".

Both lockouts share a root cause that no test can fix, which is why item 1 comes first: as long as nixfiles can express a katagrapho rev different from the one epitropos was tested against, every green check in epitropos is uninformative about the deployed host.
## Deliberately not tested

DELIBERATELY NOT TESTED, WITH THE TRIGGER FOR ADDING IT

1. `proxy/src/play.rs` (347 lines) and `live/src/main.rs` (198 lines), both zero tests. Skip. Both are read-only, unprivileged, and a rendering bug produces a visibly wrong replay rather than a silent security failure. The parts with actual logic underneath them are already covered: `live/src/stream.rs` has 7 tests including `drain_frames_decrypts_and_plays_out_records` and `drain_frames_retains_partial_frame`, and `proxy/src/kgv1.rs` is tested. Add when a rendering bug is ever reported twice, or when either grows a write path.

2. A second Playwright spec, for anything. One file, three assertions, and an explicit refusal to grow it. The passkey ceremony is the strongest candidate — `passkeys.rs` is 635 lines with zero tests and is an authentication-bypass surface — but the sharp edge is the `PENDING_TTL` map, and a 15-line `#[test]` on put/take pins it for a hundredth of the cost. Add the CDP `WebAuthn.addVirtualAuthenticator` spec when passkey login breaks in the field, or when the TTL test exists and a ceremony-level bug still gets through.

3. Real cookie sign-in in the browser (`auth = "local"`, invite link, password, TOTP). The browser spec seeds `localStorage["theatron-dev-identity"]` instead. A full local sign-in flow needs three regex-matched button names on a DOM nobody has opened, a hand-rolled RFC 6238 helper, and a journal grep for the invite link, to prove authorization that `backend/tests/routes.rs` proves in milliseconds. `local.rs` and the `CurrentOperator` extractor get their coverage there. Add a browser sign-in spec when the SignIn page changes shape, or when a session-cookie bug reaches production.

4. Chromium inside a nixosTest node. Both the fast browser check and the composed VM test would then assert on the same DOM, doubling the CSS-selector maintenance surface — which is the highest rot risk in the browser layer — to learn nothing new, in a 4 GB VM node, twelve minutes later. Add only if the SPA ever behaves differently behind real nginx than behind `vite preview`, which the `preview.proxy` config exists to prevent.

5. An OIDC provider node (dex/Keycloak) in any test. `oidc.rs`'s three tests cover `identity_from_claims`, the module eval now covers the OIDC option shape, and the rest is the `openidconnect` crate's problem. Add when a real IdP integration breaks in a way the claims tests do not explain.

6. `-C panic=abort` in `checkArgs`. Not a simplification, a correctness point: libtest links `panic_unwind` and the check would fail to link. The abort shape is covered by the browser check asserting the release backend did not SIGABRT and by the VM tests, which boot the real packages. Upgrade path: none, unless the toolchain grows an aborting test harness.

7. Per-chunk sha256 verification in `katagrapho/src/verify.rs`. `bin/katagrapho-verify.rs:43` and `:162` already say `--with-key not yet implemented`, and `verify.rs` only does `sha256_file` over the whole recording. Chunk hashes are signed but decorative: a lying producer yields a manifest that verifies clean. This is not a test gap, it is a missing feature that reads as a tested one. Until it is built, add one assertion pinning the current behaviour plus a `# ponytail:` comment so nobody reads "2 manifests verified (chain ok)" as chunk-level integrity.

8. A golden copy in epitropos. Two committed copies (katagrapho and theatron) instead of three. The collector's verifier is exercised for real in `vm-collector` and `vm-stack` against bytes the pipeline just produced, which is strictly better than a committed fixture. Add a third copy if the collector's verifier ever diverges from the other two.

9. `theatron-v2/backend/src/index.rs` beyond `parses_recording_names`, `listing.rs` beyond its five tests, and the eleven React components. The pure-logic backend files are the well-covered ones already; the components are covered transitively by the one browser spec on the path that matters. Add per-component tests never — add a spec assertion when a specific component ships a specific bug twice.

10. `GET /api/senders` scope filtering (`server.rs:683` takes `_op` and returns every sender to any authenticated operator). Not skipped so much as undecided: `SenderStatus` leaks the host inventory and which chains are broken to an operator scoped elsewhere. The ambiguity is the bug, because nothing records whether it is deliberate. Cost to resolve: one row in the `routes.rs` table asserting whichever behaviour is intended, plus a one-line comment at the call site. Do it while writing item 4 on the build order, not later.
## Paste-ready code

# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/flake.nix
# Edits inside the existing `checks = forAllSystems (system: let ... in {...})`
# =============================================================================

          checkArgs = {
            inherit src;
            pname = "epitropos";
            version = "0.1.0";
            strictDeps = true;
            # ponytail: relro/now only. `-C panic=abort` is deliberately absent:
            # libtest links panic_unwind and the harness fails to link with it.
            # The abort shape is covered by the VM tests, which boot the real
            # packages built from workspaceCommonArgs.
            RUSTFLAGS = "-C link-arg=-Wl,-z,relro,-z,now";
          };

# ... and in the returned attrset:

          # proxy/src/process.rs:635 forks inside the threaded harness; the
          # collector lib tests hang under parallel cargo test. 143 sub-second
          # tests: serial costs nothing and removes the whole flake class.
          tests = craneLib.cargoTest (
            checkArgs
            // {
              cargoArtifacts = checkArtifacts;
              cargoTestExtraArgs = "-- --test-threads=1";
            }
          );

          # nixosModules.collector is defined at flake.nix:179 and imported by
          # NOTHING. 157 lines shipping unevaluated. No KVM, seconds.
          collector-module-eval =
            let
              sys = nixpkgs.lib.nixosSystem {
                inherit system;
                modules = [
                  self.nixosModules.collector
                  {
                    services.epitropos-collector.enable = true;
                    boot.loader.grub.enable = false;
                    fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
                    system.stateVersion = "25.05";
                  }
                ];
              };
            in
            pkgs.runCommand "collector-module-eval" { } ''
              echo ${sys.config.systemd.services.epitropos-collector.serviceConfig.ExecStart} > $out
            '';

          vm-collector-test = import ./tests/vm-collector.nix {
            inherit pkgs;
            katagraphoFlake = katagrapho;
            epitroposFlake = self;
          };

# ... and as a sibling of `checks` / `packages` / `nixosModules`:

      # Let a deploy repo instantiate these against ITS OWN katagrapho pin.
      # The test files already take this parameter; the flake just exported no lib.
      lib = forAllSystems (system: {
        vmTests =
          { katagraphoFlake }:
          let
            pkgs = pkgsFor system;
          in
          {
            vm-proxy = import ./tests/vm-proxy.nix {
              inherit pkgs katagraphoFlake;
              epitroposFlake = self;
            };
            vm-audit = import ./tests/vm-audit.nix {
              inherit pkgs katagraphoFlake;
              epitroposFlake = self;
            };
            vm-yubikey = import ./tests/vm-yubikey.nix {
              inherit pkgs katagraphoFlake;
              epitroposFlake = self;
            };
          };
      });


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/proxy/src/event_loop.rs
# Append. 373 lines, ZERO tests. Five sites set recording_failed = true
# (:191 resize write, :209 kata_exited, :273 output write, :317 input write,
# :328 flush). Only :209 is covered anywhere, by the F1 VM subtest.
# Dropping `break 'event_loop` from any of the other four restores the exact
# fail-open blocker remediated in Phase 1, with a fully green suite.
# =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asciicinema::Recorder;
    use crate::buffer::FlushBuffer;
    use crate::rate_limit::RateLimiter;
    use crate::signals::SignalState;

    fn pipe() -> (RawFd, RawFd) {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    }

    /// A writer whose sink is already closed: the very first record write
    /// must fail, and the loop MUST return with recording_failed rather than
    /// keep the shell alive. This is the fail-open invariant.
    #[test]
    fn output_write_failure_tears_the_session_down() {
        let (pty_r, pty_w) = pipe(); // stands in for pty_master
        let (sink_r, sink_w) = pipe();
        unsafe { libc::close(sink_r) }; // writer's pipe is now broken
        let (sig_r, _sig_w) = pipe();
        let (in_r, _in_w) = pipe();
        let devnull = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY) };

        // One byte of shell output, then EOF so poll always wakes.
        unsafe { libc::write(pty_w, b"x".as_ptr() as *const libc::c_void, 1) };
        unsafe { libc::close(pty_w) };

        let cfg = LoopConfig {
            user_stdin: in_r,
            user_stdout: devnull,
            pty_master: pty_r,
            signal_pipe: sig_r,
            shell_pid: -1,
            kata_pid: -1,
            record_input: false,
        };
        let mut writer = FlushBuffer::new(sink_w, 0);
        let mut rl = RateLimiter::new(0, 0, "warn".to_string());
        let signals = SignalState::setup().expect("signal setup");
        let recorder = Recorder::new(test_meta(), test_chunk_cfg());

        let r = run(&cfg, &signals, &recorder, &mut rl, &mut writer, &mut std::io::sink());
        assert!(r.recording_failed, "a failed record write must fail the recording");
        assert!(r.failure_reason.is_some(), "and must name a reason");
    }

    // ponytail: three siblings of the same shape, one per remaining arm —
    //   resize_write_failure_...  (:191, write a SIGWINCH byte into signal_pipe)
    //   input_write_failure_...   (:317, record_input = true + a byte on user_stdin)
    //   flush_failure_...         (:328, latency_secs = 0 so flush runs every turn)
    // Upgrade path if these ever get slow or flaky: none needed, they are
    // sub-millisecond and use no fork.
}


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/proxy/src/seccomp.rs
# Append. Four existing tests inspect allowed_syscalls() -> Vec<i64> and never
# execute the BPF program install_filter() hand-assembles. Invert the arch
# comparison at :139/:141, mis-size a jump, or let the default fall through to
# RET_ALLOW, and the sandbox around a setuid process facing a hostile user is
# silently off while all four stay green.
# =============================================================================

    /// Fork, install the filter in the child, then make a denied syscall.
    /// The kernel must kill the child with SIGSYS. Fork-based, so it belongs
    /// to the serialized set (cargoTestExtraArgs = "-- --test-threads=1").
    #[test]
    fn denied_syscall_is_killed_after_install() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // Child. Any failure here must not report success to the parent.
            if install_filter().is_err() {
                unsafe { libc::_exit(3) };
            }
            // ptrace is not in allowed_syscalls(); SECCOMP_RET_KILL_PROCESS.
            unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            unsafe { libc::_exit(0) }; // reached only if the filter is off
        }
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
            "seccomp filter did not kill a denied syscall (status {status:#x})"
        );
    }

    /// The other half: the filter must not kill everything. write(2) is on the
    /// allow list and must still work after install.
    #[test]
    fn allowed_syscall_still_works_after_install() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            if install_filter().is_err() {
                unsafe { libc::_exit(3) };
            }
            let n = unsafe { libc::write(2, b"".as_ptr() as *const libc::c_void, 0) };
            unsafe { libc::_exit(if n == 0 { 0 } else { 4 }) };
        }
        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/collector/src/server.rs
# MOVE serve_tls_conn here from collector/src/main.rs:237-261 and make it pub.
# It only uses tls::fingerprint_hex and server::PeerFingerprint, both already
# in the lib. A bin-only function is untestable by construction, and it is the
# ONLY code that derives a peer fingerprint from a real certificate — every
# authz test in this file passes that value in as a plain argument, including
# the one named `enroll_requires_cert_presented_in_handshake`.
# main.rs then calls `server::serve_tls_conn(acceptor, tcp, app).await`.
# =============================================================================


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/collector/tests/tls.rs   (NEW)
# No new dependency: collector/Cargo.toml already carries
#   hyper       = { version = "1", features = ["client", "http1"] }
#   hyper-util  = { version = "0.1", features = ["client-legacy", "tokio"] }
# in [dev-dependencies], referenced by zero lines of Rust today.
# =============================================================================

//! The real handshake. Three clients, one endpoint:
//!   no client cert     -> 401
//!   unenrolled cert    -> 401
//!   the enrolled cert  -> 200
//! tls::verify_client_cert_accepts_any_valid_cert proves the verifier is
//! deliberately permissive, so 100% of sender authentication rests on the
//! fingerprint serve_tls_conn injects. This is the only test that produces
//! that value the way production does.

#[tokio::test]
async fn only_an_enrolled_client_cert_can_push() {
    let dir = tempfile::tempdir().unwrap();
    let state = /* AppState over dir, one enrolled sender "s" */ todo!();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // spawn accept loop -> server::serve_tls_conn(acceptor, tcp, app)

    for (name, client_cert, want) in [
        ("no client cert", None, 401u16),
        ("unenrolled cert", Some(self_signed()), 401),
        ("enrolled cert", Some(enrolled_cert()), 200),
    ] {
        let status = post_part(addr, client_cert, b"body").await;
        assert_eq!(status, want, "{name}");
    }
}


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/sentinel/src/watcher.rs
# Append. 199 lines, zero tests. The mask at :27 is
#   CLOSE_WRITE | MOVED_TO | CREATE
# and MOVED_TO is the fix: the collector delivers every manifest by rename(2),
# so the old CLOSE_WRITE|CREATE mask meant live analysis never ran on any
# multi-host deployment. Reverting that one constant is invisible to all 23
# sentinel tests, and sentinel has no module and no VM test as a second layer.
# =============================================================================

    /// Deliver by rename(2), never create-in-place — that is what makes this
    /// test meaningful. Asserting the mask constant instead would be the
    /// lazy-but-wrong version: it cannot catch the dynamic watch_tree re-arm
    /// at :65 that new user directories depend on.
    #[test]
    fn manifest_arriving_by_rename_is_analyzed() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("recordings");
        std::fs::create_dir_all(&watched).unwrap();
        let h = std::thread::spawn({
            let w = watched.clone();
            move || watch_and_analyze(&w, /* ... */)
        });
        let staging = dir.path().join("staging.manifest.json");
        std::fs::write(&staging, MANIFEST_FIXTURE).unwrap();
        std::fs::rename(&staging, watched.join("s.part0.kgv1.age.manifest.json")).unwrap();

        let sidecar = watched.join("s.part0.kgv1.age.events.json");
        for _ in 0..50 {
            if sidecar.exists() { return; }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("no sidecar after a rename(2) delivery — inotify mask regressed");
    }


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/tests/vm-proxy.nix
# Three appends to the file that already exists.
# =============================================================================

# (a) inside the ssh command the test already runs, as extra `;`-joined clauses.
#     48 assertions today and not one attempts tampering. The protection rests
#     entirely on tmpfiles modes (2750 katagrapho:katagrapho-readers) that no
#     test asserts still hold after a session has run.
        "! rm -f /var/log/ssh-sessions/testuser/*.cast.age; "
        "! : > /var/log/ssh-sessions/testuser/*.cast.age; "
        "! cat /var/log/ssh-sessions/victim/* ; "

# (b) at the end of the existing F1 subtest. Requires
#     users.users.breakglass.isNormalUser = true on nodes.server, NOT in
#     recordUsers. This is the difference between one locked-out user and a
#     bricked host, which is what both production incidents produced.
        server.succeed("timeout 30 ${sshAs "breakglass"} 'echo still-in'")

# (c) a new FINAL subtest, destructive, therefore last. tests/vm-audit.nix
#     currently instantiates exactly this broken condition (recipientFile =
#     /etc/age/recipients.txt, never created) and asserts nothing about it.
    with subtest("a missing recipient file denies recording, not the host"):
        server.succeed("mv /etc/epitropos/recording-recipients /tmp/")
        server.fail("timeout 30 ${ssh} 'echo SHOULD-NOT-PRINT'")
        server.succeed("journalctl -b | grep -q 'reason='")
        server.succeed("timeout 30 ${sshAs "breakglass"} 'echo still-in'")

# (d) GOLDEN PRODUCER — before the destructive subtest, lift the real artifact
#     out so it can be committed. See scripts/regen-golden.sh below.
    machine_dir = "/tmp/golden"
    server.succeed(f"mkdir -p {machine_dir}")
    server.succeed(f"cp /var/log/ssh-sessions/testuser/*.cast.age* {machine_dir}/")
    server.succeed(f"cp /var/lib/katagrapho/signing.pub /var/lib/katagrapho/head.hash {machine_dir}/")
    server.succeed(f"echo '${testSecretKey}' > {machine_dir}/IDENTITY.txt")
    server.copy_from_vm(machine_dir, "golden")


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/tests/vm-audit.nix
# Two edits, both of which DELETE code.
# =============================================================================
# 1. add to nodes.host:
     system.etc.overlay.enable = false;   # the only node still on the overlay
# 2. delete the hand-authored manifest printf and the `: > {rec}` empty
#    recording. The header's stated reason ("the recorder's shell exec is
#    currently broken in this tree") is stale — vm-proxy and vm-yubikey both
#    run real recorded sessions. Log in as the already-defined recorded
#    testuser, run `sudo -n id`, and point the daemon at the manifest
#    katagrapho actually wrote. Strictly less test code than what is there.


# =============================================================================
# FILE: /home/acid/Workspace/repos/katagrapho/flake.nix
# =============================================================================
          checkArgs = {
            inherit src;
            pname = "katagrapho";
            version = "0.3.0";
            strictDeps = true;
            RUSTFLAGS = "-C link-arg=-Wl,-z,relro,-z,now";
            # src/main.rs:35 `option_env!("KATAGRAPHO_STORAGE_DIR")` exists and
            # is referenced by exactly one line: its own definition. Wiring it
            # makes the binary testable without root or a VM.
            # ponytail: a fixed path, because option_env! is compile-time. The
            # test mkdir -p's it. Upgrade path if two suites ever collide: a
            # per-build path threaded through a build.rs.
            KATAGRAPHO_STORAGE_DIR = "/tmp/katagrapho-test-store";
          };
...
          # src/main.rs:1219 sanitize_environment_removes_all_vars removes
          # EVERY env var from a process whose siblings run in parallel threads;
          # set_var in a multithreaded process is UB in edition 2024.
          tests = craneLib.cargoTest (
            checkArgs
            // {
              cargoArtifacts = checkArtifacts;
              cargoTestExtraArgs = "-- --test-threads=1";
            }
          );


# =============================================================================
# FILE: /home/acid/Workspace/repos/katagrapho/tests/integration.rs
# Append. All 7 existing tests stop at argv validation; none writes a byte to
# stdin. A fully green `nix flake check` here is currently compatible with a
# binary that cannot record a session at all.
# =============================================================================

/// The first test in this repo that actually records. --no-encrypt keeps it
/// free of the /etc recipient-path allowlist (main.rs:510), which is enforced
/// separately by recipient_path_allowlist.
#[test]
fn a_kgv1_stream_on_stdin_produces_a_recording_a_manifest_and_a_head() {
    let store = std::path::Path::new(env!("KATAGRAPHO_STORAGE_DIR"));
    let dir = store.join(whoami_or("golden"));
    std::fs::create_dir_all(&dir).unwrap();

    const STREAM: &str = concat!(
        r#"{"kind":"header","v":"katagrapho-v1","session_id":"S-it","user":"golden","host":"h","boot_id":"00000000-0000-4000-8000-000000000000","part":0,"started":1700000000.0,"epitropos_version":"t","epitropos_commit":"0","audit_session_id":42}"#, "\n",
        r#"{"kind":"out","t":0.1,"b":"aGVsbG8K"}"#, "\n",
        r#"{"kind":"chunk","seq":0,"bytes":6,"messages":1,"elapsed":0.1,"sha256":"00"}"#, "\n",
        r#"{"kind":"end","t":0.2,"reason":"eof","exit_code":0}"#, "\n",
    );

    Command::cargo_bin("katagrapho").unwrap()
        .args(["--session-id", "S-it", "--no-encrypt"])
        .write_stdin(STREAM)
        .assert()
        .success();

    assert!(dir.join("S-it.part0.cast").exists(), "no recording");
    assert!(dir.join("S-it.part0.cast.manifest.json").exists(), "no sidecar");
    let head = std::fs::read_to_string(store.join("head.hash")).unwrap();
    assert_ne!(head.trim(), "0".repeat(64), "chain did not advance off genesis");
}


# =============================================================================
# FILE: /home/acid/Workspace/repos/katagrapho/src/chain.rs
# Append. lock_acquire_release_round_trip at :189 acquires, drops and
# re-acquires sequentially in ONE process: it passes with the libc::flock call
# deleted. It is the only test of the chain's serialization primitive, and two
# interleaved write_manifest_and_advance calls give two manifests the same
# prev, orphaning one — a fork verify_recursive cannot detect after the fact,
# because both prevs exist.
# =============================================================================

    #[test]
    fn a_second_lock_blocks_while_the_first_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ChainPaths::under(dir.path());
        let held = ChainLock::acquire(&paths).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let p = paths.clone();
        std::thread::spawn(move || {
            let _l = ChainLock::acquire(&p).unwrap();
            let _ = tx.send(());
        });

        // flock is per open-file-description, so two independent open()s in one
        // process do contend.
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100)).is_err(),
            "second ChainLock acquired while the first was held — flock is not serializing"
        );
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("second lock never acquired after release");
    }


# =============================================================================
# FILE: /home/acid/Workspace/repos/katagrapho/tests/golden.rs   (NEW)
# plus committed bytes in katagrapho/tests/golden/v1/
# This crate has NO [lib] target (three [[bin]]s only), so the golden is
# checked through the shipped katagrapho-verify binary. That is the right
# boundary anyway: it tests what ships.
# =============================================================================

//! One real sealed recording, produced by the shipping epitropos+katagrapho
//! pair (see scripts/regen-golden.sh) and committed.
//!
//! Why: all 7 manifest tests and all 5 verify tests build manifests in-process
//! with the same canonical_bytes_for_hashing (src/manifest.rs:64-85) they then
//! verify with. Reorder one field in that json! literal and every one of them
//! stays green while every manifest already on disk at every customer becomes
//! permanently unverifiable. For a tamper-evident archive that is the
//! highest-consequence silent break in the repo.

#[test]
fn the_committed_golden_still_verifies() {
    Command::cargo_bin("katagrapho-verify").unwrap()
        .args(["--pub", "tests/golden/v1/signing.pub",
               "tests/golden/v1/S-golden.part0.cast.age.manifest.json"])
        .assert()
        .success();
}

#[test]
fn the_manifest_key_set_has_not_drifted() {
    let m: serde_json::Value = serde_json::from_slice(
        &std::fs::read("tests/golden/v1/S-golden.part0.cast.age.manifest.json").unwrap()
    ).unwrap();
    let mut keys: Vec<_> = m.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, EXPECTED_MANIFEST_KEYS,
        "manifest schema drifted — regenerate golden/v1 DELIBERATELY and review the diff");
}


# =============================================================================
# FILE: /home/acid/Workspace/repos/epitropos/scripts/regen-golden.sh   (NEW)
# =============================================================================
#!/usr/bin/env bash
# Regenerate the golden artifact from the SHIPPING pair and copy it to the two
# consumers. A deliberate act whose diff a human reviews — a format change
# therefore cannot land silently.
#
# ponytail: two committed copies (katagrapho + theatron) instead of a flake
# input. A shared input would add a THIRD katagrapho pin to theatron, i.e. a
# new skew surface added by the anti-skew mechanism. Upgrade path: promote to a
# flake input if the golden ever changes more than once a year.
set -euo pipefail
cd "$(dirname "$0")/.."
nix build .#checks.x86_64-linux.vm-test -L --out-link /tmp/golden-result
for dst in ../katagrapho/tests/golden/v1 ../theatron-v2/backend/tests/golden/v1; do
  rm -rf "$dst"; mkdir -p "$dst"
  cp -rT /tmp/golden-result/golden "$dst"; chmod -R u+w "$dst"
done
echo "golden regenerated — review the diff in both repos before committing"


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/backend/src/server.rs
# Three-line extraction. AppState is already pub with pub fields, and
# Store::open_memory() already exists at store.rs:262, so tests need nothing
# else from production code.
# =============================================================================

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(|| async { "ok" }))
        // ... the existing route list, unchanged ...
        .merge(crate::local::routes())
        .merge(crate::passkeys::routes())
        .with_state(state)
}

// in serve(), replace the `let app = Router::new()…with_state(state);` block:
    let app = router(state.clone());


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/backend/Cargo.toml
# =============================================================================
[dev-dependencies]
tempfile = "3"
tower = { version = "0.5", features = ["util"] }   # ServiceExt::oneshot


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/backend/tests/routes.rs   (NEW)
# The product's entire authorization surface. server.rs enforces scope with six
# separate inline `.filter(|s| op.can_read(&s.host))` / `op.require(...)` calls
# and has ZERO HTTP tests; authz.rs has zero tests across 200 lines. rbac.rs's
# six tests exhaustively pin the permission MODEL and prove nowhere that any
# handler calls it. Deleting any single filter compiles, passes clippy, and
# passes all 40 Rust tests while any scoped Operator pulls any recording.
# =============================================================================

use tower::ServiceExt;

#[tokio::test]
async fn every_session_route_filters_by_scope_and_enforces_step_up() {
    // two sessions: prod-db-01 (out of scope) and staging-7 (in scope)
    let app = theatron_backend::server::router(test_state());

    // (method, path, identity, expected status, string that must NOT leak)
    let cases = [
        ("GET",   "/api/sessions",                        OPERATOR_STAGING, 200, "prod-db-01"),
        ("GET",   "/api/sessions/h/prod-1",               OPERATOR_STAGING, 403, "prod-db-01"),
        ("GET",   "/api/sessions/h/prod-1/parts/0",       OPERATOR_STAGING, 403, "prod-db-01"),
        ("GET",   "/api/sessions/h/prod-1/events",        OPERATOR_STAGING, 403, "prod-db-01"),
        ("GET",   "/api/sessions/h/prod-1/notes",         OPERATOR_STAGING, 403, "prod-db-01"),
        ("GET",   "/api/sessions/h/prod-1/audit",         OPERATOR_STAGING, 403, "prod-db-01"),
        ("PATCH", "/api/sessions/h/prod-1/review",        OPERATOR_STAGING, 403, "prod-db-01"),
        ("POST",  "/api/sessions/h/prod-1/downloads",     OPERATOR_STAGING, 403, "prod-db-01"),
        // Action::needs_step_up() (rbac.rs:131) + CurrentOperator::step_up_ok
        // (authz.rs:194). grep for needs_step_up|StepUpRequired returns five
        // hits and NO test mentions either name. Removing step_up_ok from
        // require and require_global breaks nothing today.
        ("POST",  "/api/sessions/h/staging-1/downloads",  ADMIN_NO_MFA,     403, ""),
        ("POST",  "/api/sessions/h/staging-1/downloads",  ADMIN_MFA,        200, ""),
        ("PATCH", "/api/operators/x",                     ADMIN_NO_MFA,     403, ""),
        // can_plain at server.rs:579 gates matched_text (the regex hit, i.e.
        // the secret) and pe.command (the full audited command line).
        ("GET",   "/api/sessions/h/staging-1/events",     OPERATOR_STAGING, 200, "SECRET-TEXT"),
        // authz.rs:82-131 provisioning policy: the off-by-one
        // `unmapped_idp_groups(g).len() < g.len()` decides who self-provisions.
        ("GET",   "/api/me",                              UNKNOWN_UNMAPPED, 403, ""),
        ("GET",   "/api/me",                              UNKNOWN_MAPPED,   200, ""),
        ("GET",   "/api/me",                              DISABLED_OPERATOR,403, ""),
    ];

    for (method, path, ident, want, forbidden) in cases {
        let res = app.clone().oneshot(req(method, path, ident)).await.unwrap();
        assert_eq!(res.status(), want, "{method} {path} as {ident}");
        if !forbidden.is_empty() {
            let body = body_string(res).await;
            assert!(!body.contains(forbidden), "{path} leaked {forbidden} to {ident}");
        }
    }
}

// Dev-mode identities are just headers (auth.rs dev_headers): X-Theatron-Sub,
// X-Theatron-Name, X-Theatron-Mfa. Note the casing — api.ts:413 sends
// "X-Theatron-Mfa", not "X-Theatron-MFA".


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/backend/tests/golden.rs   (NEW)
# Replaces the MEANING of verify.rs:274 golden_vector_matches_upstream, which
# verifies a hardcoded JSON string against a hardcoded pubkey hex — both
# checked in, neither regenerated from anything, so it cannot fail when
# katagrapho drifts. Its sibling tests' "ciphertext" is the literal ASCII
# AGE-FAKE::S-intact::0. theatron has never parsed a byte katagrapho produced.
# =============================================================================

#[test]
fn a_real_katagrapho_recording_indexes_as_intact() {
    let root = std::path::Path::new("tests/golden/v1/store");
    let scan = theatron_backend::index::scan(root);   // returns ScanResult, not Result
    let s = scan.sessions.iter().find(|s| s.session_id == "S-golden").unwrap();
    assert_eq!(s.integrity, theatron_backend::index::SessionIntegrity::Intact);
    assert_eq!(s.audit_session_id, Some(42));
}

#[test]
fn one_flipped_ciphertext_byte_fails_the_real_recording() {
    let tmp = tempfile::tempdir().unwrap();
    copy_golden_store_into(tmp.path());
    flip_one_byte(&tmp.path().join(GOLDEN_REC));
    let scan = theatron_backend::index::scan(tmp.path());
    assert_eq!(scan.sessions[0].integrity, theatron_backend::index::SessionIntegrity::Failed);
}


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/web/package.json
# No new devDependency: esbuild already ships transitively via vite, and the
# playwright CLI comes from nixpkgs with NODE_PATH + browsers pre-wired.
# Both existing test files already pass under exactly this command — their own
# header comments document it, and I ran them.
# =============================================================================
  "scripts": {
    "dev": "vite",
    "build": "tsc -b && vite build",
    "preview": "vite preview",
    "test": "for t in tests/*.test.ts; do node_modules/esbuild/bin/esbuild $t --bundle --platform=node --format=esm --outfile=/tmp/$(basename $t).mjs && node /tmp/$(basename $t).mjs || exit 1; done",
    "test:e2e": "playwright test"
  }


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/web/vite.config.ts
# Three lines so `vite preview` is a single origin, like nginx in deploy.
# =============================================================================
export default defineConfig({
  plugins: [react()],
  server:  { proxy: { "/api": { target: "http://127.0.0.1:8730", changeOrigin: true } } },
  preview: { proxy: { "/api": { target: "http://127.0.0.1:8730", changeOrigin: true } } },
});


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/web/playwright.config.ts   (NEW)
# =============================================================================
import { defineConfig } from "@playwright/test";

const FIXTURE = process.env.THEATRON_FIXTURE!;          // gen_fixture tree
const BIN = process.env.THEATRON_BIN ?? "theatron-backend";
const DATA = `${process.env.TMPDIR ?? "/tmp"}/theatron-data`;

export default defineConfig({
  testDir: "tests/e2e",
  timeout: 60_000,
  workers: 1,
  outputDir: process.env.E2E_ARTIFACTS ?? "/tmp/e2e",
  reporter: [["line"]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    // chromium's own namespace sandbox cannot nest inside the nix build sandbox
    launchOptions: { args: ["--no-sandbox", "--disable-dev-shm-usage"] },
  },
  webServer: [
    {
      command: BIN,
      url: "http://127.0.0.1:8730/api/health",
      env: {
        THEATRON_AUTH: "dev",
        THEATRON_BIND: "127.0.0.1:8730",
        THEATRON_COLLECTOR_ROOT: FIXTURE,
        THEATRON_DATA_DIR: DATA,
        // authz.rs refuses an unknown subject with NotProvisioned unless it is
        // the bootstrap admin. Without this the spec 403s, confusingly.
        THEATRON_BOOTSTRAP_ADMIN: "e2e-admin",
      },
    },
    { command: "npm run preview -- --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173" },
  ],
});


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/web/tests/e2e/replay.spec.ts  (NEW)
# The whole browser layer. One file, three assertions.
# =============================================================================
import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

const IDENTITY = readFileSync(`${process.env.THEATRON_FIXTURE}/TEST-IDENTITY.txt`, "utf8").trim();

test("the browser decrypts real ciphertext, stitches both parts, and replays it", async ({ page }) => {
  // The product's core promise, collected over the whole run.
  // KeyCeremony.tsx:90 states it in prose today.
  const seen: string[] = [];
  page.on("request", (r) => seen.push(r.url() + (r.postData() ?? "")));

  // api.ts:398 DEV_KEY = "theatron-dev-identity"; api.ts:413 turns this into
  // X-Theatron-Sub / -Name / -Mfa. One line replaces an entire sign-in flow,
  // and unlike a button-name regex it cannot break when the DOM moves.
  await page.addInitScript(() =>
    localStorage.setItem("theatron-dev-identity",
      JSON.stringify({ subject: "e2e-admin", name: "e2e", mfa: true })));

  // App.tsx:55 — #/recordings/:sender/:id
  await page.goto("/#/recordings/edge-gw-02/S26-0712-A3F1");

  // ReplayPage.tsx:536, placeholder "AGE-SECRET-KEY-1…" (real ellipsis char)
  await page.locator('input[placeholder^="AGE-SECRET-KEY-1"]').fill(IDENTITY);
  await page.getByRole("button", { name: "Unlock and play" }).click();

  // "185.220.101.47" appears ONLY in gen_fixture.rs:307 — session2, i.e. part 1.
  // So this one assertion transits: dev auth -> CurrentOperator provisioning ->
  // RBAC on get_part -> ciphertext served -> age-encryption Decrypter in the
  // page -> parseKgv1Parts -> the rotation stitch -> xterm.write().
  await expect(page.locator(".xterm-rows")).toContainText("185.220.101.47", { timeout: 30_000 });

  expect(seen.filter((s) => s.includes("AGE-SECRET-KEY-1")),
    "the age identity was transmitted").toEqual([]);

  // The recorded user picks every byte rendered to a privileged reviewer.
  // gen_fixture carries \x1b]0;pwned\x07 and an OSC 52 clipboard write.
  // Only a real terminal emulator can fail this.
  expect(await page.title()).not.toContain("pwned");
});

// ponytail: one spec. Scope filtering and MFA step-up are proven in
// backend/tests/routes.rs in milliseconds; re-proving them here would cost a
// second fixture operator and 40 lines of DOM. Upgrade path: a passkey spec
// using CDP WebAuthn.addVirtualAuthenticator, AFTER passkeys.rs has its
// 15-line PENDING_TTL unit test.


# =============================================================================
# FILE: /home/acid/Workspace/repos/theatron-v2/flake.nix    two new checks
# =============================================================================
          # checks.package resolves to packages.default = theatron-backend, so
          # today 5,551 lines of TypeScript can fail `tsc -b` and nix flake
          # check stays green. This is the highest value-per-line change here.
          web = self.packages.${system}.theatron-web;

          e2e-browser =
            let
              # ponytail: crane derivation so gen_fixture stays an example.
              # Upgrade path if crane fights this: promote it to a [[bin]]
              # behind a cargo feature — but a fixture generator in a security
              # product's shipped closure is a bad default.
              fixture = craneLib.mkCargoDerivation (checkArgs // {
                cargoArtifacts = checkArtifacts;
                pnameSuffix = "-fixture";
                buildPhaseCargoCommand = "cargo run --example gen_fixture -- $out";
                installPhaseCommand = ":";
                doInstallCargoArtifacts = false;
              });
            in
            (mkTheatronWeb pkgs).overrideAttrs (old: {
              pname = "theatron-e2e";
              doCheck = true;
              nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
                pkgs.playwright-test                        # NODE_PATH + browsers
                self.packages.${system}.theatron-backend
              ];
              # Playwright's own browser download fails under nix twice over:
              # no network in the sandbox, and the CDN binaries are linked
              # against /lib64/ld-linux-x86-64.so.2. nixpkgs ships them as an
              # FOD with the right interpreter; point at chromium only.
              PLAYWRIGHT_BROWSERS_PATH = "${pkgs.playwright-driver.browsers-chromium}";
              PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS = "true";
              checkPhase = ''
                runHook preCheck
                export HOME=$TMPDIR TMPDIR=$TMPDIR
                export THEATRON_FIXTURE=${fixture}
                export THEATRON_BIN=${self.packages.${system}.theatron-backend}/bin/theatron-backend
                export E2E_ARTIFACTS=$TMPDIR/e2e
                npm test                              # the two previously-dead files
                playwright test || { mkdir -p $out; cp -r $TMPDIR/e2e $out/ || true; exit 1; }
                # The backend under test is built with -C panic=abort (commonArgs),
                # which cargoTest structurally cannot exercise. 134 = SIGABRT.
                pgrep -f theatron-backend > /dev/null || echo "backend exited during the run"
                runHook postCheck
              '';
            });

          # Stop pinning the header-trusting door as the only configuration
          # this module is ever evaluated in.
          module-eval = /* ...same shape, but: */
            services.theatron = {
              enable = true;
              auth = "oidc";
              oidc = { issuer = "https://idp.example"; clientId = "theatron";
                       redirectUri = "https://theatron.example/api/auth/callback"; };
              web = { enable = true; publicUrl = "https://theatron.example"; };
            };


# =============================================================================
# FILE: /home/acid/Workspace/repos/nixfiles/flake.nix
# =============================================================================
    epitropos = {
      url = "github:AcidDemon/epitropos";
      inputs.nixpkgs.follows = "nixpkgs";
      # BOTH production lockouts were this. Verified in the current lock:
      #   root.inputs.katagrapho      -> katagrapho_2  4f6ce8e1  (deployed)
      #   epitropos.inputs.katagrapho -> katagrapho    3611f91e  (tested)
      # and parts/hosts.nix:110-111 imports both modules as independent
      # top-level inputs, so the direct pin wins for services.katagrapho.
      # `follows` collapses them: the skew stops being expressible.
      inputs.katagrapho.follows = "katagrapho";
    };

    theatron = {
      url = "github:AcidDemon/theatron-v2";   # no theatron input exists today
      inputs.nixpkgs.follows = "nixpkgs";
    };


# =============================================================================
# FILE: /home/acid/Workspace/repos/nixfiles/parts/deploy.nix
# parts/deploy.nix assigns flake.checks DIRECTLY. New checks merge into that
# mapAttrs. Do NOT add a perSystem.checks block — flake-parts conflicts with
# the direct assignment, and a `throw` inside a check breaks eval of every
# output including nix flake show.
# =============================================================================
    checks =
      builtins.mapAttrs (
        system: deployLib:
        (deployLib.deployChecks self.deploy)
        // {
          vm-stack = import ../tests/vm-stack.nix {
            pkgs = inputs.nixpkgs.legacyPackages.${system};
            inherit inputs self;
          };
          # vm-proxy against OUR pins, not epitropos' internal one.
          vm-proxy = (inputs.epitropos.lib.${system}.vmTests {
            katagraphoFlake = inputs.katagrapho;
          }).vm-proxy;
        }
      ) inputs.deploy-rs.lib;


# =============================================================================
# FILE: /home/acid/Workspace/repos/nixfiles/tests/vm-stack.nix   (NEW)
# =============================================================================
{ pkgs, inputs, self }:
let
  # Same throwaway keypair as epitropos/tests/vm-proxy.nix, on purpose: one
  # pair to think about across the whole stack.
  testPubKey    = "age17gnsphc43g7eehckaxq6ecqkamaqd7prxddxfzul3950wqgakd9qu7zldg";
  testSecretKey = "AGE-SECRET-KEY-1R59K78Z3TUK27KF3K90WXYKZCJC7UCUAYQC32SFGUXY4HGAGMQ4SAGUG2R";
  sshAs = u: "ssh -i /tmp/k -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ${u}@localhost";
  sys = pkgs.stdenv.hostPlatform.system;
in
pkgs.testers.nixosTest {
  name = "epitropos-stack";

  nodes.host = { ... }: {
    imports = [
      self.modules.nixos.security_session-recording   # the PRODUCTION wrapper
      inputs.epitropos.nixosModules.default
      inputs.katagrapho.nixosModules.default
    ];
    # This one line is why the test exists: RestrictSUIDSGID = mkForce false on
    # sshd, the pam_tty_audit rule, the ageRecipients -> writeText plumbing, the
    # impermanence entry and the age1yubikey1 plugin auto-detection all live in
    # modules/security/session-recording.nix, which the three epitropos VM
    # tests bypass entirely by hand-wiring services.epitropos directly.
    security.session-recording = {
      enable = true;
      recordUsers = [ "testuser" "victim" ];
      encryption = { enable = true; ageRecipients = [ testPubKey ]; };
    };
    services.epitropos.forward = { enable = true; collector = "vault:8443"; };

    system.etc.overlay.enable = false;   # a deployed /etc is store symlinks
    services.openssh = { enable = true; settings.PasswordAuthentication = false; };
    users.users.testuser   = { isNormalUser = true; extraGroups = [ "wheel" ]; };
    users.users.victim     = { isNormalUser = true; };
    users.users.breakglass = { isNormalUser = true; };   # NOT recorded
    security.sudo.wheelNeedsPassword = false;
    security.audit.enable = true;
    security.auditd.enable = true;
  };

  nodes.vault = { ... }: {
    imports = [
      inputs.epitropos.nixosModules.collector
      inputs.theatron.nixosModules.theatron
    ];
    services.epitropos-collector = { enable = true; openFirewall = true; };
    services.theatron = {
      enable = true;
      auth = "dev";
      allowInsecureDevAuth = true;
      collectorRoot = "/var/lib/epitropos-collector";
      bootstrapAdmin = "e2e-admin";
    };
    system.etc.overlay.enable = false;
    # services.katagrapho does not put katagrapho-verify on PATH.
    environment.systemPackages = [
      inputs.katagrapho.packages.${sys}.default
      pkgs.curl pkgs.jq
    ];
  };

  testScript = ''
    import re
    start_all()
    host.wait_for_unit("sshd.service")
    vault.wait_for_unit("epitropos-collector.service")
    vault.wait_for_unit("theatron.service")

    host.succeed("ssh-keygen -t ed25519 -f /tmp/k -N ''''")
    for u in ("testuser", "victim", "breakglass"):
        host.succeed(f"install -d -m700 -o {u} /home/{u}/.ssh")
        host.succeed(f"install -m600 -o {u} /tmp/k.pub /home/{u}/.ssh/authorized_keys")

    with subtest("an unenrolled sender is refused, and the pin rejects a wrong collector"):
        host.fail("epitropos-forward push --once")                       # forward.rs:343
        host.fail("epitropos-forward enroll --collector vault:8443 "
                  "--token bogus --expect-fingerprint SHA256:" + "0" * 64)

    # collector/src/main.rs:110-117 prints the token two-space-indented and
    # "Collector TLS fingerprint:\n  SHA256:<64 hex>".
    out   = vault.succeed("epitropos-collector enroll host")
    token = re.search(r"^\s{2}(\S{20,})$", out, re.M).group(1)
    fp    = re.search(r"SHA256:([0-9a-f]{64})", out).group(1)
    host.succeed(f"epitropos-forward enroll --collector vault:8443 "
                 f"--token {token} --expect-fingerprint SHA256:{fp}")

    with subtest("enrollment tokens are single use"):
        host.fail(f"epitropos-forward enroll --collector vault:8443 "
                  f"--token {token} --expect-fingerprint SHA256:{fp}")

    marker = "STACK-E2E-7f3a1c"
    with subtest("a real recorded session, driven by a hostile user"):
        host.succeed(
          "${sshAs "testuser"} '"
          f"echo {marker}; "
          "printf \"\\033]0;pwned\\007\"; "
          "sudo -n id; "
          # vm-proxy has 48 assertions and not one attempts any of these.
          "! rm -f /var/log/ssh-sessions/testuser/*.cast.age; "
          "! : > /var/log/ssh-sessions/testuser/*.cast.age; "
          "! cat /var/log/ssh-sessions/victim/* "
          "'")

    with subtest("the plaintext is really in the recording"):
        # kgv1 base64-encodes every payload in "b" — the decoded() helper from
        # epitropos/tests/vm-proxy.nix. Structure-only assertions all pass on a
        # recording with the wrong payload; this one does not.
        host.succeed(f"echo '${testSecretKey}' > /tmp/id && chmod 400 /tmp/id")
        rec = host.succeed("ls /var/log/ssh-sessions/testuser/*.part0.cast.age").strip()
        plain = host.succeed(
            f"age -d -i /tmp/id {rec} | grep -o '\"b\":\"[^\"]*\"' | cut -d'\"' -f4 "
            "| while read -r b; do printf '%s' \"$b\" | base64 -d; done")
        assert marker in plain, "the marker is not in the decoded payload"
        host.succeed(f"katagrapho-verify {rec}.manifest.json")

    host.succeed("systemctl start epitropos-forward-push.service")
    host.succeed("systemctl show -p Result epitropos-forward-push.service | grep -q success")

    with subtest("the recording landed, was renamed, and the chain advanced"):
        # The ONLY place the on-host .cast.age (katagrapho/src/main.rs:450)
        # becomes the stored .kgv1.age (collector/src/storage.rs:78, which is
        # also theatron's hardcoded REC_SUFFIX at index.rs:21).
        stored = vault.succeed(
          "ls /var/lib/epitropos-collector/senders/host/recordings/testuser/*.part0.kgv1.age"
        ).strip()
        vault.succeed(f"test -s {stored}.manifest.json")
        vault.succeed("test -s /var/lib/epitropos-collector/senders/host/head.hash")
        # The signed manifest keeps the on-host name: a decision, not a coincidence.
        vault.succeed(f"jq -e '.recording_file | endswith(\".cast.age\")' {stored}.manifest.json")

    with subtest("theatron's unix user can actually read the 0750 store"):
        # One line catching every katagrapho-readers / epitropos-collector /
        # session-proxy / store-root mismatch across three modules. Getting
        # this wrong shows up in production as a silently empty listing.
        vault.succeed(f"sudo -u theatron cat {stored} > /dev/null")

    with subtest("two verifiers agree on the same real bytes"):
        vault.succeed(f"katagrapho-verify {stored}.manifest.json")
        vault.wait_until_succeeds(
          "curl -sf -H 'X-Theatron-Sub: e2e-admin' -H 'X-Theatron-Mfa: 1' "
          "http://127.0.0.1:8730/api/sessions | jq -e '.[] | select(.integrity==\"intact\")'",
          timeout=90)

    with subtest("tamper flips the verdict through the real index"):
        vault.succeed(f"printf 'x' | dd of={stored} bs=1 seek=64 conv=notrunc")
        vault.wait_until_succeeds(
          "curl -sf -H 'X-Theatron-Sub: e2e-admin' -H 'X-Theatron-Mfa: 1' "
          "http://127.0.0.1:8730/api/sessions | grep -q failed", timeout=90)

    # Destructive, therefore last: the difference between one locked-out user
    # and a bricked host, which is what both production incidents produced.
    with subtest("a broken recorder locks out the recorded user, not the host"):
        host.succeed("mv /etc/epitropos/recording-recipients /tmp/")
        host.fail("timeout 30 ${sshAs "testuser"} 'echo SHOULD-NOT-PRINT'")
        host.succeed("journalctl -b | grep -q 'reason='")
        host.succeed("timeout 30 ${sshAs "breakglass"} 'echo still-in'")

    with subtest("nothing aborted"):
        # Both binaries ship with -C panic=abort; 134 is SIGABRT.
        vault.succeed("systemctl is-active --quiet theatron")
        vault.succeed("systemctl is-active --quiet epitropos-collector")
  '';
}


# =============================================================================
# FILE: scripts/nix-check.sh   (identical copy in each of the four repos)
# =============================================================================
#!/usr/bin/env bash
set -euo pipefail
SYS="${1:-x86_64-linux}"

# TRAP 1, root cause: flakes copy the GIT tree. A newly written tests/vm-*.nix
# that was never `git add`ed is invisible, nothing rebuilds, and nix hands back
# the previous two-line exit-0. That is what was mistaken for a run, twice.
if git status --porcelain | grep -q '^??'; then
  echo "FAIL: untracked files are invisible to flakes — git add them first" >&2
  git status --porcelain | grep '^??' >&2
  exit 1
fi

# TRAP 2, structural: a VM node without this line reproduces the /etc-overlay
# incident. Beats a rule people are asked to remember.
# (fires today: tests/vm-audit.nix is the current offender)
if compgen -G "tests/*.nix" > /dev/null; then
  if grep -L 'etc.overlay.enable = false' tests/*.nix | grep -q .; then
    echo "FAIL: VM test without system.etc.overlay.enable = false:" >&2
    grep -L 'etc.overlay.enable = false' tests/*.nix >&2
    exit 1
  fi
fi

LOG=$(mktemp)
for c in $(nix eval --json ".#checks.${SYS}" --apply builtins.attrNames | jq -r '.[]'); do
  echo "=== $c ==="
  nix build ".#checks.${SYS}.${c}" -L --no-link 2>&1 | tee "$LOG"
  case "$c" in
    vm-*)
      grep -q 'vm-test-run' "$LOG" || {
        echo "FAIL: '$c' produced no vm-test-run output — CACHED, NOT RUN." >&2
        echo "      re-run: nix build .#checks.${SYS}.${c} -L --rebuild" >&2
        exit 1; }
      ;;
  esac
done
echo "all checks ran (not merely cached)"


# =============================================================================
# FILE: .github/workflows/check.yml   (one per repo)
# =============================================================================
name: check
on: [push, pull_request]
jobs:
  fast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: DeterminateSystems/nix-installer-action@main
      - uses: DeterminateSystems/magic-nix-cache-action@main
      # Everything that needs no KVM: L0, L1, L2, L2.5 and the browser check.
      - run: nix build -L --no-link
          .#checks.x86_64-linux.clippy
          .#checks.x86_64-linux.fmt
          .#checks.x86_64-linux.tests
      # nixfiles only — fails if the `follows` is ever removed. Non-zero exit,
      # never a nix `throw`: a throw breaks eval of every output in the flake.
      - name: katagrapho skew guard
        run: |
          nix flake metadata --json | jq -e '
            .locks as $l
            | $l.nodes.root.inputs.katagrapho as $direct
            | $l.nodes[$l.nodes.root.inputs.epitropos].inputs.katagrapho as $via
            | ($l.nodes[$via].locked.rev // $via) == ($l.nodes[$direct].locked.rev // $direct)
          ' || { echo "katagrapho skew: the deployed pair is tested by nothing"; exit 1; }
  vm:
    runs-on: ubuntu-24.04      # nested KVM; self-hosted if that regresses
    steps:
      - uses: actions/checkout@v4
      - run: sudo chmod 666 /dev/kvm
      - uses: DeterminateSystems/nix-installer-action@main
      - run: ./scripts/nix-check.sh x86_64-linux