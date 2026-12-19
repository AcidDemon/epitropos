# NixOS VM test for epitropos + katagrapho integration.
# Run with: nix build .#checks.x86_64-linux.vm-test
{ pkgs, katagraphoFlake, epitroposFlake }:
let
  sshOpts = "-i /tmp/test-key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null";
  ssh = "ssh ${sshOpts} testuser@localhost";
  # sshd allocates a terminal: the PTY session, not the pipe one.
  sshTty = "ssh -tt ${sshOpts} testuser@localhost";
  # Fixed throwaway keypair, generated for this test only. The public half is
  # baked into the store so the test covers the module's store-path
  # recipientFile plumbing (install to /etc/epitropos); a runtime-generated
  # key could only ever exercise the /etc passthrough case.
  testPubKey = "age17gnsphc43g7eehckaxq6ecqkamaqd7prxddxfzul3950wqgakd9qu7zldg";
  testSecretKey = "AGE-SECRET-KEY-1R59K78Z3TUK27KF3K90WXYKZCJC7UCUAYQC32SFGUXY4HGAGMQ4SAGUG2R";
in
pkgs.testers.nixosTest {
  name = "epitropos-session-recording";

  nodes.server = { config, pkgs, ... }: {
    imports = [
      katagraphoFlake.nixosModules.default
      epitroposFlake.nixosModules.default
    ];

    services.katagrapho = {
      enable = true;
      encryption = {
        required = true;
        recipientFile = "/etc/age/recipients.txt";
      };
    };

    services.epitropos = {
      enable = true;
      encryption = {
        enable = true;
        # Store path on purpose: the module must relocate it to
        # /etc/epitropos/recording-recipients or katagrapho rejects it.
        recipientFile = pkgs.writeText "test-recipients" testPubKey;
      };
      recordUsers = [ "testuser" ];
      # Every session below also writes a live mirror, so its removal at
      # session end runs under the proxy's real seccomp filter.
      live = {
        enable = true;
        recipientFile = pkgs.writeText "test-live-recipient" testPubKey;
      };
      shell.default = "/run/current-system/sw/bin/bash";
      failPolicy.default = "closed";
    };

    # Materialize /etc as symlinks into the store (not the newer overlay of
    # real files) so the recipient file at /etc/epitropos/recording-recipients
    # is a store symlink, exactly as on a deployed host. This is what a naive
    # canonicalize-then-allowlist check in katagrapho gets wrong.
    system.etc.overlay.enable = false;

    services.openssh = {
      enable = true;
      settings.PasswordAuthentication = false;
    };

    # A recorded session is where privileged work happens: sudo must work in it.
    security.sudo.extraRules = [
      {
        users = [ "testuser" ];
        commands = [
          {
            command = "ALL";
            options = [ "NOPASSWD" ];
          }
        ];
      }
    ];

    users.users.testuser = {
      isNormalUser = true;
    };


    # katagrapho-verify lives in the katagrapho package; services.katagrapho
    # does not put it on PATH, so the test has to install it explicitly.
    environment.systemPackages = [
      pkgs.age
      pkgs.jq
      katagraphoFlake.packages.${pkgs.stdenv.hostPlatform.system}.default
    ];
  };

  testScript = ''
    # kgv1 base64-encodes every out/in payload in "b" (kgv1.rs:63-65), so the
    # session text never appears literally in a decrypted cast. Decode each
    # chunk and return the concatenation. Chunks are padded individually, hence
    # the loop rather than one base64 -d over the whole stream.
    def decoded(path):
        return server.succeed(
            f"grep -o '\"b\":\"[^\"]*\"' {path} | cut -d'\"' -f4 "
            "| while read -r b; do printf '%s' \"$b\" | base64 -d; done"
        )

    server.wait_for_unit("sshd.service")
    server.wait_for_unit("multi-user.target")

    # Install the fixed test keypair. The private half decrypts recordings;
    # recipients.txt serves the katagrapho-module path that still reads /etc/age.
    server.succeed("mkdir -p /etc/age")
    server.succeed("echo '${testSecretKey}' > /etc/age/key.txt && chmod 600 /etc/age/key.txt")
    server.succeed("echo '${testPubKey}' > /etc/age/recipients.txt")
    # The store-path recipientFile must be installed under /etc/epitropos as a
    # REAL file, not a symlink into the store: katagrapho canonicalizes the
    # recipient path against its /etc allowlist, so a store symlink resolves out
    # and is rejected (this is what locked the host out). A real file's
    # canonical path stays in /etc/epitropos.
    server.succeed("grep -q '${testPubKey}' /etc/epitropos/recording-recipients")
    server.succeed("test ! -L /etc/epitropos/recording-recipients")
    server.succeed("[ \"$(readlink -f /etc/epitropos/recording-recipients)\" = /etc/epitropos/recording-recipients ]")

    # Set up SSH key auth
    server.succeed("ssh-keygen -t ed25519 -f /tmp/test-key -N \"\"")
    server.succeed("mkdir -p /home/testuser/.ssh && chmod 700 /home/testuser/.ssh")
    server.succeed("cp /tmp/test-key.pub /home/testuser/.ssh/authorized_keys")
    server.succeed("chown -R testuser:users /home/testuser/.ssh")

    # Track B: verify signing key was generated at boot
    server.succeed("test -f /var/lib/katagrapho/signing.key")
    server.succeed("test -f /var/lib/katagrapho/signing.pub")
    server.succeed("[ $(stat -c '%a' /var/lib/katagrapho/signing.key) = '400' ]")
    server.succeed("[ $(stat -c '%a' /var/lib/katagrapho/signing.pub) = '444' ]")

    # Run a recorded session
    server.succeed("${ssh} 'echo encrypted-test-data'")

    # Verify encrypted recording exists
    server.succeed("ls /var/log/ssh-sessions/testuser/*.cast.age")

    # Track B: verify signed manifest sidecar was written
    server.succeed("ls /var/log/ssh-sessions/testuser/*.cast.age.manifest.json")

    # Track B: head.hash was advanced and log has a line
    server.succeed("test -s /var/lib/katagrapho/head.hash")
    server.succeed("grep -q testuser /var/lib/katagrapho/head.hash.log")

    # Verify we can decrypt the recording
    server.succeed("age -d -i /etc/age/key.txt /var/log/ssh-sessions/testuser/*.cast.age > /tmp/decrypted.cast")

    # The recording must actually contain what the session printed. Everything
    # else here checks structure -- file exists, header parses, signature and
    # chain verify -- all of which pass on a recording with the wrong payload.
    assert "encrypted-test-data" in decoded("/tmp/decrypted.cast"), \
        "recording does not contain the session output"

    # Verify decrypted content is kgv1 format
    server.succeed("head -1 /tmp/decrypted.cast | grep -q '\"kind\":\"header\"'")
    server.succeed("head -1 /tmp/decrypted.cast | grep -q '\"v\":\"katagrapho-v1\"'")

    # Verify katagrapho-verify validates the sidecar signature
    server.succeed("katagrapho-verify /var/log/ssh-sessions/testuser/*.manifest.json")

    # ------------------------------------------------------------------
    # Everything below records further sessions, so it must come after the
    # single-recording assertions above -- those glob *.cast.age and age(1)
    # takes exactly one input file.
    # ------------------------------------------------------------------

    # A recorded session must not damage the host. ns_exec unshares a mount
    # namespace and mounts /proc; without MS_REC|MS_PRIVATE that mount
    # propagates back into the host namespace, shadows the real procfs, breaks
    # unix_chkpwd and denies every later login on the machine -- including for
    # accounts that are not recorded at all.
    server.succeed("test -e /proc/self/mountinfo")
    server.succeed("timeout 30 ${ssh} 'echo post-recording-login-ok'")

    # The proxy wrapper is setgid the katagrapho group so it can exec the
    # katagrapho wrapper (0550 katagrapho:katagrapho). drop_to_real_user does
    # not call setgroups -- it cannot, without CAP_SETGID -- so assert the
    # privileged group does not survive into the recorded shell, and that the
    # user's real groups are still intact. One session, three ids.
    ids = server.succeed("timeout 30 ${ssh} 'id -un; id -gn; id -Gn'").splitlines()
    assert ids[0].strip() == "testuser", f"wrong uid in recorded shell: {ids}"
    assert ids[1].strip() == "users", f"wrong gid in recorded shell: {ids}"
    shell_groups = ids[2].split()
    assert "katagrapho" not in shell_groups, \
        f"recorded shell leaked the wrapper setgid group: {shell_groups}"
    assert "session-proxy" in shell_groups, \
        f"recorded shell lost its real supplementary groups: {shell_groups}"

    # id -G cannot observe the SAVED gid: a regression from setresgid to
    # setegid-only would leave saved-gid=ssh-sessions (silently restorable
    # via setegid) and still pass the checks above. /proc/self/status shows
    # real/effective/saved/fs — all four must be the user's real gid.
    users_gid = server.succeed("getent group users").split(":")[2].strip()
    gid_line = server.succeed(
        "timeout 30 ${ssh} 'grep ^Gid: /proc/self/status'"
    ).split()
    assert gid_line[1:5] == [users_gid] * 4, \
        f"recorded shell kept a privileged gid (real/eff/saved/fs): {gid_line}"

    # PID isolation: the recorded shell runs as PID 1 in its own PID namespace,
    # so the recorder's pids are not addressable from inside the session. This
    # is what makes the proxy unkillable -- both it and the recorded shell run
    # with the same real uid, so kill(2) would otherwise be permitted.
    hidden = server.succeed(
        "timeout 30 ${ssh} '"
        "pgrep -x epitropos >/dev/null || echo PROXY-HIDDEN; "
        "pgrep -x katagrapho >/dev/null || echo WRITER-HIDDEN'"
    )
    assert "PROXY-HIDDEN" in hidden, "recorded shell can see the proxy pid"
    assert "WRITER-HIDDEN" in hidden, "recorded shell can see the katagrapho pid"

    # ------------------------------------------------------------------
    # Session end. The live mirror goes when the session does, removing it
    # does not get the proxy killed by its own seccomp filter, and a client
    # that closes its input or disappears does not leave a proxy behind.
    # ------------------------------------------------------------------
    with subtest("a session ends cleanly and leaves nothing behind"):
        # Every session so far has ended: no mirror may be left.
        server.succeed('test -z "$(ls /run/epitropos/live)"')

        # The proxy still exits with the shell's status after removing its mirror.
        status, _ = server.execute("${ssh} 'exit 7'")
        assert status == 7, f"exit status was {status}, not the shell's 7"

        # An open terminal session has a mirror ...
        server.succeed("nohup ${sshTty} 'exec sleep 600' >/dev/null 2>&1 &")
        server.wait_until_succeeds("ls /run/epitropos/live/*.age", timeout=30)
        # ... and when the client goes away, the session ends instead of the
        # proxy waiting on a shell nobody is attached to.
        server.succeed("pkill -f 'ssh -tt -i /tmp/test-key'")
        server.wait_until_fails("pgrep -x epitropos", timeout=30)
        server.wait_until_fails("pgrep -u testuser -x sleep", timeout=30)
        server.succeed('test -z "$(ls /run/epitropos/live)"')

        # A session without a terminal has no mirror, and ends with its client too.
        server.succeed("nohup ${ssh} 'exec sleep 600' >/dev/null 2>&1 &")
        server.wait_until_succeeds("pgrep -u testuser -x sleep", timeout=30)
        server.succeed('test -z "$(ls /run/epitropos/live)"')
        server.succeed("pkill -f 'ssh -i /tmp/test-key'")
        server.wait_until_fails("pgrep -x epitropos", timeout=30)
        server.wait_until_fails("pgrep -u testuser -x sleep", timeout=30)

        # Input closed from the start: a command that reads it sees EOF, the
        # rest still runs, and its output arrives.
        out = server.succeed("timeout 30 ${ssh} 'cat; echo after-eof' </dev/null")
        assert "after-eof" in out, f"output after EOF was lost: {out!r}"
        server.wait_until_fails("pgrep -x epitropos", timeout=30)

    # ------------------------------------------------------------------
    # No terminal (ssh host cmd, scp, sftp): the command gets pipes, and the
    # recording holds exactly the bytes that passed, stderr apart.
    # ------------------------------------------------------------------
    with subtest("sessions without a terminal are recorded byte for byte"):
        def latest():
            return server.succeed(
                "ls -t /var/log/ssh-sessions/testuser/*.cast.age | head -n1"
            ).strip()

        def payload(rec, kind, out):
            server.succeed(
                f"age -d -i /etc/age/key.txt {rec} "
                f"| jq -r 'select(.kind == \"{kind}\") | .b' "
                f"| while read -r b; do printf '%s' \"$b\" | base64 -d; done > {out}"
            )

        # Every byte value both ways; cat ends only if the client's EOF arrives.
        server.succeed("head -c 3000000 /dev/urandom > /tmp/blob")
        server.succeed("timeout 60 ${ssh} cat </tmp/blob >/tmp/blob.back")
        server.succeed("cmp /tmp/blob /tmp/blob.back")
        rec = latest()
        server.succeed(
            f"age -d -i /etc/age/key.txt {rec} "
            "| jq -s -e '.[0] | .mode == \"pipe\" and .cols == 0 and .rows == 0"
            " and .ssh_original_command == \"cat\"'"
        )
        # katagrapho signs the header's mode into the manifest.
        server.succeed(f"jq -e '.mode == \"pipe\"' {rec}.manifest.json")
        payload(rec, "in", "/tmp/in.bin")
        payload(rec, "out", "/tmp/out.bin")
        server.succeed("cmp /tmp/blob /tmp/in.bin && cmp /tmp/blob /tmp/out.bin")

        # stderr stays apart, and the exit status comes through.
        status, _ = server.execute(
            "timeout 30 ${ssh} 'echo to-out; echo to-err >&2; exit 3' >/tmp/o 2>/tmp/e"
        )
        assert status == 3, f"exit status was {status}, not 3"
        server.succeed('[ "$(cat /tmp/o)" = to-out ] && grep -qx to-err /tmp/e')
        payload(latest(), "err", "/tmp/err.bin")
        server.succeed('[ "$(cat /tmp/err.bin)" = to-err ]')

        # SIGPIPE ends a pipeline's writer, as under sshd: no "Broken pipe".
        server.succeed(
            "[ \"$(timeout 30 ${ssh} '{ yes | head -n1; } 2>&1' 2>/dev/null)\" = y ]"
        )

        # scp (sftp protocol and the old one) and sftp.
        server.succeed("timeout 60 scp ${sshOpts} /tmp/blob testuser@localhost:blob.scp")
        server.succeed("timeout 60 scp -O ${sshOpts} /tmp/blob testuser@localhost:blob.rcp")
        server.succeed(
            "echo 'get blob.scp /tmp/blob.sftp' "
            "| timeout 60 sftp -b - ${sshOpts} testuser@localhost"
        )
        server.succeed(
            "cmp /tmp/blob /home/testuser/blob.scp && cmp /tmp/blob /home/testuser/blob.rcp "
            "&& cmp /tmp/blob /tmp/blob.sftp"
        )

        # A terminal sshd allocated is still a PTY session.
        server.succeed("timeout 30 ${sshTty} 'echo on-a-tty' </dev/null")
        server.succeed(
            f"age -d -i /etc/age/key.txt {latest()} | jq -s -e '.[0].mode == \"pty\"'"
        )
        server.succeed(f"jq -e '.mode == \"pty\"' {latest()}.manifest.json")

    # ------------------------------------------------------------------
    # Privilege inside the session. The isolation helper used to set the
    # no-new-privileges flag unconditionally, which made sudo and su fail in
    # every recorded session; now that is the opt-in noNewPrivileges policy.
    # ------------------------------------------------------------------
    with subtest("sudo works in a recorded session unless no-new-privileges is asked for"):
        assert server.succeed("timeout 30 ${ssh} 'sudo -n id -u'").strip() == "0", \
            "sudo could not gain privileges inside the recorded session"
        # the helper itself, both ways (as the group that may run it)
        helper = "sudo -u session-proxy /run/wrappers/bin/epitropos-ns-exec"
        flag = "/run/current-system/sw/bin/sh sh -c 'grep NoNewPrivs /proc/self/status'"
        assert "NoNewPrivs:\t0" in server.succeed(f"{helper} {flag}")
        assert "NoNewPrivs:\t1" in server.succeed(f"{helper} --no-new-privs {flag}")

    # ------------------------------------------------------------------
    # F1: recording failure kills the session (fail-closed), partial
    # evidence preserved. This is the negative-path acceptance test whose
    # absence let the fail-open bug ship. Requires /dev/kvm to run.
    # ------------------------------------------------------------------
    with subtest("recording failure tears down the session (F1)"):
        # Background a recorded session: emit a marker, push >64 KiB so the
        # marker is flushed to katagrapho/disk, then idle on `sleep`.
        server.succeed(
            "nohup ${ssh} 'echo MARKER-BEFORE-KILL; yes x | head -n 40000; "
            "exec sleep 600' >/tmp/f1-sess.log 2>&1 &"
        )

        # In-progress recording exists and the recorded shell (now `sleep`) runs.
        server.wait_until_succeeds("ls /var/log/ssh-sessions/testuser/*.cast.age", timeout=60)
        server.wait_until_succeeds("pgrep -u testuser -x sleep", timeout=30)

        # Kill katagrapho mid-session. SIGTERM lets it finalize partial evidence;
        # the proxy sees the writer die and must fail closed.
        server.succeed("kill -TERM $(pgrep -n -x katagrapho)")

        # F1 core invariant: the recorded shell is killed (not left unrecorded)...
        server.wait_until_fails("pgrep -u testuser -x sleep", timeout=30)
        # ...and the proxy exits rather than bridging an unrecorded session.
        server.wait_until_fails("pgrep -x epitropos", timeout=30)

        # Operator-visible: the failure reason is journalled.
        server.wait_until_succeeds(
            "journalctl -b | grep -q 'reason=recording_failed'", timeout=30
        )

        # Partial evidence preserved: the newest recording decrypts and contains
        # the pre-kill output. (Depends on katagrapho finalizing on SIGTERM.)
        newest = server.succeed(
            "ls -t /var/log/ssh-sessions/testuser/*.cast.age | head -n1"
        ).strip()
        server.succeed(f"age -d -i /etc/age/key.txt {newest} > /tmp/f1-partial.cast")
        assert "MARKER-BEFORE-KILL" in decoded("/tmp/f1-partial.cast"), \
            "partial recording lost the output written before the kill"
  '';
}

