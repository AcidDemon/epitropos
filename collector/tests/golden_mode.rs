//! Manifests katagrapho wrote on OpenBSD before and after it signed "mode",
//! copied verbatim: one key, one chain, in this order. LEGACY predates the
//! field, NOMODE had no mode in its stream header, ODD had an unrecognised one.

use epitropos_collector::verify::parse_manifest;

const SIGNING_PUB: &str = "2e0565f38122630b3f202fec1854e8ab34a0837cdf01007c3bd4597afde3cc70";

const GOLDEN: [(&str, Option<&str>, &str); 8] = [
    (
        "LEGACY.part0",
        None,
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "LEGACY",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.2722585,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "pre-mode",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "LEGACY.part0.cast.age",
  "recording_size": 9324,
  "recording_sha256": "c70a8c8ffc036263c09423fe3c289361fe9d3d0380d90395989cce16a9e28498",
  "chunks": [
    {
      "seq": 0,
      "bytes": 6000,
      "messages": 20,
      "elapsed": 20.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 0,
  "prev_manifest_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "this_manifest_hash": "cc29d939777900b8d3763fc051647b9524338ffdd30e15fa329a53ecf2c47c4c",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "YBeDlIvpFGtIPhzBdos5XrDYcJJrLpCwZ/dGUXphYjUqyfjlloXf2J377yIi6EuN5GaSn6TXW+KgD74JIhDmBg=="
}"#,
    ),
    (
        "PTY.part0",
        Some("pty"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "PTY",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.292389,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "PTY.part0.cast.age",
  "recording_size": 9376,
  "recording_sha256": "958c55afd92bbd145cd28b7ac37799cb6821c270b5380953e0a5019b4edc3807",
  "chunks": [
    {
      "seq": 0,
      "bytes": 6000,
      "messages": 20,
      "elapsed": 20.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 0,
  "prev_manifest_hash": "cc29d939777900b8d3763fc051647b9524338ffdd30e15fa329a53ecf2c47c4c",
  "mode": "pty",
  "this_manifest_hash": "857a40c4f4ae05945716f49fdc3e65c61473cc3959e046c866a74556a6f4edb3",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "v0TiJBFrOsLjdFjPIujgPfcvKBZZDDbha9WwOCHyp+qNap6BhHtn+XRRKA5HqIEm9tXq4oDFiK0+OeRB4jMrDA=="
}"#,
    ),
    (
        "NOMODE.part0",
        Some("pty"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "NOMODE",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.3122935,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "NOMODE.part0.cast.age",
  "recording_size": 9283,
  "recording_sha256": "94fdf15794d682da7a7ae4c2faa5c4acb457d43cc7f829338f9aa7bfccd76879",
  "chunks": [
    {
      "seq": 0,
      "bytes": 6000,
      "messages": 20,
      "elapsed": 20.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 0,
  "prev_manifest_hash": "857a40c4f4ae05945716f49fdc3e65c61473cc3959e046c866a74556a6f4edb3",
  "mode": "pty",
  "this_manifest_hash": "744c7053c747c96cc97298d5ec66f8ac329a6796f2e0b1b540c5ff6e5bc49522",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "YtYQB6wudjnWAzBpnphxZhp4ZY5NoBuLvRFu60Twq2/lpXX1dH7poyAzxoBACCpQERamKHqfs9UMzfToFlMvDA=="
}"#,
    ),
    (
        "PIPE.part0",
        Some("pipe"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "PIPE",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.330967,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "PIPE.part0.cast.age",
  "recording_size": 13691,
  "recording_sha256": "0d89aaa49d2ca37cb6bf17b493165dc3d67c5c65a4fda0264f418a0907086303",
  "chunks": [
    {
      "seq": 0,
      "bytes": 9000,
      "messages": 30,
      "elapsed": 10.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 3,
  "prev_manifest_hash": "744c7053c747c96cc97298d5ec66f8ac329a6796f2e0b1b540c5ff6e5bc49522",
  "mode": "pipe",
  "this_manifest_hash": "a68edb74f59e065cd6aff36f36bbb7126836e9c8beba39847c41482e345db8cf",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "luB+d1ELEcyT+kWJWkaCILlK8tjQeJGzPgQ41JHTPn1nu8G1rKE5Fcqq0saywWkfi+DMQ+1UIUiS67u74YRABQ=="
}"#,
    ),
    (
        "PIPE3.part0",
        Some("pipe"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "PIPE3",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.3798656,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "PIPE3.part0.cast.age",
  "recording_size": 1049968,
  "recording_sha256": "422959f1991355854944af28965b137c4e304f1b90324fdff93ee76f4d7743cc",
  "chunks": [],
  "end_reason": "rotated",
  "exit_code": 0,
  "prev_manifest_hash": "a68edb74f59e065cd6aff36f36bbb7126836e9c8beba39847c41482e345db8cf",
  "mode": "pipe",
  "this_manifest_hash": "ec92ea1a61ed757e2d24780308a3dbbdfc868ae80e86c3b27789851b23bac8fa",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "UtAS5XZXLDUm8taCu4NyFbWKuD5YVOKS5aNoowgBvu/Y8SGaX6WiFkEOcA6fLTNGx6WbUC75dY/q91U4VSAOCA=="
}"#,
    ),
    (
        "PIPE3.part1",
        Some("pipe"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "PIPE3",
  "part": 1,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.4113302,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "PIPE3.part1.cast.age",
  "recording_size": 1050334,
  "recording_sha256": "e5c07170bfc4e9a4132af67f31d512f2ba8d724735f01ca858cb18431b389b12",
  "chunks": [],
  "end_reason": "rotated",
  "exit_code": 0,
  "prev_manifest_hash": "ec92ea1a61ed757e2d24780308a3dbbdfc868ae80e86c3b27789851b23bac8fa",
  "mode": "pipe",
  "this_manifest_hash": "e870c5f94a334a3e22e846995231c756ed07c18b94896bd49ef762a808584715",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "15DrH7R/u70mQhwOygmRxnfJxuuM4tM2hvyJIeH8ea/Clbl+K9KPOOEyWTUcHMvplej53yY67fczTMq8c1LTCg=="
}"#,
    ),
    (
        "PIPE3.part2",
        Some("pipe"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "PIPE3",
  "part": 2,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.430606,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "PIPE3.part2.cast.age",
  "recording_size": 488792,
  "recording_sha256": "2ec30cd53010c52a642686878b626e5294c6eff730e8cef9ff594256cb78c76b",
  "chunks": [
    {
      "seq": 0,
      "bytes": 1890000,
      "messages": 2100,
      "elapsed": 700.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 3,
  "prev_manifest_hash": "e870c5f94a334a3e22e846995231c756ed07c18b94896bd49ef762a808584715",
  "mode": "pipe",
  "this_manifest_hash": "a1d675903670a90c540d838f59b7956127a0b7cfe310dfcbf20c635141e488ee",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "J0KPk+kXC7I1r/ATIBi9v3V3IBOC7WedKhROPnyW9ong14dCchU4JiKvHfWmTi+PAevTfDzK2h64bsfbEET+Cg=="
}"#,
    ),
    (
        "ODD.part0",
        Some("unknown"),
        r#"{
  "v": "katagrapho-manifest-v1",
  "session_id": "ODD",
  "part": 0,
  "user": "kgmmcaller",
  "host": "builder",
  "boot_id": "1765550000",
  "audit_session_id": null,
  "started": 1765600000.25,
  "ended": 1797151297.4456627,
  "katagrapho_version": "0.3.0",
  "katagrapho_commit": "mode-e2e",
  "epitropos_version": "0",
  "epitropos_commit": "x",
  "recording_file": "ODD.part0.cast.age",
  "recording_size": 1594,
  "recording_sha256": "19abc093404cc0b8ba83795bef8a6fc8ff623fe8e64e175bf08cdadb677ce1d8",
  "chunks": [
    {
      "seq": 0,
      "bytes": 500,
      "messages": 5,
      "elapsed": 5.5,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "end_reason": "eof",
  "exit_code": 0,
  "prev_manifest_hash": "a1d675903670a90c540d838f59b7956127a0b7cfe310dfcbf20c635141e488ee",
  "mode": "unknown",
  "this_manifest_hash": "acad3e9093231d45c1b63deac7f7c25a7ce42f1b2169b4516e5752721da76b16",
  "key_id": "68db2018019685f2ff5baa2dea7d863ea3eab7d0a551ddb5a04deee9240d3395",
  "signature": "J3nsihaeX7YpyrfUwTb6/Xbh2vYVV6XQ7V+hwyMo/7pi/jOcTIpophvpPFo54mKrE/T4HDS4TI68OIoLGNJPBQ=="
}"#,
    ),
];

fn verifies(json: &str) -> bool {
    let key: [u8; 32] = hex::decode(SIGNING_PUB).unwrap().try_into().unwrap();
    parse_manifest(json.as_bytes())
        .and_then(|m| m.verify(&key))
        .is_ok()
}

#[test]
fn every_golden_manifest_verifies_and_chains() {
    let mut prev = "0".repeat(64);
    for (name, mode, json) in GOLDEN {
        let m = parse_manifest(json.as_bytes()).unwrap();
        assert_eq!(m.mode.as_deref(), mode, "{name}");
        assert!(verifies(json), "{name}");
        assert_eq!(m.prev_manifest_hash, prev, "{name}");
        prev = m.this_manifest_hash;
    }
}

#[test]
fn a_signed_mode_cannot_be_changed_removed_or_added() {
    for (name, mode, json) in GOLDEN {
        let Some(mode) = mode else {
            let added = json.replace(
                "\n  \"this_manifest_hash\"",
                "\n  \"mode\": \"pty\",\n  \"this_manifest_hash\"",
            );
            assert!(!verifies(&added), "{name}");
            continue;
        };
        let signed = format!("\"mode\": \"{mode}\"");
        for forged in ["\"pty\"", "\"pipe\"", "\"unknown\"", "null", "1"] {
            let t = json.replace(&signed, &format!("\"mode\": {forged}"));
            if t != json {
                assert!(!verifies(&t), "{name} -> {forged}");
            }
        }
        let removed = json.replace(&format!("\n  {signed},"), "");
        assert_ne!(removed, json);
        assert!(!verifies(&removed), "{name} without mode");
    }
}
