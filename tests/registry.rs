//! 0.3.0 schema-registry KATs: golden sniff table, conservative unknown-schema
//! fallback (WARN preserved), cross-version dual-verify BOTH directions, and a
//! migration test ingesting one canonical cell per registered schema.
//!
//! Cross-version tests use the pinned 0.2.1 binary at $FLEET_CELL_021 (default
//! /tmp/fleet-cell-021); they SKIP cleanly when that path is absent so the
//! suite stays runnable on machines without the twin (crates.io users).

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fleet-cell"))
}

fn newbin() -> &'static str {
    env!("CARGO_BIN_EXE_fleet-cell")
}

fn old_bin_path() -> PathBuf {
    PathBuf::from(std::env::var("FLEET_CELL_021").unwrap_or_else(|_| "/tmp/fleet-cell-021".into()))
}

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("fleet-cell-reg-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&p);
    p
}

/// Canonical (registered-shape) payloads, one per registry entry, key sets
/// exactly as surveyed from the live fleet-state tape (values synthetic).
fn canonical(tag: &str) -> Option<&'static str> {
    Some(match tag {
        "lane-lifecycle/v1" => concat!(
            r#"{"schema":"lane-lifecycle/v1","lane":"demo-lane","task_id":"task-001","#,
            r#""status":"completed","recorded_at":"2026-12-31T12:00:00Z","#,
            r#""receipt":{"tests":"green"}}"#
        ),
        "release-claim/v1" => concat!(
            r#"{"schema":"release-claim/v1","checked_at":"2026-12-31T12:00:00Z","#,
            r#""crate":"demo-crate","latest_created_at":"2026-12-31T11:00:00Z","#,
            r#""max_version":"0.1.0","source":"crates.io/api/v1"}"#
        ),
        "ops-action/v1" => concat!(
            r#"{"schema":"ops-action/v1","lane":"demo-lane","#,
            r#""receipt":{"action":"systemctl stop demo.service"},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "record-correction/v1" => concat!(
            r#"{"schema":"record-correction/v1","lane":"demo-lane","#,
            r#""receipt":{"corrected_seq":41,"reason":"typo"},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "policy-apply/v1" => concat!(
            r#"{"schema":"policy-apply/v1","lane":"demo-lane","#,
            r#""receipt":{"policy":"P2","applied":true},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "p2-forensics/v1" => concat!(
            r#"{"schema":"p2-forensics/v1","lane":"demo-lane","#,
            r#""receipt":{"verdict":"CLEAN","windows":3},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "disk-action/v1" => concat!(
            r#"{"schema":"disk-action/v1","lane":"demo-lane","#,
            r#""receipt":{"freed_gib":12.5},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "instrument-proof/v1" => concat!(
            r#"{"schema":"instrument-proof/v1","artifact":"demo-instrument","#,
            r#""description":"first production use","receipt":{"caught":true},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"completed"}"#
        ),
        "exp16-prereg/v1" => concat!(
            r#"{"schema":"exp16-prereg/v1","lane":"exp16-demo","#,
            r#""prereg":{"md5":"3e0dc93aa78e1a103d9c92c6cc863513"},"#,
            r#""recorded_at":"2026-12-31T12:00:00Z","status":"locked","#,
            r#""verification_receipt":{"ledger":"ok"}}"#
        ),
        "arena-verdict/v1" => concat!(
            r#"{"schema":"arena-verdict/v1","author":"demo-lane","#,
            r#""cell_kind_note":"official verdict of record","#,
            r#""recorded_at":"2026-12-31T12:00:00Z","report":"~/x.md","#,
            r#""required_fixes":["f1"],"season":"demo-s1","#,
            r#""tape_evidence":{"head":"deadbeef"},"task_id":"task-9","#,
            r#""verdict_statement":"FASTER"}"#
        ),
        _ => return None,
    })
}

// ---------------------------------------------------------------- golden KAT

#[test]
fn registry_golden_table() {
    use fleet_cell::registry::REGISTRY;
    // Pinned: tags and exact key sets as surveyed 2026-12-31. Order matters.
    let want: &[(&str, &[&str], &str)] = &[
        (
            "lane-lifecycle/v1",
            &[
                "lane",
                "receipt",
                "recorded_at",
                "schema",
                "status",
                "task_id",
            ],
            "lifecycle",
        ),
        (
            "release-claim/v1",
            &[
                "checked_at",
                "crate",
                "latest_created_at",
                "max_version",
                "schema",
                "source",
            ],
            "claim",
        ),
        (
            "ops-action/v1",
            &["lane", "receipt", "recorded_at", "schema", "status"],
            "action",
        ),
        (
            "record-correction/v1",
            &["lane", "receipt", "recorded_at", "schema", "status"],
            "correction",
        ),
        (
            "policy-apply/v1",
            &["lane", "receipt", "recorded_at", "schema", "status"],
            "policy",
        ),
        (
            "p2-forensics/v1",
            &["lane", "receipt", "recorded_at", "schema", "status"],
            "forensics",
        ),
        (
            "disk-action/v1",
            &["lane", "receipt", "recorded_at", "schema", "status"],
            "action",
        ),
        (
            "instrument-proof/v1",
            &[
                "artifact",
                "description",
                "receipt",
                "recorded_at",
                "schema",
                "status",
            ],
            "proof",
        ),
        (
            "exp16-prereg/v1",
            &[
                "lane",
                "prereg",
                "recorded_at",
                "schema",
                "status",
                "verification_receipt",
            ],
            "prereg",
        ),
        (
            "arena-verdict/v1",
            &[
                "author",
                "cell_kind_note",
                "recorded_at",
                "report",
                "required_fixes",
                "schema",
                "season",
                "tape_evidence",
                "task_id",
                "verdict_statement",
            ],
            "verdict",
        ),
    ];
    assert_eq!(REGISTRY.len(), want.len());
    for (e, (tag, keys, kind)) in REGISTRY.iter().zip(want) {
        assert_eq!(e.tag, *tag);
        assert_eq!(e.keys, *keys, "key set pinned for {}", tag);
        assert_eq!(e.kind, *kind, "kind pinned for {}", tag);
        assert!(canonical(tag).is_some(), "fixture exists for {}", tag);
    }
    // lib-level: every canonical payload sniffs typed via the public sniffer
    use fleet_cell::cell::sniff;
    use fleet_cell::json::Value;
    use fleet_cell::sha256::sha256_hex;
    for (tag, _, kind) in want {
        let raw = canonical(tag).unwrap();
        let v = Value::parse(raw).unwrap();
        let s = sniff(&v, "thor", &sha256_hex(raw.as_bytes()))
            .unwrap_or_else(|e| panic!("{} must be recognized: {}", tag, e));
        assert_eq!((s.payload_schema.as_str(), s.kind.as_str()), (*tag, *kind));
        assert!(
            fleet_cell::cell::valid_address(&s.address),
            "bad address {}",
            s.address
        );
        assert_eq!(
            fleet_cell::cell::kind_from_schema(tag),
            Some(*kind),
            "kind_from_schema for {}",
            tag
        );
    }
    // address goldens for the two field-anchored entries (stable, no hash)
    let raw = canonical("lane-lifecycle/v1").unwrap();
    let s = sniff(
        &Value::parse(raw).unwrap(),
        "thor",
        &sha256_hex(raw.as_bytes()),
    )
    .unwrap();
    assert_eq!(s.address, "lane.demo-lane.task-001");
    let raw = canonical("release-claim/v1").unwrap();
    let s = sniff(
        &Value::parse(raw).unwrap(),
        "thor",
        &sha256_hex(raw.as_bytes()),
    )
    .unwrap();
    assert_eq!(s.address, "release.demo-crate");
}

// -------------------------------------------------- conservative refusals

#[test]
fn variant_keyset_still_refused() {
    // Known tag, UNREGISTERED shape (adds "description"): must stay refused
    // exactly like 0.2.x — same error text, exit 2 without --schema.
    let raw = r#"{"schema":"lane-lifecycle/v1","lane":"l","task_id":"t","status":"completed","recorded_at":"x","receipt":{},"description":"extra"}"#;
    let mut child = bin()
        .arg("ingest")
        .arg("--no-box")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
    }
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    let se = String::from_utf8_lossy(&r.stderr);
    assert!(
        se.contains(
            "error=schema_sniff detail=unknown schema \"lane-lifecycle/v1\"; top-level keys:"
        ),
        "{}",
        se
    );
    assert!(se.contains("description"), "keys listed: {}", se);
}

#[test]
fn unknown_schema_warn_format_preserved() {
    // 0.2.x WARN path for a schema STILL outside the registry (regression:
    // the generic-artifact override story is unchanged, verbatim format).
    let raw = r#"{"schema":"still-unknown/v1","whatever":true,"n":1}"#;
    let tape = tmp("warn.jsonl");
    let mut child = bin()
        .args([
            "ingest",
            "--schema",
            "still-unknown/v1",
            "--no-box",
            "--tape",
            tape.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {}", se);
    assert!(se.starts_with("WARN schema_override tag=still-unknown/v1 detail=registry sniffer refused (unknown schema \"still-unknown/v1\"; top-level keys: schema,whatever,n); emitting generic artifact cell"), "WARN changed: {}", se);
    assert!(so.contains("RESULT cell=artifact."), "generic cell: {}", so);
    assert!(so.contains("kind=artifact"), "generic kind: {}", so);
    let _ = std::fs::remove_file(&tape);
}

#[test]
fn legacy_bespoke_paths_unchanged() {
    // The 0.1-era tags must sniff IDENTICALLY to 0.2.x (zero behavior change):
    // box-state measurement + unknown-tag refusal + csfl untagged smells.
    use fleet_cell::cell::sniff;
    use fleet_cell::json::Value;
    let fx = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/boxstate.json");
    let raw = std::fs::read_to_string(fx).unwrap();
    let s = sniff(
        &Value::parse(&raw).unwrap(),
        "thor",
        "0000000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    assert_eq!(
        (s.kind.as_str(), s.address.as_str()),
        ("measurement", "box.thor.state")
    );
    let s = sniff(
        &Value::parse(r#"{"airtime_us":123.5,"profile":"p"}"#).unwrap(),
        "thor",
        "0",
    )
    .unwrap();
    assert_eq!(
        (s.payload_schema.as_str(), s.kind.as_str()),
        ("csfl-link/v1", "sync-link")
    );
    assert!(sniff(
        &Value::parse(r#"{"schema":"brand-new/v1","x":1}"#).unwrap(),
        "thor",
        "0"
    )
    .is_err());
}

// ------------------------------------------------------ schemas command

#[test]
fn schemas_command_lists_registry() {
    let out = bin().arg("schemas").output().unwrap();
    assert!(out.status.success());
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(
        so.contains("RESULT registry=fleet-cell-schemas/v1 entries=10 rule=exact-key-set"),
        "{}",
        so
    );
    for tag in fleet_cell::registry::REGISTRY.iter().map(|e| e.tag) {
        assert!(so.contains(tag), "missing {}", tag);
    }
    assert!(so.contains("tape survey 2026-12-31"), "provenance missing");
    let j = bin().args(["schemas", "--json"]).output().unwrap();
    assert!(j.status.success());
    let v = fleet_cell::json::Value::parse(&String::from_utf8_lossy(&j.stdout)).unwrap();
    assert_eq!(
        v.get("schema").unwrap().as_str(),
        Some("fleet-cell-schemas/v1")
    );
    assert_eq!(
        v.get("crate_version").unwrap().as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    match v.get("entries").unwrap() {
        fleet_cell::json::Value::Arr(a) => assert_eq!(a.len(), 10),
        _ => panic!("entries array"),
    }
}

// --------------------------------------------- cross-version dual-verify

fn ingest_ok(cmd_argv: &[&str], payload: &str, label: &str) -> (String, String) {
    let mut child = Command::new(cmd_argv[0])
        .args(&cmd_argv[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
    }
    let r = child.wait_with_output().unwrap();
    let so = String::from_utf8_lossy(&r.stdout).to_string();
    let se = String::from_utf8_lossy(&r.stderr).to_string();
    assert!(
        r.status.success(),
        "{} ingest failed: stderr={} stdout={}",
        label,
        se,
        so
    );
    (so, se)
}

#[test]
fn cross_version_verify_both_directions() {
    let old = old_bin_path();
    if !Path::new(&old).exists() {
        eprintln!(
            "SKIP cross_version_verify: {} absent (build 0.2.1 first or set FLEET_CELL_021)",
            old.display()
        );
        return;
    }
    // Direction NEW→OLD: 0.3 ingests typed cells; 0.2.1 verifies the tape.
    let t_new = tmp("xver-new.jsonl");
    for e in fleet_cell::registry::REGISTRY {
        let raw = canonical(e.tag).unwrap();
        let (so, se) = ingest_ok(
            &[
                newbin(),
                "ingest",
                "--no-box",
                "--tape",
                t_new.to_str().unwrap(),
            ],
            raw,
            "new",
        );
        assert!(
            !se.contains("WARN"),
            "typed ingest must not WARN for {}: {}",
            e.tag,
            se
        );
        assert!(
            so.contains(&format!("kind={}", e.kind)),
            "typed kind missing: {}",
            so
        );
        assert!(so.contains(&format!("payload_schema={}", e.tag)), "{}", so);
    }
    // bin() may have --tape relative issues: re-run with absolute? paths already tmp() absolute.
    let v_old = Command::new(&old)
        .args(["verify", "--tape", t_new.to_str().unwrap()])
        .output()
        .unwrap();
    let vos = String::from_utf8_lossy(&v_old.stdout).to_string();
    assert!(
        v_old.status.success(),
        "0.2.1 must verify a 0.3 tape: {}",
        vos
    );
    assert!(vos.contains("records=10 verified=YES"), "{}", vos);
    // heads agree across versions
    let v_new = bin()
        .args(["verify", "--tape", t_new.to_str().unwrap()])
        .output()
        .unwrap();
    let vns = String::from_utf8_lossy(&v_new.stdout).to_string();
    let head = |s: &str| {
        s.split("head_hash=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };
    assert_eq!(head(&vos), head(&vns), "head hash mismatch across versions");

    // Direction OLD→NEW: 0.2.1 generic (--schema) ingests; 0.3 verifies.
    let t_old = tmp("xver-old.jsonl");
    for e in fleet_cell::registry::REGISTRY {
        let raw = canonical(e.tag).unwrap();
        let (so, se) = ingest_ok(
            &[
                old.to_str().unwrap(),
                "ingest",
                "--no-box",
                "--schema",
                e.tag,
                "--tape",
                t_old.to_str().unwrap(),
            ],
            raw,
            "old",
        );
        assert!(
            se.contains("WARN schema_override"),
            "0.2.1 WARN story changed: {}",
            se
        );
        assert!(so.contains("kind=artifact"), "0.2.1 generic cell: {}", so);
    }
    let v_new2 = bin()
        .args(["verify", "--tape", t_old.to_str().unwrap()])
        .output()
        .unwrap();
    let v2s = String::from_utf8_lossy(&v_new2.stdout).to_string();
    assert!(
        v_new2.status.success(),
        "0.3 must verify a 0.2.1 tape: {}",
        v2s
    );
    assert!(v2s.contains("records=10 verified=YES"), "{}", v2s);
    // 0.2.1 also verifies its own output (sanity) and legacy fixture tapes
    let v_old2 = Command::new(&old)
        .args(["verify", "--tape", t_old.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(v_old2.status.success());
    for n in ["xhw-tape.jsonl", "unoq-tape.jsonl"] {
        let f = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(n);
        let o = Command::new(&old)
            .args(["verify", "--tape", f.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "0.2.1 legacy {}: {}",
            n,
            String::from_utf8_lossy(&o.stdout)
        );
        let nn = bin()
            .args(["verify", "--tape", f.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(nn.status.success(), "0.3 legacy {}", n);
    }
    let _ = std::fs::remove_file(&t_new);
    let _ = std::fs::remove_file(&t_old);
}

#[test]
fn migration_every_schema_typed_then_dual_verify() {
    // The full migration story: one cell per registered schema into ONE
    // scratch tape with the NEW binary (no --schema anywhere), then verify
    // with BOTH binaries. (Overlaps xver; kept as the release-gate shape.)
    let old = old_bin_path();
    let t = tmp("migration.jsonl");
    let mut kinds = Vec::new();
    for e in fleet_cell::registry::REGISTRY {
        let raw = canonical(e.tag).unwrap();
        let (so, se) = ingest_ok(
            &[
                newbin(),
                "ingest",
                "--no-box",
                "--tape",
                t.to_str().unwrap(),
            ],
            raw,
            "migration",
        );
        assert!(!se.contains("WARN"), "no WARN for {}: {}", e.tag, se);
        let k = so
            .split("kind=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        assert_eq!(k, e.kind);
        kinds.push(k);
    }
    // on-disk records carry the typed cell_kind and original payload_schema
    let tape = std::fs::read_to_string(&t).unwrap();
    for e in fleet_cell::registry::REGISTRY {
        assert!(
            tape.contains(&format!(r#""cell_kind":"{}""#, e.kind)),
            "cell_kind {} missing on disk",
            e.kind
        );
        assert!(tape.contains(&format!(r#""payload_schema":"{}""#, e.tag)));
    }
    let v = bin()
        .args(["verify", "--tape", t.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(v.status.success());
    if Path::new(&old).exists() {
        let vo = Command::new(&old)
            .args(["verify", "--tape", t.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            vo.status.success(),
            "old binary must verify migration tape: {}",
            String::from_utf8_lossy(&vo.stdout)
        );
        assert_eq!(
            String::from_utf8_lossy(&vo.stdout).contains("verified=YES"),
            String::from_utf8_lossy(&v.stdout).contains("verified=YES")
        );
    } else {
        eprintln!("SKIP migration old-verify leg: {} absent", old.display());
    }
    let _ = std::fs::remove_file(&t);
}

#[test]
fn live_tape_never_written() {
    // Safety KAT: this suite NEVER writes the live fleet-state tape — it is
    // append-only and other lanes keep growing it, so pin the SURVEY BASELINE
    // (159 records on 2026-12-31) as a floor, not an equality: fleet-cell
    // tests only ever pass scratch tapes to --tape.
    let p = std::env::var("FLEET_STATE_TAPE").unwrap_or_else(|_| {
        let home = std::env::var("HOME").unwrap_or_default();
        format!("{}/fleet-handoff/fleet-state/state.tape.jsonl", home)
    });
    let Ok(s) = std::fs::read_to_string(p) else {
        return;
    };
    assert!(
        s.lines().count() >= 159,
        "live tape shrank below the 2026-12-31 survey baseline"
    );
}
