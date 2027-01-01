//! End-to-end CLI tests over REAL captured fleet outputs.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fleet-cell"))
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("fleet-cell-cli-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&p);
    p
}

fn envelope_of(stdout: &str) -> &str {
    &stdout[stdout.find("{\n").expect("envelope json on stdout")..]
}

#[test]
fn ingest_boxstate_roundtrip() {
    let tape = tmp("bs.jsonl");
    let out = bin()
        .arg("ingest")
        .args([
            "--tape",
            tape.to_str().unwrap(),
            "--no-box",
            // The cell address is box.<machine>.state and the machine name
            // defaults to the host's /etc/hostname. Pin it, so this test
            // asserts the same address on every runner instead of only on a
            // box that happens to be named "thor".
            "--machine",
            "thor",
            "--command",
            "box-state json",
        ])
        .arg(fixtures().join("boxstate.json"))
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(so.contains("RESULT cell=box.thor.state kind=measurement payload_schema=box-state/v1 payload_sha256="), "{}", so);
    assert!(envelope_of(&so).contains("\"schema\": \"quilt-cell/v1\""));
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "verify: {}",
        String::from_utf8_lossy(&v.stdout)
    );
    let t = std::fs::read_to_string(&tape).unwrap();
    assert!(t.contains("\"kind\":\"fleet-cell\""));
    assert!(t.contains(
        "\"prev_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\""
    ));
    for k in [
        "\"cell\"",
        "\"payload_schema\"",
        "\"payload_sha256\"",
        "\"exit\"",
        "\"command\"",
        "\"box\"",
        "\"machine\"",
        "\"payload\"",
    ] {
        assert!(t.contains(k), "tape record missing required field {}", k);
    }
    std::fs::remove_file(&tape).ok();
}

#[test]
fn ingest_weightdiff_fixture_if_present() {
    let f = fixtures().join("weightdiff.json");
    if !Path::new(&f).exists() {
        return;
    }
    let tape = tmp("wd.jsonl");
    let out = bin()
        .args(["ingest", "--exit", "0", "--tape"])
        .arg(&tape)
        .args(["--command", "weight-diff --json a.gguf b.gguf", "--no-box"])
        .arg(&f)
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(so.contains("kind=diff"), "{}", so);
    assert!(
        so.contains("cell=gguf.diff.lfm2-350m-q4_k_m.lfm2-350m-q4_k_m"),
        "{}",
        so
    );
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(v.status.success());
    std::fs::remove_file(&tape).ok();
}

#[test]
fn verify_fleet_real_tapes_exit0() {
    for n in ["xhw-tape.jsonl", "unoq-tape.jsonl"] {
        let out = bin()
            .args(["verify", "--tape"])
            .arg(fixtures().join(n))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}: {}",
            n,
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("verified=YES"));
    }
}

#[test]
fn verify_tampered_exit1_pinpoints() {
    let out = bin()
        .args(["verify", "--tape"])
        .arg(fixtures().join("unoq-tape-tampered.jsonl"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(so.contains("verified=NO"), "{}", so);
    assert!(so.contains("first_broken=line:"), "{}", so);
}

#[test]
fn unknown_schema_exit2() {
    use std::io::Write;
    let mut child = bin()
        .arg("ingest")
        .arg("--no-box")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{\"nope\": 1}")
        .unwrap();
    let r = child.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&r.stderr).contains("unknown schema"));
}

#[test]
fn edge_projection_on_ingested_cell() {
    let celljson = tmp("edge.cell");
    let out = bin()
        .arg("ingest")
        .arg("--no-box")
        .arg(fixtures().join("boxstate.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    std::fs::write(&celljson, envelope_of(&so)).unwrap();
    let e = bin()
        .arg("edge")
        .arg("--cell")
        .arg(&celljson)
        .output()
        .unwrap();
    let es = String::from_utf8_lossy(&e.stdout);
    assert!(
        e.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&e.stderr)
    );
    for k in [
        "\"v\": 1",
        "\"cell\": \"box.",
        "\"provenance\": \"",
        "\"chain\": \"0000000000000000000000000000000000000000000000000000000000000000\"",
    ] {
        assert!(es.contains(k), "edge missing {}: {}", k, es);
    }
    std::fs::remove_file(&celljson).ok();
}

#[test]
fn cert_lines_text_ingest() {
    let tape = tmp("cert.jsonl");
    let f = tmp("cert.txt");
    std::fs::write(&f, b"# fleet-cert v1\nRESULT model=x\nCERT tensor=blk.0.q weight kind=q4_0 blocks=128 elements=4096 max_bound=0.25 approx=3.9e-03 sha256=abc\n").unwrap();
    let out = bin()
        .args(["ingest", "--no-box", "--tape"])
        .arg(&tape)
        .arg(&f)
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        so.contains("kind=certificate payload_schema=fleet-cert/lines"),
        "{}",
        so
    );
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(v.status.success());
    std::fs::remove_file(&f).ok();
    std::fs::remove_file(&tape).ok();
}

// --- cert-lane-2026-12-30 regressions (friction #1 and #4) -----------------

#[test]
fn ingest_dcert_dsse_envelope_with_schema_override() {
    // Repro of the lane's failed call:
    //   fleet-cell ingest --schema determinism-cert/2 certs/cert-gguf-xdev.json
    //   -> RESULT error=schema_sniff ... rc=2 (0.1.0). 0.1.1: --schema is an
    // explicit override: generic certificate cell, WARN, rc=0, tape intact.
    let tape = tmp("ovr.jsonl");
    let out = bin()
        .args([
            "ingest",
            "--no-box",
            "--schema",
            "determinism-cert/2",
            "--tape",
        ])
        .arg(&tape)
        .arg(fixtures().join("dcert-dsse-envelope.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {se}");
    assert!(so.contains("RESULT cell=artifact."), "{}", so);
    assert!(
        so.contains("kind=certificate payload_schema=determinism-cert/2"),
        "{}",
        so
    );
    assert!(se.contains("WARN schema_override"), "{}", se);
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "tape verify: {}",
        String::from_utf8_lossy(&v.stdout)
    );
    std::fs::remove_file(&tape).ok();
}

#[test]
fn ingest_joint_manifest_override_and_untagged_still_strict() {
    // Tagged-but-unknown schema WITH --schema -> override cell (manifest kind).
    let out = bin()
        .args([
            "ingest",
            "--no-box",
            "--schema",
            "joint-tape-manifest/v1",
            "--dry-run",
        ])
        .arg(fixtures().join("joint-tape-manifest.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(so.contains("kind=manifest"), "{}", so);
    // Anchors on the nested joint digest? joint_head_sha256 is not in
    // DIGEST_NAMES; anchor falls back to payload sha12 — stable either way.
    // Same input WITHOUT --schema must still exit 2 (never guess silently).
    let out = bin()
        .args(["ingest", "--no-box", "--dry-run"])
        .arg(fixtures().join("joint-tape-manifest.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown schema"));
}

#[test]
fn nested_digest_lands_in_cell_address() {
    // Friction #4: real gguf-inspect 0.2 nests digest.header_sha256; 0.1.0
    // addressed the cell by payload hash (gguf.3dcd6a5203aa…), losing model
    // lineage. 0.1.1 must emit gguf.5deb0b6338a6.inspect.
    let out = bin()
        .args(["ingest", "--no-box", "--dry-run"])
        .arg(fixtures().join("gguf-inspect-nested.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        so.contains("RESULT cell=gguf.5deb0b6338a6.inspect kind=inspect"),
        "{}",
        so
    );
    assert!(
        !so.contains("kind=inspect payload_schema=gguf-inspect/v1 payload_sha256=3dcd6a5203aa")
            || so.contains("cell=gguf.5deb0b6338a6")
    );
}

// --- grid-PoC 2026-12-30 friction fixes (0.2.0) -----------------------------

fn home_join(rel: &str) -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var("HOME").ok()?).join(rel);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

/// Run the canonical unoq-witness verify_tape.py over a tape; None when the
/// script/python are not present on this machine (tests soft-skip there —
/// they still run in the fleet lane where parity must be proven).
fn python_verify_yes(tape: &Path) -> Option<bool> {
    let script = home_join("fleet-handoff/data/unoq-witness/verify_tape.py")?;
    let out = Command::new("python3")
        .arg(&script)
        .arg(tape)
        .output()
        .ok()?;
    Some(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("verified: YES"))
}

#[test]
fn cell_kind_persisted_in_tape_and_python_verifies() {
    // Friction #3: the §1.2 kind rides the tape record as cell_kind, next to
    // the unchanged kind:"fleet-cell" discriminator; old + new both verify.
    let tape = tmp("kind02.jsonl");
    let out = bin()
        .args(["ingest", "--no-box", "--cell", "box.thor.state", "--tape"])
        .arg(&tape)
        .arg(fixtures().join("boxstate.json"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let t = std::fs::read_to_string(&tape).unwrap();
    assert!(
        t.contains("\"kind\":\"fleet-cell\""),
        "discriminator changed: {}",
        t
    );
    assert!(
        t.contains("\"cell_kind\":\"measurement\""),
        "cell_kind missing: {}",
        t
    );
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "verify: {}",
        String::from_utf8_lossy(&v.stdout)
    );
    if let Some(yes) = python_verify_yes(&tape) {
        assert!(
            yes,
            "verify_tape.py rejected a 0.2-written tape: {}",
            tape.display()
        );
    }
    std::fs::remove_file(&tape).ok();
}

#[test]
fn poc_grid_tape_verifies_and_kinds_derive() {
    // The grid PoC's real 0.1.1 tape (63 recs, head 2246086b…ff69a): still
    // verifies untouched, has no persisted cell_kind (0.1 records), and every
    // fleet record's kind derives via kind_from_schema exactly as gridview
    // re-derived it (60 measurement / 1 diff / 1 inspect / 1 energy-run).
    let Some(p) = home_join("fleet-handoff/data/grid-poc-2026-12-30/grid-tape.jsonl") else {
        return;
    };
    let v = fleet_cell::tape::verify_tape(&p).unwrap();
    assert!(
        v.verified,
        "PoC tape must still verify: {:?}",
        v.errors
            .iter()
            .map(|e| (&e.line, &e.error))
            .collect::<Vec<_>>()
    );
    assert_eq!(v.records, 63);
    assert_eq!(
        v.head_hash,
        "2246086bb2c15b7c66a6658daa5c13b700238b14ac706bfe4aea841bbc1ff69a"
    );
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for l in fleet_cell::tape::iter_records(&p).unwrap() {
        let Some(m) = l.rec.get("measurement") else {
            continue;
        };
        if m.get("kind").and_then(|x| x.as_str()) != Some("fleet-cell") {
            continue;
        }
        assert!(
            fleet_cell::cell::persisted_cell_kind(m).is_none(),
            "line {}: 0.1 record gained a phantom cell_kind",
            l.lineno
        );
        let ps = m
            .get("payload_schema")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let k = fleet_cell::cell::kind_from_schema(ps)
            .expect("every PoC payload_schema must derive a kind");
        *counts.entry(k.to_string()).or_default() += 1;
    }
    assert_eq!(counts.get("measurement"), Some(&60));
    assert_eq!(counts.get("diff"), Some(&1));
    assert_eq!(counts.get("inspect"), Some(&1));
    assert_eq!(counts.get("energy-run"), Some(&1));
    assert_eq!(counts.values().sum::<usize>(), 63);
}

#[test]
fn command_argv_roundtrips_spaces_and_quotes() {
    // Friction #6: argv elements with spaces/quotes survive --command-argv
    // into the tape record verbatim (command_argv = exact; command keeps the
    // 0.1 array for existing consumers).
    let tape = tmp("argv.jsonl");
    let argv =
        r#"["box-state","energy","--interval-ms","100","--","timeout 5 sha256sum /dev/zero"]"#;
    let out = bin()
        .args([
            "ingest",
            "--no-box",
            "--command-argv",
            argv,
            "--exit",
            "1",
            "--tape",
        ])
        .arg(&tape)
        .arg(fixtures().join("boxstate.json"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let t = std::fs::read_to_string(&tape).unwrap();
    assert!(
        t.contains(&format!("\"command_argv\":{argv}")),
        "exact argv not persisted: {}",
        t
    );
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(v.status.success());
    if let Some(yes) = python_verify_yes(&tape) {
        assert!(yes);
    }
    std::fs::remove_file(&tape).ok();
    // bad inputs are usage errors (exit 2), never silent splits
    for bad in ["not json", r#"["ok",5]"#, r#"{"a":1}"#] {
        let o = bin()
            .args(["ingest", "--no-box", "--command-argv", bad, "--dry-run"])
            .arg(fixtures().join("boxstate.json"))
            .output()
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(2),
            "bad argv {:?}: rc={:?}",
            bad,
            o.status.code()
        );
    }
}

#[test]
fn cell_flag_canonical_address_alias_hidden() {
    // Friction #7: --cell is canonical (design §3.2); --address still works
    // as a hidden alias; --help advertises only --cell.
    for flag in ["--cell", "--address"] {
        let out = bin()
            .args(["ingest", "--no-box", "--dry-run", flag, "box.thor.state"])
            .arg(fixtures().join("boxstate.json"))
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "flag {}: stderr: {}",
            flag,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            so.contains("RESULT cell=box.thor.state kind=measurement"),
            "flag {}: {}",
            flag,
            so
        );
    }
    let h = bin().arg("--help").output().unwrap();
    let hs = String::from_utf8_lossy(&h.stdout);
    assert!(
        hs.contains("[--cell A]"),
        "--cell missing from help: {}",
        hs
    );
    assert!(
        hs.contains("--command-argv"),
        "--command-argv missing from help: {}",
        hs
    );
    assert!(
        !hs.contains("--address"),
        "hidden alias must not be advertised: {}",
        hs
    );
}

#[test]
fn oversized_payload_uses_payload_ref_under_threshold_inlines() {
    // Untested-in-PoC path (> 64 KiB payload): record carries payload_ref
    // under <tape dir>/artifacts/, the ref resolves, its bytes hash to the
    // record's payload_sha256, and the chain still verifies (Rust + Python).
    let mut dir = std::env::temp_dir();
    dir.push(format!("fleet-cell-cli-{}-big", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("big.json");
    let tape = dir.join("big-tape.jsonl");
    let blob = "A".repeat(70 * 1024); // canonical payload > EMBED_MAX (64 KiB)
                                      // keys sorted + compact, so raw input bytes == canonical payload bytes
    std::fs::write(
        &src,
        format!("{{\"blob\":\"{blob}\",\"schema\":\"bigtest/v1\"}}"),
    )
    .unwrap();
    let out = bin()
        .args(["ingest", "--no-box", "--schema", "bigtest/v1", "--tape"])
        .arg(&tape)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let t = std::fs::read_to_string(&tape).unwrap();
    assert!(
        t.contains("\"payload_ref\":\"artifacts/"),
        "oversized payload must ride as payload_ref: {}",
        &t[..400.min(t.len())]
    );
    assert!(
        !t.contains("\"payload\":{\"blob\""),
        "oversized payload must NOT be inlined"
    );
    let rec = fleet_cell::json::Value::parse(t.trim_end()).unwrap();
    let m = rec.get("measurement").unwrap();
    assert_eq!(
        m.get("cell_kind").and_then(|x| x.as_str()),
        Some("artifact")
    );
    let rel = m.get("payload_ref").and_then(|x| x.as_str()).unwrap();
    let art = std::fs::read(dir.join(rel)).expect("payload_ref must resolve under the tape dir");
    assert!(art.len() > fleet_cell::cell::EMBED_MAX);
    let want = m.get("payload_sha256").and_then(|x| x.as_str()).unwrap();
    assert_eq!(
        fleet_cell::sha256::sha256_hex(&art),
        want,
        "artifact bytes must hash to the record payload_sha256"
    );
    let v = bin()
        .args(["verify", "--tape"])
        .arg(&tape)
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "verify: {}",
        String::from_utf8_lossy(&v.stdout)
    );
    if let Some(yes) = python_verify_yes(&tape) {
        assert!(yes, "verify_tape.py rejected the payload_ref tape");
    }
    // under threshold: inline payload, no ref
    let small = dir.join("small-tape.jsonl");
    let out2 = bin()
        .args(["ingest", "--no-box", "--tape"])
        .arg(&small)
        .arg(fixtures().join("boxstate.json"))
        .output()
        .unwrap();
    assert!(out2.status.success());
    let t2 = std::fs::read_to_string(&small).unwrap();
    assert!(
        t2.contains("\"payload\":{"),
        "small payload must stay inline: {}",
        &t2[..200.min(t2.len())]
    );
    assert!(
        !t2.contains("\"payload_ref\""),
        "small payload must not emit a ref"
    );
    std::fs::remove_dir_all(&dir).ok();
}
