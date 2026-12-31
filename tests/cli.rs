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
        .args(["--tape", tape.to_str().unwrap(), "--no-box", "--command", "box-state json"])
        .arg(fixtures().join("boxstate.json"))
        .output()
        .expect("run");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(so.contains("RESULT cell=box.thor.state kind=measurement payload_schema=box-state/v1 payload_sha256="), "{}", so);
    assert!(envelope_of(&so).contains("\"schema\": \"quilt-cell/v1\""));
    let v = bin().args(["verify", "--tape"]).arg(&tape).output().unwrap();
    assert!(v.status.success(), "verify: {}", String::from_utf8_lossy(&v.stdout));
    let t = std::fs::read_to_string(&tape).unwrap();
    assert!(t.contains("\"kind\":\"fleet-cell\""));
    assert!(t.contains("\"prev_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\""));
    for k in ["\"cell\"", "\"payload_schema\"", "\"payload_sha256\"", "\"exit\"", "\"command\"", "\"box\"", "\"machine\"", "\"payload\""] {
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
        .args(["ingest", "--exit", "0", "--tape"]).arg(&tape)
        .args(["--command", "weight-diff --json a.gguf b.gguf", "--no-box"])
        .arg(&f)
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(so.contains("kind=diff"), "{}", so);
    assert!(so.contains("cell=gguf.diff.lfm2-350m-q4_k_m.lfm2-350m-q4_k_m"), "{}", so);
    let v = bin().args(["verify", "--tape"]).arg(&tape).output().unwrap();
    assert!(v.status.success());
    std::fs::remove_file(&tape).ok();
}

#[test]
fn verify_fleet_real_tapes_exit0() {
    for n in ["xhw-tape.jsonl", "unoq-tape.jsonl"] {
        let out = bin().args(["verify", "--tape"]).arg(fixtures().join(n)).output().unwrap();
        assert!(out.status.success(), "{}: {}", n, String::from_utf8_lossy(&out.stdout));
        assert!(String::from_utf8_lossy(&out.stdout).contains("verified=YES"));
    }
}

#[test]
fn verify_tampered_exit1_pinpoints() {
    let out = bin().args(["verify", "--tape"]).arg(fixtures().join("unoq-tape-tampered.jsonl")).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(so.contains("verified=NO"), "{}", so);
    assert!(so.contains("first_broken=line:"), "{}", so);
}

#[test]
fn unknown_schema_exit2() {
    use std::io::Write;
    let mut child = bin().arg("ingest").arg("--no-box")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"{\"nope\": 1}").unwrap();
    let r = child.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&r.stderr).contains("unknown schema"));
}

#[test]
fn edge_projection_on_ingested_cell() {
    let celljson = tmp("edge.cell");
    let out = bin().arg("ingest").arg("--no-box").arg(fixtures().join("boxstate.json")).output().unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    std::fs::write(&celljson, envelope_of(&so)).unwrap();
    let e = bin().arg("edge").arg("--cell").arg(&celljson).output().unwrap();
    let es = String::from_utf8_lossy(&e.stdout);
    assert!(e.status.success(), "stderr: {}", String::from_utf8_lossy(&e.stderr));
    for k in ["\"v\": 1", "\"cell\": \"box.", "\"provenance\": \"", "\"chain\": \"0000000000000000000000000000000000000000000000000000000000000000\""] {
        assert!(es.contains(k), "edge missing {}: {}", k, es);
    }
    std::fs::remove_file(&celljson).ok();
}

#[test]
fn cert_lines_text_ingest() {
    let tape = tmp("cert.jsonl");
    let f = tmp("cert.txt");
    std::fs::write(&f, b"# fleet-cert v1\nRESULT model=x\nCERT tensor=blk.0.q weight kind=q4_0 blocks=128 elements=4096 max_bound=0.25 approx=3.9e-03 sha256=abc\n").unwrap();
    let out = bin().args(["ingest", "--no-box", "--tape"]).arg(&tape).arg(&f).output().unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(so.contains("kind=certificate payload_schema=fleet-cert/lines"), "{}", so);
    let v = bin().args(["verify", "--tape"]).arg(&tape).output().unwrap();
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
        .args(["ingest", "--no-box", "--schema", "determinism-cert/2", "--tape"])
        .arg(&tape)
        .arg(fixtures().join("dcert-dsse-envelope.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {se}");
    assert!(so.contains("RESULT cell=artifact."), "{}", so);
    assert!(so.contains("kind=certificate payload_schema=determinism-cert/2"), "{}", so);
    assert!(se.contains("WARN schema_override"), "{}", se);
    let v = bin().args(["verify", "--tape"]).arg(&tape).output().unwrap();
    assert!(v.status.success(), "tape verify: {}", String::from_utf8_lossy(&v.stdout));
    std::fs::remove_file(&tape).ok();
}

#[test]
fn ingest_joint_manifest_override_and_untagged_still_strict() {
    // Tagged-but-unknown schema WITH --schema -> override cell (manifest kind).
    let out = bin()
        .args(["ingest", "--no-box", "--schema", "joint-tape-manifest/v1", "--dry-run"])
        .arg(fixtures().join("joint-tape-manifest.json"))
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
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
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(so.contains("RESULT cell=gguf.5deb0b6338a6.inspect kind=inspect"), "{}", so);
    assert!(!so.contains("kind=inspect payload_schema=gguf-inspect/v1 payload_sha256=3dcd6a5203aa") || so.contains("cell=gguf.5deb0b6338a6"));
}
