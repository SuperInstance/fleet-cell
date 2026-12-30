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
