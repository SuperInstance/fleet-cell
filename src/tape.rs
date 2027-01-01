//! Hash-chained witness tape — byte-exact Rust twin of `unoq-witness/tape.py`
//! and `verify_tape.py` semantics (five top-level fields, genesis = 64 zeros,
//! sha256 over canonical JSON of `{seq, ts, measurement, prev_hash}`).
//!
//! The tape FORMAT is frozen: fleet-cell records ride inside `measurement`
//! with zero changes (design doc §2.1).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::json::Value;
use crate::sha256::sha256_hex;

/// Genesis prev_hash: 64 '0' chars (tape.py GENESIS).
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The exact fields the chain hash covers, in the tape.py set.
fn hash_fields(rec: &Value) -> Option<Value> {
    let mut pairs = Vec::new();
    for k in ["seq", "ts", "measurement", "prev_hash"] {
        pairs.push((k, rec.get(k)?));
    }
    Some(Value::Obj(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    ))
}

/// sha256 of the canonical JSON of {seq, ts, measurement, prev_hash}.
pub fn record_hash(rec: &Value) -> Option<String> {
    Some(sha256_hex(hash_fields(rec)?.canonical().as_bytes()))
}

/// One tape line as parsed.
pub struct Line {
    pub lineno: usize,
    pub rec: Value,
    pub raw: String,
}

pub fn iter_records(path: &Path) -> Result<Vec<Line>, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut buf = String::new();
    f.read_to_string(&mut buf).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (i, line) in buf.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let rec = Value::parse(t).map_err(|e| format!("line {}: bad JSON: {}", i + 1, e))?;
        out.push(Line {
            lineno: i + 1,
            rec,
            raw: t.to_string(),
        });
    }
    Ok(out)
}

/// Last record of an existing tape, or None for missing/empty.
pub fn read_last(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    if size == 0 {
        return Ok(None);
    }
    // Read the tail and keep the last non-empty line.
    let back = std::cmp::min(size, 256 * 1024);
    f.seek(SeekFrom::End(-(back as i64)))
        .map_err(|e| e.to_string())?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail).map_err(|e| e.to_string())?;
    let s = String::from_utf8_lossy(&tail);
    for line in s.lines().rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // If the tail started mid-line, the first rev line may be truncated; only
        // trust it if it parses. Otherwise fall back to a full scan.
        if let Ok(v) = Value::parse(t) {
            return Ok(Some(v));
        }
        break;
    }
    let all = iter_records(path)?;
    Ok(all.last().map(|l| l.rec.clone()))
}

/// Append one measurement to the tape, chain-style. Returns the full record
/// (with `sha256`) and its line number.
pub fn append_record(
    path: &Path,
    ts_token: String,
    measurement: &Value,
) -> Result<(Value, usize), String> {
    let last = read_last(path)?;
    let (seq, prev_hash) = match &last {
        Some(l) => {
            let seq = l
                .get("seq")
                .and_then(|v| v.as_u64())
                .ok_or("last record missing numeric seq")?;
            let ph = l
                .get("sha256")
                .and_then(|v| v.as_str())
                .ok_or("last record missing sha256")?;
            (seq + 1, ph.to_string())
        }
        None => (0u64, GENESIS.to_string()),
    };
    let lineno = match &last {
        Some(_) => iter_records(path)?.len() + 1,
        None => 1,
    };
    let rec = Value::obj(vec![
        ("seq", Value::Num(seq.to_string())),
        ("ts", Value::Num(ts_token)),
        ("measurement", measurement.clone()),
        ("prev_hash", Value::Str(prev_hash)),
        ("sha256", Value::Str(String::new())),
    ]);
    let mut rec = rec;
    let h = record_hash(&rec).ok_or("internal: hash fields missing")?;
    if let Value::Obj(m) = &mut rec {
        for (k, v) in m.iter_mut() {
            if k == "sha256" {
                *v = Value::Str(h.clone());
            }
        }
    }
    let line = rec.canonical();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok((rec, lineno))
}

/// What the verifier reports for a broken tape.
#[derive(Debug)]
pub struct TapeError {
    pub line: usize,
    pub error: String,
    pub detail: Option<String>,
}

#[derive(Debug)]
pub struct VerifyResult {
    pub records: usize,
    pub verified: bool,
    pub errors: Vec<TapeError>,
    pub head_hash: String,
}

/// Re-walk the chain exactly like verify_tape.py: field presence, seq order,
/// prev_hash link, and recomputed record hash. Pinpoints the FIRST break.
pub fn verify_tape(path: &Path) -> Result<VerifyResult, String> {
    let lines = iter_records(path)?;
    let mut prev_hash = GENESIS.to_string();
    let mut expected_seq: u64 = 0;
    let mut errors = Vec::new();
    for l in &lines {
        let missing: Vec<&str> = ["seq", "ts", "measurement", "prev_hash", "sha256"]
            .iter()
            .copied()
            .filter(|k| l.rec.get(k).is_none())
            .collect();
        if !missing.is_empty() {
            errors.push(TapeError {
                line: l.lineno,
                error: "missing fields".into(),
                detail: Some(
                    missing
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            });
            // verify_tape.py `continue`s; prev_hash stays as-is for the next link.
            continue;
        }
        if let Some(got) = l.rec.get("seq").and_then(|v| v.as_u64()) {
            if got != expected_seq {
                errors.push(TapeError {
                    line: l.lineno,
                    error: "seq out of order".into(),
                    detail: Some(format!("expected {} got {}", expected_seq, got)),
                });
            }
            expected_seq = got + 1;
        } else {
            errors.push(TapeError {
                line: l.lineno,
                error: "non-numeric seq".into(),
                detail: None,
            });
        }
        if let Some(got) = l.rec.get("prev_hash").and_then(|v| v.as_str()) {
            if got != prev_hash {
                errors.push(TapeError {
                    line: l.lineno,
                    error: "broken chain".into(),
                    detail: Some(format!("expected_prev {} got_prev {}", prev_hash, got)),
                });
            }
        }
        let want = record_hash(&l.rec);
        let got = l
            .rec
            .get("sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if want != got {
            errors.push(TapeError {
                line: l.lineno,
                error: "hash mismatch".into(),
                detail: Some(format!(
                    "expected {} got {}",
                    want.unwrap_or_default(),
                    got.unwrap_or_default()
                )),
            });
        }
        prev_hash = l
            .rec
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
    }
    Ok(VerifyResult {
        records: lines.len(),
        verified: errors.is_empty(),
        errors,
        head_hash: prev_hash,
    })
}

/// Ensure the parent dir exists (tape append target may include new dirs).
pub fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("fleet-cell-test-{}-{}", std::process::id(), name));
        let _ = fs::remove_file(&p);
        p
    }

    fn ts_token() -> String {
        crate::cell::now_ts_token()
    }

    #[test]
    fn genesis_and_chain_growth() {
        let p = tmp("chain.jsonl");
        let m1 = Value::obj(vec![("kind", Value::Str("x".into()))]);
        let (r0, _) = append_record(&p, ts_token(), &m1).unwrap();
        assert_eq!(r0.get("seq").unwrap().as_u64(), Some(0));
        assert_eq!(r0.get("prev_hash").unwrap().as_str(), Some(GENESIS));
        let m2 = Value::obj(vec![("kind", Value::Str("y".into()))]);
        let (r1, _) = append_record(&p, ts_token(), &m2).unwrap();
        assert_eq!(r1.get("seq").unwrap().as_u64(), Some(1));
        assert_eq!(
            r1.get("prev_hash").unwrap().as_str(),
            r0.get("sha256").unwrap().as_str()
        );
        let v = verify_tape(&p).unwrap();
        assert!(
            v.verified,
            "errors: {:?}",
            v.errors.iter().map(|e| &e.error).collect::<Vec<_>>()
        );
        assert_eq!(v.records, 2);
        assert_eq!(v.head_hash, r1.get("sha256").unwrap().as_str().unwrap());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn empty_tape_verifies_at_genesis() {
        let p = tmp("empty.jsonl");
        fs::write(&p, "").unwrap();
        let v = verify_tape(&p).unwrap();
        assert!(v.verified);
        assert_eq!(v.records, 0);
        assert_eq!(v.head_hash, GENESIS);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn tamper_caught_at_exact_line() {
        let p = tmp("tamper.jsonl");
        for k in ["a", "b", "c"] {
            append_record(
                &p,
                ts_token(),
                &Value::obj(vec![("kind", Value::Str(k.into()))]),
            )
            .unwrap();
        }
        let s = fs::read_to_string(&p).unwrap();
        let mut lines: Vec<String> = s.lines().map(|l| l.to_string()).collect();
        // flip one hex char inside line 2's stored sha256: its own hash no longer
        // matches (hash mismatch) AND line 3's prev_hash link breaks (broken chain),
        // exactly like verify_tape.py would report.
        let idx = lines[1].find("\"sha256\":\"").unwrap() + 10;
        let ch = if lines[1].as_bytes()[idx] == b'a' {
            'b'
        } else {
            'a'
        };
        lines[1].replace_range(idx..idx + 1, ch.encode_utf8(&mut [0u8; 4]));
        fs::write(&p, lines.join("\n") + "\n").unwrap();
        let v = verify_tape(&p).unwrap();
        assert!(!v.verified);
        assert_eq!(v.errors[0].line, 2);
        assert_eq!(v.errors[0].error, "hash mismatch");
        // and the NEXT link is broken too (chain effect)
        assert!(v
            .errors
            .iter()
            .any(|e| e.line == 3 && e.error == "broken chain"));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn verifies_real_python_tapes() {
        // Byte-parity proof: tapes written by tape.py must verify here.
        for name in ["xhw-tape.jsonl", "unoq-tape.jsonl"] {
            let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name);
            let v = verify_tape(&p).unwrap_or_else(|e| panic!("{}: {}", name, e));
            assert!(
                v.verified,
                "{} errors: {:?}",
                name,
                v.errors
                    .iter()
                    .map(|e| (&e.line, &e.error))
                    .collect::<Vec<_>>()
            );
            assert!(v.records > 0);
        }
    }

    #[test]
    fn catches_real_tampered_fixture() {
        let good = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unoq-tape.jsonl");
        let bad = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/unoq-tape-tampered.jsonl");
        let v = verify_tape(&bad).unwrap();
        assert!(!v.verified, "tampered fixture must fail");
        let g = verify_tape(&good).unwrap();
        // the first divergence line is where the fixture was altered
        let first = &v.errors[0];
        assert!(first.line >= 1 && first.line <= g.records);
        assert!(matches!(
            first.error.as_str(),
            "hash mismatch" | "broken chain" | "missing fields" | "seq out of order"
        ));
    }
}
