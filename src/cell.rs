//! quilt-cell/v1 envelope, schema sniffing, address derivation, wire-edge
//! projection. Field placement follows `quilt-integration-design.md` §1.3,
//! §2.2, §3.3, §3.4; the envelope's own schema tag is `quilt-cell/v1`.

use crate::json::{f64_token, Value};
use crate::sha256::sha256_hex;

/// Max payload bytes embedded in a tape record (design §2.2: larger payloads
/// ride as `payload_ref` artifacts).
pub const EMBED_MAX: usize = 64 * 1024;

/// Current unix time as (f64 seconds, shortest token) — tape convention.
pub fn now_ts() -> (f64, String) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    // microsecond precision, like time.time() feeds
    let micros = d.as_micros() as f64 / 1e6;
    let token = f64_token(micros);
    (token.parse().unwrap_or(0.0), token)
}

pub fn now_ts_token() -> String {
    now_ts().1
}

/// Sanitize a free-text label into an address-safe slug: [a-z0-9._-], '-' for
/// anything else, collapsed repeats, trimmed, max 64 chars.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push('x');
    }
    out.chars().take(64).collect()
}

/// First 12 hex chars of a lowercase-hex sha256 string (content anchor, §1.3).
pub fn sha12(s: &str) -> String {
    s.chars().take(12).collect()
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| slug(s.trim()))
        .unwrap_or_else(|_| "box".to_string())
}

/// A sniffed /v1 payload: schema tag, cell kind, derived address, trace.
#[derive(Debug, Clone)]
pub struct Sniffed {
    pub payload_schema: String,
    pub kind: String,
    pub address: String,
    pub trace: Vec<String>,
}

/// Sniff a parsed JSON payload for its fleet schema and derive the cell address
/// per design §3.4. `raw_sha256` is the sha256 of the ORIGINAL input bytes
/// (0.1.0 payload_sha256 definition — see README "Canonicalization").
/// Err on unknown schema: never guess an address silently.
pub fn sniff(v: &Value, machine: &str, raw_sha256: &str) -> Result<Sniffed, String> {
    let tag = v
        .get("schema")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let anchor = sha12(raw_sha256);
    let (payload_schema, kind, address, trace) = match tag.as_str() {
        "box-state/v1" => {
            // energy section present? box-state json snapshots have none (lib.rs:140-170).
            let has_energy = v.get("energy").is_some() || v.get("joules").is_some();
            if has_energy {
                let ts = v.get("unix_ts").and_then(|x| x.as_f64()).unwrap_or(0.0);
                (
                    tag.clone(),
                    "energy-run".into(),
                    format!("box.{}.energy.{}", machine, ts as u64),
                    vec![],
                )
            } else {
                (
                    tag.clone(),
                    "measurement".into(),
                    format!("box.{}.state", machine),
                    vec![],
                )
            }
        }
        "weight-diff/v1" => {
            // Digests: none at file level in the report; §3.4 falls back to
            // basename slugs of "a"/"b".
            let sa = slug_basename(v.get("a").and_then(|s| s.as_str()).unwrap_or("a"));
            let sb = slug_basename(v.get("b").and_then(|s| s.as_str()).unwrap_or("b"));
            (
                tag.clone(),
                "diff".into(),
                format!("gguf.diff.{}.{}", sa, sb),
                vec![
                    format!("gguf.{}.inspect", sa),
                    format!("gguf.{}.inspect", sb),
                ],
            )
        }
        "gguf-inspect/v1" => {
            let h = find_digest(v)
                .map(|s| sha12(&s))
                .unwrap_or_else(|| anchor.clone());
            (
                tag.clone(),
                "inspect".into(),
                format!("gguf.{}.inspect", h),
                vec![],
            )
        }
        "nvfp4-codec/v1" => {
            let name = v
                .get("tensor")
                .and_then(|t| t.get("name"))
                .and_then(|s| s.as_str())
                .map(slug_basename)
                .unwrap_or_else(|| anchor.clone());
            let op = v
                .get("op")
                .and_then(|s| s.as_str())
                .map(slug_basename)
                .unwrap_or_else(|| "op".into());
            (
                tag.clone(),
                "codec-cert".into(),
                format!("codec.nvfp4.{}.{}", name, op),
                vec![],
            )
        }
        "uma-guard/v1" => {
            let ts = v.get("unix_ts").and_then(|x| x.as_f64()).unwrap_or(0.0);
            (
                tag.clone(),
                "measurement".into(),
                format!("box.{}.guard.{}", machine, ts as u64),
                vec![],
            )
        }
        "fleet-evidence/v1" => {
            let rep = v
                .get("report")
                .and_then(|s| s.as_str())
                .map(slug_basename)
                .unwrap_or_else(|| "report".into());
            (
                tag.clone(),
                "certificate".into(),
                format!("evidence.{}.{}", rep, anchor),
                vec![],
            )
        }
        "fleet-cert/v1" => {
            let h = find_digest(v)
                .map(|s| sha12(&s))
                .unwrap_or_else(|| anchor.clone());
            (
                tag.clone(),
                "certificate".into(),
                format!("cert.{}.issue", h),
                vec![format!("gguf.{}.inspect", h)],
            )
        }
        "" => {
            // untagged: journal line vs csfl report (design §3.4)
            if v.get("sha256_before").is_some() && v.get("backup_path").is_some() {
                let b = sha12(
                    v.get("sha256_before")
                        .and_then(|s| s.as_str())
                        .unwrap_or(""),
                );
                let seq = v
                    .get("seq")
                    .and_then(|s| s.as_u64())
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| anchor.clone());
                (
                    "gguf-journal/v1".into(),
                    "patch".into(),
                    format!("gguf.patch.{}.{}", b, seq),
                    vec![format!("gguf.{}.inspect", b)],
                )
            } else if v.get("airtime_us").is_some()
                || v.get("airtime").is_some()
                || v.get("converged").is_some()
            {
                let prof = v
                    .get("profile")
                    .or_else(|| v.get("link"))
                    .and_then(|s| s.as_str())
                    .map(slug_basename)
                    .unwrap_or_else(|| anchor.clone());
                if v.get("scenario").is_some() {
                    let sc =
                        slug_basename(v.get("scenario").and_then(|s| s.as_str()).unwrap_or("sim"));
                    let seed = v
                        .get("seed")
                        .and_then(|s| s.as_u64())
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "0".into());
                    (
                        "csfl-link/v1".into(),
                        "sync-link".into(),
                        format!("sync.sim.{}.{}", sc, seed),
                        vec![],
                    )
                } else {
                    (
                        "csfl-link/v1".into(),
                        "sync-link".into(),
                        format!("sync.link.{}", prof),
                        vec![],
                    )
                }
            } else {
                return Err(format!("unknown schema: no \"schema\" key, not a journal line, no csfl smells; top-level keys: {}", top_keys(v)));
            }
        }
        other => {
            // 0.3.0 extensible schema registry (additive): a tag the bespoke
            // arms above do not handle is recognized ONLY when the registry
            // table matches (tag, exact top-level key set). Everything else
            // keeps the 0.2.x refusal verbatim — never guess silently.
            if let Some(e) = crate::registry::lookup(other, v) {
                let s = crate::registry::sniff(e, v, raw_sha256);
                return Ok(s);
            }
            return Err(format!(
                "unknown schema {:?}; top-level keys: {}",
                other,
                top_keys(v)
            ));
        }
    };
    Ok(Sniffed {
        payload_schema,
        kind,
        address,
        trace,
    })
}

/// Names that carry a model/file digest in fleet /v1 payloads.
pub const DIGEST_NAMES: [&str; 4] = [
    "header_sha256",
    "file_sha256",
    "whole_file_sha256",
    "sha256",
];

fn is_hex(s: &str) -> bool {
    s.len() >= 8 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Locate a hex digest field: top-level keys first (0.1.0 behaviour), then
/// nested one and two levels down. Real gguf-inspect 0.2 output nests
/// `digest.header_sha256` and fleet-cert nests `model.header_sha256`, so
/// without this the cell address falls back to the payload hash and model
/// lineage is lost (cert-lane friction #4).
pub fn find_digest(v: &Value) -> Option<String> {
    let mut frontier: Vec<&Value> = vec![v];
    for _depth in 0..3 {
        let mut next = Vec::new();
        for obj in frontier.iter().filter_map(|x| match x {
            Value::Obj(m) => Some(m),
            _ => None,
        }) {
            for (k, val) in obj {
                match val {
                    Value::Str(s) if DIGEST_NAMES.contains(&k.as_str()) && is_hex(s) => {
                        return Some(s.clone())
                    }
                    Value::Obj(_) => next.push(val),
                    _ => {}
                }
            }
        }
        frontier = next;
    }
    None
}

/// Explicit-override sniff for payloads the registry sniffer refuses — used
/// ONLY when `--schema` was passed (cert-lane friction #1: the sniffer must
/// not be a hard block on the newest artifact classes: dcert DSSE envelopes,
/// joint-tape-manifest, deploy manifests). Kind is inferred from the tag,
/// the address anchors on a nested digest when one exists, else on the
/// payload hash, always under the `artifact.` namespace so override cells
/// stay distinguishable from registry-sniffed ones. Without `--schema` the
/// sniffer still refuses (never guesses silently — 0.1.0 discipline).
pub fn sniff_override(tag: &str, v: &Value, raw_sha256: &str) -> Sniffed {
    let schema = if tag.is_empty() {
        "unknown/v0".to_string()
    } else {
        tag.to_string()
    };
    let kind = if schema.contains("cert") {
        "certificate"
    } else if schema.contains("manifest") {
        "manifest"
    } else {
        "artifact"
    };
    let anchor = find_digest(v)
        .map(|s| sha12(&s))
        .unwrap_or_else(|| sha12(raw_sha256));
    Sniffed {
        payload_schema: schema,
        kind: kind.to_string(),
        address: format!("artifact.{anchor}"),
        trace: vec![],
    }
}

/// Sniff TEXT input (fleet-cert CERT/RESULT lines, box-state energy roll-ups).
/// Returns Err if the text is not recognized fleet output.
pub fn sniff_text(
    text: &str,
    machine: &str,
    raw_sha256: &str,
) -> Result<(String, Sniffed), String> {
    let cert: Vec<&str> = text.lines().filter(|l| l.starts_with("CERT ")).collect();
    let energy: Vec<&str> = text.lines().filter(|l| l.starts_with("RESULT ")).collect();
    let anchor = sha12(raw_sha256);
    if !cert.is_empty() {
        Ok((
            "fleet-cert/lines".into(),
            Sniffed {
                payload_schema: "fleet-cert/lines".into(),
                kind: "certificate".into(),
                address: format!("cert.{}.lines.{}", machine, anchor),
                trace: vec![],
            },
        ))
    } else if energy.iter().any(|l| l.contains("cmd=")) {
        Ok((
            "box-state/energy-lines".into(),
            Sniffed {
                payload_schema: "box-state/energy-lines".into(),
                kind: "energy-run".into(),
                address: format!("box.{}.energy.{}", machine, anchor),
                trace: vec![],
            },
        ))
    } else {
        Err("input is not JSON and has no CERT/RESULT fleet lines".into())
    }
}

fn slug_basename(p: &str) -> String {
    let base = p.rsplit(['/', '\\']).next().unwrap_or(p);
    let stem = base
        .strip_suffix(".gguf")
        .or_else(|| base.strip_suffix(".json"))
        .unwrap_or(base);
    slug(stem)
}

fn top_keys(v: &Value) -> String {
    match v {
        Value::Obj(m) => m
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(","),
        _ => "(not an object)".into(),
    }
}

pub fn valid_address(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 200
        && a.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Build the quilt-cell/v1 envelope (design §3.3). `schema` is the first key.
/// Field order here is the pretty-print order; tape records are canonical
/// (sorted) regardless.
#[allow(clippy::too_many_arguments)]
pub fn envelope(
    cell: &str,
    kind: &str,
    payload_schema: &str,
    payload_sha256: &str,
    payload: &Value,
    exit: u64,
    command: &[String],
    box_label: &str,
    machine: &str,
    ts_token: &str,
    trace: &[String],
    origin: &str,
) -> Value {
    let cmd: Vec<Value> = command.iter().map(|c| Value::Str(c.clone())).collect();
    let tracev: Vec<Value> = trace.iter().map(|t| Value::Str(t.clone())).collect();
    Value::obj(vec![
        ("schema", Value::Str("quilt-cell/v1".into())),
        ("cell", Value::Str(cell.into())),
        ("kind", Value::Str(kind.into())),
        ("payload_schema", Value::Str(payload_schema.into())),
        ("payload_sha256", Value::Str(payload_sha256.into())),
        ("payload", payload.clone()),
        ("exit", Value::num_u(exit)),
        ("command", Value::Arr(cmd)),
        ("box", Value::Str(box_label.into())),
        ("machine", Value::Str(machine.into())),
        ("ts", Value::Num(ts_token.into())),
        (
            "provenance",
            Value::obj(vec![
                ("origin", Value::Str(origin.into())),
                (
                    "caller",
                    Value::Str(format!("fleet-cell@{}", env!("CARGO_PKG_VERSION"))),
                ),
                ("trace", Value::Arr(tracev)),
            ]),
        ),
        ("tape", Value::Null),
        ("capability", Value::Null),
    ])
}

/// The `measurement` object for fleet-cell tape records (design §2.2 field
/// set). `payload_ref` replaces `payload` when the payload is oversized or an
/// artifact was requested. 0.2.0 additions (grid-PoC friction #3/#6, both
/// strictly inside `measurement` — the five chain fields are untouched):
/// `cell_kind` carries the §1.2 cell kind persisted (was envelope-only, so
/// consumers had to re-derive it), and `command_argv` carries the exact argv
/// array (falls back to the legacy `command` array when no precise argv is
/// known, so every fleet record has the canonical field).
pub fn measurement(cell: &Value, payload_in_tape: (&str, &Value)) -> Value {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    push_str(&mut pairs, "kind", "fleet-cell");
    if let Some(k) = cell.get("kind").and_then(|v| v.as_str()) {
        push_str(&mut pairs, "cell_kind", k);
    }
    for k in ["cell", "payload_schema", "payload_sha256"] {
        pairs.push((k.into(), cell.get(k).cloned().unwrap_or(Value::Null)));
    }
    pairs.push((payload_in_tape.0.into(), payload_in_tape.1.clone()));
    for k in ["exit", "command", "box", "machine"] {
        pairs.push((k.into(), cell.get(k).cloned().unwrap_or(Value::Null)));
    }
    let argv = cell
        .get("command_argv")
        .cloned()
        .or_else(|| cell.get("command").cloned())
        .unwrap_or(Value::Null);
    pairs.push(("command_argv".to_string(), argv));
    Value::Obj(pairs)
}

/// 0.2.0: the §1.2 cell kind as persisted in a fleet-cell tape measurement
/// (`cell_kind`). None for pre-0.2 records (and for non-fleet measurements) —
/// derive those with `kind_from_schema` on the record's `payload_schema`.
pub fn persisted_cell_kind(m: &Value) -> Option<String> {
    m.get("cell_kind")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// Fallback §1.2 kind mapping from a payload_schema tag — mirrors the
/// sniffer's taxonomy (design §1.2/§3.4) so pre-0.2 tapes read back without
/// every consumer keeping its own table (grid-PoC friction #3). None for
/// schemas the registry does not know.
pub fn kind_from_schema(payload_schema: &str) -> Option<&'static str> {
    Some(match payload_schema {
        "box-state/v1" | "uma-guard/v1" => "measurement",
        "weight-diff/v1" => "diff",
        "gguf-inspect/v1" => "inspect",
        "nvfp4-codec/v1" => "codec-cert",
        "fleet-evidence/v1" | "fleet-cert/v1" | "fleet-cert/lines" => "certificate",
        "gguf-journal/v1" => "patch",
        "csfl-link/v1" => "sync-link",
        "box-state/energy-lines" => "energy-run",
        // 0.3.0: registry tags resolve through the schema table (additive —
        // these returned None in 0.2.x and stay None for unregistered tags).
        _ => return crate::registry::kind_for(payload_schema),
    })
}

/// Replace (or append) a top-level key in an object, preserving the order of
/// the existing keys (envelope field order is the pretty-print order).
pub fn set_field(env: &Value, key: &str, v: Value) -> Value {
    let mut out = env.clone();
    if let Value::Obj(m) = &mut out {
        if let Some(slot) = m.iter_mut().find(|(k, _)| k == key) {
            slot.1 = v;
        } else {
            m.push((key.to_string(), v));
        }
    }
    out
}

fn push_str(pairs: &mut Vec<(String, Value)>, k: &str, v: &str) {
    pairs.push((k.into(), Value::Str(v.into())));
}

/// Wire edge v1 projection (compat contract §1, frozen field set; `seq` is the
/// only allowed extension). Scalar pick per §3.3: obvious scalars only, else
/// the whole payload with delta null ("never fake a number").
pub fn edge(cell: &Value, seq: Option<u64>) -> Value {
    let payload = cell.get("payload").cloned().unwrap_or(Value::Null);
    let provenance = sha256_hex(Value::Arr(vec![payload.clone()]).canonical().as_bytes());
    let ts_s = cell.get("ts").and_then(|t| t.as_f64()).unwrap_or(0.0);
    let scalar = obvious_scalar(&payload);
    let (after, delta) = match &scalar {
        Some(s) => (s.clone(), Value::Null),
        None => (payload.clone(), Value::Null),
    };
    let mut pairs = vec![
        ("v".to_string(), Value::num_u(1)),
        (
            "cell".to_string(),
            cell.get("cell").cloned().unwrap_or(Value::Null),
        ),
        ("ts".to_string(), Value::num_f(ts_s * 1000.0)),
        ("before".to_string(), Value::Null),
        ("after".to_string(), after),
        ("delta".to_string(), delta),
        ("imbalance".to_string(), Value::Null),
        ("provenance".to_string(), Value::Str(provenance)),
        ("chain".to_string(), Value::Str(crate::tape::GENESIS.into())),
    ];
    if let Some(s) = seq {
        pairs.push(("seq".to_string(), Value::num_u(s)));
    }
    Value::Obj(pairs)
}

fn obvious_scalar(payload: &Value) -> Option<Value> {
    for k in ["joules", "max_abs"] {
        if let Some(v) = payload.get(k) {
            if matches!(v, Value::Num(_)) {
                return Some(v.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(json: &str) -> Value {
        Value::parse(json).unwrap()
    }

    #[test]
    fn slug_cleaning() {
        assert_eq!(slug("LFM2-350M-Q4_K_M.gguf"), "lfm2-350m-q4_k_m.gguf");
        assert_eq!(
            slug_basename("/home/x/Qwen3-0.6B-GGUF/qwen3-0.6b-bf16.gguf"),
            "qwen3-0.6b-bf16"
        );
        assert_eq!(slug("a b/../c"), "a-b-..-c");
        assert!(valid_address(&slug("WEIRD name!@#")));
    }

    #[test]
    fn derive_box_state() {
        let s = sniff(
            &v(r#"{"schema":"box-state/v1","unix_ts":1798673477.274}"#),
            "thor",
            &sha256_hex(b"x"),
        )
        .unwrap();
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("measurement", "box.thor.state")
        );
    }

    #[test]
    fn derive_weight_diff() {
        let s = sniff(&v(r#"{"schema":"weight-diff/v1","a":"/m/LFM2-350M-Q4_K_M.gguf","b":"/m/lfm2-bf16.gguf"}"#), "thor", &sha256_hex(b"x")).unwrap();
        assert_eq!(s.kind, "diff");
        assert_eq!(s.address, "gguf.diff.lfm2-350m-q4_k_m.lfm2-bf16");
        assert_eq!(s.trace.len(), 2);
    }

    #[test]
    fn derive_inspect_codec_journal_csfl() {
        let s = sniff(&v(r#"{"schema":"gguf-inspect/v1","header_sha256":"5deb0b1c9a44aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#), "thor", "0").unwrap();
        assert_eq!(s.address, "gguf.5deb0b1c9a44.inspect");
        let s = sniff(
            &v(r#"{"schema":"nvfp4-codec/v1","tensor":{"name":"q_proj_L0"},"op":"kat"}"#),
            "thor",
            "0",
        )
        .unwrap();
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("codec-cert", "codec.nvfp4.q_proj_l0.kat")
        );
        let s = sniff(&v(r#"{"ts":1.0,"sha256_before":"abcdef0123456789","backup_path":"m.gguf.undo","target":"file"}"#), "thor", "0").unwrap();
        assert_eq!(
            (
                s.kind.as_str(),
                s.payload_schema.as_str(),
                s.address.as_str()
            ),
            ("patch", "gguf-journal/v1", "gguf.patch.abcdef012345.0")
        );
        let s = sniff(
            &v(r#"{"airtime_us":123.5,"profile":"lora-eu868-dr3"}"#),
            "thor",
            "0",
        )
        .unwrap();
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("sync-link", "sync.link.lora-eu868-dr3")
        );
    }

    #[test]
    fn nested_digest_anchor() {
        // gguf-inspect 0.2 nests under digest.*; fleet-cert under model.*
        let s = sniff(
            &v(r#"{"schema":"gguf-inspect/v1","digest":{"header_sha256":"5deb0b6338a6b57c933573915fd849d93f152e025b486e4a29619736ef38e92d","partial":true,"bytes_hashed":1048576}}"#),
            "thor",
            "3dcd6a5203aa4c1ec8a90fc2c3f961e20e6b1f40a4b818df5407faab53b1b280",
        )
        .unwrap();
        assert_eq!(s.address, "gguf.5deb0b6338a6.inspect");
        let s = sniff(&v(r#"{"schema":"fleet-cert/v1","model":{"header_sha256":"5deb0b6338a6b57c933573915fd849d93f152e025b486e4a29619736ef38e92d"}}"#), "thor", "0")
            .unwrap();
        assert_eq!(s.address, "cert.5deb0b6338a6.issue");
        // top-level still wins (0.1.0 parity)
        let s = sniff(&v(r#"{"schema":"gguf-inspect/v1","header_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","digest":{"header_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}"#), "thor", "0")
            .unwrap();
        assert_eq!(s.address, "gguf.aaaaaaaaaaaa.inspect");
    }

    #[test]
    fn schema_override_generic_cell() {
        let s = sniff_override(
            "determinism-cert/2",
            &v(
                r#"{"payload":"eyJ0eXBlIjoi","payloadType":"application/vnd.in-toto+json","signatures":[]}"#,
            ),
            "7eae9abb3ca34c1e8a90fc2c3f961e20e6b1f40a4b818df5407faab53b1b2801",
        );
        assert_eq!(
            (
                s.kind.as_str(),
                s.payload_schema.as_str(),
                s.address.as_str()
            ),
            ("certificate", "determinism-cert/2", "artifact.7eae9abb3ca3")
        );
        let s = sniff_override(
            "deploy-manifest/v1",
            &v(
                r#"{"lane":"x","board":"thor","model":{"file_sha256":"aabbccddeeff00112233aabbccddeeff00112233aabbccddeeff00112233aabbccdd"}}"#,
            ),
            "0",
        );
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("manifest", "artifact.aabbccddeeff")
        );
        // strict default: without an explicit tag the sniffer still refuses
        assert!(sniff(
            &v(r#"{"payload":"x","payloadType":"y","signatures":[]}"#),
            "thor",
            "0"
        )
        .is_err());
    }

    #[test]
    fn measurement_persists_cell_kind_and_command_argv() {
        // Friction #3/#6: cell kind and exact argv must ride the tape record.
        let env = envelope(
            "gguf.diff.a.b",
            "diff",
            "weight-diff/v1",
            "ab",
            &v(r#"{"schema":"weight-diff/v1"}"#),
            0,
            &["weight-diff".into(), "--json".into()],
            "load=1",
            "thor",
            "1.0",
            &[],
            "push",
        );
        let env = set_field(
            &env,
            "command_argv",
            Value::Arr(vec![
                Value::Str("weight-diff".into()),
                Value::Str("--json".into()),
                Value::Str("two files with spaces.gguf".into()),
            ]),
        );
        let m = measurement(&env, ("payload", &v("{}")));
        assert_eq!(m.get("kind").and_then(|x| x.as_str()), Some("fleet-cell")); // discriminator unchanged
        assert_eq!(m.get("cell_kind").and_then(|x| x.as_str()), Some("diff"));
        assert_eq!(persisted_cell_kind(&m).as_deref(), Some("diff"));
        let argv = m.get("command_argv").unwrap();
        assert_eq!(
            argv,
            &Value::Arr(vec![
                Value::Str("weight-diff".into()),
                Value::Str("--json".into()),
                Value::Str("two files with spaces.gguf".into()),
            ])
        );
        // legacy fields keep their 0.1 semantics (space-split command array)
        assert!(matches!(m.get("command"), Some(Value::Arr(_))));
    }

    #[test]
    fn measurement_falls_back_to_command_array() {
        // No command_argv on the envelope (0.1-era caller, e.g. expert-forge):
        // command_argv mirrors the exact array the envelope already carries.
        let env = envelope(
            "artifact.abc",
            "artifact",
            "expert-forge/v1",
            "ab",
            &v("{}"),
            0,
            &["expert-forge".into(), "scan".into(), "--json".into()],
            "b",
            "thor",
            "1.0",
            &[],
            "ef",
        );
        let m = measurement(&env, ("payload", &v("{}")));
        assert_eq!(
            m.get("cell_kind").and_then(|x| x.as_str()),
            Some("artifact")
        );
        assert_eq!(m.get("command_argv"), m.get("command"));
    }

    #[test]
    fn pre_0_2_records_derive_kind_from_schema() {
        // The grid PoC tape: measurements carry kind=fleet-cell only.
        let m = v(r#"{"kind":"fleet-cell","payload_schema":"weight-diff/v1"}"#);
        assert_eq!(persisted_cell_kind(&m), None);
        assert_eq!(kind_from_schema("weight-diff/v1"), Some("diff"));
        assert_eq!(kind_from_schema("box-state/v1"), Some("measurement"));
        assert_eq!(
            kind_from_schema("box-state/energy-lines"),
            Some("energy-run")
        );
        assert_eq!(kind_from_schema("gguf-inspect/v1"), Some("inspect"));
        assert_eq!(kind_from_schema("bogus/v9"), None);
    }

    #[test]
    fn unknown_schema_is_error_not_guess() {
        let e = sniff(&v(r#"{"whatever":1}"#), "thor", "0").unwrap_err();
        assert!(e.contains("unknown schema"), "{}", e);
    }

    #[test]
    fn uma_guard_evidence_cert() {
        let s = sniff(
            &v(r#"{"schema":"uma-guard/v1","unix_ts":1798673477.274}"#),
            "thor",
            "0",
        )
        .unwrap();
        assert_eq!(s.address, "box.thor.guard.1798673477");
        let s = sniff(
            &v(r#"{"schema":"fleet-evidence/v1","report":"evalue"}"#),
            "thor",
            "aabbccddeeff0011",
        )
        .unwrap();
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("certificate", "evidence.evalue.aabbccddeeff")
        );
        let s = sniff(
            &v(r#"{"schema":"fleet-cert/v1","header_sha256":"36f24e35a1b2eeee"}"#),
            "thor",
            "0",
        )
        .unwrap();
        assert_eq!(s.address, "cert.36f24e35a1b2.issue");
    }

    #[test]
    fn text_sniffs() {
        let (_, s) = sniff_text(
            "CERT tensor=x kind=q4 blocks=2 sha256=ab\nRESULT ok\n",
            "thor",
            "ffeeddccbbaa0011",
        )
        .unwrap();
        assert_eq!(
            (s.kind.as_str(), s.payload_schema.as_str()),
            ("certificate", "fleet-cert/lines")
        );
        let (_, s) = sniff_text(
            "RESULT cmd=[\"/bin/true\"] exit=Some(0) wall_s=0.003\n",
            "thor",
            "ffeeddccbbaa0011",
        )
        .unwrap();
        assert_eq!(s.kind, "energy-run");
        assert!(sniff_text("hello world", "thor", "0").is_err());
    }

    #[test]
    fn edge_shape_frozen_fields() {
        let cell = envelope(
            "gguf.diff.a.b",
            "diff",
            "weight-diff/v1",
            &sha256_hex(b"x"),
            &v(r#"{"schema":"weight-diff/v1","summary":{"tensors_total":148}}"#),
            0,
            &["weight-diff".into()],
            "load=1.0",
            "thor",
            "1798673477.274",
            &[],
            "push",
        );
        let e = edge(&cell, Some(3));
        let keys: Vec<&str> = match &e {
            Value::Obj(m) => m.iter().map(|(k, _)| k.as_str()).collect(),
            _ => unreachable!(),
        };
        for k in [
            "v",
            "cell",
            "ts",
            "before",
            "after",
            "delta",
            "imbalance",
            "provenance",
            "chain",
            "seq",
        ] {
            assert!(keys.contains(&k), "missing {}", k);
        }
        assert_eq!(e.get("v").unwrap().as_u64(), Some(1));
        // provenance = sha256(canonical([payload])) over the payload — recompute independently
        let want = sha256_hex(
            Value::Arr(vec![cell.get("payload").unwrap().clone()])
                .canonical()
                .as_bytes(),
        );
        assert_eq!(e.get("provenance").unwrap().as_str().unwrap().len(), 64);
        assert_eq!(e.get("provenance").unwrap().as_str().unwrap(), &want);
    }

    #[test]
    fn envelope_schema_first() {
        let cell = envelope(
            "box.thor.state",
            "measurement",
            "box-state/v1",
            "ab",
            &Value::Null,
            0,
            &[],
            "b",
            "thor",
            "1.0",
            &[],
            "push",
        );
        let c = cell.canonical();
        assert!(c.starts_with("{\"box\":"), "{}", &c[..20.min(c.len())]); // canonical sorts; pretty keeps order
        let p = cell.pretty();
        assert!(
            p.starts_with("{\n  \"schema\": \"quilt-cell/v1\""),
            "{}",
            &p[..40.min(p.len())]
        );
    }
}
