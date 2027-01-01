//! `fleet-cell` CLI — ingest fleet /v1 JSON into quilt-cell/v1 records, append
//! witness tapes, verify tapes, project wire edges.
//!
//! Exit codes (fleet convention): 0 = ok, 1 = findings (broken chain), 2 = usage/IO.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fleet_cell::cell::{self, EMBED_MAX};
use fleet_cell::json::Value;
use fleet_cell::sha256::sha256_hex;
use fleet_cell::tape;

const USAGE: &str = r#"fleet-cell — quilt cell adapter for fleet /v1 outputs (quilt-cell/v1)

USAGE:
    fleet-cell ingest [--schema S] [--cell A] [--tape PATH] [--exit N]
                      [--command 'ARGV ...' | --command-argv '["a","b c"]']
                      [--machine M] [--box LABEL|--no-box]
                      [--artifact PATH] [--emit-edge] [--dry-run] [FILE]
                      # FILE or stdin: one /v1 JSON object, a journal line, or
                      # fleet CERT/RESULT text; prints the quilt-cell/v1 record.
                      # --cell is the canonical address flag; the 0.1 spelling
                      # stays accepted as a hidden alias (README).
                      # --command-argv takes a JSON array of argv strings and
                      # round-trips args with spaces/quotes exactly; the tape
                      # record persists it as command_argv. --command stays a
                      # space-split convenience (its split rides as command).
                      # --schema also works as an explicit override: for a
                      # non-registry payload it bypasses the sniffer (WARN on
                      # stderr) and emits a generic artifact.* cell. Without
                      # --schema unknown schemas still exit 2.
    fleet-cell verify --tape PATH [--json]      # re-walk chain, pinpoint first break
    fleet-cell schemas [--json]                 # list the 0.3 registry: every
                      # schema accepted WITHOUT --schema, its exact top-level
                      # key set, cell kind, and survey provenance
    fleet-cell edge --cell CELL.json            # wire edge v1 projection (compat §1)
    fleet-cell --version | --help

EXIT CODES: 0 = ok, 1 = findings, 2 = usage/IO error."#;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("ingest") => cmd_ingest(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("schemas") => cmd_schemas(&args[1..]),
        Some("edge") => cmd_edge(&args[1..]),
        Some("--help") | Some("-h") | None => {
            println!("{}", USAGE);
            0
        }
        Some("--version") | Some("-V") => {
            println!("fleet-cell {}", fleet_cell::VERSION);
            0
        }
        Some(other) => {
            eprintln!("RESULT error=unknown_command cmd={}", other);
            println!("{}", USAGE);
            2
        }
    };
    ExitCode::from(code as u8)
}

#[derive(Default)]
struct IngestOpts {
    schema: Option<String>,
    address: Option<String>,
    tape: Option<PathBuf>,
    exit: Option<u64>,
    command: Option<String>,
    command_argv: Option<Vec<String>>,
    machine: Option<String>,
    box_label: Option<String>,
    no_box: bool,
    artifact: Option<PathBuf>,
    emit_edge: bool,
    dry_run: bool,
    file: Option<String>,
}

fn parse_ingest(args: &[String]) -> Result<IngestOpts, String> {
    let mut o = IngestOpts::default();
    let mut i = 0usize;
    let getv = |idx: &mut usize, k: &str| -> Result<String, String> {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {}", k))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--schema" => o.schema = Some(getv(&mut i, "--schema")?),
            // --cell is canonical (design §3.2); --address stays as a hidden
            // 0.1-compat alias (grid-PoC friction #7).
            "--cell" | "--address" => o.address = Some(getv(&mut i, "--cell")?),
            "--tape" => o.tape = Some(PathBuf::from(getv(&mut i, "--tape")?)),
            "--artifact" => o.artifact = Some(PathBuf::from(getv(&mut i, "--artifact")?)),
            "--machine" => o.machine = Some(getv(&mut i, "--machine")?),
            "--box" => o.box_label = Some(getv(&mut i, "--box")?),
            "--command" => o.command = Some(getv(&mut i, "--command")?),
            "--command-argv" => {
                let raw = getv(&mut i, "--command-argv")?;
                o.command_argv = Some(parse_argv_json(&raw)?);
            }
            "--exit" => {
                o.exit = Some(
                    getv(&mut i, "--exit")?
                        .parse()
                        .map_err(|_| "--exit needs a number".to_string())?,
                )
            }
            "--no-box" => o.no_box = true,
            "--emit-edge" => o.emit_edge = true,
            "--dry-run" => o.dry_run = true,
            "-" => {}
            _ if a.starts_with('-') => return Err(format!("unknown flag {}", a)),
            _ => o.file = Some(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn cmd_ingest(args: &[String]) -> i32 {
    let o = match parse_ingest(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("RESULT error=usage detail={}", e);
            return 2;
        }
    };
    let raw: Vec<u8> = match &o.file {
        Some(p) => match std::fs::read(p) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("RESULT error=io_read path={} detail={}", p, e);
                return 2;
            }
        },
        None => {
            let mut b = Vec::new();
            if io::stdin().read_to_end(&mut b).is_err() {
                eprintln!("RESULT error=io_stdin");
                return 2;
            }
            b
        }
    };
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        eprintln!("RESULT error=empty_input");
        return 2;
    }
    // payload_sha256 = sha256 over the ORIGINAL bytes (README "Canonicalization").
    let raw_sha = sha256_hex(&raw);
    let machine = o
        .machine
        .as_deref()
        .map(cell::slug)
        .unwrap_or_else(cell::hostname);
    let text = String::from_utf8_lossy(&raw).to_string();
    let head = text.trim_start().chars().next().unwrap_or(' ');

    let (sniffed, payload) = if head == '{' || head == '[' {
        let v = match Value::parse(&text) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("RESULT error=json_parse detail={}", e);
                return 2;
            }
        };
        let mut s = match cell::sniff(&v, &machine, &raw_sha) {
            Ok(s) => s,
            Err(e) => match &o.schema {
                // 0.1.1: --schema is an explicit override — the registry
                // sniffer's refusal becomes a warning and the payload lands
                // in a generic artifact cell (cert-lane friction #1).
                Some(tag) => {
                    eprintln!(
                        "WARN schema_override tag={} detail=registry sniffer refused ({}); emitting generic artifact cell",
                        tag, e
                    );
                    cell::sniff_override(tag, &v, &raw_sha)
                }
                None => {
                    eprintln!("RESULT error=schema_sniff detail={}", e);
                    return 2;
                }
            },
        };
        if let Some(tag) = &o.schema {
            s.payload_schema = tag.clone();
        }
        (s, v)
    } else {
        match cell::sniff_text(&text, &machine, &raw_sha) {
            Ok((_, s)) => {
                let lines: Vec<Value> = text.lines().map(|l| Value::Str(l.to_string())).collect();
                let p = Value::obj(vec![
                    ("schema", Value::Str(s.payload_schema.clone())),
                    ("machine", Value::Str(machine.clone())),
                    ("unix_ts", Value::num_f(cell::now_ts().0)),
                    ("lines", Value::Arr(lines)),
                ]);
                (s, p)
            }
            Err(e) => {
                eprintln!("RESULT error=schema_sniff detail={}", e);
                return 2;
            }
        }
    };
    let address = match &o.address {
        Some(a) => a.clone(),
        None => sniffed.address.clone(),
    };
    if !cell::valid_address(&address) {
        eprintln!("RESULT error=bad_address value={}", address);
        return 2;
    }
    // Exact argv (friction #6): --command-argv passes through untouched;
    // --command keeps its 0.1 space-split meaning; the record carries both
    // (command = legacy array, command_argv = canonical exact argv).
    let command: Vec<String> = match (&o.command_argv, &o.command) {
        (Some(a), _) => a.clone(),
        (None, Some(c)) => c.split_whitespace().map(|w| w.to_string()).collect(),
        (None, None) => vec![
            "fleet-cell".into(),
            "ingest".into(),
            o.file.clone().unwrap_or_else(|| "<stdin>".into()),
        ],
    };
    let exit_code = o.exit.unwrap_or(0);
    let box_label = resolve_box(&o);
    let (_ts_f, ts_token) = cell::now_ts();
    let mut env = cell::envelope(
        &address,
        &sniffed.kind,
        &sniffed.payload_schema,
        &raw_sha,
        &payload,
        exit_code,
        &command,
        &box_label,
        &machine,
        &ts_token,
        &sniffed.trace,
        "push",
    );
    // 0.2.0: canonical exact argv on the envelope (additive key); measurement
    // copies it into the tape record.
    env = cell::set_field(
        &env,
        "command_argv",
        Value::Arr(command.iter().map(|c| Value::Str(c.clone())).collect()),
    );

    // Tape append (measurement side, design §2.2). Payload embedded iff its
    // canonical form is <= 64 KiB and no --artifact was requested; otherwise the
    // record carries payload_ref relative to the tape dir.
    let mut tape_note = String::from("none");
    let mut edge_seq: Option<u64> = None;
    if let Some(tp) = &o.tape {
        let canon = payload.canonical();
        let (pk, pv) = if o.dry_run {
            ("payload".to_string(), payload.clone())
        } else if canon.len() > EMBED_MAX || o.artifact.is_some() {
            let ap = o
                .artifact
                .clone()
                .unwrap_or_else(|| default_artifact_path(tp, &address, &raw_sha));
            if let Err(e) = write_artifact(&ap, &payload) {
                eprintln!("RESULT error=io_write path={} detail={}", ap.display(), e);
                return 2;
            }
            ("payload_ref".to_string(), Value::Str(rel_to_tape(tp, &ap)))
        } else {
            ("payload".to_string(), payload.clone())
        };
        let m = cell::measurement(&env, (pk.as_str(), &pv));
        if o.dry_run {
            tape_note = "dry-run".into();
        } else {
            if let Err(e) = tape::ensure_parent(tp) {
                eprintln!("RESULT error=io detail={}", e);
                return 2;
            }
            match tape::append_record(tp, ts_token.clone(), &m) {
                Ok((rec, lineno)) => {
                    let h = rec
                        .get("sha256")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let seq = rec.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
                    let prev = rec
                        .get("prev_hash")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    env = cell::set_field(
                        &env,
                        "tape",
                        Value::obj(vec![
                            ("path", Value::Str(tp.display().to_string())),
                            ("seq", Value::num_u(seq)),
                            ("line", Value::num_u(lineno as u64)),
                            ("record_sha256", Value::Str(h.clone())),
                            ("prev_hash", Value::Str(prev)),
                        ]),
                    );
                    // provenance caller cites the tape locus (design §2.3)
                    let caller = format!(
                        "fleet-cell@{}#seq={}:{}",
                        file_name(tp),
                        seq,
                        &h[..usize::min(12, h.len())]
                    );
                    env = cell::set_field(
                        &env,
                        "provenance",
                        Value::obj(vec![
                            ("origin", Value::Str("push".into())),
                            ("caller", Value::Str(caller)),
                            (
                                "trace",
                                Value::Arr(
                                    sniffed
                                        .trace
                                        .iter()
                                        .map(|t| Value::Str(t.clone()))
                                        .collect(),
                                ),
                            ),
                        ]),
                    );
                    edge_seq = Some(seq);
                    tape_note = format!("{} seq={} record_sha256={}", tp.display(), seq, h);
                }
                Err(e) => {
                    eprintln!("RESULT error=tape_append detail={}", e);
                    return 2;
                }
            }
        }
    }

    let edge_json = if o.emit_edge {
        Some(cell::edge(&env, edge_seq).canonical())
    } else {
        None
    };

    println!(
        "RESULT cell={} kind={} payload_schema={} payload_sha256={}",
        address, sniffed.kind, sniffed.payload_schema, raw_sha
    );
    println!("RESULT tape={}", tape_note);
    println!("{}", env.pretty());
    if let Some(e) = edge_json {
        println!("RESULT edge={}", e);
    }
    let _ = io::stdout().flush();
    0
}

fn resolve_box(o: &IngestOpts) -> String {
    if let Some(b) = &o.box_label {
        return b.clone();
    }
    if o.no_box {
        return "box-state-unavailable".to_string();
    }
    // default on when box-state is present (design §3.2)
    for cand in [
        "box-state".to_string(),
        std::env::var("HOME")
            .map(|h| format!("{}/fleet-handoff/bin/box-state", h))
            .unwrap_or_default(),
    ] {
        if cand.is_empty() {
            continue;
        }
        if let Ok(out) = std::process::Command::new(&cand).arg("label").output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "box-state-unavailable".to_string()
}

fn default_artifact_path(tp: &Path, addr: &str, sha: &str) -> PathBuf {
    let dir = tp.parent().unwrap_or(Path::new(".")).join("artifacts");
    let name = format!(
        "{}-{}.json",
        cell::slug(addr),
        &sha[..usize::min(12, sha.len())]
    );
    dir.join(name)
}

fn write_artifact(p: &Path, payload: &Value) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    std::fs::write(p, payload.canonical()).map_err(|e| e.to_string())
}

fn rel_to_tape(tp: &Path, ap: &Path) -> String {
    let tdir = tp.parent().unwrap_or(Path::new("."));
    match ap.strip_prefix(tdir) {
        Ok(r) => r.display().to_string(),
        Err(_) => ap.display().to_string(),
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| p.display().to_string())
}

/// Parse a JSON array of strings into argv (friction #6). Anything else —
/// invalid JSON, non-array, non-string elements — is a usage error (exit 2).
fn parse_argv_json(raw: &str) -> Result<Vec<String>, String> {
    match Value::parse(raw) {
        Ok(Value::Arr(items)) => items
            .iter()
            .enumerate()
            .map(|(k, it)| match it {
                Value::Str(s) => Ok(s.clone()),
                other => Err(format!(
                    "--command-argv[{}]: expected a string, got {:?}",
                    k, other
                )),
            })
            .collect(),
        Ok(other) => Err(format!(
            "--command-argv must be a JSON array of strings, got {:?}",
            other
        )),
        Err(e) => Err(format!("--command-argv is not valid JSON: {}", e)),
    }
}

/// 0.3.0: list the extensible schema registry — every payload schema the
/// sniffer accepts WITHOUT `--schema` (tag + exact top-level key set + cell
/// kind + survey provenance), plus the 0.1-era bespoke tags for completeness.
fn cmd_schemas(args: &[String]) -> i32 {
    let mut json = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            a if !a.starts_with('-') => {
                eprintln!("RESULT error=usage detail=schemas takes only --json");
                return 2;
            }
            a => {
                eprintln!("RESULT error=unknown_flag flag={}", a);
                return 2;
            }
        }
    }
    let reg = fleet_cell::registry::REGISTRY;
    if json {
        let entries: Vec<Value> = reg
            .iter()
            .map(|e| {
                Value::obj(vec![
                    ("schema", Value::Str(e.tag.into())),
                    (
                        "key_set",
                        Value::Arr(e.keys.iter().map(|k| Value::Str(k.to_string())).collect()),
                    ),
                    ("kind", Value::Str(e.kind.into())),
                    ("provenance", Value::Str(e.provenance.into())),
                ])
            })
            .collect();
        let out = Value::obj(vec![
            ("schema", Value::Str("fleet-cell-schemas/v1".into())),
            ("crate_version", Value::Str(fleet_cell::VERSION.into())),
            ("match_rule", Value::Str("exact top-level key-set match (order-insensitive) + schema string match; anything else keeps the generic artifact path".into())),
            ("entries", Value::Arr(entries)),
        ]);
        println!("{}", out.pretty());
        return 0;
    }
    println!(
        "RESULT registry=fleet-cell-schemas/v1 entries={} rule=exact-key-set",
        reg.len()
    );
    println!("KNOWN SCHEMAS (ingest types these WITHOUT --schema; recognized only on tag + exact top-level key set):");
    for e in reg {
        println!("  {} kind={} keys=[{}]", e.tag, e.kind, e.keys.join(","));
        println!("      provenance: {}", e.provenance);
    }
    println!("LEGACY BESPOKE TAGS (0.1-era sniffer, matched by tag with per-schema derivation):");
    println!("  box-state/v1 kind=measurement|energy-run  weight-diff/v1 kind=diff");
    println!("  gguf-inspect/v1 kind=inspect              nvfp4-codec/v1 kind=codec-cert");
    println!("  uma-guard/v1 kind=measurement             fleet-evidence/v1 kind=certificate");
    println!("  fleet-cert/v1 kind=certificate            (+fleet-cert/lines, box-state/energy-lines text sniffs)");
    println!("  untagged: gguf-journal/v1 kind=patch      csfl reports kind=sync-link");
    println!("UNKNOWN schemas keep 0.2.x behavior: exit 2 without --schema; with --schema the WARN schema_override");
    println!("generic artifact cell. Historical generic-wrapped tape cells (cell_kind=artifact) remain valid.");
    0
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut tp: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tape" => {
                tp = args.get(i + 1).map(PathBuf::from);
                i += 1;
            }
            "--json" => json = true,
            a if !a.starts_with('-') => tp = Some(PathBuf::from(a)),
            a => {
                eprintln!("RESULT error=unknown_flag flag={}", a);
                return 2;
            }
        }
        i += 1;
    }
    let Some(tp) = tp else {
        eprintln!("RESULT error=usage detail=verify needs --tape PATH");
        return 2;
    };
    let r = match tape::verify_tape(&tp) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("RESULT error=io detail={}", e);
            return 2;
        }
    };
    if json {
        let errs: Vec<Value> = r
            .errors
            .iter()
            .map(|e| {
                Value::obj(vec![
                    ("line", Value::num_u(e.line as u64)),
                    ("error", Value::Str(e.error.clone())),
                    (
                        "detail",
                        e.detail
                            .as_ref()
                            .map(|d| Value::Str(d.clone()))
                            .unwrap_or(Value::Null),
                    ),
                ])
            })
            .collect();
        let out = Value::obj(vec![
            ("schema", Value::Str("fleet-cell-verify/v1".into())),
            ("tape", Value::Str(tp.display().to_string())),
            ("records", Value::num_u(r.records as u64)),
            ("verified", Value::Bool(r.verified)),
            ("head_hash", Value::Str(r.head_hash.clone())),
            ("errors", Value::Arr(errs)),
        ]);
        println!("{}", out.pretty());
    } else {
        println!("RESULT tape={}", tp.display());
        println!(
            "RESULT records={} verified={} head_hash={}",
            r.records,
            yes_no(r.verified),
            r.head_hash
        );
        if let Some(first) = r.errors.first() {
            println!(
                "RESULT first_broken=line:{} {} {}",
                first.line,
                first.error,
                first.detail.clone().unwrap_or_default()
            );
        }
        for e in &r.errors {
            println!(
                "ERROR line={} {} {}",
                e.line,
                e.error,
                e.detail.clone().unwrap_or_default()
            );
        }
    }
    if r.verified {
        0
    } else {
        1
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "YES"
    } else {
        "NO"
    }
}

fn cmd_edge(args: &[String]) -> i32 {
    let mut cp: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cell" => {
                cp = args.get(i + 1).map(PathBuf::from);
                i += 1;
            }
            a if !a.starts_with('-') => cp = Some(PathBuf::from(a)),
            a => {
                eprintln!("RESULT error=unknown_flag flag={}", a);
                return 2;
            }
        }
        i += 1;
    }
    let Some(cp) = cp else {
        eprintln!("RESULT error=usage detail=edge needs --cell CELL.json");
        return 2;
    };
    let raw = match std::fs::read_to_string(&cp) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("RESULT error=io_read path={} detail={}", cp.display(), e);
            return 2;
        }
    };
    let v = match Value::parse(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("RESULT error=json_parse detail={}", e);
            return 2;
        }
    };
    if v.get("schema").and_then(|s| s.as_str()) != Some("quilt-cell/v1") {
        eprintln!(
            "RESULT error=not_a_cell_file expected=quilt-cell/v1 got={}",
            v.get("schema").and_then(|s| s.as_str()).unwrap_or("(none)")
        );
        return 2;
    }
    let seq = v
        .get("tape")
        .and_then(|t| t.get("seq"))
        .and_then(|s| s.as_u64());
    let e = cell::edge(&v, seq);
    println!(
        "RESULT edge_for={}",
        v.get("cell").and_then(|c| c.as_str()).unwrap_or("?")
    );
    println!("{}", e.pretty());
    0
}
