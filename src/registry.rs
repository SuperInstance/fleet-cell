//! 0.3.0 extensible schema registry — the de-facto fleet payload schemas
//! observed on the live fleet-state tape, registered as (schema tag, exact
//! top-level key set) entries so `fleet-cell ingest` types them WITHOUT
//! `--schema`. Strictly additive: the 0.1-era bespoke sniff arms in
//! `crate::cell::sniff` are untouched, untagged journal/csfl smells are
//! untouched, and any payload the table does not match exactly keeps the
//! 0.2.x behavior verbatim (exit 2 without `--schema`; with `--schema` the
//! same `WARN schema_override` + generic `artifact.*` cell).
//!
//! Recognition rule (conservative, qb4-modular-harmony §3 Rank 1): the
//! payload's `schema` string must equal the entry tag AND its top-level key
//! SET must equal the entry key set exactly (order-insensitive; extra or
//! missing keys → not recognized). No guessing.
//!
//! Provenance: every entry was derived from a survey of
//! `~/fleet-handoff/fleet-state/state.tape.jsonl` (159 records) on
//! 2026-12-31 — see REGISTRY below and README "Schema registry".

use crate::cell::{sha12, slug, Sniffed};
use crate::json::Value;

/// One registry entry: a payload schema the sniffer recognizes without
/// `--schema`, matched by (tag, exact top-level key set).
#[derive(Debug)]
pub struct SchemaEntry {
    /// Exact `schema` field value required.
    pub tag: &'static str,
    /// Exact top-level key SET required (stored sorted; input order-free).
    pub keys: &'static [&'static str],
    /// §1.2 cell kind the cell ingests as when recognized.
    pub kind: &'static str,
    /// Survey provenance (live-tape cell count of this exact shape).
    pub provenance: &'static str,
}

/// The seeded sniff table. Key sets are sorted; `provenance` cites the exact
/// live-tape cell count for THIS shape (all counted 2026-12-31).
pub const REGISTRY: &[SchemaEntry] = &[
    SchemaEntry {
        tag: "lane-lifecycle/v1",
        keys: &[
            "lane",
            "receipt",
            "recorded_at",
            "schema",
            "status",
            "task_id",
        ],
        kind: "lifecycle",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 61 cells",
    },
    SchemaEntry {
        tag: "release-claim/v1",
        keys: &[
            "checked_at",
            "crate",
            "latest_created_at",
            "max_version",
            "schema",
            "source",
        ],
        kind: "claim",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 17 cells",
    },
    SchemaEntry {
        tag: "ops-action/v1",
        keys: &["lane", "receipt", "recorded_at", "schema", "status"],
        kind: "action",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 2 cells",
    },
    SchemaEntry {
        tag: "record-correction/v1",
        keys: &["lane", "receipt", "recorded_at", "schema", "status"],
        kind: "correction",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "policy-apply/v1",
        keys: &["lane", "receipt", "recorded_at", "schema", "status"],
        kind: "policy",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "p2-forensics/v1",
        keys: &["lane", "receipt", "recorded_at", "schema", "status"],
        kind: "forensics",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "disk-action/v1",
        keys: &["lane", "receipt", "recorded_at", "schema", "status"],
        kind: "action",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "instrument-proof/v1",
        keys: &[
            "artifact",
            "description",
            "receipt",
            "recorded_at",
            "schema",
            "status",
        ],
        kind: "proof",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "exp16-prereg/v1",
        keys: &[
            "lane",
            "prereg",
            "recorded_at",
            "schema",
            "status",
            "verification_receipt",
        ],
        kind: "prereg",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
    SchemaEntry {
        tag: "arena-verdict/v1",
        keys: &[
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
        kind: "verdict",
        provenance: "fleet-state tape survey 2026-12-31 (state.tape.jsonl, 159 records) — 1 cell",
    },
];

/// Sorted top-level key set of an object payload, None for non-objects.
fn key_set(v: &Value) -> Option<Vec<&str>> {
    match v {
        Value::Obj(m) => {
            let mut ks: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
            ks.sort_unstable();
            Some(ks)
        }
        _ => None,
    }
}

/// Find the entry whose (tag, exact key set) matches the payload. Order of
/// `v`'s keys is irrelevant; the SET must match exactly.
pub fn lookup(tag: &str, v: &Value) -> Option<&'static SchemaEntry> {
    let want = key_set(v)?;
    REGISTRY
        .iter()
        .find(|e| e.tag == tag && e.keys.to_vec() == want)
}

/// §1.2 kind for a registered tag (any shape). Feeds the
/// `cell::kind_from_schema` fallback table additively.
pub fn kind_for(tag: &str) -> Option<&'static str> {
    REGISTRY.iter().find(|e| e.tag == tag).map(|e| e.kind)
}

/// Derive the Sniffed cell (kind + content-anchored address) for a
/// registry-matched payload. Addresses follow design §1.3/§3.4: stable
/// public fields when the shape carries them (lane/task/crate/season/
/// artifact), payload-hash anchor otherwise — never a guess.
pub fn sniff(e: &SchemaEntry, v: &Value, raw_sha256: &str) -> Sniffed {
    let anchor = sha12(raw_sha256);
    let field = |k: &str| v.get(k).and_then(|s| s.as_str()).unwrap_or("").to_string();
    let address = match e.tag {
        "lane-lifecycle/v1" => format!("lane.{}.{}", slug(&field("lane")), slug(&field("task_id"))),
        "release-claim/v1" => format!("release.{}", slug(&field("crate"))),
        "ops-action/v1" => format!("ops.{}.{}", slug(&field("lane")), anchor),
        "record-correction/v1" => format!("correction.{}.{}", slug(&field("lane")), anchor),
        "policy-apply/v1" => format!("policy.{}.{}", slug(&field("lane")), anchor),
        "p2-forensics/v1" => format!("p2.forensics.{}.{}", slug(&field("lane")), anchor),
        "disk-action/v1" => format!("disk.action.{}.{}", slug(&field("lane")), anchor),
        "instrument-proof/v1" => format!("proof.{}.{}", slug(&field("artifact")), anchor),
        "exp16-prereg/v1" => format!("prereg.{}.{}", slug(&field("lane")), anchor),
        "arena-verdict/v1" => format!("arena.verdict.{}.{}", slug(&field("season")), anchor),
        _ => format!("artifact.{}", anchor),
    };
    Sniffed {
        payload_schema: e.tag.to_string(),
        kind: e.kind.to_string(),
        address,
        trace: vec![],
    }
}

/// All registered tags (order = table order). Used by the `schemas` listing
/// command and the registry golden tests.
pub fn registry_tags() -> Vec<&'static str> {
    REGISTRY.iter().map(|e| e.tag).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;

    fn v(json: &str) -> Value {
        Value::parse(json).unwrap()
    }

    #[test]
    fn registry_keys_are_sorted_and_unique() {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        for e in REGISTRY {
            let mut ks: Vec<&str> = e.keys.to_vec();
            ks.sort_unstable();
            assert_eq!(ks, e.keys, "keys must be stored sorted for {}", e.tag);
            assert!(
                e.keys.contains(&"schema"),
                "{} must require the schema key",
                e.tag
            );
            let id = (e.tag, *e.keys.first().unwrap());
            assert!(!seen.contains(&id));
            seen.push((e.tag, ""));
        }
        // one entry per tag (this seeding)
        let tags = registry_tags();
        assert_eq!(tags.len(), 10);
        for t in &tags {
            assert_eq!(tags.iter().filter(|x| **x == *t).count(), 1);
        }
    }

    #[test]
    fn lookup_exact_key_set_only() {
        let good = r#"{"schema":"lane-lifecycle/v1","lane":"l","task_id":"t","status":"completed","recorded_at":"2026-12-31T12:00:00Z","receipt":{"k":"ok"}}"#;
        assert!(lookup("lane-lifecycle/v1", &v(good)).is_some());
        // order-free
        let shuffled = r#"{"receipt":{},"status":"completed","schema":"lane-lifecycle/v1","recorded_at":"x","lane":"l","task_id":"t"}"#;
        assert!(lookup("lane-lifecycle/v1", &v(shuffled)).is_some());
        // extra key → conservative refusal
        let extra = r#"{"schema":"lane-lifecycle/v1","lane":"l","task_id":"t","status":"completed","recorded_at":"x","receipt":{},"description":"d"}"#;
        assert!(lookup("lane-lifecycle/v1", &v(extra)).is_none());
        // missing key → refusal
        let missing = r#"{"schema":"lane-lifecycle/v1","lane":"l","status":"completed","recorded_at":"x","receipt":{}}"#;
        assert!(lookup("lane-lifecycle/v1", &v(missing)).is_none());
        // same keys, wrong tag → refusal
        assert!(lookup("bogus/v9", &v(good)).is_none());
    }

    #[test]
    fn golden_addresses() {
        let sha = sha256_hex(b"fixture");
        let a12 = sha12(&sha);
        let s = sniff(
            lookup("lane-lifecycle/v1", &v(good_lane())).unwrap(),
            &v(good_lane()),
            &sha,
        );
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("lifecycle", "lane.demo-lane.task-001")
        );
        let rc = r#"{"schema":"release-claim/v1","checked_at":"c","crate":"demo-crate","latest_created_at":"l","max_version":"0.1.0","source":"crates.io/api/v1"}"#;
        let s = sniff(lookup("release-claim/v1", &v(rc)).unwrap(), &v(rc), &sha);
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("claim", "release.demo-crate")
        );
        let oa = r#"{"schema":"ops-action/v1","lane":"demo-lane","receipt":{},"recorded_at":"x","status":"done"}"#;
        let s = sniff(lookup("ops-action/v1", &v(oa)).unwrap(), &v(oa), &sha);
        assert_eq!(
            (s.kind.as_str(), s.address.as_str()),
            ("action", format!("ops.demo-lane.{}", a12).as_str())
        );
    }

    fn good_lane() -> &'static str {
        r#"{"schema":"lane-lifecycle/v1","lane":"demo-lane","task_id":"task-001","status":"completed","recorded_at":"2026-12-31T12:00:00Z","receipt":{"k":"ok"}}"#
    }
}
