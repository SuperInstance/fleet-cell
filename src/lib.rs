//! `fleet-cell` — the SuperInstance fleet's quilt cell adapter.
//!
//! Turns any fleet `/v1` JSON output (box-state/v1, weight-diff/v1, gguf-inspect/v1,
//! nvfp4-codec/v1, uma-guard/v1, fleet-evidence/v1, fleet-cert documents and CERT
//! lines, gguf-mmap journal lines, csfl reports; plus the 0.3 `registry` module's
//! tape-surveyed fleet schemas — lane-lifecycle/v1, release-claim/v1, ops-action/v1,
//! record-correction/v1, policy-apply/v1, p2-forensics/v1, disk-action/v1,
//! instrument-proof/v1, exp16-prereg/v1, arena-verdict/v1) into a `quilt-cell/v1`
//! cell record,
//! appends it to a hash-chained witness tape **without changing the tape format**
//! (all new fields ride inside `measurement`, per
//! `fleet-handoff/reports/quilt-integration-design.md`), and verifies tapes
//! byte-exactly against the Python `tape.py` semantics.
//!
//! Zero dependencies, std only, `#![forbid(unsafe_code)]`. Fleet conventions:
//! `schema` first key, exit codes 0 = ok / 1 = findings / 2 = usage or error,
//! `RESULT key=value` grep lines.

#![forbid(unsafe_code)]

pub mod cell;
pub mod json;
pub mod registry;
pub mod sha256;
pub mod tape;

/// Crate version, mirrors Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
