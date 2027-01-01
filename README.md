# fleet-cell

Zero-dependency Rust adapter that turns the SuperInstance fleet's `/v1` JSON
outputs into `quilt-cell/v1` cell records and appends them — unmodified — to
hash-chained witness tapes. Design: `fleet-handoff/reports/quilt-integration-design.md`.

The crate name is `fleet-cell`, **not** `quilt-cell`: `quilt-cell` is taken on
crates.io and GitHub by the SuperInstance JS reference lib.

## What it does

- `fleet-cell ingest` reads any fleet output on stdin or as a file —
  `box-state/v1`, `weight-diff/v1`, `gguf-inspect/v1`, `nvfp4-codec/v1`,
  `uma-guard/v1`, `fleet-evidence/v1`, `fleet-cert/v1`, untagged gguf-mmap
  journal lines (wrapped as `gguf-journal/v1`), csfl reports (wrapped as
  `csfl-link/v1`), plus fleet CERT/RESULT **text** (`fleet-cert/lines`,
  `box-state/energy-lines`) — sniffs the schema, derives the content-anchored
  cell address (design §1.3/§3.4), and prints the `quilt-cell/v1` envelope.
- 0.1.1: `--schema S` is an **explicit override** — for a payload the
  registry sniffer refuses (dcert DSSE envelopes, joint/deploy manifests),
  ingest emits a generic `artifact.<sha12>` cell with the given tag and a
  `WARN schema_override` line instead of exiting 2. Without `--schema`,
  unknown schemas still exit 2 (never guesses silently). Digest anchors are
  found nested (`digest.header_sha256`, `model.header_sha256`), so model
  lineage lands in the address (`gguf.5deb0b6338a6.inspect`, not
  `gguf.3dcd6a5203aa…`).
- With `--tape PATH` it appends a witness record **without changing the tape
  format**: all new fields ride inside `measurement` (design §2.1/§2.2), so
  `tape.py`/`verify_tape.py` keep working byte-for-byte.
- 0.2.1 (bug fix, all additive): the float shortest-form TIE digit now
  matches CPython `repr`/ryū (jb0-conformance-differential.md §3.1, quilt
  canonical-vectors case 40) — restores the tape.py byte-parity promise
  (43/43 vectors pinned in tests/canonical_vectors.rs); existing tape
  chains re-verify head-identical.
- 0.2.0 (grid-PoC friction fixes, all additive):
  - **`cell_kind` on the tape** — the §1.2 cell kind (measurement / diff /
    inspect / energy-run / codec-cert / patch / sync-link / certificate / …) is
    persisted inside `measurement` next to the `kind:"fleet-cell"`
    discriminator, so consumers stop re-deriving it. Pre-0.2 records (e.g. the
    grid PoC tape) have no `cell_kind`: read it with
    `cell::persisted_cell_kind` (None → `cell::kind_from_schema(payload_schema)`).
  - **`--cell` is the canonical address flag** (design §3.2, same as
    `edge --cell`); the 0.1 `--address` spelling keeps working as a hidden
    compatibility alias and stays out of `--help`.
  - **`--command-argv '["box-state","energy","--","timeout 5 sha256sum
    /dev/zero"]'`** round-trips argv exactly (a JSON array of strings; bad
    input exits 2). The record persists it as `command_argv` (canonical,
    exact); `command` keeps its 0.1 space-split meaning — when only
    `--command` was given, `command_argv` mirrors the same array.
    Prefer `command_argv` in new consumers.
  - **payload_ref path is tested**: payloads whose canonical JSON exceeds
    `EMBED_MAX` (64 KiB) are stored under `<tape dir>/artifacts/` and the
    record carries the relative `payload_ref` (chain still verifies in Rust
    and verify_tape.py); smaller payloads stay inline.
- `fleet-cell verify --tape PATH` re-walks any tape with `verify_tape.py`
  semantics and pinpoints the first broken link.
- `fleet-cell edge --cell CELL.json` prints the frozen wire-edge v1 projection
  (`{v, cell, ts, before, after, delta, imbalance, provenance, chain}` + `seq`).

## Schema registry (0.3.0)

`fleet-cell schemas [--json]` lists the registry: the payload schemas that
ingest **without `--schema`**, each one's exact top-level key set, its cell
kind, and its provenance. 0.3.0 seeds the ten de-facto schemas surveyed from
the live fleet-state tape on 2026-12-31 (159 records):

| schema | exact top-level key set | kind | live-tape cells |
|---|---|---|---|
| lane-lifecycle/v1 | lane, receipt, recorded_at, schema, status, task_id | lifecycle | 61 (of 125) |
| release-claim/v1 | checked_at, crate, latest_created_at, max_version, schema, source | claim | 17 (of 25) |
| ops-action/v1 | lane, receipt, recorded_at, schema, status | action | 2 |
| record-correction/v1 | lane, receipt, recorded_at, schema, status | correction | 1 |
| policy-apply/v1 | lane, receipt, recorded_at, schema, status | policy | 1 |
| p2-forensics/v1 | lane, receipt, recorded_at, schema, status | forensics | 1 |
| disk-action/v1 | lane, receipt, recorded_at, schema, status | action | 1 |
| instrument-proof/v1 | artifact, description, receipt, recorded_at, schema, status | proof | 1 |
| exp16-prereg/v1 | lane, prereg, recorded_at, schema, status, verification_receipt | prereg | 1 |
| arena-verdict/v1 | author, cell_kind_note, recorded_at, report, required_fixes, schema, season, tape_evidence, task_id, verdict_statement | verdict | 1 |

Recognition is exact-match only (schema string + top-level key SET,
order-insensitive). Lane-shaped variants (extra keys such as `description`,
`machine`) and everything else keep the 0.2.x story verbatim: exit 2 without
`--schema`; the `WARN schema_override` generic `artifact.*` cell with it.

**What changes for lane cells going forward**: canonical-shape
`lane-lifecycle/v1` cells now ingest typed — `cell_kind=lifecycle` with a
stable address (`lane.<lane>.<task_id>`) instead of the generic
`artifact.<sha12>` wrapper, and the `WARN schema_override` line disappears for
that shape. **Historical generic cells remain valid**: the tape chain format is
untouched, pre-0.3 records keep `cell_kind=artifact` beside their preserved
`payload_schema`, and every old tape verifies byte-identically under both
binaries and `verify_tape.py` (0.2.1 ↔ 0.3.0 dual-verify is a pinned test).
The registry is the extension point: `verdict-bind/v1` and kv-tier receipt
schemas join as entries once their shapes are de-facto.

Exit codes: `0` ok, `1` findings, `2` usage/IO error (fleet convention).

## Tape parity

The chain hash is `sha256(canonical_json({seq, ts, measurement, prev_hash}))`
with keys sorted by UTF-8 byte order, compact separators, `ensure_ascii` escapes,
and int/float distinction preserved — identical to `json.dumps(sort_keys=True,
separators=(",", ":"))` in `unoq-witness/tape.py`. Genesis `prev_hash` is 64
`0`s. Test suite verifies real Python-written tapes (`xhw-tape.jsonl`,
`unoq-tape.jsonl`) end to end.

## Canonicalization — open question (intentionally NOT solved in 0.1.0)

Design §3.3 defines `payload_sha256` over `canonical_json(payload)`; §6 Q6
leaves Python-`repr` vs Rust float rendering **unproven** byte-parity
(`ts: 1798622148.956295`, `wall_s: 10.6` style values). Until that cross-check
lands, **`payload_sha256` is defined as sha256 over the ORIGINAL input bytes**
(design §6 Q6 fallback). Consequences:

- Producers that emit compact, key-sorted JSON (rare today) hash identically
  either way; pretty or unordered inputs do not.
- Re-running `canonical_json` later is additive: the envelope's `payload` holds
  the parsed value with **raw number tokens preserved**, so a future 0.2 can
  add `payload_sha256_canonical` without touching the tape format.
- The tape CHAIN hash is unaffected — it is computed by this crate's own writer
  with the parity rules above, and cross-verified against the real Python tapes.

> Not in 0.2.0 (0.3 candidates, see CHANGELOG): ed25519 signed-head
> manifest verification (`verify --manifest`, the verify_tape.py counterpart)
> and the `log` / `link` / `template` activation modes.

## Example

```bash
~/fleet-handoff/bin/box-state json | fleet-cell ingest --tape ~/fleet-handoff/data/unoq-witness/tape/thor-fleet.jsonl
# RESULT cell=box.thor.state kind=measurement payload_schema=box-state/v1 payload_sha256=...
# RESULT tape=... seq=0 record_sha256=...
fleet-cell verify --tape ~/fleet-handoff/data/unoq-witness/tape/thor-fleet.jsonl
# RESULT records=1 verified=YES head_hash=...
```

## Constraints honored

- Zero dependencies, `#![forbid(unsafe_code)]`, MSRV 1.74 (matches siblings).
- Never writes to existing fleet tapes unless explicitly given `--tape`.
- sha256 module adapted from `gguf-mmap` (MIT OR Apache-2.0 — same dual license).
