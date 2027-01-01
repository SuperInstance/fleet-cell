## 0.3.0 — 2026-12-31

### Added: extensible schema registry — the de-facto fleet payload schemas
### (qb4-modular-harmony §3 Rank 1). Strictly additive; zero behavior change
### for anything the table does not match exactly.

- **The problem it closes**: every lane-lifecycle completion cell ingested on
  the fleet-state tape (125+ records) printed
  `WARN schema_override tag=lane-lifecycle/v1 detail=registry sniffer refused
  (unknown schema "lane-lifecycle/v1"; top-level keys: ...); emitting generic
  artifact cell` and landed as a generic `artifact.<sha12>` cell, because the
  0.1–0.2 sniffer only knew its seven hardcoded /v1 schemas. The same story
  applied to every other schema lanes actually write.
- **The table** (`src/registry.rs`, `fleet_cell::registry`): recognition rule
  is deliberately conservative — the payload's `schema` string must equal the
  entry tag **and** its top-level key SET must equal the entry key set exactly
  (order-insensitive; an extra or missing key is not recognized). Seeded with
  the ten schemas surveyed from the live fleet-state tape on 2026-12-31
  (159 records): lane-lifecycle/v1, release-claim/v1, ops-action/v1,
  record-correction/v1, policy-apply/v1, p2-forensics/v1, disk-action/v1,
  instrument-proof/v1, exp16-prereg/v1, arena-verdict/v1. No schema absent
  from the tape was invented.
- **Recognized payloads ingest typed** (cell_kind=lifecycle/claim/action/
  correction/policy/forensics/proof/prereg/verdict — the §1.2 taxonomy extended
  by payload convention, not engine forks) with stable content-anchored
  addresses (lane/task/crate/season/artifact fields where the shape carries
  them, sha12 payload anchor otherwise). `cell::kind_from_schema` resolves the
  new tags through the same table (None → Some is additive for 0.2 readers).
- **Unrecognized stays 0.2.x verbatim**: without `--schema` an unknown schema
  still exits 2 with the identical `unknown schema ...; top-level keys: ...`
  text; with `--schema` the identical `WARN schema_override` line still emits
  the generic `artifact.<sha12>` cell. Variant shapes of a registered tag
  (extra keys) fall through to that same generic path by design.
- **New command**: `fleet-cell schemas [--json]` prints the registry — every
  tag, its exact key set, cell kind, and tape-survey provenance.
- **On-disk records are unchanged in shape**: the tape chain format was not
  touched; `cell_kind` simply carries the typed value now. Dual-verified BOTH
  directions against the pinned 0.2.1 binary (0.3 tapes verify YES under
  0.2.1`s verifier with byte-identical head hash, and vice versa) and
  `verify_tape.py` — see `tests/registry.rs`
  (golden sniff table, conservative-refusal, WARN-format pin, cross-version
  both directions, migration ingest-every-schema + dual verify).
- **What this unblocks**: verdict-bind 0.1.0 (its `verdict-bind/v1` payload
  joins the table the same way once its shape is de-facto) and kv-tier receipt
  ingest onto the fleet tape; every lane cell lands typed from here on, while
  the 159 historical generic-wrapped cells stay valid (chain untouched,
  payload_schema preserved — readers may see cell_kind=artifact next to a
  registered payload_schema for pre-0.3 records; that is expected).
- Gates: 60 tests green on 1.74 and stable; clippy --all-targets -D warnings
  clean on both toolchains; fmt clean on both. The 0.2.1 baseline predates
  current clippy/fmt behavior; the handful of lint-driven edits it needed
  (push('x'), range-contains, needless cast/borrow, one allow) are
  behavior-neutral and pinned by the existing byte-parity KATs.

## 0.2.1 — 2026-12-30

### Fixed: float shortest-form TIE digit (tape.py byte-parity bug, quilt case 40)

- `py_float` took its digits from Rust std `{:e}`, which resolves an exact
  decimal midpoint between the two adjacent shortest round-trip forms by
  rounding UP: for the quilt main vector "an exact tie between two shortest
  forms takes the even digit" (canonical-vectors.json case 40, added
  upstream by 971f9f1; jb0-conformance-differential.md §3.1) the double
  nearest `574536394552473.2` — exactly `574536394552473.25` — rendered as
  `574536394552473.3`. ryū, CPython `repr`, `json.dumps` (the tape.py path)
  and quilt's published vectors all take the round-half-EVEN digit
  `574536394552473.2`. This also broke this crate's own frozen promise
  ("matches json.dumps byte-for-byte", json.rs header): 0.2.0 split from
  tape.py on exactly that value.
- Fix: new `tie_even_digit` correction applied to the shortest digits
  before band formatting. The midpoint test is exact and bignum-free (from
  `ax = m · 2^e2`, `m` odd: the tie fires iff the expansion ends in a lone
  `5` one place below the last significant digit); then the even neighbor
  that round-trips is emitted. Validated against CPython `repr()` on 2.4M
  doubles (0 mismatches; 419 genuine tie corrections, all matched).
- Scope guards (deliberately UNCHANGED): the documented KNOWN-LIMIT classes
  stay — Python-repr exponent-band spelling (`1e-06` vs ryū `1e-6`; the
  kk=-4 band `1e-05`), non-ASCII escaping, `-0.0`. New
  `tests/canonical_vectors.rs` embeds quilt's 43 main-branch vectors as
  pinned regression data (checkout d60ded2 40 + main 971f9f1 3, provenance
  in-file; the quilt repo is not a dependency): canonical agreement moves
  32/43 → **33/43**, tape.py parity is now **43/43 byte-identical** (was
  42/43 — case 40 split it), and every non-tie vector is byte-for-byte
  unchanged from 0.2.0 (jb0-harness re-run diff: exactly one case moved).
- Compatibility: existing 0.2.x-written tapes cannot contain a tie-valued
  float that changes under this fix (such a tape never cross-verified with
  Python), and the real tapes re-walk head-identical under the patched
  build — grid PoC 63 recs `2246086b…ff69a`, fleet-state 36-rec prefix
  `235c045b…0189` both verified=YES. All 8 published quilt entry seals,
  4 genesis roots and 3 op_d provenances still reconstruct bit-for-bit.
## 0.2.0 — 2026-12-30

Grid-PoC 2026-12-30 friction fixes (POC-REPORT.md §5 items F3/F6/F7 + the
untested payload_ref path). Strictly additive: the frozen tape chain fields,
the `kind:"fleet-cell"` discriminator, and every 0.1 public API signature are
unchanged, so 0.1-era readers keep working and old tapes keep verifying.
Note: Cargo caret semantics mean expert-forge's `fleet-cell = "0.1"` pin does
NOT auto-upgrade to 0.2 (`^0.1` = `<0.2.0`) — but adoption needs no source
changes: all `tape::append_record` / `sniff_override` / `envelope` /`measurement`
signatures are untouched, and expert-forge builds and passes its full suite
with only the manifest requirement bumped to "0.2" (verified 2026-12-30).

- **Persisted cell kind (friction #3/F3)**: fleet tape measurements now carry
  `cell_kind` inside `measurement` (the §1.2 taxonomy value taken from the
  envelope's `kind` — measurement/diff/inspect/energy-run/…), next to the
  unchanged `kind:"fleet-cell"` discriminator. Consumers no longer re-derive:
  `cell::persisted_cell_kind()` reads it; `cell::kind_from_schema()` is the
  registry fallback mapping so pre-0.2 tapes (incl. the grid PoC tape) read
  back with kind=None → derived. Placement decision: the chain format is
  frozen (verify_tape.py checks exactly the five top-level fields), so the
  field lives inside `measurement` per design §2.1/§2.2 — never a chain field.
- **`--cell` is the canonical address flag (friction #7)**: matches design
  §3.2 and the existing `edge --cell` subcommand. The 0.1 `--address` spelling
  stays accepted as a hidden alias (not advertised in --help); README documents
  both.
- **Exact argv round-trip (friction #6/F6)**: new `ingest --command-argv` takes
  a JSON array of argv strings (elements with spaces/quotes survive verbatim;
  malformed input is exit 2, never a silent split) and the record persists a
  canonical `command_argv` array in the envelope and the tape measurement.
  Legacy `command` keeps its 0.1 meaning (space-split of `--command`); when
  only `--command` was given, `command_argv` mirrors that array, and library
  callers whose envelope already carries an exact array (expert-forge) get
  `command_argv` from it automatically.
- **payload_ref path tested (PoC §6 gap)**: > EMBED_MAX (64 KiB) payloads are
  written under `<tape dir>/artifacts/` with the record carrying the relative
  `payload_ref`; new tests prove ref resolution, artifact-bytes-equals-
  payload_sha256, inline-under-threshold, and chain verification by both the
  Rust twin and verify_tape.py. Behavior was implemented in 0.1.x; 0.2.0 makes
  it a tested guarantee.
- **Cross-compat tests**: append-new-kind-records → verify_tape.py YES; the
  real grid PoC tape (63 recs, head 2246086b…ff69a) verifies byte-identically
  before/after, with all 63 kinds deriving (60 measurement / 1 diff / 1
  inspect / 1 energy-run).
- **0.3 candidates (deliberately NOT built in 0.2.0)**:
  - *Signed-head manifests*: the crate has no ed25519/manifest API (the PoC's
    "signed heads untested" gap is actually "unsigned in the crate" —
    verify_tape.py's `--manifest` path has no Rust counterpart). Implementing
    a verification-only manifest reader (parse manifest, compare head hash,
    delegate signature check to `verify_signature.py`/openssl until a zero-dep
    ed25519 lands) is the 0.3 candidate; building crypto from scratch now was
    out of scope for a friction release.
  - `log --cell ADDR` / `link --require-signed` / `template` activation modes
    (design §3.2/§4, PoC §6 gap list) remain open.

## 0.1.1 — 2026-12-30

Cert-lane 2026-12-30 friction fixes (EXPERIENCE.md items 1 and 4). No tape
format or existing address derivation changes — 0.1.0 interop tests stay green.

- **--schema is now an explicit override** for non-registry payloads
  (friction #1: dcert DSSE envelopes, joint-tape-manifest and deploy
  manifests were hard-blocked with rc=2). When the registry sniffer refuses
  AND --schema S was passed, ingest emits a generic cell — kind inferred
  from the tag (*cert* -> certificate, *manifest* -> manifest, else
  artifact), address artifact.<sha12> anchored on the first nested digest
  field when one exists, else the payload hash — with a WARN schema_override
  line on stderr. Design choice per EXPERIENCE.md item 1 ("make --schema an
  explicit override that bypasses the sniffer"): the flag itself is the
  opt-in, so no separate --allow-unknown flag was added, and strict refusal
  is kept WITHOUT --schema — unknown schemas are still never guessed
  silently. KNOWN registry schemas keep full schema-specific sniffing and
  addressing: a successful sniff is never downgraded by the override.
- **Nested digest anchoring** (friction #4): digest extraction now searches
  nested objects (digest.header_sha256 in real gguf-inspect 0.2 output,
  model.header_sha256 in fleet-cert payloads; up to 2 levels deep,
  top-level keys first for 0.1.0 parity), so model lineage lands in the cell
  address (gguf.5deb0b6338a6.inspect) instead of falling back to the payload
  hash (gguf.3dcd6a5203aa.inspect). Affects the gguf-inspect/v1 and
  fleet-cert/v1 branches and the new override path.
- New fixtures + CLI regression tests reproducing the lane's three failed
  ingest attempts (DSSE envelope, joint manifest, nested-digest inspect)
  with equivalent small inputs — no test-time dependency on the cert-lane
  directory.

## 0.1.0 — 2026-12-30

- Initial release: `quilt-cell/v1` envelope for fleet `/v1` JSON outputs
  (box-state, weight-diff, gguf-inspect, nvfp4-codec, uma-guard, fleet-evidence,
  fleet-cert) plus untagged journal/csfl wraps and CERT/RESULT text input.
- Witness-tape append per design §2.2 — new fields live inside `measurement`,
  zero changes to the frozen tape format; byte-parity with `tape.py` proven on
  real Python tapes in the test suite.
- `verify` re-walks chains (verify_tape.py semantics) and pinpoints the first
  broken link; `edge --cell` projects the frozen wire-edge v1 JSON.
- Content-anchored address derivation per design §1.3/§3.4; unknown schema →
  exit 2 with a sniff dump (never guesses silently).
- **Open question (documented, not solved):** `payload_sha256` is defined over
  the ORIGINAL input bytes until Python-repr vs Rust float canonicalization
  byte-parity is cross-checked (design §6 Q6).
