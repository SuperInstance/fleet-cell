# Changelog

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
