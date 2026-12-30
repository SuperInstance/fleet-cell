# Changelog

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
