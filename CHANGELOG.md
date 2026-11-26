# Changelog — Baysöz Labs <baysozlabs@proton.me>

All notable changes to `baysoz-xswlattice` are documented here. Attribution: Baysöz Labs <baysozlabs@proton.me>.

## 1.0.0 — 2026-11-26

### Added

- Hardened offline XML decoder with base64 POST-body support, 4 MiB cap, 128-level depth cap, and `defusedxml` parsing.
- Indexed document model covering paths, ID attributes, signature elements, references, transforms, canonicalization declarations, assertions, Advice nesting, audiences, and identity text.
- Four verifier profiles (`strict`, `tolerant`, `legacy`, `xpointer`) with signed-scope versus consumed-assertion differential.
- Fifteen deterministic rules (`XSW001`–`XSW015`) with stable IDs, severity, CWE mapping, evidence, and remediation.
- Key-free forge with twelve adversarial variants, SHA-256 manifest, and path traversal rejection.
- Embedded benign fixture and adversarial corpus shared by `selftest` and `jury`.
- SARIF 2.1.0 reporter with full rule metadata and Baysöz Labs attribution in tool metadata.
- Text and JSON reporters, CI-compatible exit codes, and `--fail-on` thresholding.
- `audit`, `forge`, `selftest`, `jury`, `rules`, and `profiles` CLI commands with attributed version/help output.
- Supreme Grand Jury Tribunal with five panels: corpus truth table, clean baseline, SARIF schema, forge closure, and no-stub AST scan.
- Python 3.13+ packaging with `uv`, MIT license, CI workflow, security policy, architecture, and market research.

### Changed

- Nothing; initial release.

### Fixed

- Nothing; initial release.

Baysöz Labs <baysozlabs@proton.me>
