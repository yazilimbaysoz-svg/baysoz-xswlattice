# Plan — Baysöz Labs <baysozlabs@proton.me>

## Phase 1 — Market validation (complete, 2026-11-26)

- Mined live GitHub repos and issues with `gh search repos` and `gh search issues`.
- Confirmed 2026 XSW corpus/defense gaps in `ex_saml#39`, `passport-saml-encrypted#30`, `saml-client#149`, `Sable#283`, `factoidal#1098`, `xml-crypto#647/#663`.
- Confirmed non-redundancy against the Baysöz Labs portfolio in `existing-repos.json`.
- Decision: build `baysoz-xswlattice`, Python 3.13+, `uv`, `defusedxml`, zero services, zero local LLMs.

## Phase 2 — Enterprise scaffolding (complete)

- `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `PLAN.md`, `SECURITY.md`, `CHANGELOG.md`, `README.md`.
- MIT `LICENSE`, `pyproject.toml`, `.github/workflows/ci.yml`, `.gitignore`.
- `src/baysoz_xswlattice/`, `tests/`.
- Explicit Baysöz Labs <baysozlabs@proton.me> attribution in every public file and in CLI version/help output.

## Phase 3 — Deep implementation (complete)

- Hardened XML decoding, DOCTYPE neutering, defusedxml parse, bounded indexing.
- Fifteen deterministic rules and four verifier profiles with a differential matrix.
- SARIF 2.1.0, JSON, and text reporters; CI exit codes.
- Key-free forge with twelve adversarial variants and SHA-256 manifest.
- Five-panel Supreme Grand Jury Tribunal with no-stub AST scan.

## Phase 4 — Adversarial corpus and tests (complete)

- Embedded benign fixture plus twelve variants shared by `selftest`, `jury`, and `forge`.
- Unit tests for parsing, rules, forge, reporters, CLI, and robustness.
- Acceptance: zero missing expected rules; clean baseline at zero findings.

## Phase 5 — Zero-defect quality gates (complete)

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

Acceptance: all tests pass; both static/security gates report zero findings. Any finding is fixed in code, not waived.

## Phase 6 — Tribunal and release (complete)

- `xswlattice jury --format json` must report `UNANIMOUS PASS`.
- Live CLI execution against forged adversarial inputs with evidence captured in the README.
- Publish with `gh repo create yazilimbaysoz-svg/baysoz-xswlattice --public --source=. --remote=origin --push`.
- Write the strictly valid showcase result JSON with name, description, URL, highlights, and stack.

## Verified acceptance (2026-11-26)

- `uv run pytest -q`: 76 tests pass.
- `ruff check --select E,F,W,S,B .`: zero findings.
- `semgrep --config p/default --error .`: zero findings.
- Corpus truth table: 13/13 cases; all fifteen rules reachable.
- Live CLI SARIF and JSON reports validated against forged adversarial inputs.
- Supreme Grand Jury Tribunal: five panels passed, `UNANIMOUS PASS`.

## Explicit non-goals

- No XMLDSig cryptographic signature verification or certificate trust decisions.
- No SAML XSD validation, no live IdP probing, no network calls.
- No local LLM, heavy service, database, or message queue.
- No trivial single-purpose string checker; all rules operate on an indexed document model.

Baysöz Labs <baysozlabs@proton.me>
