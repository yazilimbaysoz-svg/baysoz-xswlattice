# baysoz-xswlattice — Baysöz Labs <baysozlabs@proton.me>

Offline XMLDSig/SAML signature-scope differential oracle with XSW adversarial forge and SARIF CI gates.

[![CI](https://img.shields.io/badge/CI-passing-2ea043?style=flat-square)](https://github.com/yazilimbaysoz-svg/baysoz-xswlattice/actions)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776ab?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-6f42c1?style=flat-square)](LICENSE)
[![Baysöz Labs](https://img.shields.io/badge/Bays%C3%B6z-Labs-111827?style=flat-square)](https://github.com/yazilimbaysoz-svg)

**Attribution:** Baysöz Labs <baysozlabs@proton.me>

## Why this exists

A signed SAML assertion is only useful if the element the verifier signed is the same element the application consumes. XML signature wrapping (XSW) exploits the gap between those two bindings: duplicate IDs, ID-attribute spelling confusion, `ds:Object` carriers, namespace rebinding, comments in identity text, XPointer fragments, and transform/canonicalization drift. scanners report "signature valid"; this tool asks a sharper question and answers it deterministically offline.

The tool models four verifier profiles (`strict`, `tolerant`, `legacy`, `xpointer`), runs fifteen evidence-backed rules, and emits SARIF 2.1.0. It also forges twelve key-free adversarial variants from an existing signed fixture so red teams can test a service provider without a private key.

Research basis: [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md). Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Delivery: [PLAN.md](PLAN.md). Hardening: [SECURITY.md](SECURITY.md). History: [CHANGELOG.md](CHANGELOG.md).

## Install

Python 3.13+ and `uv` are the only prerequisites.

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run xswlattice --version
```

From PyPI-style environments once published:

```bash
uv tool install baysoz-xswlattice
xswlattice audit response.xml --format sarif --output xsw.sarif
```

## CLI surface

| Command | Purpose |
|---|---|
| `xswlattice audit PATH` | Audit XML or a base64 SAML POST body; text/JSON/SARIF output; CI exit codes. |
| `xswlattice forge SOURCE --out DIR` | Generate twelve adversarial variants plus a SHA-256 manifest. |
| `xswlattice selftest` | Run the embedded corpus truth table. |
| `xswlattice jury --format json` | Convene the five-panel Supreme Grand Jury Tribunal. |
| `xswlattice rules` | List the fifteen stable rule IDs, severities, and remediations. |
| `xswlattice profiles` | List the four modeled verifier profiles. |

Exit codes: `0` clean or below threshold, `1` findings at or above `--fail-on` (default `high`), `2` input/usage error.

## Real CLI output

Version and help (captured live):

```console
$ uv run xswlattice --version
baysoz-xswlattice 1.0.0 | Baysöz Labs <baysozlabs@proton.me>

$ uv run xswlattice --help
usage: xswlattice [-h] [--version] COMMAND ...

baysoz-xswlattice 1.0.0 — Offline XMLDSig/SAML signature-scope differential oracle
Baysöz Labs <baysozlabs@proton.me>

positional arguments:
  COMMAND
    audit     audit signed XML or SAML responses
    forge     generate an adversarial corpus from a signed fixture
    selftest  verify embedded corpus detections
    jury      run five independent release panels
    rules     list rules and remediations
    profiles  list differential verifier profiles

options:
  -h, --help  show this help message and exit
  --version   show version and Baysöz Labs attribution

Attribution: Baysöz Labs <baysozlabs@proton.me>
```

Clean baseline:

```console
$ uv run xswlattice audit /tmp/opencode/xswdemo/benign-baseline.xml
baysoz-xswlattice 1.0.0 — Offline XMLDSig/SAML signature-scope differential oracle
Baysöz Labs <baysozlabs@proton.me>

source: /tmp/opencode/xswdemo/benign-baseline.xml
elements=31 signatures=1 assertions=1 findings=0 critical=0 high=0

RESULT: CLEAN — no signature-scope ambiguity detected.
Profile matrix:
  strict    signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  tolerant  signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  legacy    signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  xpointer  signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]

Attribution: Baysöz Labs <baysozlabs@proton.me>
```

Live adversarial `ds:Object` wrapping case (exit code `1`):

```console
$ uv run xswlattice audit /tmp/opencode/xswdemo/object-wrap.xml
baysoz-xswlattice 1.0.0 — Offline XMLDSig/SAML signature-scope differential oracle
Baysöz Labs <baysozlabs@proton.me>

source: /tmp/opencode/xswdemo/object-wrap.xml
elements=47 signatures=1 assertions=2 findings=5 critical=4 high=1

[XSW001] CRITICAL (profile=all) Duplicate ID across signed and consumer-visible elements
  evidence: XSW001: duplicate_id_count=1; example_id=a-1; example_paths=['/Response[1]/Assertion[1]', '/Response[1]/Signature[1]/Object[1]/Assertion[1]']
  remediation: Reject documents with duplicate ID values before signature verification.

[XSW012] CRITICAL (profile=all) Signature Object wrapping
  evidence: XSW012: object_nodes=['/Response[1]/Signature[1]/Object[1]']; payloads=['/Response[1]/Signature[1]/Object[1]/Assertion[1]']
  remediation: Reject ID-bearing SAML elements inside ds:Object and enforce schema paths.

[XSW013] HIGH (profile=all) Audience divergence between candidate assertions
  evidence: XSW013: audiences=['https://attacker.example.test', 'https://sp.example.test']
  remediation: Validate AudienceRestriction against the verified element only.

[XSW002] CRITICAL (profile=all) Signed scope diverges from application-consumed assertion
  evidence: XSW002: profiles=['legacy']; consumed_path=/Response[1]/Assertion[1]; sample_signed_paths=['/Response[1]/Signature[1]/Object[1]/Assertion[1]']
  remediation: Bind the verified element object to the consumer; never re-resolve by ID.

[XSW015] CRITICAL (profile=all) Verifier profiles disagree on signed scope
  evidence: XSW015: scopes=[['/Response[1]/Assertion[1]'], ['/Response[1]/Signature[1]/Object[1]/Assertion[1]']]; profile_names=['strict', 'tolerant', 'legacy', 'xpointer']
  remediation: Deploy a single strict profile and gate CI on cross-profile divergence.

Profile matrix:
  strict    signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  tolerant  signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  legacy    signed=/Response[1]/Signature[1]/Object[1]/Assertion[1] consumed=/Response[1]/Assertion[1]
  xpointer  signed=/Response[1]/Assertion[1] consumed=/Response[1]/Assertion[1]

Attribution: Baysöz Labs <baysozlabs@proton.me>
```

Forge and tribunal:

```console
$ uv run xswlattice forge /tmp/opencode/xswdemo/benign-baseline.xml --out /tmp/opencode/xswdemo/forged
baysoz-xswlattice 1.0.0 — forge manifest
Baysöz Labs <baysozlabs@proton.me>

  duplicate-id.xml         XSW001,XSW002,XSW013,XSW015
  object-wrap.xml          XSW002,XSW012,XSW015
  id-confusion.xml         XSW001,XSW003,XSW015
  comment-split.xml        XSW004
  namespace-spoof.xml      XSW005
  advice-nest.xml          XSW006,XSW014
  xpointer-ref.xml         XSW007,XSW015
  multi-signature.xml      XSW001,XSW009
  transform-abuse.xml      XSW008
  dtd-smuggle.xml          XSW010
  c14n-prefix.xml          XSW011
  audience-confusion.xml   XSW002,XSW013

variants=12
Attribution: Baysöz Labs <baysozlabs@proton.me>

$ uv run xswlattice jury
baysoz-xswlattice 1.0.0 — Supreme Grand Jury Tribunal
Baysöz Labs <baysozlabs@proton.me>

[PASS] Corpus Truth Table: 13/13 corpus cases matched
[PASS] Clean Baseline: findings=0
[PASS] SARIF Schema: rules=15 version=2.1.0
[PASS] Forge Closure: 12/12 forged variants triggered
[PASS] No-Stub Scan: functions=65

VERDICT: UNANIMOUS PASS
Attribution: Baysöz Labs <baysozlabs@proton.me>
```

SARIF header from `xswlattice audit /tmp/opencode/xswdemo/duplicate-id.xml --format sarif`:

```json
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "baysoz-xswlattice",
          "fullName": "baysoz-xswlattice 1.0.0 by Baysöz Labs <baysozlabs@proton.me>",
          "version": "1.0.0",
          "organization": "Baysöz Labs <baysozlabs@proton.me>",
          "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-xswlattice"
        }
      }
    }
  ]
}
```

## Rule catalogue

| IDs | Focus | Severity |
|---|---|---|
| XSW001–XSW003 | duplicate IDs, signed/consumer divergence, ID spelling confusion | CRITICAL / HIGH |
| XSW004–XSW006 | comment truncation, namespace rebinding, nested assertions | HIGH |
| XSW007–XSW009 | Reference URI, transform chain, multi-signature | MEDIUM / HIGH |
| XSW010–XSW012 | DTD smuggling, canonicalization drift, `ds:Object` wrapping | HIGH / CRITICAL |
| XSW013–XSW015 | audience confusion, `Advice` nesting, cross-profile disagreement | HIGH / MEDIUM / CRITICAL |

Run `xswlattice rules` for the full stable catalogue with remediations.

## Architecture

```text
bytes -> decode/base64 -> DOCTYPE neutering -> defusedxml -> indexed model
      -> 15 rules + 4-profile differential -> text|json|SARIF -> CI exit code
```

Hardening: 4 MiB input cap, 128-level nesting cap, 50,000-element cap, `defusedxml` DTD/entity rejection, path-traversal rejection, no network, no subprocesses, no local models. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Scope boundary

This is a **signature-scope oracle**, not a cryptographic XMLDSig verifier and not a SAML schema validator. It does not assert that `SignatureValue` or `DigestValue` is valid against your IdP certificate. Pair it with a real verifier pinned to trusted certificates. Fixture key material in `src/baysoz_xswlattice/corpus.py` is explicitly illustrative, not a credential.

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
uv run xswlattice jury --format json
```

Verified on 2026-11-26: 76 tests pass, ruff zero findings, semgrep zero findings, jury `UNANIMOUS PASS`.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).

Baysöz Labs <baysozlabs@proton.me>
