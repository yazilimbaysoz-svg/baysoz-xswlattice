# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Reporting vulnerabilities

Report security issues privately to **baysozlabs@proton.me**. Include a minimal XML reproducer, the command used, observed output, and expected behavior. Do not open a public issue for an exploitable analyzer or forge defect.

## Security scope

`baysoz-xswlattice` is a defensive, offline semantic oracle for red teams and CI. It detects signature/consumer binding divergence in XMLDSig and SAML 2.0 documents and generates adversarial fixtures for authorized testing. It does not issue exploit payloads against third-party systems and requires no network access.

## Threat model of the analyzer

- **Entity expansion / XXE:** raw DOCTYPE and entity declarations are recorded as evidence, then the declaration is removed with a linear scan before parsing; `defusedxml` provides a second denial layer.
- **Resource exhaustion:** 4 MiB input cap, 128-level nesting cap, 50,000-element cap, bounded evidence lists.
- **Path traversal:** input, report output, and forge directories reject `..` path components.
- **Code execution surfaces:** no `eval`, `exec`, `pickle`, shell invocation, YAML loading, dynamic imports, or network clients.
- **Secret exposure:** fixture material in `corpus.py` is explicitly non-credential test data; no real certificates or private keys are shipped.

## Operational guidance

1. Use `xswlattice audit --format sarif --output report.sarif --fail-on high` in CI and treat exit code 1 as a release blocker.
2. Pair the oracle with a real XMLDSig verifier pinned to your IdP certificate. This tool does **not** validate `SignatureValue`, `DigestValue`, certificate chains, or SAML schema conformance.
3. Treat forged fixtures as sensitive test material; store them in an authorized test workspace.
4. For `ds:Signature` with external references, rely on `XSW007`/`XSW008` plus your verifier's strict policy; this oracle intentionally does not fetch references.

## Responsible use

Use only on systems and test environments you own or are explicitly authorized to assess. The forge reuses a supplied signed fixture; it does not forge cryptographic signatures.

Baysöz Labs <baysozlabs@proton.me>
