# Market Research — Baysöz Labs <baysozlabs@proton.me>

Date: 2026-11-26. All figures below were mined live on this date with the GitHub CLI (`gh search repos`, `gh search issues`) from the account `yazilimbaysoz-svg`. Every claim is tied to a reproducible query or an issue URL. This document is the ecosystem justification for `baysoz-xswlattice`, a deep production Python 3.13 CLI/library for appsec red teams.

## 1. Method

Reproducible commands used:

```bash
gh search repos --topic security --stars '>3000' --sort stars --order desc --limit 30
gh search repos 'appsec in:name,description,readme stars:>500 pushed:>2026-01-01' --sort stars --order desc
gh search repos 'redteam in:name,description,readme stars:>500 pushed:>2026-01-01' --sort stars --order desc
gh search repos 'SAML stars:>100 pushed:>2026-06-01' --sort updated --order desc
gh search issues '"signature wrapping" state:open' --limit 40
gh search issues 'canonicalization XML signature state:open' --limit 20
gh search issues 'CORS misconfiguration state:open' --limit 20
```

Repo counts are stargazers at query time. Issue dates are creation timestamps returned by the API.

## 2. High-star ecosystem signals

| Repository | Stars (2026-11-26) | Why it matters to this project |
|---|---:|---|
| `morluto/rea` | 479,497 | Agentic reverse engineering is mainstream; agent-produced appsec claims need deterministic corroboration. |
| `swisskyrepo/PayloadsAllTheThings` | 82,975 | Canonical XSW/SAML payload knowledge lives here; a corpus tool operationalizes it. |
| `usestrix/strix` | 77,739 | High-star AI pentester; false-positive pressure on SSO findings is a real 2026 pain point. |
| `KeygraphHQ/shannon` | 52,350 | AI pentester that claims source-guided exploitation; deterministic oracles provide ground truth. |
| `aquasecurity/trivy` | 39,787 | Establishes the expectation of SARIF-first CI security gates. |
| `keycloak/keycloak` | 38,064 | Large SAML-capable IdP with extremely active 2026 pushes. |
| `OWASP/CheatSheetSeries` | 34,212 | XSW is a first-class SAML security topic; guidance needs executable tests. |
| `projectdiscovery/nuclei` | 33,323 | Template-driven HTTP checks; SAML semantic-scope gaps are not template-shaped. |
| `gitleaks/gitleaks` | 31,365 | Benchmark for a single-purpose, CI-native, zero-service security CLI. |
| `goauthentik/authentik` | 26,477 | Fast-moving SAML IdP, pushed 2026-11-26. |
| `zitadel/zitadel` | 15,656 | Identity infrastructure adopting federated SSO for SaaS and AI apps. |
| `casdoor/casdoor` | 14,961 | Agent-first IAM gateway supporting SAML, MCP, and OAuth in one stack. |
| `logto-io/logto` | 14,999 | OIDC-first platform adding multi-tenant SSO; SAML interop risk follows. |
| `SAML-Toolkits/php-saml` | 1,335 | Widely deployed SAML toolkit; pushes 2026-11-24. |
| `XML-Security/signxml` | 158 | Python XMLDSig library with an open, long-standing wrapping discussion. |

The market is not short of scanners or lists. It is short of a *deterministic semantic oracle* that answers the question scanners cannot: "did the verifier and the application bind to the same XML element?"

## 3. Live 2026-2027 pain points

XML signature wrapping remains an open, actively reported problem:

- `docJerem/ex_saml#39` — "Security / XML Signature Wrapping (XSW) defenses + test corpus" (opened 2026-06-08). Direct request for the corpus this project ships.
- `krakenjs/passport-saml-encrypted#30` — "passport-saml-encrypted xml signature wrapping" (2026-08-11, updated 2026-09-14).
- `justinbleach/saml-client#149` — "XML signature wrapping auth bypass" (2026-07-30).
- `Rikarin/Sable#283` — "[stdlib] Security: SAML 2.0 service provider and XML signatures" (2026-11-19).
- `danbri/factoidal#1098` — "SAML: check the XML Signature profile against XML Security 2.0 ... wrapping, transforms, C14N, HMAC truncation, replay" (open).
- `node-saml/xml-crypto#647` — "Reject enveloped-signature after a transform that returns octets" (open).
- `node-saml/xml-crypto#663` — "SignedInfo ancestor-namespace resolution is inconsistent between signing and verification" (open).
- `Sustainsys/Saml2#398` — "Test cases for XML Signature Wrapping attacks" (still open).
- `XML-Security/signxml#70` — "Discuss signature wrapping in docs" (still open).
- `salasebas/saml-rs#629` — "Parse received XML with one parser instead of quick-xml and uppsala" (2026-11-16): a direct parser-divergence symptom.

SSO demand is accelerating rather than declining: `hyperscaleav/omniglass#2365` (2026-11-23), `0sec-labs/0security#472` (2026-11-26), `setjoin/setjoin#120`, `#121`, `#122` (2026-11-13, OIDC OP / RP / SAML SP), `gntik-ai/falcone-iam#57` (2026-11-01), `lakana-labs/lakana#486` (2026-11-07). New SAML code paths are being added faster than adversarial scope tests are being written.

For contrast, CORS misconfiguration issues are numerous but mostly one-line header reports (for example `numerai/numerai#138`, `Logitech/logiPy#15`, `bitdefender/river#9`). They do not require a differential XML engine and are already well covered by `vulnapi` and codeql-style header checks. XMLDSig/XSW is the deeper, less served problem.

## 4. Non-redundancy inside the Baysöz Labs portfolio

`existing-repos.json` shows strong coverage of OAuth 2.1/OIDC (`baysoz-authcodegate`), JOSE/JWT (`baysoz-josegate`), agent skills (`baysoz-skillbound`), MCP contracts (`baysoz-mcpcontract`), CSP (`baysoz-cspforge`), HTTP desync (`baysoz-desyncforge`), SSRF (`baysoz-ssrfcanon`), BOLA (`bolaforge`), Kubernetes policy (`baysoz-netpol-oracle`, `baysoz-admissioncel`), telemetry (`baysoz-metriccanon`, `baysoz-queryoracle`, `baysoz-cardinalis`), and supply chain (`baysoz-provenancegate`, `baysoz-actionlock`). None models XMLDSig reference resolution, XSW variants, canonicalization scope, or the verifier/consumer binding gap. `baysoz-xswlattice` is additive, not a rename or a toy wrapper.

## 5. Product decision

Build a Python 3.13+ CLI/library with:

1. Four explicitly modeled verifier profiles (strict, tolerant, legacy, XPointer) that resolve the same `Reference` differently.
2. Fifteen deterministic rules covering duplicate IDs, ID-spelling confusion, comment truncation, namespace rebinding, nested/Advice assertions, transform chains, multi-signature cases, DTD smuggling, canonicalization prefix drift, ds:Object wrapping, audience divergence, and cross-profile scope disagreement.
3. A key-free forge that derives twelve adversarial variants from any signed fixture, with a manifest and expected rule IDs.
4. Deterministic SARIF 2.1.0 output and CI exit codes.
5. A five-panel Supreme Grand Jury Tribunal that gates release on corpus truth, clean baseline, SARIF shape, forge closure, and a no-stub AST scan.

Runtime dependency: `defusedxml` only. No services, no network calls, no local models, no heavyweight XML toolchain. This matches the enterprise constraint of auditable, reproducible CI.

## 6. Scope honesty

The tool is a *signature-scope oracle*, not an XMLDSig cryptographic verifier and not a SAML schema validator. It does not assert that `SignatureValue` is valid against a trusted certificate. It detects the parser/ID/extraction divergences that make a cryptographically valid signature meaningless. Deployment should pair it with a real signature verifier and the IdP's pinned certificate. This boundary is stated in the README, SECURITY.md, and CLI output so no claim outruns the implementation.

Baysöz Labs <baysozlabs@proton.me>
