# Architecture — Baysöz Labs <baysozlabs@proton.me>

## 1. Purpose

`baysoz-xswlattice` answers one question deterministically and offline:

> Do all relevant XMLDSig verifier models bind a signature to the same element that the application consumes as the SAML assertion?

When the answer is no, an attacker can wrap a signed element and substitute an attacker-controlled one while keeping a valid signature. The tool reports the divergence with paths and remediation, emits SARIF, and can forge the adversarial corpus used to test a service provider.

## 2. Pipeline

```text
bytes (XML or base64 POST body)
  -> decode_input        size cap, base64 normalization
  -> strip_doctype       linear DOCTYPE removal, raw evidence retained
  -> defusedxml parse    DTD/entity/external reference rejection
  -> build_model         indexed paths, IDs, signatures, references, namespaces
  -> analyze_document    15 deterministic rules + 4-profile differential
  -> reporters           text | json | SARIF 2.1.0
  -> exit code           0 clean, 1 findings at/above --fail-on, 2 input error
```

## 3. Modules

| Module | Responsibility |
|---|---|
| `attribution.py` | Stable identity, version, URL, and banner constants. |
| `model.py` | Immutable `Finding`, `ProfileResult`, `Analysis`; mutable `DocumentModel` index. |
| `rules.py` | Fifteen stable rule IDs, severities, CWE mappings, remediations. |
| `xmlsec.py` | Hardened parsing, indexing, reference resolution, profile differential, rule engine. |
| `forge.py` | Twelve key-free XML transformations, deterministic manifest, safe output paths. |
| `corpus.py` | Embedded benign fixture and the same twelve variants used by forge. |
| `sarif.py` | SARIF 2.1.0, JSON, and text reporters. |
| `jury.py` | Five release panels including a no-stub AST scan. |
| `cli.py` | `audit`, `forge`, `selftest`, `jury`, `rules`, `profiles` commands. |

## 4. Verifier profile model

Profiles are explicit, documented models of resolution behavior seen in real XML stacks; the tool does not execute those external libraries.

| Profile | ID attribute set | Selection | Signed-location constraint |
|---|---|---|---|
| `strict` | schema `ID` | first match | signed element must be Assertion/Response/EncryptedAssertion and outside `ds:Signature` |
| `tolerant` | `ID`, `Id`, `id`, `xml:id` | first match | none |
| `legacy` | any attribute whose local name lowercases to `id` | last match | none |
| `xpointer` | any ID-like attribute, `xpointer(id('...'))` and percent-decoded fragments | first match | none |

The application consumer model is the first SAML Assertion in document order, matching common "find first assertion" extraction code. Every profile is compared against that consumer and against the other profiles. `XSW002` fires when a profile's signed scope excludes the consumed assertion; `XSW015` fires when profiles disagree with each other.

## 5. Rule invariants

Every rule is pure, deterministic, and evidence-backed. At most one finding per rule per document keeps SARIF actionable. Evidence lists are bounded to six entries plus a count. Rules fire on structural facts:

- `XSW001`: an ID value maps to more than one path.
- `XSW002`: a profile resolves the signature to a path other than the consumer path.
- `XSW003`: one ID value appears under more than one attribute spelling.
- `XSW004`: a comment node sits inside raw `NameID` or `AttributeValue` text.
- `XSW005`: a known prefix (for example `saml`) is rebound to an unexpected URI, or an `Assertion` local name appears in a foreign namespace.
- `XSW006`: an `Assertion` has an `Assertion` ancestor.
- `XSW007`: a `Reference` URI is not a plain `#NCName` fragment.
- `XSW008`: XPath/XSLT/unknown transform present, or enveloped-signature missing.
- `XSW009`: more than one `ds:Signature` or more than one `ds:Reference`.
- `XSW010`: DOCTYPE or entity declaration present in raw input.
- `XSW011`: unknown canonicalization URI or `InclusiveNamespaces/PrefixList` prefix absent from the signed subtree.
- `XSW012`: ID-bearing element or assertion inside `ds:Object`.
- `XSW013`: multiple assertions carrying different `Audience` values.
- `XSW014`: assertion under `saml:Advice`.
- `XSW015`: profile resolved-scope tuples are not identical.

## 6. Forge design

`forge` never needs a private key. It reuses an existing signed assertion and rewrites document structure: clone-and-reposition, attribute spelling changes, comment injection, prefix rebinding, Advice nesting, XPointer rewriting, signature duplication, transform injection, DOCTYPE injection, canonicalization prefix drift, and audience substitution. Each transformation asserts its marker exists before replacing it; a stale fixture fails loudly instead of emitting a no-op file. A SHA-256 manifest records source and variant digests plus expected rule IDs.

## 7. Analyzer hardening

- Input is capped at 4 MiB; XML nesting at 128 levels; element count at 50,000.
- `defusedxml` rejects DTDs, entities, and external references. DOCTYPE is removed only after raw evidence is recorded, so `XSW010` still fires without entity expansion.
- File paths for input, output, and forge directories reject `..` components.
- No network calls, subprocesses, templates, deserialization, or local models.
- Reports are pure JSON/text built in memory; no shell interpolation.

## 8. Determinism and testability

No timestamps, randomness, host state, or ordering-dependent sets leak into reports. Sets are sorted before serialization. The embedded corpus and the forge share one transformation implementation, so selftest and real red-team fixtures cannot drift. The jury panel re-runs the full corpus, forges to a temporary directory, validates SARIF shape, and AST-scans shipped code for stubs and work markers.

## 9. Integration

```bash
xswlattice audit response.xml --format sarif --output xsw.sarif --fail-on high
xswlattice forge signed.xml --out ./forge-output
xswlattice jury --format json
```

CI should fail on `xswlattice audit ...` exit code 1 and upload the SARIF file. A clean baseline is exit 0 with `RESULT: CLEAN`.

Baysöz Labs <baysozlabs@proton.me>
