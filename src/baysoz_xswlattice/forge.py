"""Key-free adversarial XSW variant forge — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

from .attribution import ATTRIBUTION, PROJECT_URL, VERSION
from .xmlsec import decode_input

SIGNATURE_OPEN = "<ds:Signature "
SIGNATURE_CLOSE = "</ds:Signature>"
ASSERTION_OPEN = "<saml:Assertion "
ASSERTION_CLOSE = "</saml:Assertion>"

VariantBuilder = Callable[[str], str]
VARIANT_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "duplicate-id",
        "Prepend an attacker assertion reusing the signed ID",
        ("XSW001", "XSW002", "XSW013", "XSW015"),
    ),
    (
        "object-wrap",
        "Move the signed assertion into ds:Object and substitute the visible one",
        ("XSW002", "XSW012", "XSW015"),
    ),
    (
        "id-confusion",
        "Rename the clone's ID attribute to Id",
        ("XSW001", "XSW003", "XSW015"),
    ),
    ("comment-split", "Insert a comment inside NameID text", ("XSW004",)),
    ("namespace-spoof", "Rebind the saml prefix to a foreign namespace", ("XSW005",)),
    ("advice-nest", "Nest an attacker assertion inside saml:Advice", ("XSW006", "XSW014")),
    (
        "xpointer-ref",
        "Rewrite the Reference URI as an XPointer expression",
        ("XSW007", "XSW015"),
    ),
    ("multi-signature", "Duplicate the enveloped signature element", ("XSW001", "XSW009")),
    ("transform-abuse", "Add an XSLT transform to the transform chain", ("XSW008",)),
    ("dtd-smuggle", "Add a DOCTYPE with an internal entity declaration", ("XSW010",)),
    (
        "c14n-prefix",
        "Declare an InclusiveNamespaces prefix absent from signed subtree",
        ("XSW011",),
    ),
    (
        "audience-confusion",
        "Prepend an attacker assertion with a different Audience",
        ("XSW002", "XSW013"),
    ),
)


class ForgeError(ValueError):
    """Raised when a fixture cannot be transformed as requested."""


def replace_once(text: str, old: str, new: str) -> str:
    """Replace exactly one marker, failing loudly when the fixture changed."""
    if old not in text:
        msg = f"fixture marker not found: {old[:48]}"
        raise ForgeError(f"{msg} ({ATTRIBUTION})")
    return text.replace(old, new, 1)


def extract_balanced(text: str, open_tag: str, close_tag: str) -> str:
    """Extract one balanced element block with a linear forward scan."""
    start = text.find(open_tag)
    if start < 0:
        msg = f"fixture element not found: {open_tag}"
        raise ForgeError(f"{msg} ({ATTRIBUTION})")
    tag_end = text.find(">", start)
    if tag_end < 0:
        msg = "unterminated fixture element"
        raise ForgeError(f"{msg} ({ATTRIBUTION})")
    depth = 1
    position = tag_end + 1
    while depth:
        next_open = text.find(open_tag, position)
        next_close = text.find(close_tag, position)
        if next_close < 0:
            msg = f"unbalanced fixture element: {close_tag}"
            raise ForgeError(f"{msg} ({ATTRIBUTION})")
        if 0 <= next_open < next_close:
            depth += 1
            position = next_open + len(open_tag)
        else:
            depth -= 1
            position = next_close + len(close_tag)
    return text[start:position]


def evil_assertion(
    assertion: str,
    identifier: str = "a-1",
    audience: str = "https://attacker.example.test",
) -> str:
    """Derive an attacker-controlled assertion from a signed fixture."""
    clone = replace_once(assertion, 'ID="a-1"', f'ID="{identifier}"')
    clone = replace_once(clone, "alice@example.test", "mallory@attacker.test")
    return replace_once(
        clone,
        ">https://sp.example.test</saml:Audience>",
        f">{audience}</saml:Audience>",
    )


def insert_after_response_header(text: str, payload: str) -> str:
    """Insert a payload after the Response start tag."""
    marker = 'IssueInstant="2026-11-26T00:00:00Z">'
    return replace_once(text, marker, marker + "\n  " + payload)


def variant_duplicate_id(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    return insert_after_response_header(text, evil_assertion(assertion))


def variant_object_wrap(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    signature = extract_balanced(text, SIGNATURE_OPEN, SIGNATURE_CLOSE)
    without_assertion = replace_once(text, assertion, "")
    object_block = f"<ds:Object>\n    {assertion}\n  </ds:Object>\n  {SIGNATURE_CLOSE}"
    wrapped = replace_once(signature, SIGNATURE_CLOSE, object_block)
    rewritten = replace_once(without_assertion, signature, wrapped)
    return insert_after_response_header(rewritten, evil_assertion(assertion))


def variant_id_confusion(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    clone = evil_assertion(assertion).replace('ID="a-1"', 'Id="a-1"', 1)
    return insert_after_response_header(text, clone)


def variant_comment_split(text: str) -> str:
    return replace_once(text, ">alice@example.test<", ">alice<!--x-->@example.test<")


def variant_namespace_spoof(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    clone = evil_assertion(assertion).replace(
        "<saml:Assertion ",
        '<saml:Assertion xmlns:saml="urn:evil:assertion" ',
        1,
    )
    return insert_after_response_header(text, clone)


def variant_advice_nest(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    nested = evil_assertion(assertion, identifier="a-2")
    advice = f"<saml:Advice>\n      {nested}\n    </saml:Advice>\n    "
    return replace_once(text, "<saml:Conditions ", advice + "<saml:Conditions ")


def variant_xpointer_ref(text: str) -> str:
    return replace_once(text, 'URI="#a-1"', 'URI="#xpointer(id(\'a-1\'))"')


def variant_multi_signature(text: str) -> str:
    signature = extract_balanced(text, SIGNATURE_OPEN, SIGNATURE_CLOSE)
    return replace_once(text, signature, f"{signature}\n  {signature}")


def variant_transform_abuse(text: str) -> str:
    marker = '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    xslt = '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/>'
    return replace_once(text, marker, f"{xslt}\n          {marker}")


def variant_dtd_smuggle(text: str) -> str:
    doctype = '<!DOCTYPE samlp:Response [<!ENTITY xxe "boom">]>'
    return replace_once(text, "?>", f"?>\n{doctype}")


def variant_c14n_prefix(text: str) -> str:
    marker = '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    replacement = (
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">'
        '<ds:InclusiveNamespaces PrefixList="evilprefix"/>'
        "</ds:CanonicalizationMethod>"
    )
    return replace_once(text, marker, replacement)


def variant_audience_confusion(text: str) -> str:
    assertion = extract_balanced(text, ASSERTION_OPEN, ASSERTION_CLOSE)
    clone = evil_assertion(assertion, identifier="a-2")
    return insert_after_response_header(text, clone)


BUILDERS: dict[str, VariantBuilder] = {
    "duplicate-id": variant_duplicate_id,
    "object-wrap": variant_object_wrap,
    "id-confusion": variant_id_confusion,
    "comment-split": variant_comment_split,
    "namespace-spoof": variant_namespace_spoof,
    "advice-nest": variant_advice_nest,
    "xpointer-ref": variant_xpointer_ref,
    "multi-signature": variant_multi_signature,
    "transform-abuse": variant_transform_abuse,
    "dtd-smuggle": variant_dtd_smuggle,
    "c14n-prefix": variant_c14n_prefix,
    "audience-confusion": variant_audience_confusion,
}


def make_variant(name: str, source_text: str) -> bytes:
    """Build one adversarial XML variant as UTF-8 bytes."""
    builder = BUILDERS.get(name)
    if builder is None:
        msg = f"unknown variant: {name}"
        raise ForgeError(f"{msg} ({ATTRIBUTION})")
    return builder(source_text).encode("utf-8")


def safe_output_dir(path: Path) -> Path:
    """Validate and create an output directory without parent traversal."""
    if ".." in path.parts:
        msg = "output path must not contain '..'"
        raise ValueError(f"{msg} ({ATTRIBUTION})")
    resolved = path.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if not resolved.is_dir():
        msg = "output path is not a directory"
        raise ValueError(f"{msg} ({ATTRIBUTION})")
    return resolved


def forge_variants(source: bytes, out_dir: Path) -> dict[str, object]:
    """Write the adversarial corpus and a deterministic manifest to disk."""
    payload = decode_input(source)
    text = payload.decode("utf-8")
    destination = safe_output_dir(out_dir)
    source_digest = hashlib.sha256(payload).hexdigest()
    entries: list[dict[str, object]] = []
    for name, description, expected in VARIANT_SPECS:
        payload = make_variant(name, text)
        filename = f"{name}.xml"
        (destination / filename).write_bytes(payload)
        entries.append(
            {
                "name": name,
                "file": filename,
                "description": description,
                "expected_rules": list(expected),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
            }
        )
    manifest: dict[str, object] = {
        "schema": "baysoz-xswlattice/forge-manifest/1",
        "attribution": ATTRIBUTION,
        "project": PROJECT_URL,
        "version": VERSION,
        "source_sha256": source_digest,
        "variant_count": len(entries),
        "variants": entries,
    }
    (destination / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest
