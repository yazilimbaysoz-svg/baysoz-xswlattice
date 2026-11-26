"""Hardened XMLDSig/SAML scope differential engine — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import base64
import binascii
import re
from collections import defaultdict
from typing import Any
from urllib.parse import unquote

from defusedxml.ElementTree import ParseError, fromstring
from defusedxml.common import DefusedXmlException

from .attribution import ATTRIBUTION
from .model import Analysis, DocumentModel, Finding, ProfileResult
from .rules import get_rule

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAML_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"
XML_NS = "http://www.w3.org/XML/1998/namespace"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
XS_NS = "http://www.w3.org/2001/XMLSchema"

MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 128
MAX_ELEMENTS = 50000

ID_ATTRS: tuple[str, ...] = ("ID", "Id", "id", f"{{{XML_NS}}}id")
ALLOWED_PREFIXES: dict[str, frozenset[str]] = {
    "saml": frozenset({SAML_NS}),
    "samlp": frozenset({SAML_PROTOCOL_NS}),
    "ds": frozenset({DS_NS}),
    "xsi": frozenset({XSI_NS}),
    "xs": frozenset({XS_NS}),
}
STRICT_SIGNED_LOCALS: frozenset[str] = frozenset({"Assertion", "Response", "EncryptedAssertion"})
PLAIN_FRAGMENT = re.compile(r"#[A-Za-z_][A-Za-z0-9._-]*\Z")
XPOINTER_ID = re.compile(r"id\(['\"]([^'\"]+)['\"]\)")
NS_DECLARATION = re.compile(r"xmlns:([A-Za-z_][\w.-]*)\s*=\s*[\"']([^\"']+)[\"']")
IDENTITY_TEXT = re.compile(
    r"<([\w.-]+:)?(NameID|AttributeValue)\b[^>]*>(.*?)</([\w.-]+:)?\2>", re.DOTALL
)

SUPPORTED_C14N = frozenset(
    {
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        "http://www.w3.org/2006/12/xml-c14n11",
    }
)
ENVELOPED_TRANSFORM = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"


class DocumentError(ValueError):
    """Raised when input cannot be safely decoded, parsed, or indexed."""


def split_tag(tag: str) -> tuple[str, str]:
    """Split a Clark-notation tag into namespace URI and local name."""
    if tag.startswith("{"):
        namespace, _, local = tag[1:].partition("}")
        return namespace, local
    return "", tag


def local_name(tag: str) -> str:
    """Return the local name of a Clark-notation tag."""
    return split_tag(tag)[1]


def namespace_of(tag: str) -> str:
    """Return the namespace URI of a Clark-notation tag."""
    return split_tag(tag)[0]


def parent_path(path: str) -> str:
    """Return the parent of an indexed element path."""
    head, _, _ = path.rpartition("/")
    return head or "/"


def is_inside(path: str, ancestor: str) -> bool:
    """Report whether a path is an element or descendant of an ancestor path."""
    return path == ancestor or path.startswith(f"{ancestor}/")


def short(values: list[str] | tuple[str, ...], limit: int = 6) -> list[str]:
    """Bound evidence lists for deterministic, readable SARIF output."""
    items = list(values)
    return items[:limit] + ([f"+{len(items) - limit} more"] if len(items) > limit else [])


def strip_doctype(text: str) -> tuple[str, bool]:
    """Remove a DOCTYPE declaration with a linear scan, returning the remainder."""
    start = text.find("<!DOCTYPE")
    if start < 0:
        return text, False
    depth = 0
    quote = ""
    for index in range(start + 9, len(text)):
        char = text[index]
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        elif char == ">" and depth == 0:
            return text[:start] + text[index + 1 :], True
    msg = "unterminated DOCTYPE declaration"
    raise DocumentError(f"{msg} ({ATTRIBUTION})")


def decode_input(data: bytes) -> bytes:
    """Accept raw XML or a base64-wrapped XML POST body, with hard size limits."""
    if not data or len(data) > MAX_INPUT_BYTES:
        msg = f"input must be 1..{MAX_INPUT_BYTES} bytes"
        raise DocumentError(f"{msg} ({ATTRIBUTION})")
    stripped = data.strip()
    if stripped.startswith(b"<"):
        return data
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        msg = "input is neither XML nor valid base64-wrapped XML"
        raise DocumentError(f"{msg} ({ATTRIBUTION})") from exc
    if not decoded or len(decoded) > MAX_INPUT_BYTES or not decoded.lstrip().startswith(b"<"):
        msg = "decoded payload is not XML"
        raise DocumentError(f"{msg} ({ATTRIBUTION})")
    return decoded


def scan_raw(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Scan raw text for comment injection and namespace rebinding indicators."""
    comments: list[str] = []
    for match in IDENTITY_TEXT.finditer(text):
        if "<!--" in match.group(3):
            comments.append(f"raw:{match.group(2)}@{match.start()}")
    spoofs: list[str] = []
    for prefix, uri in NS_DECLARATION.findall(text):
        allowed = ALLOWED_PREFIXES.get(prefix.lower())
        if allowed is not None and uri not in allowed:
            spoofs.append(f"xmlns:{prefix}={uri}")
    return tuple(short(comments, 12)), tuple(short(spoofs, 12))


def build_model(label: str, source_bytes: bytes, text: str, root: Any) -> DocumentModel:
    """Index elements, IDs, signatures, references, and identity-bearing values."""
    model = DocumentModel(label=label, source_bytes=source_bytes, text=text, root=root)
    entries: list[tuple[str, str, str]] = []
    id_values: dict[str, list[str]] = defaultdict(list)
    id_attr_paths: dict[str, list[str]] = defaultdict(list)
    local_paths: dict[str, list[str]] = defaultdict(list)
    sibling_counts: dict[tuple[str, str], int] = defaultdict(int)

    def walk(element: Any, path: str, depth: int, ancestor_locals: tuple[str, ...]) -> None:
        if depth > MAX_DEPTH:
            msg = f"XML nesting exceeds {MAX_DEPTH} levels"
            raise DocumentError(f"{msg} ({ATTRIBUTION})")
        model.element_count += 1
        if model.element_count > MAX_ELEMENTS:
            msg = f"XML element count exceeds {MAX_ELEMENTS}"
            raise DocumentError(f"{msg} ({ATTRIBUTION})")
        model.max_depth = max(model.max_depth, depth)
        model.elements[path] = element
        tag = str(element.tag)
        namespace, local = split_tag(tag)
        local_paths[local].append(path)
        for attr_name, attr_value in element.attrib.items():
            attr_local = local_name(attr_name)
            if attr_local.lower() == "id":
                entries.append((path, attr_name, attr_value))
                id_values[attr_value].append(path)
                id_attr_paths[attr_name].append(path)
        if local == "Assertion" and namespace == SAML_NS:
            model.assertions = (*model.assertions, path)
            if "Assertion" in ancestor_locals:
                model.nested_assertions = (*model.nested_assertions, path)
            if "Advice" in ancestor_locals:
                model.advice_assertions = (*model.advice_assertions, path)
        elif local == "Assertion":
            model.lookalike_assertions = (*model.lookalike_assertions, f"{path}:{namespace}")
        if local == "Signature" and namespace == DS_NS:
            model.signatures = (*model.signatures, path)
        if local == "Object" and namespace == DS_NS:
            model.object_nodes = (*model.object_nodes, path)
        if local == "Reference" and namespace == DS_NS:
            model.reference_uris = (*model.reference_uris, str(element.get("URI", "")))
            model.reference_count += 1
        if local == "Transform" and namespace == DS_NS:
            algorithm = str(element.get("Algorithm", ""))
            model.transform_algorithms = (*model.transform_algorithms, algorithm)
        if local == "CanonicalizationMethod" and namespace == DS_NS:
            model.c14n_algorithms = (*model.c14n_algorithms, str(element.get("Algorithm", "")))
        if local == "InclusiveNamespaces":
            model.prefix_lists = (*model.prefix_lists, str(element.get("PrefixList", "")))
        if local == "NameID":
            model.nameids[path] = (element.text or "").strip()
        if local == "Audience":
            model.audiences[path] = (element.text or "").strip()
        next_ancestors = (*ancestor_locals, local) if local else ancestor_locals
        for child in element:
            if not isinstance(child.tag, str):
                continue
            child_local = local_name(str(child.tag))
            key = (path, child_local)
            sibling_counts[key] += 1
            child_path = f"{path}/{child_local}[{sibling_counts[key]}]"
            walk(child, child_path, depth + 1, next_ancestors)

    root_local = local_name(str(root.tag))
    sibling_counts[("/", root_local)] += 1
    walk(root, f"/{root_local}[1]", 1, ())

    model.id_entries = tuple(entries)
    model.id_paths = {value: tuple(paths) for value, paths in id_values.items()}
    model.id_attr_paths = {name: tuple(paths) for name, paths in id_attr_paths.items()}
    model.local_index = {local: tuple(paths) for local, paths in local_paths.items()}
    model.comments_in_identity, model.namespace_spoofs = scan_raw(text)
    return model


def load_document(label: str, data: bytes) -> DocumentModel:
    """Decode, harden, parse, and index an XML document."""
    payload = decode_input(data)
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = "XML payload must be UTF-8 encoded"
        raise DocumentError(f"{msg} ({ATTRIBUTION})") from exc
    sanitized, had_doctype = strip_doctype(text)
    try:
        root = fromstring(sanitized)
    except (ParseError, DefusedXmlException, ValueError) as exc:
        msg = f"XML parse rejected: {exc}"
        raise DocumentError(f"{msg} ({ATTRIBUTION})") from exc
    model = build_model(label, payload, text, root)
    model.doctype_present = had_doctype
    model.entity_declarations = text.count("<!ENTITY")
    return model


def target_value(uri: str, allow_xpointer: bool) -> str:
    """Extract the local ID value from a Reference URI under a profile."""
    if uri.startswith("#xpointer(") and uri.endswith(")") and allow_xpointer:
        match = XPOINTER_ID.search(uri[10:-1])
        return unquote(match.group(1)) if match else ""
    if allow_xpointer and "%" in uri:
        return unquote(uri[1:]) if uri.startswith("#") else ""
    if PLAIN_FRAGMENT.fullmatch(uri):
        return uri[1:]
    return ""


def resolve_reference(model: DocumentModel, uri: str, profile: str) -> tuple[str, ...]:
    """Resolve a Reference URI to an element path under one verifier profile."""
    xpointer = profile == "xpointer"
    value = target_value(uri, xpointer)
    if not value:
        return ()
    if profile == "strict":
        matches = [
            path
            for path, attr, attr_value in model.id_entries
            if attr_value == value
            and attr in ID_ATTRS
            and local_name(str(model.elements[path].tag)) in STRICT_SIGNED_LOCALS
            and not any(is_inside(path, sig) for sig in model.signatures)
        ]
        return tuple(matches[:1])
    if profile == "tolerant":
        matches = [
            path
            for path, attr, attr_value in model.id_entries
            if attr_value == value and attr in ID_ATTRS
        ]
        return tuple(matches[:1])
    if profile == "legacy":
        matches = [
            path
            for path, attr, attr_value in model.id_entries
            if attr_value == value and local_name(attr).lower() == "id"
        ]
        return tuple(matches[-1:])
    if profile == "xpointer":
        matches = [
            path
            for path, _attr, attr_value in model.id_entries
            if attr_value == value
        ]
        return tuple(matches[:1])
    return ()


def consumed_path(model: DocumentModel, strategy: str = "first") -> str | None:
    """Model the element an application typically extracts for authentication."""
    assertions = model.assertions
    if not assertions:
        return None
    if strategy == "last":
        return assertions[-1]
    if strategy == "direct":
        for path in assertions:
            if path.count("/") == 2:
                return path
        return None
    if strategy == "signature_parent":
        if not model.signatures:
            return None
        return parent_path(model.signatures[0])
    if strategy == "reference":
        return next(iter(resolve_reference(model, model.reference_uris[0], "strict")), None)
    return assertions[0]


def used_prefixes(model: DocumentModel, signed_paths: tuple[str, ...]) -> set[str]:
    """Collect XML prefixes actually used inside the resolved signed subtree."""
    prefixes: set[str] = set()
    for path in signed_paths:
        for candidate in model.elements:
            if not is_inside(candidate, path):
                continue
            element = model.elements[candidate]
            for token in (str(element.tag), *(str(key) for key in element.attrib)):
                if ":" in token:
                    prefixes.add(token.split(":", 1)[0])
    return prefixes


def analyze_document(model: DocumentModel) -> Analysis:
    """Run all deterministic XSW rules and the cross-profile differential."""
    findings: list[Finding] = []

    def add(
        rule_id: str,
        evidence: dict[str, str | int | float | list[str]],
        profile: str = "all",
    ) -> None:
        rule = get_rule(rule_id)
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                confidence=1.0,
                evidence=evidence,
                remediation=rule.remediation,
                profile=profile,
            )
        )

    duplicate_ids = {
        value: paths
        for value, paths in model.id_paths.items()
        if len(paths) > 1
    }
    if duplicate_ids:
        sample_value, sample_paths = next(iter(duplicate_ids.items()))
        add(
            "XSW001",
            {
                "duplicate_id_count": len(duplicate_ids),
                "example_id": sample_value,
                "example_paths": short(sample_paths),
            },
        )

    confused = []
    for value in model.id_paths:
        spellings = {attr for path, attr, val in model.id_entries if val == value}
        if len(spellings) > 1:
            confused.append(f"{value}:{','.join(sorted(spellings))}")
    if confused:
        add("XSW003", {"confusions": short(confused)})

    if model.comments_in_identity:
        add("XSW004", {"raw_locations": list(model.comments_in_identity)})

    if model.namespace_spoofs or model.lookalike_assertions:
        add(
            "XSW005",
            {
                "rebindings": list(model.namespace_spoofs),
                "foreign_assertions": short(model.lookalike_assertions),
            },
        )

    if model.nested_assertions:
        add("XSW006", {"nested_paths": short(model.nested_assertions)})

    odd_uris = [
        uri
        for uri in model.reference_uris
        if not PLAIN_FRAGMENT.fullmatch(uri)
    ]
    if odd_uris:
        add("XSW007", {"reference_uris": short(odd_uris)})

    unsafe_transforms = [
        algorithm
        for algorithm in model.transform_algorithms
        if "xpath" in algorithm.lower()
        or "xslt" in algorithm.lower()
        or algorithm not in SUPPORTED_C14N | {ENVELOPED_TRANSFORM}
    ]
    missing_enveloped = (
        bool(model.reference_uris) and ENVELOPED_TRANSFORM not in model.transform_algorithms
    )
    if unsafe_transforms or missing_enveloped:
        add(
            "XSW008",
            {
                "unsafe_algorithms": short(unsafe_transforms),
                "enveloped_signature_present": not missing_enveloped,
            },
        )

    if len(model.signatures) > 1 or model.reference_count > 1:
        add(
            "XSW009",
            {"signature_count": len(model.signatures), "reference_count": model.reference_count},
        )

    if model.doctype_present or model.entity_declarations:
        add(
            "XSW010",
            {
                "doctype_present": model.doctype_present,
                "entity_declarations": model.entity_declarations,
            },
        )

    ambiguous_c14n = [
        algorithm for algorithm in model.c14n_algorithms if algorithm not in SUPPORTED_C14N
    ]
    prefix_lists = [token for value in model.prefix_lists for token in value.split()]
    if prefix_lists:
        strict_uri = model.reference_uris[0] if model.reference_uris else ""
        signed = resolve_reference(model, strict_uri, "strict")
        prefixes = used_prefixes(model, signed)
        unknown = [
            candidate_prefix
            for candidate_prefix in prefix_lists
            if candidate_prefix not in prefixes and candidate_prefix != "#default"
        ]
        ambiguous_c14n.extend(f"PrefixList:{candidate_prefix}" for candidate_prefix in unknown)
    if ambiguous_c14n:
        add("XSW011", {"ambiguous": short(ambiguous_c14n)})

    object_payloads: list[str] = []
    for object_path in model.object_nodes:
        for path, element in model.elements.items():
            if not is_inside(path, object_path) or path == object_path:
                continue
            if local_name(str(element.tag)) == "Assertion" or any(
                local_name(attr).lower() == "id" for attr in element.attrib
            ):
                object_payloads.append(path)
    if object_payloads:
        add(
            "XSW012",
            {"object_nodes": short(model.object_nodes), "payloads": short(object_payloads)},
        )

    if len(model.assertions) > 1:
        audiences = {
            audience
            for path, audience in model.audiences.items()
            if any(is_inside(path, assertion) for assertion in model.assertions)
        }
        if len(audiences) > 1:
            add("XSW013", {"audiences": short(sorted(audiences))})

    if model.advice_assertions:
        add("XSW014", {"advice_paths": short(model.advice_assertions)})

    reference_uri = model.reference_uris[0] if model.reference_uris else ""
    profiles: list[ProfileResult] = []
    for profile_name in ("strict", "tolerant", "legacy", "xpointer"):
        signed = resolve_reference(model, reference_uri, profile_name)
        consumed = consumed_path(model, "first")
        profiles.append(
            ProfileResult(
                name=profile_name,
                signed_paths=signed,
                consumed_path=consumed,
                id_attribute=(
                    "schema:ID+type+location"
                    if profile_name == "strict"
                    else "case-insensitive id"
                    if profile_name == "legacy"
                    else "XPointer id()"
                    if profile_name == "xpointer"
                    else "any ID spelling"
                ),
                reference_uri=reference_uri,
            )
        )

    divergent = [
        result.name
        for result in profiles
        if result.consumed_path is not None
        and result.signed_paths
        and result.consumed_path not in result.signed_paths
    ]
    if divergent:
        sample = next(result for result in profiles if result.name in divergent)
        add(
            "XSW002",
            {
                "profiles": divergent,
                "consumed_path": sample.consumed_path or "",
                "sample_signed_paths": short(sample.signed_paths),
            },
        )

    distinct_scopes = {result.signed_paths for result in profiles}
    if len(distinct_scopes) > 1:
        add(
            "XSW015",
            {
                "scopes": [short(scope) for scope in distinct_scopes],
                "profile_names": [result.name for result in profiles],
            },
        )

    severity_counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        severity_counts[finding.severity] += 1
    stats: dict[str, str | int] = {
        "elements": model.element_count,
        "max_depth": model.max_depth,
        "signatures": len(model.signatures),
        "assertions": len(model.assertions),
        "references": model.reference_count,
        "profiles": len(profiles),
        "findings": len(findings),
        "critical": severity_counts["CRITICAL"],
        "high": severity_counts["HIGH"],
        "attribution": ATTRIBUTION,
    }
    return Analysis(
        model=model,
        findings=tuple(findings),
        profiles=tuple(profiles),
        stats=stats,
    )


def audit_bytes(label: str, data: bytes) -> Analysis:
    """Convenience API: parse bytes and return a full deterministic analysis."""
    return analyze_document(load_document(label, data))
