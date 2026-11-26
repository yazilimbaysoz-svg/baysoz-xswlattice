"""Deterministic XSW rule catalogue — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    """A rule with a fixed identity, severity, and remediation."""

    rule_id: str
    title: str
    severity: str
    description: str
    remediation: str
    cwe: str


RULES: tuple[Rule, ...] = (
    Rule(
        "XSW001",
        "Duplicate ID across signed and consumer-visible elements",
        "CRITICAL",
        "The same ID value resolves to more than one element, allowing a verifier "
        "and an application to bind to different nodes.",
        "Reject documents with duplicate ID values before signature verification.",
        "CWE-347",
    ),
    Rule(
        "XSW002",
        "Signed scope diverges from application-consumed assertion",
        "CRITICAL",
        "At least one verifier profile resolves the signature to a node that is "
        "not the assertion the application consumes.",
        "Bind the verified element object to the consumer; never re-resolve by ID.",
        "CWE-347",
    ),
    Rule(
        "XSW003",
        "ID attribute spelling confusion",
        "HIGH",
        "One ID value is carried by more than one ID-like attribute spelling "
        "such as ID, Id, id, or xml:id.",
        "Accept only the schema-defined ID attribute on the signed element type.",
        "CWE-347",
    ),
    Rule(
        "XSW004",
        "Comment injection in identity or attribute text",
        "HIGH",
        "A comment node is embedded inside NameID or AttributeValue text, which "
        "different canonicalizers and text extractors handle inconsistently.",
        "Normalize identity values from the verified element and reject comments in text nodes.",
        "CWE-74",
    ),
    Rule(
        "XSW005",
        "SAML namespace prefix rebinding",
        "HIGH",
        "The SAML prefix is rebound to a non-SAML namespace or an Assertion "
        "lookalike uses a foreign namespace.",
        "Validate namespace URIs, never local names or prefixes.",
        "CWE-347",
    ),
    Rule(
        "XSW006",
        "Nested assertion shadowing",
        "HIGH",
        "An Assertion is nested inside another Assertion, making child-axis and "
        "descendant-axis extraction disagree.",
        "Restrict assertion selection to an exact schema path from the Response element.",
        "CWE-347",
    ),
    Rule(
        "XSW007",
        "Ambiguous or off-profile Reference URI",
        "MEDIUM",
        "A Reference URI uses XPointer, percent encoding, whitespace, an empty "
        "value, or an external target instead of a plain local fragment.",
        "Require a single same-document fragment URI matching a strict NCName.",
        "CWE-347",
    ),
    Rule(
        "XSW008",
        "Unsafe or incomplete transform chain",
        "HIGH",
        "Transform algorithms include XPath/XSLT or omit enveloped-signature "
        "for a document-scoped Reference.",
        "Allowlist enveloped-signature plus exclusive canonicalization only.",
        "CWE-347",
    ),
    Rule(
        "XSW009",
        "Multiple signatures or references",
        "HIGH",
        "The document carries more than one Signature element or a Signature "
        "with more than one Reference.",
        "Require exactly one enveloped signature with exactly one same-document reference.",
        "CWE-347",
    ),
    Rule(
        "XSW010",
        "DTD or entity declaration smuggling",
        "HIGH",
        "A DOCTYPE or entity declaration is present; entity and DTD handling "
        "varies across XML stacks and enables XXE and wrapping tricks.",
        "Reject any DTD or entity declaration at the parser boundary.",
        "CWE-611",
    ),
    Rule(
        "XSW011",
        "Canonicalization profile ambiguity",
        "MEDIUM",
        "The canonicalization algorithm is unsupported or its InclusiveNamespaces "
        "PrefixList disagrees with the prefixes actually in scope.",
        "Pin one canonicalization algorithm and verify prefix scope explicitly.",
        "CWE-347",
    ),
    Rule(
        "XSW012",
        "Signature Object wrapping",
        "CRITICAL",
        "An Assertion or ID-bearing element is placed inside ds:Object while the "
        "signature references that container.",
        "Reject ID-bearing SAML elements inside ds:Object and enforce schema paths.",
        "CWE-347",
    ),
    Rule(
        "XSW013",
        "Audience divergence between candidate assertions",
        "HIGH",
        "Duplicate assertion candidates carry different Audience values, "
        "indicating a cross-tenant or cross-repository substitution attempt.",
        "Validate AudienceRestriction against the verified element only.",
        "CWE-347",
    ),
    Rule(
        "XSW014",
        "Assertion nested in Advice",
        "MEDIUM",
        "An assertion appears under saml:Advice, a common wrapping carrier that "
        "some extraction routines traverse.",
        "Ignore Advice content for authentication decisions and enforce direct-child extraction.",
        "CWE-347",
    ),
    Rule(
        "XSW015",
        "Verifier profiles disagree on signed scope",
        "CRITICAL",
        "Two modeled verifier profiles resolve different nodes for the same "
        "signature, creating an exploitation window across deployments.",
        "Deploy a single strict profile and gate CI on cross-profile divergence.",
        "CWE-347",
    ),
)

_RULE_MAP = {rule.rule_id: rule for rule in RULES}


def get_rule(rule_id: str) -> Rule:
    """Return a rule by its stable identifier."""
    return _RULE_MAP[rule_id]


def severity_rank(value: str) -> int:
    """Map a severity label to an ordering rank."""
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}[value.upper()]
