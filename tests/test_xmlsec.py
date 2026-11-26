"""XML engine tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import base64

import pytest

from baysoz_xswlattice.attribution import ATTRIBUTION
from baysoz_xswlattice.corpus import corpus_cases
from baysoz_xswlattice.rules import RULES
from baysoz_xswlattice.xmlsec import (
    MAX_INPUT_BYTES,
    DocumentError,
    audit_bytes,
    load_document,
    resolve_reference,
)


def test_benign_fixture_has_no_findings(benign_xml: bytes) -> None:
    analysis = audit_bytes("benign", benign_xml)
    assert analysis.findings == ()
    assert analysis.stats["findings"] == 0


def test_benign_fixture_has_four_profiles(benign_xml: bytes) -> None:
    analysis = audit_bytes("benign", benign_xml)
    assert [profile.name for profile in analysis.profiles] == [
        "strict",
        "tolerant",
        "legacy",
        "xpointer",
    ]


def test_base64_wrapped_post_body_is_accepted(benign_xml: bytes) -> None:
    wrapped = base64.b64encode(benign_xml)
    analysis = audit_bytes("post-binding", wrapped)
    assert analysis.findings == ()
    assert analysis.model.source_bytes == benign_xml


def test_invalid_base64_is_rejected() -> None:
    with pytest.raises(DocumentError, match=ATTRIBUTION):
        audit_bytes("bad", b"not xml and not base64!!!")


def test_empty_input_is_rejected() -> None:
    with pytest.raises(DocumentError, match="1.."):
        audit_bytes("empty", b"")


def test_oversized_input_is_rejected() -> None:
    payload = b"<a/>" + b" " * MAX_INPUT_BYTES
    with pytest.raises(DocumentError, match="bytes"):
        audit_bytes("large", payload)


def test_doctype_is_recorded_but_not_expanded(benign_xml: bytes) -> None:
    declaration = '?><!DOCTYPE samlp:Response [<!ENTITY xxe "boom">]>'
    text = benign_xml.decode("utf-8").replace("?>", declaration, 1)
    analysis = audit_bytes("doctype", text.encode("utf-8"))
    assert any(finding.rule_id == "XSW010" for finding in analysis.findings)
    assert analysis.model.doctype_present is True
    assert analysis.model.entity_declarations == 1
    assert not any("boom" in (element.text or "") for element in analysis.model.elements.values())


def test_deeply_nested_xml_is_rejected() -> None:
    payload = ("<a>" * 140 + "x" + "</a>" * 140).encode("utf-8")
    with pytest.raises(DocumentError, match="nesting"):
        audit_bytes("deep", payload)


def test_malformed_xml_is_rejected() -> None:
    with pytest.raises(DocumentError, match="XML parse rejected"):
        audit_bytes("broken", b"<a><b></a>")


@pytest.mark.parametrize("case_name", ["duplicate-id", "object-wrap", "id-confusion"])
def test_duplicate_scopes_diverge(case_name: str) -> None:
    case = next(item for item in corpus_cases() if item.name == case_name)
    analysis = audit_bytes(case_name, case.xml)
    rule_ids = {finding.rule_id for finding in analysis.findings}
    assert "XSW015" in rule_ids
    assert len(analysis.model.assertions) > 1


def test_xpointer_profile_resolves_xpointer_reference() -> None:
    case = next(item for item in corpus_cases() if item.name == "xpointer-ref")
    analysis = audit_bytes("xpointer", case.xml)
    assert resolve_reference(analysis.model, analysis.model.reference_uris[0], "strict") == ()
    assert resolve_reference(analysis.model, analysis.model.reference_uris[0], "xpointer") != ()


def test_unknown_canonicalization_is_flagged(benign_xml: bytes) -> None:
    text = benign_xml.decode("utf-8").replace(
        'Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"',
        'Algorithm="urn:unknown:c14n"',
        1,
    )
    analysis = audit_bytes("c14n", text.encode("utf-8"))
    assert any(finding.rule_id == "XSW011" for finding in analysis.findings)


def test_every_rule_has_remediation_and_cwe() -> None:
    for rule in RULES:
        assert rule.remediation
        assert rule.cwe.startswith("CWE-")


def test_rule_catalogue_is_stable() -> None:
    assert len(RULES) == 15
    assert [rule.rule_id for rule in RULES] == [f"XSW{index:03d}" for index in range(1, 16)]


def test_evidence_lists_are_bounded() -> None:
    case = next(item for item in corpus_cases() if item.name == "duplicate-id")
    analysis = audit_bytes("bounded", case.xml)
    for finding in analysis.findings:
        for value in finding.evidence.values():
            if isinstance(value, list):
                assert len(value) <= 7


def test_stats_include_attribution(benign_xml: bytes) -> None:
    analysis = audit_bytes("stats", benign_xml)
    assert analysis.stats["attribution"] == ATTRIBUTION


def test_load_document_is_reusable(benign_xml: bytes) -> None:
    model = load_document("reuse", benign_xml)
    assert model.element_count > 20
    assert len(model.signatures) == 1
    assert len(model.assertions) == 1
