"""Reporter tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

from baysoz_xswlattice.attribution import ATTRIBUTION, PROJECT_NAME, VERSION
from baysoz_xswlattice.corpus import corpus_cases
from baysoz_xswlattice.sarif import render_json, render_sarif, render_text
from baysoz_xswlattice.xmlsec import audit_bytes


def test_sarif_document_is_valid_shape() -> None:
    case = corpus_cases()[0]
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    assert document["version"] == "2.1.0"
    assert len(document["runs"]) == 1
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == PROJECT_NAME
    assert len(run["tool"]["driver"]["rules"]) == 15
    assert run["results"] == []


def test_sarif_serializes_to_json() -> None:
    case = corpus_cases()[0]
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    assert json.loads(json.dumps(document))["version"] == "2.1.0"


def test_sarif_carries_attribution() -> None:
    case = corpus_cases()[0]
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    driver = document["runs"][0]["tool"]["driver"]
    assert driver["organization"] == ATTRIBUTION
    assert ATTRIBUTION in driver["fullName"]
    assert document["runs"][0]["properties"]["attribution"] == ATTRIBUTION


def test_sarif_adversarial_results_have_evidence() -> None:
    case = next(item for item in corpus_cases() if item.name == "object-wrap")
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    results = document["runs"][0]["results"]
    assert results
    for result in results:
        assert result["ruleId"].startswith("XSW")
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == case.name
        assert result["properties"]["remediation"]
        assert result["properties"]["attribution"] == ATTRIBUTION


def test_sarif_severity_mapping() -> None:
    case = next(item for item in corpus_cases() if item.name == "duplicate-id")
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    levels = {result["ruleId"]: result["level"] for result in document["runs"][0]["results"]}
    assert levels["XSW001"] == "error"
    assert levels["XSW015"] == "error"


def test_json_report_is_parseable_and_attributed() -> None:
    case = corpus_cases()[0]
    report = render_json(audit_bytes(case.name, case.xml), case.name)
    payload = json.loads(report)
    assert payload["attribution"] == ATTRIBUTION
    assert payload["version"] == VERSION
    assert payload["findings"] == []


def test_text_report_is_attributed_and_clean() -> None:
    case = corpus_cases()[0]
    report = render_text(audit_bytes(case.name, case.xml), case.name)
    assert ATTRIBUTION in report
    assert "RESULT: CLEAN" in report
    assert "Profile matrix" in report


def test_text_report_shows_evidence() -> None:
    case = next(item for item in corpus_cases() if item.name == "duplicate-id")
    report = render_text(audit_bytes(case.name, case.xml), case.name)
    assert "[XSW001]" in report
    assert "evidence:" in report
    assert "remediation:" in report
