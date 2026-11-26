"""Corpus tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_xswlattice.attribution import ATTRIBUTION
from baysoz_xswlattice.corpus import corpus_cases
from baysoz_xswlattice.xmlsec import audit_bytes, load_document


def test_corpus_has_baseline_and_twelve_variants() -> None:
    cases = corpus_cases()
    assert len(cases) == 13
    assert cases[0].name == "benign-baseline"
    assert cases[0].expected_rules == ()
    assert len(cases) - 1 == 12


def test_all_corpus_cases_are_parseable() -> None:
    for case in corpus_cases():
        model = load_document(case.name, case.xml)
        assert model.element_count > 0


def test_all_corpus_cases_have_descriptions() -> None:
    for case in corpus_cases():
        assert case.description
        assert case.name


@pytest.mark.parametrize("index", range(1, 13))
def test_variant_detects_expected_rules(index: int) -> None:
    case = corpus_cases()[index]
    analysis = audit_bytes(case.name, case.xml)
    actual = {finding.rule_id for finding in analysis.findings}
    assert set(case.expected_rules) <= actual


def test_benign_fixture_carries_attribution() -> None:
    case = corpus_cases()[0]
    assert ATTRIBUTION in case.xml.decode("utf-8")


def test_corpus_is_deterministic() -> None:
    first = [(case.name, case.xml, case.expected_rules) for case in corpus_cases()]
    second = [(case.name, case.xml, case.expected_rules) for case in corpus_cases()]
    assert first == second
