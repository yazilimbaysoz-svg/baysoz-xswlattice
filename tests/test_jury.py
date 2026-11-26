"""Tribunal tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import ast
import json

from baysoz_xswlattice.attribution import ATTRIBUTION
from baysoz_xswlattice.jury import (
    is_stub,
    render_jury_json,
    render_jury_text,
    run_jury,
)


def test_jury_is_unanimous() -> None:
    verdict = run_jury()
    assert verdict["unanimous"] is True
    assert verdict["verdict"] == "UNANIMOUS PASS"
    assert verdict["panel_count"] == 5


def test_every_panel_passes() -> None:
    verdict = run_jury()
    panels = verdict["panels"]
    assert isinstance(panels, list)
    assert all(panel["passed"] for panel in panels)


def test_jury_json_is_valid_and_attributed() -> None:
    verdict = run_jury()
    parsed = json.loads(render_jury_json(verdict))
    assert parsed["attribution"] == ATTRIBUTION
    assert parsed["unanimous"] is True
    assert len(parsed["panels"]) == 5


def test_jury_text_reports_attribution() -> None:
    report = render_jury_text(run_jury())
    assert ATTRIBUTION in report
    assert "VERDICT: UNANIMOUS PASS" in report


def test_stub_detector_flags_empty_body() -> None:
    tree = ast.parse("def empty():\n    pass\n")
    function = tree.body[0]
    assert isinstance(function, ast.FunctionDef)
    assert is_stub(function) is True


def test_stub_detector_flags_not_implemented() -> None:
    tree = ast.parse("def missing():\n    raise NotImplementedError\n")
    function = tree.body[0]
    assert isinstance(function, ast.FunctionDef)
    assert is_stub(function) is True


def test_stub_detector_accepts_real_function() -> None:
    tree = ast.parse('def real():\n    """Doc."""\n    return 42\n')
    function = tree.body[0]
    assert isinstance(function, ast.FunctionDef)
    assert is_stub(function) is False
