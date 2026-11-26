"""CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from baysoz_xswlattice.attribution import ATTRIBUTION, PROJECT_NAME
from baysoz_xswlattice.cli import main
from baysoz_xswlattice.corpus import BENIGN_SIGNED_RESPONSE, corpus_cases


def test_version_output_is_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_help_output_is_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert ATTRIBUTION in output
    assert "audit" in output and "jury" in output


def test_audit_clean_exit_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "benign.xml"
    source.write_text(BENIGN_SIGNED_RESPONSE, encoding="utf-8")
    assert main(["audit", str(source)]) == 0
    assert "RESULT: CLEAN" in capsys.readouterr().out


def test_audit_adversarial_exit_one(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    case = next(item for item in corpus_cases() if item.name == "duplicate-id")
    source = tmp_path / "attack.xml"
    source.write_bytes(case.xml)
    assert main(["audit", str(source)]) == 1
    assert "XSW001" in capsys.readouterr().out


def test_audit_fail_on_none_exit_zero(tmp_path: Path) -> None:
    case = next(item for item in corpus_cases() if item.name == "duplicate-id")
    source = tmp_path / "attack.xml"
    source.write_bytes(case.xml)
    assert main(["audit", str(source), "--fail-on", "none"]) == 0


def test_audit_sarif_output_file(tmp_path: Path) -> None:
    source = tmp_path / "benign.xml"
    source.write_text(BENIGN_SIGNED_RESPONSE, encoding="utf-8")
    report = tmp_path / "report.sarif"
    assert main(["audit", str(source), "--format", "sarif", "--output", str(report)]) == 0
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["tool"]["driver"]["organization"] == ATTRIBUTION


def test_audit_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    stream = io.TextIOWrapper(io.BytesIO(BENIGN_SIGNED_RESPONSE.encode("utf-8")), encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", stream)
    assert main(["audit", "-"]) == 0
    assert "RESULT: CLEAN" in capsys.readouterr().out


def test_forge_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "benign.xml"
    source.write_text(BENIGN_SIGNED_RESPONSE, encoding="utf-8")
    output = tmp_path / "forged"
    assert main(["forge", str(source), "--out", str(output)]) == 0
    result = capsys.readouterr().out
    assert ATTRIBUTION in result
    assert (output / "duplicate-id.xml").is_file()


def test_selftest_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["selftest"]) == 0
    assert "failures=0" in capsys.readouterr().out


def test_jury_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["jury", "--format", "json"]) == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["unanimous"] is True
    assert verdict["verdict"] == "UNANIMOUS PASS"


def test_rules_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "XSW001" in output and "XSW015" in output
    assert "rules=15" in output


def test_profiles_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profiles"]) == 0
    output = capsys.readouterr().out
    for name in ("strict", "tolerant", "legacy", "xpointer"):
        assert name in output


def test_missing_input_exit_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(tmp_path / "missing.xml")]) == 2
    assert "error:" in capsys.readouterr().err


def test_parent_traversal_input_exit_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", "../etc/passwd"]) == 2
    assert ".." in capsys.readouterr().err


def test_subcommand_help_is_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["audit", "--help"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_package_identity_is_stable() -> None:
    assert PROJECT_NAME == "baysoz-xswlattice"
