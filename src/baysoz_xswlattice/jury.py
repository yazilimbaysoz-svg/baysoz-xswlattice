"""Supreme Grand Jury Tribunal verification panels — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .attribution import ATTRIBUTION, PROJECT_NAME, PROJECT_URL, VERSION
from .corpus import corpus_cases
from .forge import forge_variants
from .sarif import render_sarif
from .xmlsec import audit_bytes


@dataclass(frozen=True)
class PanelVerdict:
    """One tribunal panel's deterministic verdict."""

    name: str
    passed: bool
    detail: str


def corpus_panel() -> PanelVerdict:
    """Verify every embedded case triggers its expected deterministic rules."""
    failures: list[str] = []
    cases = corpus_cases()
    for case in cases:
        analysis = audit_bytes(case.name, case.xml)
        actual = {finding.rule_id for finding in analysis.findings}
        missing = sorted(set(case.expected_rules) - actual)
        if missing:
            failures.append(f"{case.name}:missing={','.join(missing)}")
    detail = f"{len(cases) - len(failures)}/{len(cases)} corpus cases matched"
    if failures:
        detail += "; " + "; ".join(failures)
    return PanelVerdict("Corpus Truth Table", not failures, detail)


def baseline_panel() -> PanelVerdict:
    """Verify the benign signed fixture produces no findings."""
    case = corpus_cases()[0]
    analysis = audit_bytes(case.name, case.xml)
    passed = not analysis.findings
    return PanelVerdict("Clean Baseline", passed, f"findings={len(analysis.findings)}")


def sarif_panel() -> PanelVerdict:
    """Verify SARIF shape, stable rule count, and explicit attribution."""
    case = corpus_cases()[0]
    document = render_sarif(audit_bytes(case.name, case.xml), case.name)
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    passed = (
        document["version"] == "2.1.0"
        and len(driver["rules"]) == 15
        and driver["organization"] == ATTRIBUTION
        and run["properties"]["attribution"] == ATTRIBUTION
    )
    detail = f"rules={len(driver['rules'])} version={document['version']}"
    return PanelVerdict("SARIF Schema", passed, detail)


def forge_panel() -> PanelVerdict:
    """Verify forged variants round-trip through the parser and trigger rules."""
    case = corpus_cases()[0]
    failures: list[str] = []
    with TemporaryDirectory(prefix="xswlattice-jury-") as directory:
        manifest = forge_variants(case.xml, Path(directory))
        variants = manifest["variants"]
        if not isinstance(variants, list):
            return PanelVerdict("Forge Closure", False, "manifest has no variants")
        for entry in variants:
            if not isinstance(entry, dict):
                return PanelVerdict("Forge Closure", False, "invalid manifest entry")
            name = str(entry["name"])
            filename = str(entry["file"])
            expected = {str(rule) for rule in entry["expected_rules"]}
            payload = (Path(directory) / filename).read_bytes()
            analysis = audit_bytes(name, payload)
            actual = {finding.rule_id for finding in analysis.findings}
            missing = sorted(expected - actual)
            if missing:
                failures.append(f"{name}:missing={','.join(missing)}")
    detail = f"{len(variants) - len(failures)}/{len(variants)} forged variants triggered"
    if failures:
        detail += "; " + "; ".join(failures)
    return PanelVerdict("Forge Closure", not failures, detail)


def is_stub(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Detect empty bodies, ellipsis placeholders, and NotImplementedError stubs."""
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        if isinstance(body[0].value.value, str):
            body = body[1:]
    if not body:
        return True
    if len(body) == 1 and isinstance(body[0], ast.Pass):
        return True
    if len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        return body[0].value.value is Ellipsis
    for statement in ast.walk(node):
        if isinstance(statement, ast.Raise) and isinstance(statement.exc, ast.Name):
            if statement.exc.id == "NotImplementedError":
                return True
    return False


def no_stub_panel() -> PanelVerdict:
    """Scan shipped source for stubs, placeholders, and unresolved work markers."""
    package_root = Path(__file__).resolve().parent
    markers = ("TO" + "DO", "FIX" + "ME")
    failures: list[str] = []
    functions = 0
    for path in sorted(package_root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if any(marker in source for marker in markers):
            failures.append(f"{path.name}:work-marker")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions += 1
                if is_stub(node):
                    failures.append(f"{path.name}:{node.name}:stub")
    return PanelVerdict(
        "No-Stub Scan",
        not failures,
        f"functions={functions}" + ("; " + "; ".join(failures[:10]) if failures else ""),
    )


def run_jury() -> dict[str, object]:
    """Convene all five panels and require a unanimous pass."""
    verdicts = [
        corpus_panel(),
        baseline_panel(),
        sarif_panel(),
        forge_panel(),
        no_stub_panel(),
    ]
    unanimous = all(verdict.passed for verdict in verdicts)
    return {
        "schema": "baysoz-xswlattice/jury-verdict/1",
        "attribution": ATTRIBUTION,
        "project": PROJECT_URL,
        "version": VERSION,
        "panel_count": len(verdicts),
        "unanimous": unanimous,
        "verdict": "UNANIMOUS PASS" if unanimous else "FAIL",
        "panels": [
            {"name": verdict.name, "passed": verdict.passed, "detail": verdict.detail}
            for verdict in verdicts
        ],
    }


def render_jury_text(verdict: dict[str, object]) -> str:
    """Render the tribunal verdict for terminal output."""
    lines = [f"{PROJECT_NAME} {VERSION} — Supreme Grand Jury Tribunal", ATTRIBUTION, ""]
    panels = verdict["panels"]
    if isinstance(panels, list):
        for panel in panels:
            if isinstance(panel, dict):
                mark = "PASS" if panel["passed"] else "FAIL"
                lines.append(f"[{mark}] {panel['name']}: {panel['detail']}")
    lines.extend(["", f"VERDICT: {verdict['verdict']}", f"Attribution: {ATTRIBUTION}"])
    return "\n".join(lines) + "\n"


def render_jury_json(verdict: dict[str, object]) -> str:
    """Render the tribunal verdict as deterministic JSON."""
    return json.dumps(verdict, indent=2, ensure_ascii=False) + "\n"
