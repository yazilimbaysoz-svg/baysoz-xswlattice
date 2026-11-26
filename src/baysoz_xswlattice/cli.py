"""Production CLI for the XSW oracle — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .attribution import ATTRIBUTION, BANNER, PROJECT_NAME, VERSION
from .corpus import corpus_cases
from .forge import forge_variants
from .jury import render_jury_json, render_jury_text, run_jury
from .model import Analysis
from .rules import RULES, severity_rank
from .sarif import render_json, render_sarif, render_text
from .xmlsec import DocumentError, audit_bytes

FAIL_LEVELS = ("none", "low", "medium", "high", "critical")
PROFILE_DETAILS = (
    ("strict", "schema ID, signed type, outside ds:Signature, first match"),
    ("tolerant", "any ID-like attribute spelling, first match"),
    ("legacy", "case-insensitive id attribute, last match"),
    ("xpointer", "XPointer id() and percent-decoded fragments, first match"),
)


def read_source(path: str) -> bytes:
    """Read a file or stdin with path-traversal validation."""
    if path == "-":
        return sys.stdin.buffer.read()
    candidate = Path(path)
    if ".." in candidate.parts:
        raise DocumentError(f"input path must not contain '..' ({ATTRIBUTION})")
    try:
        return candidate.read_bytes()
    except OSError as exc:
        raise DocumentError(f"cannot read {path}: {exc} ({ATTRIBUTION})") from exc


def write_output(path: str, content: str) -> None:
    """Write a report with path-traversal validation."""
    candidate = Path(path)
    if ".." in candidate.parts:
        raise DocumentError(f"output path must not contain '..' ({ATTRIBUTION})")
    try:
        candidate.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise DocumentError(f"cannot write {path}: {exc} ({ATTRIBUTION})") from exc


def build_parser() -> argparse.ArgumentParser:
    """Construct the attributed argument parser."""
    parser = argparse.ArgumentParser(
        prog="xswlattice",
        description=BANNER,
        epilog=f"Attribution: {ATTRIBUTION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{PROJECT_NAME} {VERSION} | {ATTRIBUTION}",
        help="show version and Baysöz Labs attribution",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    audit_parser = commands.add_parser(
        "audit",
        description=f"Audit signed XML for XSW scope ambiguity — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="audit signed XML or SAML responses",
    )
    audit_parser.add_argument("path", help="XML file path, or - for stdin")
    audit_parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    audit_parser.add_argument("--output", help="write the report to a file instead of stdout")
    audit_parser.add_argument("--fail-on", choices=FAIL_LEVELS, default="high")
    audit_parser.set_defaults(handler=handle_audit)

    forge_parser = commands.add_parser(
        "forge",
        description=f"Forge key-free adversarial XSW variants — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="generate an adversarial corpus from a signed fixture",
    )
    forge_parser.add_argument("source", help="benign signed XML fixture")
    forge_parser.add_argument(
        "--out",
        required=True,
        help="output directory for variants and manifest",
    )
    forge_parser.set_defaults(handler=handle_forge)

    selftest_parser = commands.add_parser(
        "selftest",
        description=f"Run the embedded corpus truth table — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="verify embedded corpus detections",
    )
    selftest_parser.set_defaults(handler=handle_selftest)

    jury_parser = commands.add_parser(
        "jury",
        description=f"Convene the Supreme Grand Jury Tribunal — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="run five independent release panels",
    )
    jury_parser.add_argument("--format", choices=("text", "json"), default="text")
    jury_parser.set_defaults(handler=handle_jury)

    rules_parser = commands.add_parser(
        "rules",
        description=f"List the deterministic XSW rule catalogue — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="list rules and remediations",
    )
    rules_parser.set_defaults(handler=handle_rules)

    profiles_parser = commands.add_parser(
        "profiles",
        description=f"List modeled verifier profiles — {ATTRIBUTION}",
        epilog=f"Attribution: {ATTRIBUTION}",
        help="list differential verifier profiles",
    )
    profiles_parser.set_defaults(handler=handle_profiles)
    return parser


def render_analysis(analysis: Analysis, source: str, report_format: str) -> str:
    """Render one analysis in the requested report format."""
    if report_format == "sarif":
        return json.dumps(render_sarif(analysis, source), indent=2, ensure_ascii=False) + "\n"
    if report_format == "json":
        return render_json(analysis, source)
    return render_text(analysis, source)


def handle_audit(args: argparse.Namespace) -> int:
    """Execute the audit command with CI-compatible exit codes."""
    payload = read_source(args.path)
    analysis = audit_bytes(args.path, payload)
    report = render_analysis(analysis, args.path, args.format)
    if args.output:
        write_output(args.output, report)
    else:
        sys.stdout.write(report)
    if args.fail_on == "none":
        return 0
    highest = max((severity_rank(item.severity) for item in analysis.findings), default=0)
    return 1 if highest >= severity_rank(args.fail_on) else 0


def handle_forge(args: argparse.Namespace) -> int:
    """Execute the key-free adversarial forge command."""
    payload = read_source(args.source)
    manifest = forge_variants(payload, Path(args.out))
    lines = [f"{PROJECT_NAME} {VERSION} — forge manifest", ATTRIBUTION, ""]
    variants = manifest["variants"]
    if isinstance(variants, list):
        for entry in variants:
            if isinstance(entry, dict):
                rules = ",".join(str(rule) for rule in entry["expected_rules"])
                lines.append(f"  {entry['file']:<24} {rules}")
    lines.extend(["", f"variants={manifest['variant_count']}", f"Attribution: {ATTRIBUTION}"])
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def handle_selftest(args: argparse.Namespace) -> int:
    """Execute the embedded corpus truth table."""
    del args
    cases = corpus_cases()
    failures = 0
    lines = [f"{PROJECT_NAME} {VERSION} — corpus selftest", ATTRIBUTION, ""]
    for case in cases:
        analysis = audit_bytes(case.name, case.xml)
        actual = {item.rule_id for item in analysis.findings}
        missing = sorted(set(case.expected_rules) - actual)
        mark = "PASS" if not missing else "FAIL"
        failures += bool(missing)
        expected = ",".join(case.expected_rules) or "clean"
        lines.append(f"[{mark}] {case.name:<20} expected={expected} rules={len(actual)}")
    lines.extend(["", f"cases={len(cases)} failures={failures}", f"Attribution: {ATTRIBUTION}"])
    sys.stdout.write("\n".join(lines) + "\n")
    return 1 if failures else 0


def handle_jury(args: argparse.Namespace) -> int:
    """Execute the Supreme Grand Jury Tribunal."""
    verdict = run_jury()
    report = render_jury_json(verdict) if args.format == "json" else render_jury_text(verdict)
    sys.stdout.write(report)
    return 0 if verdict["unanimous"] else 1


def handle_rules(args: argparse.Namespace) -> int:
    """Print the stable rule catalogue."""
    del args
    lines = [f"{PROJECT_NAME} {VERSION} — rule catalogue", ATTRIBUTION, ""]
    for rule in RULES:
        lines.append(f"{rule.rule_id}  {rule.severity:<8} {rule.title}")
    lines.extend(["", f"rules={len(RULES)}", f"Attribution: {ATTRIBUTION}"])
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def handle_profiles(args: argparse.Namespace) -> int:
    """Print the modeled verifier profiles."""
    del args
    lines = [f"{PROJECT_NAME} {VERSION} — verifier profiles", ATTRIBUTION, ""]
    for name, detail in PROFILE_DETAILS:
        lines.append(f"{name:<9} {detail}")
    lines.extend(["", f"Attribution: {ATTRIBUTION}"])
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point with deterministic error handling."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        handler = args.handler
        return int(handler(args))
    except (DocumentError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
