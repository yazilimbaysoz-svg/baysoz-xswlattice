"""SARIF, JSON, and text reporters — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

from .attribution import ATTRIBUTION, PROJECT_NAME, PROJECT_URL, TAGLINE, VERSION
from .model import Analysis
from .rules import RULES

SEVERITY_TO_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def message_for(rule_id: str, evidence: dict[str, str | int | float | list[str]]) -> str:
    """Build a concise human-readable finding message from deterministic evidence."""
    parts = [f"{key}={value}" for key, value in evidence.items()]
    return f"{rule_id}: " + "; ".join(parts)


def render_sarif(analysis: Analysis, source_uri: str) -> dict[str, object]:
    """Render a deterministic SARIF 2.1.0 document."""
    rules = [
        {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": SEVERITY_TO_LEVEL.get(rule.severity, "warning")},
            "properties": {"tags": ["security", "xsw", rule.cwe], "severity": rule.severity},
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": finding.rule_id,
            "level": SEVERITY_TO_LEVEL.get(finding.severity, "warning"),
            "message": {"text": message_for(finding.rule_id, finding.evidence)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source_uri},
                        "region": {"startLine": 1, "startColumn": 1},
                    }
                }
            ],
            "properties": {
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "profile": finding.profile,
                "attribution": ATTRIBUTION,
            },
        }
        for finding in analysis.findings
    ]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT_NAME,
                        "fullName": f"{PROJECT_NAME} {VERSION} by {ATTRIBUTION}",
                        "version": VERSION,
                        "organization": ATTRIBUTION,
                        "informationUri": PROJECT_URL,
                        "shortDescription": {"text": TAGLINE},
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "stats": analysis.stats,
                    "profiles": [
                        {
                            "name": profile.name,
                            "signed_paths": list(profile.signed_paths),
                            "consumed_path": profile.consumed_path,
                            "id_attribute": profile.id_attribute,
                            "reference_uri": profile.reference_uri,
                        }
                        for profile in analysis.profiles
                    ],
                },
            }
        ],
    }


def render_json(analysis: Analysis, source_uri: str) -> str:
    """Render a compact machine-readable report."""
    payload: dict[str, object] = {
        "attribution": ATTRIBUTION,
        "project": PROJECT_NAME,
        "version": VERSION,
        "source": source_uri,
        "stats": analysis.stats,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "title": finding.title,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "profile": finding.profile,
            }
            for finding in analysis.findings
        ],
        "profiles": [
            {
                "name": profile.name,
                "signed_paths": list(profile.signed_paths),
                "consumed_path": profile.consumed_path,
                "id_attribute": profile.id_attribute,
                "reference_uri": profile.reference_uri,
            }
            for profile in analysis.profiles
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_text(analysis: Analysis, source_uri: str) -> str:
    """Render the terminal report with an explicit Baysöz Labs attribution."""
    lines = [
        f"{PROJECT_NAME} {VERSION} — {TAGLINE}",
        ATTRIBUTION,
        "",
        f"source: {source_uri}",
        (
            f"elements={analysis.stats['elements']} signatures={analysis.stats['signatures']} "
            f"assertions={analysis.stats['assertions']} findings={analysis.stats['findings']} "
            f"critical={analysis.stats['critical']} high={analysis.stats['high']}"
        ),
        "",
    ]
    if not analysis.findings:
        lines.append("RESULT: CLEAN — no signature-scope ambiguity detected.")
    for finding in analysis.findings:
        heading = f"[{finding.rule_id}] {finding.severity} (profile={finding.profile})"
        lines.append(f"{heading} {finding.title}")
        lines.append(f"  evidence: {message_for(finding.rule_id, finding.evidence)}")
        lines.append(f"  remediation: {finding.remediation}")
        lines.append("")
    lines.append("Profile matrix:")
    for profile in analysis.profiles:
        signed = ",".join(profile.signed_paths) or "<unresolved>"
        consumed = profile.consumed_path or "<none>"
        lines.append(f"  {profile.name:<9} signed={signed} consumed={consumed}")
    lines.extend(["", f"Attribution: {ATTRIBUTION}"])
    return "\n".join(lines) + "\n"
