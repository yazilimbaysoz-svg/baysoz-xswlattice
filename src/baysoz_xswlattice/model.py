"""Core data model for the XSW oracle — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    """A deterministic, evidence-backed semantic finding."""

    rule_id: str
    title: str
    severity: str
    confidence: float
    evidence: dict[str, str | int | float | list[str]] = field(default_factory=dict)
    remediation: str = ""
    profile: str = "all"


@dataclass(frozen=True)
class ProfileResult:
    """One verifier profile's view of signed scope versus consumed scope."""

    name: str
    signed_paths: tuple[str, ...]
    consumed_path: str | None
    id_attribute: str
    reference_uri: str


@dataclass
class DocumentModel:
    """Indexed view of a hardened, parsed XML document."""

    label: str
    source_bytes: bytes
    text: str
    root: Any
    elements: dict[str, Any] = field(default_factory=dict)
    local_index: dict[str, tuple[str, ...]] = field(default_factory=dict)
    id_paths: dict[str, tuple[str, ...]] = field(default_factory=dict)
    id_attr_paths: dict[str, tuple[str, ...]] = field(default_factory=dict)
    id_entries: tuple[tuple[str, str, str], ...] = ()
    signatures: tuple[str, ...] = ()
    assertions: tuple[str, ...] = ()
    lookalike_assertions: tuple[str, ...] = ()
    advice_assertions: tuple[str, ...] = ()
    nested_assertions: tuple[str, ...] = ()
    object_nodes: tuple[str, ...] = ()
    audiences: dict[str, str] = field(default_factory=dict)
    nameids: dict[str, str] = field(default_factory=dict)
    reference_uris: tuple[str, ...] = ()
    reference_count: int = 0
    transform_algorithms: tuple[str, ...] = ()
    c14n_algorithms: tuple[str, ...] = ()
    prefix_lists: tuple[str, ...] = ()
    doctype_present: bool = False
    entity_declarations: int = 0
    comments_in_identity: tuple[str, ...] = ()
    namespace_spoofs: tuple[str, ...] = ()
    max_depth: int = 0
    element_count: int = 0


@dataclass(frozen=True)
class Analysis:
    """Complete deterministic analysis of one document."""

    model: DocumentModel
    findings: tuple[Finding, ...]
    profiles: tuple[ProfileResult, ...]
    stats: dict[str, str | int] = field(default_factory=dict)
