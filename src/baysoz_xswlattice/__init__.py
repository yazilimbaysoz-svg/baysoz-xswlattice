"""Package initializer — Baysöz Labs <baysozlabs@proton.me>."""

from .attribution import ATTRIBUTION, PROJECT_NAME, PROJECT_URL, VERSION
from .model import Analysis, DocumentModel, Finding, ProfileResult
from .xmlsec import DocumentError, audit_bytes, analyze_document, load_document

__all__ = [
    "ATTRIBUTION",
    "PROJECT_NAME",
    "PROJECT_URL",
    "VERSION",
    "Analysis",
    "DocumentError",
    "DocumentModel",
    "Finding",
    "ProfileResult",
    "analyze_document",
    "audit_bytes",
    "load_document",
]
