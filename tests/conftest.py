"""Shared test fixtures — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_xswlattice.corpus import BENIGN_SIGNED_RESPONSE, corpus_cases


@pytest.fixture
def benign_xml() -> bytes:
    """Return the benign signed fixture as bytes."""
    return BENIGN_SIGNED_RESPONSE.encode("utf-8")


@pytest.fixture
def cases() -> tuple:
    """Return the full embedded corpus."""
    return corpus_cases()
