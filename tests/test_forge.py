"""Forge tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from baysoz_xswlattice.attribution import ATTRIBUTION
from baysoz_xswlattice.corpus import BENIGN_SIGNED_RESPONSE
from baysoz_xswlattice.forge import (
    VARIANT_SPECS,
    ForgeError,
    forge_variants,
    make_variant,
    replace_once,
    safe_output_dir,
)

SOURCE = BENIGN_SIGNED_RESPONSE.encode("utf-8")


def test_all_variants_build_and_differ() -> None:
    for name, _description, _expected in VARIANT_SPECS:
        payload = make_variant(name, BENIGN_SIGNED_RESPONSE)
        assert payload != SOURCE
        assert payload.startswith(b"<?xml")


def test_unknown_variant_is_rejected() -> None:
    with pytest.raises(ForgeError, match=ATTRIBUTION):
        make_variant("does-not-exist", BENIGN_SIGNED_RESPONSE)


def test_replace_once_fails_on_missing_marker() -> None:
    with pytest.raises(ForgeError, match="marker not found"):
        replace_once("<a/>", "missing", "new")


def test_forge_writes_manifest_and_variants(tmp_path: Path) -> None:
    output = tmp_path / "forge"
    manifest = forge_variants(SOURCE, output)
    assert manifest["attribution"] == ATTRIBUTION
    assert manifest["variant_count"] == 12
    assert manifest["source_sha256"] == hashlib.sha256(SOURCE).hexdigest()
    assert (output / "manifest.json").is_file()
    for name, _description, _expected in VARIANT_SPECS:
        assert (output / f"{name}.xml").is_file()


def test_manifest_is_valid_json_with_expected_rules(tmp_path: Path) -> None:
    output = tmp_path / "forge"
    forge_variants(SOURCE, output)
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    variants = manifest["variants"]
    assert len(variants) == 12
    for entry in variants:
        assert entry["expected_rules"]
        assert len(entry["sha256"]) == 64


def test_manifest_digests_match_files(tmp_path: Path) -> None:
    output = tmp_path / "forge"
    forge_variants(SOURCE, output)
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["variants"]:
        payload = (output / entry["file"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == entry["sha256"]


def test_parent_traversal_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=".."):
        safe_output_dir(tmp_path / ".." / "escape")


def test_output_dir_is_idempotent(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "output"
    first = safe_output_dir(target)
    second = safe_output_dir(target)
    assert first == second
    assert first.is_dir()


def test_forge_accepts_base64_source(tmp_path: Path) -> None:
    wrapped = base64.b64encode(SOURCE)
    manifest = forge_variants(wrapped, tmp_path / "b64")
    assert manifest["source_sha256"] == hashlib.sha256(SOURCE).hexdigest()
