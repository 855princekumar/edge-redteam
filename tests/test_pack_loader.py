"""Tests for the pack loader and its validation."""

from __future__ import annotations

import json

import pytest

from edge_redteam.probes import REGISTRY
from edge_redteam.runner import EXPECTED_VALUES, bundled_packs, load_pack


def test_all_bundled_packs_load_and_are_valid():
    names = bundled_packs()
    assert set(names) == {"web", "mqtt", "ssh", "host", "tls"}
    for name in names:
        pack = load_pack(name)
        assert pack["attacks"]
        for attack in pack["attacks"]:
            assert attack["expect"] in EXPECTED_VALUES
            assert attack["probe"] in REGISTRY
            assert attack["technique"].startswith("T")


def test_host_pack_keeps_host_guard_ids_and_notes_origin():
    pack = load_pack("host")
    ids = {a["id"] for a in pack["attacks"]}
    assert {"HOST-1", "HOST-6", "HOST-7", "HOST-8", "NET-2"} <= ids
    for attack in pack["attacks"]:
        assert "host-guard red team" in attack["origin"]


def test_unknown_pack_name_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_pack("does-not-exist")


def test_duplicate_ids_rejected(tmp_path):
    bad = {"attacks": [
        {"id": "X", "technique": "T1", "probe": "security_headers", "expect": "stopped"},
        {"id": "X", "technique": "T1", "probe": "security_headers", "expect": "stopped"},
    ]}
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad), "utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_pack(str(path))


def test_bad_expect_rejected(tmp_path):
    bad = {"attacks": [{"id": "X", "technique": "T1", "probe": "security_headers", "expect": "maybe"}]}
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad), "utf-8")
    with pytest.raises(ValueError, match="expect"):
        load_pack(str(path))


def test_unknown_probe_rejected(tmp_path):
    bad = {"attacks": [{"id": "X", "technique": "T1", "probe": "no_such_probe", "expect": "stopped"}]}
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad), "utf-8")
    with pytest.raises(ValueError, match="unknown probe"):
        load_pack(str(path))
