"""Profiles adapt a pack to one app, and can never quietly hide a weakness."""

from __future__ import annotations

import json

import pytest

from edge_redteam import runner
from edge_redteam.probes import Context
from edge_redteam.profile import ProfileError, apply_profile, load_profile

ATTACKS = [
    {"id": "A", "technique": "T1", "probe": "security_headers", "args": {"path": "/"}, "expect": "stopped"},
    {"id": "B", "technique": "T2", "probe": "verbose_errors", "args": {}, "expect": "stopped"},
]


def write(tmp_path, data):
    p = tmp_path / "profile.json"
    p.write_text(json.dumps(data), "utf-8")
    return str(p)


def test_args_are_merged_and_inputs_untouched():
    out = apply_profile(ATTACKS, {"attacks": {"A": {"args": {"path": "/login", "extra": 1}}}})
    assert out[0]["args"] == {"path": "/login", "extra": 1}
    assert ATTACKS[0]["args"] == {"path": "/"}


def test_lowering_to_gap_needs_a_reason(tmp_path):
    with pytest.raises(ProfileError):
        load_profile(write(tmp_path, {"attacks": {"A": {"expect": "gap"}}}))
    data = load_profile(write(tmp_path, {"attacks": {"A": {"expect": "gap", "reason": "token API"}}}))
    out = apply_profile(ATTACKS, data)
    assert out[0]["expect"] == "gap" and out[0]["reason"] == "token API"


def test_skip_needs_a_reason(tmp_path):
    with pytest.raises(ProfileError):
        load_profile(write(tmp_path, {"attacks": {"A": {"skip": " "}}}))


def test_unknown_keys_and_unknown_ids_are_errors(tmp_path):
    with pytest.raises(ProfileError):
        load_profile(write(tmp_path, {"attacks": {"A": {"disable": True}}}))
    with pytest.raises(ProfileError):
        apply_profile(ATTACKS, {"attacks": {"NOPE": {"args": {}}}})


def test_skipped_attack_is_reported_not_run():
    out = apply_profile(ATTACKS, {"attacks": {"B": {"skip": "not part of this app"}}})
    r = runner.run_attack(out[1], Context(target="http://127.0.0.1:9", host="127.0.0.1", port=9))
    assert r.result == "skipped" and r.reason == "not part of this app"
    assert runner.exit_code([r]) == 0
    assert "Skipped by the profile | 1" in runner.to_markdown([r], "t", 0.0)


def test_summarize_adds_up_reports(tmp_path):
    a = runner.Result("A", "T1", "web", "", "p", "stopped", "stopped", "e")
    g = runner.Result("G", "T1", "web", "", "p", "gap", "gap", "e", reason="known")
    for name, rows in (("one", [a, g]), ("two", [a])):
        d = tmp_path / name
        d.mkdir()
        (d / "report.json").write_text(runner.to_json(rows, "t", 1.0, name), "utf-8")
    doc = runner.summarize([str(tmp_path / "one" / "report.json"), str(tmp_path / "two" / "report.json")])
    assert doc["total"] == {"attacks": 3, "held": 2, "gap": 1, "failed": 0, "error": 0, "skipped": 0}
    assert [r["name"] for r in doc["repositories"]] == ["one", "two"]


def test_profile_cannot_touch_verdict_arguments():
    lockout = [{"id": "L", "technique": "T1", "probe": "auth_lockout",
                "args": {"path": "/login", "attempts": 8}, "expect": "stopped"}]
    with pytest.raises(ProfileError):
        apply_profile(lockout, {"attacks": {"L": {"args": {"lock_statuses": [401]}}}})
    with pytest.raises(ProfileError):
        apply_profile(lockout, {"attacks": {"L": {"args": {"attempts": 2}}}})
    out = apply_profile(lockout, {"attacks": {"L": {"args": {"attempts": 12, "path": "/auth/login"}}}})
    assert out[0]["args"] == {"path": "/auth/login", "attempts": 12}
