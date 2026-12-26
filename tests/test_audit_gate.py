"""Tests for the release audit gate."""

from __future__ import annotations

from edge_redteam.audit_gate import check_audit, main


def _write(dir_path, version, body):
    (dir_path / f"{version}.md").write_text(body, "utf-8")


def test_passes_with_zero_open_findings(tmp_path):
    _write(tmp_path, "0.1.0", "# Audit 0.1.0\n\nOpen confirmed findings: 0\n")
    ok, message = check_audit("0.1.0", str(tmp_path))
    assert ok is True
    assert "Open confirmed findings: 0" in message


def test_version_tag_prefix_is_stripped(tmp_path):
    _write(tmp_path, "0.1.0", "Open confirmed findings: 0\n")
    ok, _ = check_audit("v0.1.0", str(tmp_path))
    assert ok is True


def test_fails_when_file_missing(tmp_path):
    ok, message = check_audit("9.9.9", str(tmp_path))
    assert ok is False
    assert "no " in message


def test_fails_when_findings_not_zero(tmp_path):
    _write(tmp_path, "0.1.0", "# Audit\n\nOpen confirmed findings: 3\n")
    ok, message = check_audit("0.1.0", str(tmp_path))
    assert ok is False
    assert "does not contain" in message


def test_fails_when_line_is_only_a_substring(tmp_path):
    _write(tmp_path, "0.1.0", "Note: Open confirmed findings: 0 (see below) but really 2\n")
    ok, _ = check_audit("0.1.0", str(tmp_path))
    assert ok is False


def test_main_returns_exit_codes(tmp_path):
    _write(tmp_path, "0.1.0", "Open confirmed findings: 0\n")
    assert main(["0.1.0", str(tmp_path)]) == 0
    assert main(["9.9.9", str(tmp_path)]) == 1
