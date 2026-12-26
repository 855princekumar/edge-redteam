"""Tests for target safety: non-local targets are refused unless the owner flag is given."""

from __future__ import annotations

import pytest

from edge_redteam.runner import main
from edge_redteam.safety import (
    TargetRefused,
    guard_target,
    host_from_target,
    is_local_target,
)


@pytest.mark.parametrize("target", [
    "http://127.0.0.1:8080/",
    "http://localhost/login",
    "127.0.0.1:1883",
    "[::1]:22",
    "10.1.2.3:22",
    "192.168.4.5",
    "172.16.9.9:1883",
    "100.64.0.7",
    "config://dump",
])
def test_local_targets_allowed(target):
    assert is_local_target(target) is True
    guard_target(target, i_own_this_target=False)  # does not raise


@pytest.mark.parametrize("target", [
    "http://example.com/",
    "http://203.0.113.9/",
    "198.51.100.1:1883",
    "8.8.8.8:22",
])
def test_non_local_targets_refused_without_flag(target):
    assert is_local_target(target) is False
    with pytest.raises(TargetRefused):
        guard_target(target, i_own_this_target=False)


def test_owner_flag_overrides_the_refusal():
    guard_target("http://203.0.113.9/", i_own_this_target=True)  # does not raise


def test_host_from_target_forms():
    assert host_from_target("http://127.0.0.1:8080/x") == "127.0.0.1"
    assert host_from_target("127.0.0.1:1883") == "127.0.0.1"
    assert host_from_target("[::1]:22") == "::1"
    assert host_from_target("example.com") == "example.com"


def test_cli_run_refuses_non_local_target_with_exit_2(capsys):
    code = main(["run", "web", "--target", "http://203.0.113.9/"])
    assert code == 2
    assert "refusing to attack" in capsys.readouterr().err
