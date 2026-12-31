"""0.3.0: the tls pack. The probe plays a server a client should refuse; a verifying client refuses
all three cases, a client with checks off accepts them, and one that skips the host name check is
caught by the wrong-host case only."""
from __future__ import annotations

import sys

import pytest

from edge_redteam import runner
from edge_redteam.probes import TLS_CASES, Context, tls_client_trust
from edge_redteam.profile import ProfileError, apply_profile

CTX = Context(target="127.0.0.1")
GET = "import sys, ssl, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=5{ctx})"
VERIFYING = [sys.executable, "-c", GET.format(ctx=""), "{url}"]
NO_CHECKS = [sys.executable, "-c", GET.format(ctx=", context=ssl._create_unverified_context()"), "{url}"]
NO_HOSTNAME = [sys.executable, "-c", "import sys, ssl, urllib.request; c = ssl.create_default_context(); "
               "c.check_hostname = False; urllib.request.urlopen(sys.argv[1], timeout=5, context=c)", "{url}"]


@pytest.mark.parametrize("case", TLS_CASES)
def test_a_verifying_client_refuses_every_bad_certificate(case):
    o = tls_client_trust(CTX, VERIFYING, case=case, timeout=20)
    assert o.verdict == "secure", o.evidence
    assert o.detail["control"]["handshakes"] >= 1


@pytest.mark.parametrize("case", TLS_CASES)
def test_a_client_with_checks_off_is_caught(case):
    o = tls_client_trust(CTX, NO_CHECKS, case=case, timeout=20)
    assert o.verdict == "weak", o.evidence


def test_skipping_only_the_host_name_check_is_caught_by_the_wrong_host_case():
    verdicts = {c: tls_client_trust(CTX, NO_HOSTNAME, case=c, timeout=20).verdict for c in TLS_CASES}
    assert verdicts == {"self_signed": "secure", "expired": "secure", "wrong_host": "weak"}


def test_a_client_that_never_connects_is_inconclusive_not_secure():
    o = tls_client_trust(CTX, [sys.executable, "-c", "pass"], case="self_signed", timeout=10)
    assert o.verdict == "inconclusive" and "control failed" in o.evidence


def test_bad_input_is_inconclusive():
    assert tls_client_trust(CTX, VERIFYING, case="nope").verdict == "inconclusive"
    assert tls_client_trust(CTX, [], case="expired").verdict == "inconclusive"


def test_the_pack_has_the_three_cases_and_runs_through_the_runner():
    pack = runner.load_pack("tls")
    assert [a["args"]["case"] for a in pack["attacks"]] == list(TLS_CASES)
    profile = {"attacks": {a["id"]: {"args": {"command": VERIFYING}} for a in pack["attacks"]}}
    attacks = apply_profile(pack["attacks"], profile)
    results = [runner.run_attack(a, CTX) for a in attacks]
    assert [r.result for r in results] == ["stopped"] * 3


def test_a_profile_cannot_change_which_bad_certificate_is_used():
    pack = runner.load_pack("tls")
    with pytest.raises(ProfileError):
        apply_profile(pack["attacks"], {"attacks": {"TLS-WRONG-HOST": {"args": {"case": "self_signed"}}}})
