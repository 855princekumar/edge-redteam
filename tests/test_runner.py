"""Tests for the runner: classification, reports, exit code, and a live web pack run."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from edge_redteam import runner
from edge_redteam.probes import Context, Observation
from edge_redteam.runner import (
    _classify,
    exit_code,
    load_pack,
    run_attack,
    to_json,
    to_markdown,
)


def obs(verdict):
    return Observation(verdict, "evidence")


def test_classify_stopped_when_secure_and_expected_stopped():
    assert _classify("stopped", obs("secure")) == "stopped"


def test_classify_failed_when_weak_and_expected_stopped():
    assert _classify("stopped", obs("weak")) == "failed"


def test_classify_gap_when_weak_and_expected_gap():
    assert _classify("gap", obs("weak")) == "gap"


def test_classify_stopped_when_secure_and_expected_gap():
    assert _classify("gap", obs("secure")) == "stopped"


def test_classify_error_when_inconclusive():
    assert _classify("stopped", obs("inconclusive")) == "error"
    assert _classify("gap", obs("inconclusive")) == "error"


def test_exit_code_nonzero_only_on_failed():
    good = [runner.Result("A", "T1", "web", "", "p", "stopped", "stopped", "e")]
    bad = good + [runner.Result("B", "T1", "web", "", "p", "stopped", "failed", "e")]
    gap = good + [runner.Result("C", "T1", "web", "", "p", "gap", "gap", "e")]
    assert exit_code(good) == 0
    assert exit_code(gap) == 0
    assert exit_code(bad) == 1


def test_probe_crash_is_an_error_not_a_pass():
    attack = {"id": "X", "technique": "T1", "target": "web", "probe": "security_headers",
              "args": {"required": None}, "expect": "stopped"}

    def boom(ctx, **kwargs):
        raise RuntimeError("kaboom")

    runner.REGISTRY["_boom"] = boom
    try:
        attack["probe"] = "_boom"
        result = run_attack(attack, Context(target="http://127.0.0.1"))
    finally:
        del runner.REGISTRY["_boom"]
    assert result.result == "error"
    assert "kaboom" in result.evidence


def test_reports_render():
    results = [runner.Result("WEB-HEADERS", "T1595", "web", "headers", "p", "stopped", "stopped", "ok")]
    md = to_markdown(results, "http://127.0.0.1", 1.0)
    assert "WEB-HEADERS" in md
    assert "attack.mitre.org/techniques/T1595/" in md
    doc = json.loads(to_json(results, "http://127.0.0.1", 1.0))
    assert doc["counts"]["stopped"] == 1
    assert doc["results"][0]["id"] == "WEB-HEADERS"


# --------------------------------------------------------------------------- live web run


class HardenedHandler(BaseHTTPRequestHandler):
    attempts = 0

    def log_message(self, *args):
        pass

    def _secure_headers(self):
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def do_GET(self):
        self.send_response(200)
        self._secure_headers()
        self.send_header("Set-Cookie", "session=abc; HttpOnly; Secure; SameSite=Strict")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html>ok, no form, no secrets</html>")

    def do_POST(self):
        HardenedHandler.attempts += 1
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        status = 429 if HardenedHandler.attempts >= 3 else 401
        self.send_response(status)
        self._secure_headers()
        self.end_headers()
        self.wfile.write(b"no")


@pytest.fixture
def hardened_server():
    HardenedHandler.attempts = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), HardenedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_web_pack_passes_against_a_hardened_server(hardened_server):
    ctx = runner._context(hardened_server, "/", "")
    results = run_attack(load_pack("web")["attacks"][0], ctx)  # WEB-HEADERS
    assert results.result == "stopped"
    all_results = runner.run_packs(["web"], ctx)
    assert exit_code(all_results) == 0
    by_id = {r.id: r for r in all_results}
    assert by_id["WEB-AUTH-LOCKOUT"].result == "stopped"
    assert by_id["WEB-COOKIE-FLAGS"].result == "stopped"
    assert by_id["WEB-PATH-TRAVERSAL"].result == "stopped"
