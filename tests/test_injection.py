"""0.3.0: injection payloads (a fixed subset of PayloadsAllTheThings) against a deliberately
vulnerable test server and a safe one."""
from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from edge_redteam import runner
from edge_redteam.probes import Context, web_injection
from edge_redteam.profile import ProfileError, apply_profile


def serve(vulnerable: bool):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            value = q.get("q", "")
            body = "<p>ok</p>"
            if vulnerable:
                if "<" in value:
                    body = "<p>" + value + "</p>"                       # reflected as is
                elif "'" in value:
                    body = "You have an error in your SQL syntax near '" + html.escape(value) + "'"
                elif "{{7*7313}}" in value:
                    body = "<p>51191</p>"
                elif "passwd" in unquote(unquote(self.path)):
                    body = "root:x:0:0:root:/root:/bin/bash"
                else:
                    body = "<p>" + value + "</p>"
            else:
                body = "<p>" + html.escape(value) + "</p>"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, Context(target="http://127.0.0.1:%d/" % srv.server_address[1])


@pytest.mark.parametrize("kind", ["sqli", "xss", "ssti", "traversal"])
def test_each_kind_is_caught_on_a_vulnerable_server(kind):
    srv, ctx = serve(True)
    try:
        o = web_injection(ctx, kind=kind, params=["q"])
        assert o.verdict == "weak", o.evidence
    finally:
        srv.shutdown()


@pytest.mark.parametrize("kind", ["sqli", "xss", "ssti", "traversal"])
def test_a_safe_server_passes_every_kind(kind):
    srv, ctx = serve(False)
    try:
        o = web_injection(ctx, kind=kind, params=["q"])
        assert o.verdict == "secure", o.evidence
    finally:
        srv.shutdown()


def test_an_unreachable_target_is_inconclusive():
    ctx = Context(target="http://127.0.0.1:9/", timeout=1)
    assert web_injection(ctx, kind="xss", params=["q"]).verdict == "inconclusive"


def test_a_profile_cannot_change_the_kind():
    pack = runner.load_pack("web")
    with pytest.raises(ProfileError):
        apply_profile(pack["attacks"], {"attacks": {"WEB-XSS-REFLECT": {"args": {"kind": "sqli"}}}})
