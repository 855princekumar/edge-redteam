"""A tiny, deliberately hardened web app for edge-redteam's own self-test (standard library).

It is the ground truth the shared web pack and ZAP baseline must pass against: security
headers, a session cookie with HttpOnly, Secure and SameSite, a login form with an anti-CSRF
token, a lockout after three bad logins, no off-site redirects and plain error pages.
Run: python tests/fixtures/hardened_app.py [port]   (binds 127.0.0.1 only)
"""

from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
PAGE = (b"<!doctype html><html lang=en><head><meta charset=utf-8><title>sign in</title></head><body>"
        b"<form method=post action=/login><input type=hidden name=csrf_token value=fixture-token>"
        b"<input name=username autocomplete=username><input name=password type=password "
        b"autocomplete=current-password><button>Sign in</button></form></body></html>")
FAILED = {"count": 0}


class Handler(BaseHTTPRequestHandler):
    server_version = "fixture"
    sys_version = ""

    def _send(self, status: int, body: bytes, cookie: bool = False) -> None:
        self.send_response(status)
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", "session=fixture; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/login"):
            self._send(200, PAGE, cookie=True)
        elif path == "/healthz":
            self._send(200, b"ok")
        else:
            self._send(404, b"<!doctype html><title>not found</title><p>Not found.</p>")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(length, 65536))
        FAILED["count"] += 1
        if FAILED["count"] > 3:
            self._send(429, b"<!doctype html><title>slow down</title><p>Too many attempts.</p>")
        else:
            self._send(401, b"<!doctype html><title>sign in</title><p>Wrong user name or password.</p>")

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
