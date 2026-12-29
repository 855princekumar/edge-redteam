"""Tests for a sample of the probes: MQTT (fake broker), SSH config parsing, host posture."""

from __future__ import annotations

import socket
import threading

from edge_redteam.probes import (
    Context,
    host_extra_root,
    host_ld_preload,
    host_sudoers_nopasswd,
    mqtt_anonymous,
    ssh_password_auth,
    ssh_root_login,
)


def _fake_broker(accept: bool):
    """A one-shot socket server that reads a CONNECT and replies with a CONNACK."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.recv(256)
        code = 0 if accept else 5  # 5 = not authorized
        conn.sendall(bytes([0x20, 0x02, 0x00, code]))
        conn.close()
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def test_mqtt_anonymous_weak_when_broker_accepts():
    port = _fake_broker(accept=True)
    result = mqtt_anonymous(Context(target="127.0.0.1", host="127.0.0.1", port=port))
    assert result.verdict == "weak"


def test_mqtt_anonymous_secure_when_broker_refuses():
    port = _fake_broker(accept=False)
    result = mqtt_anonymous(Context(target="127.0.0.1", host="127.0.0.1", port=port))
    assert result.verdict == "secure"


def test_ssh_password_auth_from_config_dump():
    weak = Context(target="127.0.0.1", ssh_config="passwordauthentication yes\npermitrootlogin no\n")
    secure = Context(target="127.0.0.1", ssh_config="passwordauthentication no\npermitrootlogin no\n")
    assert ssh_password_auth(weak).verdict == "weak"
    assert ssh_password_auth(secure).verdict == "secure"
    assert ssh_password_auth(Context(target="127.0.0.1")).verdict == "inconclusive"


def test_ssh_root_login_from_config_dump():
    weak = Context(target="127.0.0.1", ssh_config="permitrootlogin yes\n")
    secure = Context(target="127.0.0.1", ssh_config="permitrootlogin prohibit-password\n")
    assert ssh_root_login(weak).verdict == "weak"
    assert ssh_root_login(secure).verdict == "secure"


def test_host_posture_on_a_fixture_root(tmp_path):
    etc = tmp_path / "etc"
    (etc / "sudoers.d").mkdir(parents=True)
    (etc / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\nbackup:x:0:0::/:/bin/bash\n", "utf-8")
    (etc / "sudoers.d" / "zz").write_text("intruder ALL=(ALL) NOPASSWD: ALL\n", "utf-8")
    (etc / "ld.so.preload").write_text("/tmp/evil.so\n", "utf-8")
    ctx = Context(target="127.0.0.1", host_root=str(tmp_path))
    assert host_extra_root(ctx).verdict == "weak"
    assert host_sudoers_nopasswd(ctx).verdict == "weak"
    assert host_ld_preload(ctx).verdict == "weak"


def test_host_posture_clean_root(tmp_path):
    etc = tmp_path / "etc"
    (etc / "sudoers.d").mkdir(parents=True)
    (etc / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n", "utf-8")
    ctx = Context(target="127.0.0.1", host_root=str(tmp_path))
    assert host_extra_root(ctx).verdict == "secure"
    assert host_sudoers_nopasswd(ctx).verdict == "secure"
    assert host_ld_preload(ctx).verdict == "secure"


def test_mqtt_probes_report_an_unreachable_broker_as_inconclusive():
    import socket as _s

    from edge_redteam import probes as _p

    with _s.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]  # closed again before the probes run
    ctx = _p.Context(target=f"127.0.0.1:{port}", host="127.0.0.1", port=port, timeout=1.0)
    for probe in (_p.mqtt_anonymous, _p.mqtt_topic_injection, _p.mqtt_oversized_payload):
        assert probe(ctx).verdict == "inconclusive", probe.__name__
    assert _p.mqtt_flood(ctx, connections=3).verdict == "inconclusive"


def test_mqtt_refused_test_login_is_inconclusive_not_secure():
    from edge_redteam import probes as _p

    ctx = _p.Context(target="127.0.0.1:1", mqtt_username="rt", mqtt_password="x")
    assert _p._refused(ctx, 5, "topic injection").verdict == "inconclusive"
    ctx_anon = _p.Context(target="127.0.0.1:1")
    assert _p._refused(ctx_anon, 5, "topic injection").verdict == "secure"


def test_auth_lockout_json_with_header_and_refused_form_is_inconclusive():
    import json as _json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from edge_redteam import probes as _p

    tries = {"n": 0}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.headers.get("X-Requested-With") != "app" or "json" not in self.headers.get("Content-Type", ""):
                code = 403
            else:
                _json.loads(body)
                tries["n"] += 1
                code = 429 if tries["n"] > 3 else 401
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        ctx = _p.Context(target=f"http://127.0.0.1:{port}", host="127.0.0.1", port=port, timeout=2.0)
        assert _p.auth_lockout(ctx, "/api/login", attempts=6).verdict == "inconclusive"
        ok = _p.auth_lockout(ctx, "/api/login", attempts=6, body_format="json", headers={"X-Requested-With": "app"})
        assert ok.verdict == "secure", ok.evidence
    finally:
        srv.shutdown()


def test_auth_lockout_fetches_a_csrf_token_like_a_browser():
    import secrets as _secrets
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs

    from edge_redteam import probes as _p

    issued = {}
    tries = {"n": 0}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            sid, tok = _secrets.token_hex(4), _secrets.token_hex(8)
            issued[sid] = tok
            body = f'<form method=post><input type="hidden" name="csrf_token" value="{tok}"></form>'.encode()
            self.send_response(200)
            self.send_header("Set-Cookie", f"sid={sid}; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            sid = (self.headers.get("Cookie") or "").replace("sid=", "")
            if issued.pop(sid, None) != form.get("csrf_token", [""])[0]:
                code = 400
            else:
                tries["n"] += 1
                code = 429 if tries["n"] > 3 else 200
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        ctx = _p.Context(target=f"http://127.0.0.1:{port}", host="127.0.0.1", port=port, timeout=2.0)
        assert _p.auth_lockout(ctx, "/login", attempts=6).verdict == "inconclusive"
        ok = _p.auth_lockout(ctx, "/login", attempts=6, csrf_from="/login", csrf_field="csrf_token")
        assert ok.verdict == "secure", ok.evidence
        missing = _p.auth_lockout(ctx, "/login", attempts=2, csrf_from="/login", csrf_field="nope")
        assert missing.verdict == "inconclusive"
    finally:
        srv.shutdown()
