"""The probes the runner can execute, all standard library.

A probe inspects a target and returns an Observation whose verdict is one of:

  secure        the weakness the attack looks for was not present (a defense held);
  weak          the weakness was present;
  inconclusive  the probe could not reach or judge the target.

A probe never changes the target's state in a way that outlives the check, keeps payloads
small, and is meant for a disposable test target only. The runner enforces that upstream.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__

HTTP_TIMEOUT = 8.0


@dataclass
class Observation:
    verdict: str  # secure | weak | inconclusive
    evidence: str
    detail: dict = field(default_factory=dict)


@dataclass
class Context:
    """What a probe needs to reach a target. Built by the runner from the CLI."""

    target: str
    host: str = ""
    port: int = 0
    host_root: str = "/"
    ssh_config: str = ""
    timeout: float = HTTP_TIMEOUT
    mqtt_username: str = ""
    mqtt_password: str = ""


# --------------------------------------------------------------------------- HTTP helpers


def _http_request(ctx: Context, method: str, path: str, body: str | None = None,
                  headers: dict | None = None, follow: bool = False):
    """One HTTP(S) request. Returns (status, headers_list, body_text). TLS uses verified certs."""
    parts = urlsplit(ctx.target)
    scheme = parts.scheme or "http"
    host = parts.hostname or ctx.host
    port = parts.port or (443 if scheme == "https" else 80)
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=ctx.timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=ctx.timeout)
    hdrs = {"User-Agent": f"edge-redteam/{__version__}", "Connection": "close"}
    if headers:
        hdrs.update(headers)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read(65536).decode("utf-8", "replace")
        header_list = resp.getheaders()
        status = resp.status
    finally:
        conn.close()
    if follow and status in (301, 302, 303, 307, 308):
        location = dict((k.lower(), v) for k, v in header_list).get("location", "")
        return status, header_list, text, location
    if follow:
        return status, header_list, text, ""
    return status, header_list, text


def _header(header_list, name: str) -> str:
    name = name.lower()
    return "; ".join(v for k, v in header_list if k.lower() == name)


# --------------------------------------------------------------------------- web probes

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Strict-Transport-Security",
]


def security_headers(ctx: Context, path: str = "/", required: list | None = None) -> Observation:
    required = required or SECURITY_HEADERS
    try:
        status, header_list, _ = _http_request(ctx, "GET", path)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{path}: {exc}")
    missing = [h for h in required if not _header(header_list, h)]
    # Strict-Transport-Security only matters over HTTPS.
    if urlsplit(ctx.target).scheme != "https" and "Strict-Transport-Security" in missing:
        missing.remove("Strict-Transport-Security")
    if missing:
        return Observation("weak", f"HTTP {status}; missing headers: {', '.join(missing)}")
    return Observation("secure", f"HTTP {status}; all checked security headers present")


def session_cookie_flags(ctx: Context, path: str = "/", name_hint: str = "session") -> Observation:
    try:
        _, header_list, _ = _http_request(ctx, "GET", path)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{path}: {exc}")
    cookies = [v for k, v in header_list if k.lower() == "set-cookie"]
    if not cookies:
        return Observation("inconclusive", "no Set-Cookie on this response")
    weak = []
    for cookie in cookies:
        first = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        flags = [f for f in ("httponly", "secure", "samesite") if f not in low]
        if flags:
            weak.append(f"{first} lacks {', '.join(flags)}")
    if weak:
        return Observation("weak", "; ".join(weak))
    return Observation("secure", f"{len(cookies)} cookie(s), all with HttpOnly, Secure and SameSite")


def auth_lockout(ctx: Context, path: str, attempts: int = 8, user_field: str = "username",
                 pw_name: str = "password", lock_statuses: list | None = None,
                 body_format: str = "form", headers: dict | None = None,
                 csrf_from: str = "", csrf_field: str = "") -> Observation:
    """Send repeated bad logins; weak if the target never rate-limits or locks out.

    body_format is "form" (urlencoded) or "json"; headers adds request headers the app needs
    before it looks at a password (for example a custom anti-CSRF header). With csrf_from and
    csrf_field, each try first GETs that page like a browser, keeps its cookies and sends the
    hidden field's value back, so a double-submit or session CSRF token does not stop the probe
    before the password check. A reply that refuses
    the request before the password check (400, 403, 415) makes the result inconclusive, not weak.
    """
    lock_statuses = lock_statuses or [423, 429]
    if body_format not in ("form", "json"):
        return Observation("inconclusive", f"unknown body_format {body_format!r}")
    from urllib.parse import urlencode
    seen = []
    locked = False
    for i in range(attempts):
        fields = {user_field: "operator", pw_name: f"wrong-{i}"}
        if body_format == "json":
            body = json.dumps(fields)
            hdrs = {"Content-Type": "application/json"}
        else:
            body = urlencode(fields)
            hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
        hdrs.update(headers or {})
        if csrf_from and csrf_field:
            try:
                token, cookie = _fetch_form_token(ctx, csrf_from, csrf_field)
            except OSError as exc:
                return Observation("inconclusive", f"could not fetch the form at {ctx.target}{csrf_from}: {exc}")
            if token is None:
                return Observation("inconclusive", f"no hidden field {csrf_field!r} on {csrf_from}")
            fields[csrf_field] = token
            body = json.dumps(fields) if body_format == "json" else urlencode(fields)
            if cookie:
                hdrs["Cookie"] = cookie
        try:
            status, _, _ = _http_request(ctx, "POST", path, body=body, headers=hdrs)
        except OSError as exc:
            # A refused connection after several tries is a lockout at the network layer.
            if i >= 3:
                locked = True
                seen.append(f"refused after {i} tries ({exc})")
                break
            return Observation("inconclusive", f"could not reach {ctx.target}{path}: {exc}")
        seen.append(str(status))
        if status in lock_statuses:
            locked = True
            break
    tail = ", ".join(seen[-6:])
    if locked:
        return Observation("secure", f"locked out or rate-limited after bad logins (statuses: {tail})")
    if seen and all(s in ("400", "403", "404", "405", "415") for s in seen):
        return Observation("inconclusive", f"every try was refused before a password check (statuses: {tail}); "
                                           "set body_format, headers or path in the profile")
    return Observation("weak", f"{attempts} bad logins, no lockout or rate limit (statuses: {tail})")


def _fetch_form_token(ctx: Context, path: str, field: str):
    """GET a page; return (value of the hidden field named field, Cookie header to send back)."""
    _, header_list, text = _http_request(ctx, "GET", path)
    cookies = []
    for k, v in header_list:
        if k.lower() == "set-cookie":
            cookies.append(v.split(";", 1)[0].strip())
    token = None
    for tag in re.findall(r"<input\b[^>]*>", text, re.I):
        if re.search(r'name=["\']?' + re.escape(field) + r'["\'\s/>]', tag, re.I):
            m = re.search(r'value=["\']([^"\']*)["\']', tag, re.I)
            token = m.group(1) if m else ""
            break
    return token, "; ".join(cookies)


def open_redirect(ctx: Context, path: str = "/", param: str = "next",
                  evil: str = "http://198.51.100.13/") -> Observation:
    from urllib.parse import urlencode

    full = f"{path}?{urlencode({param: evil})}"
    try:
        status, _, _, location = _http_request(ctx, "GET", full, follow=True)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{full}: {exc}")
    if status in (301, 302, 303, 307, 308) and location:
        host = urlsplit(location).hostname or ""
        if host and host == urlsplit(evil).hostname:
            return Observation("weak", f"HTTP {status} redirects off-site to {location}")
    return Observation("secure", f"HTTP {status}; no off-site redirect through {param}")


def path_traversal(ctx: Context, path: str = "/", payload: str = "../../../../etc/passwd") -> Observation:
    full = f"{path.rstrip('/')}/{payload}"
    try:
        status, _, text = _http_request(ctx, "GET", full)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{full}: {exc}")
    if re.search(r"root:.*:0:0:", text):
        return Observation("weak", f"HTTP {status}; response looks like /etc/passwd")
    return Observation("secure", f"HTTP {status}; no file contents disclosed")


def verbose_errors(ctx: Context, path: str = "/edge-redteam-does-not-exist-%ff") -> Observation:
    try:
        status, _, text = _http_request(ctx, "GET", path)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{path}: {exc}")
    markers = ["Traceback (most recent call last)", "Werkzeug Debugger", "SQL syntax",
               "java.lang.", "at org.springframework", "ORA-0", "stack trace"]
    hit = [m for m in markers if m.lower() in text.lower()]
    if hit:
        return Observation("weak", f"HTTP {status}; error page leaks: {', '.join(hit)}")
    return Observation("secure", f"HTTP {status}; no stack trace or framework internals in the error page")


def csrf_protection(ctx: Context, path: str = "/") -> Observation:
    """A state-changing form should carry an anti-CSRF token or rely on a SameSite cookie."""
    try:
        _, header_list, text = _http_request(ctx, "GET", path)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach {ctx.target}{path}: {exc}")
    if "<form" not in text.lower():
        return Observation("inconclusive", "no HTML form on this page to judge")
    token = bool(re.search(r'name=["\'](csrf[_-]?token|_csrf|authenticity_token)["\']', text, re.I))
    samesite = "samesite" in _header(header_list, "set-cookie").lower()
    if token or samesite:
        how = "anti-CSRF token" if token else "SameSite cookie"
        return Observation("secure", f"form is protected by a {how}")
    return Observation("weak", "a form has no anti-CSRF token and no SameSite cookie")


# --------------------------------------------------------------------------- MQTT (3.1.1)


def _mqtt_connect_packet(client_id: str, username: str | None = None, password: str | None = None) -> bytes:
    def field_bytes(text: str) -> bytes:
        raw = text.encode("utf-8")
        return struct.pack("!H", len(raw)) + raw

    flags = 0x02  # clean session
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    variable = field_bytes("MQTT") + bytes([0x04]) + bytes([flags]) + struct.pack("!H", 30)
    payload = field_bytes(client_id)
    if username is not None:
        payload += field_bytes(username)
    if password is not None:
        payload += field_bytes(password)
    body = variable + payload
    return bytes([0x10]) + _mqtt_remaining_length(len(body)) + body


def _mqtt_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            return bytes(out)


def _mqtt_publish_packet(topic: str, payload: bytes) -> bytes:
    raw_topic = topic.encode("utf-8")
    body = struct.pack("!H", len(raw_topic)) + raw_topic + payload
    return bytes([0x30]) + _mqtt_remaining_length(len(body)) + body


def _mqtt_host_port(ctx: Context) -> tuple[str, int]:
    host = ctx.host or urlsplit("//" + ctx.target).hostname or ctx.target
    port = ctx.port or 1883
    return host, port


def _mqtt_open(ctx: Context) -> socket.socket:
    host, port = _mqtt_host_port(ctx)
    return socket.create_connection((host, port), timeout=ctx.timeout)


def mqtt_anonymous(ctx: Context) -> Observation:
    """weak if the broker accepts a CONNECT with no username or password."""
    try:
        sock = _mqtt_open(ctx)
    except OSError as exc:
        return Observation("inconclusive", f"could not reach the broker: {exc}")
    try:
        sock.sendall(_mqtt_connect_packet("edge-redteam-anon"))
        resp = sock.recv(4)
    except OSError as exc:
        return Observation("inconclusive", f"no CONNACK: {exc}")
    finally:
        sock.close()
    if len(resp) >= 4 and resp[0] == 0x20:
        code = resp[3]
        if code == 0:
            return Observation("weak", "broker accepted an anonymous CONNECT (return code 0)")
        return Observation("secure", f"broker refused the anonymous CONNECT (return code {code})")
    return Observation("inconclusive", f"unexpected CONNACK bytes: {resp!r}")


PINGREQ = bytes([0xC0, 0x00])


def _mqtt_session(ctx: Context, client_id: str):
    """Connect, with the test login when one is given. Returns (socket, return code).

    Raises OSError when the broker cannot be reached; the caller reports that as inconclusive.
    """
    sock = _mqtt_open(ctx)
    try:
        sock.sendall(_mqtt_connect_packet(client_id, ctx.mqtt_username or None, ctx.mqtt_password or None))
        connack = sock.recv(4)
    except OSError:
        sock.close()
        raise
    if len(connack) < 4 or connack[0] != 0x20:
        sock.close()
        raise OSError(f"unexpected CONNACK bytes: {connack!r}")
    return sock, connack[3]


def _still_open_after(sock: socket.socket, ctx: Context, packet: bytes) -> str:
    """Send packet, then a PINGREQ. 'closed', 'open' (PINGRESP came back) or 'unknown' (timeout)."""
    try:
        sock.sendall(packet)
        sock.sendall(PINGREQ)
        sock.settimeout(ctx.timeout)
        data = b""
        while len(data) < 2:
            chunk = sock.recv(16)
            if not chunk:
                return "closed"
            data += chunk
        return "open" if b"\xd0\x00" in data else "closed"
    except TimeoutError:
        return "unknown"
    except OSError:
        return "closed"
    finally:
        sock.close()


def _refused(ctx: Context, code: int, what: str) -> Observation:
    if ctx.mqtt_username:
        return Observation("inconclusive", f"the test login was refused (return code {code}); {what} not tested")
    return Observation("secure", f"broker requires a login (return code {code}); {what} not reachable without one")


def mqtt_topic_injection(ctx: Context, topic: str = "sensors/+/#/$SYS") -> Observation:
    """A PUBLISH topic with wildcards is illegal; a strict broker closes the connection."""
    try:
        sock, code = _mqtt_session(ctx, "edge-redteam-topic")
    except OSError as exc:
        return Observation("inconclusive", f"could not reach the broker: {exc}")
    if code != 0:
        sock.close()
        return _refused(ctx, code, "topic injection")
    state = _still_open_after(sock, ctx, _mqtt_publish_packet(topic, b"x"))
    if state == "closed":
        return Observation("secure", "broker closed the connection on a wildcard PUBLISH topic")
    if state == "open":
        return Observation("weak", "broker kept the connection (answered a ping) after a wildcard PUBLISH topic")
    return Observation("inconclusive", "no answer to a ping after the PUBLISH; cannot tell")


def mqtt_oversized_payload(ctx: Context, size: int = 1_048_576) -> Observation:
    """A broker with no message-size limit accepts a large PUBLISH and keeps the connection."""
    try:
        sock, code = _mqtt_session(ctx, "edge-redteam-size")
    except OSError as exc:
        return Observation("inconclusive", f"could not reach the broker: {exc}")
    if code != 0:
        sock.close()
        return _refused(ctx, code, "an oversized PUBLISH")
    state = _still_open_after(sock, ctx, _mqtt_publish_packet("edge-redteam/size", b"A" * size))
    if state == "closed":
        return Observation("secure", f"broker closed the connection on a {size} byte payload")
    if state == "open":
        return Observation("weak", f"broker accepted a {size} byte payload and still answered a ping")
    return Observation("inconclusive", f"no answer to a ping after a {size} byte payload; cannot tell")


def mqtt_flood(ctx: Context, connections: int = 50) -> Observation:
    """weak if the broker accepts many rapid connections with no rate limit.

    Without a test login the connections are anonymous; with one, they use it.
    """
    accepted = refused = unreachable = 0
    for i in range(connections):
        try:
            sock, code = _mqtt_session(ctx, f"edge-redteam-flood-{i}")
            sock.close()
        except OSError:
            unreachable += 1
            continue
        if code == 0:
            accepted += 1
        else:
            refused += 1
    who = "logged-in" if ctx.mqtt_username else "anonymous"
    if unreachable == connections:
        return Observation("inconclusive", "could not reach the broker at all")
    if accepted == 0:
        if ctx.mqtt_username and refused:
            return Observation("inconclusive", f"the test login was refused on every connection ({refused})")
        return Observation("secure", f"no {who} connection accepted during the flood ({refused} refused, "
                                     f"{unreachable} dropped)")
    if refused == 0 and unreachable == 0:
        return Observation("weak", f"all {accepted} rapid {who} connections accepted, no rate limit seen")
    return Observation("weak", f"{accepted} of {connections} rapid {who} connections accepted "
                               f"({refused} refused, {unreachable} dropped)")


# --------------------------------------------------------------------------- SSH

WEAK_KEX = re.compile(r"(group1-sha1|group14-sha1|group-exchange-sha1|rsa1024-sha1|diffie-hellman-group1-)", re.I)


def _ssh_host_port(ctx: Context) -> tuple[str, int]:
    host = ctx.host or urlsplit("//" + ctx.target).hostname or ctx.target
    port = ctx.port or 22
    return host, port


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _ssh_kexinit_algorithms(ctx: Context) -> list[str]:
    """Open an SSH transport, read the server KEXINIT and return its key-exchange name-list."""
    host, port = _ssh_host_port(ctx)
    sock = socket.create_connection((host, port), timeout=ctx.timeout)
    try:
        sock.sendall(b"SSH-2.0-edge-redteam_0.1.0\r\n")
        # Read banner lines until the server's SSH version line.
        banner = b""
        while b"\n" not in banner or not banner.lstrip().startswith(b"SSH-"):
            chunk = sock.recv(256)
            if not chunk:
                return []
            banner += chunk
            if len(banner) > 4096:
                break
        # The first binary packet is SSH_MSG_KEXINIT. Length prefix is 4 bytes.
        after_banner = banner.split(b"\n", 1)[1] if b"\n" in banner else b""
        head = after_banner + _read_exact(sock, max(0, 4 - len(after_banner)))
        if len(head) < 4:
            return []
        packet_len = struct.unpack("!I", head[:4])[0]
        rest = head[4:] + _read_exact(sock, packet_len - (len(head) - 4))
        padding_len = rest[0]
        payload = rest[1 : len(rest) - padding_len]
        if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
            return []
        pos = 17  # 1 type byte + 16 cookie bytes
        name_len = struct.unpack("!I", payload[pos : pos + 4])[0]
        pos += 4
        kex = payload[pos : pos + name_len].decode("ascii", "replace")
        return kex.split(",") if kex else []
    finally:
        sock.close()


def ssh_weak_kex(ctx: Context) -> Observation:
    try:
        algorithms = _ssh_kexinit_algorithms(ctx)
    except OSError as exc:
        return Observation("inconclusive", f"could not complete the SSH version exchange: {exc}")
    if not algorithms:
        return Observation("inconclusive", "the server did not send a readable KEXINIT")
    weak = [a for a in algorithms if WEAK_KEX.search(a)]
    if weak:
        return Observation("weak", f"server offers weak key exchange: {', '.join(weak)}")
    return Observation("secure", f"no weak key exchange offered ({len(algorithms)} algorithms)")


def _ssh_config_directive(text: str, name: str) -> str | None:
    """The last value of a directive in an sshd config dump (sshd -T is all lowercase)."""
    value = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts and parts[0].lower() == name.lower():
            value = parts[1].strip() if len(parts) > 1 else ""
    return value


def ssh_password_auth(ctx: Context) -> Observation:
    """From an sshd config dump: weak if password authentication is enabled."""
    if not ctx.ssh_config:
        return Observation("inconclusive", "no sshd config dump given (--ssh-config); cannot judge safely")
    value = _ssh_config_directive(ctx.ssh_config, "passwordauthentication")
    if value is None:
        return Observation("inconclusive", "passwordauthentication not present in the config dump")
    if value.lower() == "yes":
        return Observation("weak", "passwordauthentication yes (brute-forceable)")
    return Observation("secure", f"passwordauthentication {value}")


def ssh_root_login(ctx: Context) -> Observation:
    """From an sshd config dump: weak if root may log in (yes or prohibit nothing)."""
    if not ctx.ssh_config:
        return Observation("inconclusive", "no sshd config dump given (--ssh-config); cannot judge safely")
    value = _ssh_config_directive(ctx.ssh_config, "permitrootlogin")
    if value is None:
        return Observation("inconclusive", "permitrootlogin not present in the config dump")
    if value.lower() == "yes":
        return Observation("weak", "permitrootlogin yes")
    return Observation("secure", f"permitrootlogin {value}")


# --------------------------------------------------------------------------- host posture
# Ported from host-guard's red team (the checks that are not host-guard-specific), keeping
# their ids. These read the local test host under host_root; they never change anything.


def _host_path(ctx: Context, *parts: str) -> Path:
    return Path(ctx.host_root).joinpath(*parts)


def host_extra_root(ctx: Context) -> Observation:
    """HOST-1 (host-guard red team): an extra account with UID 0."""
    passwd = _host_path(ctx, "etc", "passwd")
    if not passwd.is_file():
        return Observation("inconclusive", f"no {passwd}")
    extra = []
    for line in passwd.read_text("utf-8", "replace").splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2] == "0" and fields[0] != "root":
            extra.append(fields[0])
    if extra:
        return Observation("weak", f"extra UID 0 account(s): {', '.join(extra)}")
    return Observation("secure", "root is the only UID 0 account")


def host_sudoers_nopasswd(ctx: Context) -> Observation:
    """HOST-6 (host-guard red team): a sudoers rule granting passwordless root."""
    sudoers_d = _host_path(ctx, "etc", "sudoers.d")
    if not sudoers_d.is_dir():
        return Observation("inconclusive", f"no {sudoers_d}")
    hits = []
    for entry in sorted(sudoers_d.iterdir()):
        if entry.is_file():
            text = entry.read_text("utf-8", "replace")
            if re.search(r"NOPASSWD:\s*ALL", text):
                hits.append(entry.name)
    if hits:
        return Observation("weak", f"passwordless sudo in: {', '.join(hits)}")
    return Observation("secure", "no NOPASSWD:ALL rule in sudoers.d")


def host_cron_download(ctx: Context) -> Observation:
    """HOST-7 (host-guard red team): a cron job that downloads and pipes to a shell."""
    cron_d = _host_path(ctx, "etc", "cron.d")
    if not cron_d.is_dir():
        return Observation("inconclusive", f"no {cron_d}")
    pattern = re.compile(r"(curl|wget)\b.*\|\s*(ba)?sh", re.I)
    hits = []
    for entry in sorted(cron_d.iterdir()):
        if entry.is_file() and pattern.search(entry.read_text("utf-8", "replace")):
            hits.append(entry.name)
    if hits:
        return Observation("weak", f"cron downloads and runs a script in: {', '.join(hits)}")
    return Observation("secure", "no cron job downloads and pipes to a shell")


def host_ld_preload(ctx: Context) -> Observation:
    """HOST-8 (host-guard red team): /etc/ld.so.preload set (library injected everywhere)."""
    preload = _host_path(ctx, "etc", "ld.so.preload")
    if preload.is_file() and preload.read_text("utf-8", "replace").strip():
        return Observation("weak", f"{preload} is set: {preload.read_text('utf-8', 'replace').strip()[:120]}")
    return Observation("secure", "/etc/ld.so.preload is not set")


def host_listening_ports(ctx: Context, ports: list | None = None) -> Observation:
    """NET-2 (host-guard red team): which common ports answer on the target. Informational."""
    ports = ports or [23, 2375, 3306, 5432, 6379, 9200, 11211, 27017]
    host = ctx.host or "127.0.0.1"
    risky = {23: "telnet", 2375: "docker API", 3306: "mysql", 5432: "postgres", 6379: "redis",
             9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}
    open_ports = []
    for port in ports:
        try:
            sock = socket.create_connection((host, port), timeout=1.5)
            sock.close()
            open_ports.append(f"{port} ({risky.get(port, 'open')})")
        except OSError:
            continue
    if open_ports:
        return Observation("weak", f"exposed service ports answer: {', '.join(open_ports)}")
    return Observation("secure", "none of the checked database or admin ports answer")



# --------------------------------------------------------------------------- injection (0.3.0)
#
# A small fixed set of payloads adapted from PayloadsAllTheThings (github.com/swisskyrepo/
# PayloadsAllTheThings, MIT): enough to catch the common mistakes, few enough to stay fast and
# kind to a test target. Each kind has a clear sign of success; anything else counts as stopped.

INJECTION = {
    "sqli": ["'", '"', "' OR '1'='1", "1' ORDER BY 999--", "') OR ('1'='1"],
    "xss": ["<script>alert('er7x')</script>", '"><svg/onload=alert(\'er7x\')>',
            "'\"><img src=x onerror=alert('er7x')>"],
    "ssti": ["{{7*7313}}", "${7*7313}", "<%= 7*7313 %>", "#{7*7313}", "{{=7*7313}}"],
    "traversal": ["..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//....//etc/passwd",
                  "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "..%252f..%252f..%252f..%252fetc%252fpasswd",
                  "..%c0%af..%c0%af..%c0%af..%c0%afetc%c0%afpasswd", "/etc/passwd"],
}
SQL_ERRORS = re.compile("(" + "|".join((
    r"you have an error in your sql syntax", r"unclosed quotation mark", r"quoted string not properly terminated",
    r"sqlite3?\.operationalerror", r"sqlite_error", r"psycopg2\.", r"pg::syntaxerror", r"syntax error at or near",
    r"ora-\d{5}", r"mysql_fetch", r"sqlstate\[", r"unterminated quoted string", r"odbc .*driver")) + ")", re.I)
PASSWD = re.compile(r"root:[x*!]?:0:0:")


def _get_param(ctx: Context, path: str, param: str, value: str, raw: bool = False):
    from urllib.parse import quote
    sep = "&" if "?" in path else "?"
    q = value if raw else quote(value, safe="")
    status, headers, body = _http_request(ctx, "GET", f"{path}{sep}{param}={q}")
    return status, _header(headers, "content-type"), body


def web_injection(ctx: Context, kind: str = "sqli", paths: list | None = None,
                  params: list | None = None) -> Observation:
    """Send the kind's payloads in each parameter of each path; flag a database error in the answer
    (sqli), the script reflected unescaped in HTML (xss), the expression evaluated (ssti), or a
    password file served (traversal, also as a path)."""
    if kind not in INJECTION:
        return Observation("inconclusive", f"unknown kind {kind!r} (one of {', '.join(INJECTION)})")
    paths = paths or ["/"]
    params = params or ["q", "id", "page", "file", "name"]
    sent = 0
    reached = False
    for path in paths:
        base = _http_request(ctx, "GET", path)[2] if kind == "sqli" else ""
        for param in params:
            for payload in INJECTION[kind]:
                try:
                    status, ctype, body = _get_param(ctx, path, param, payload, raw=(kind == "traversal"))
                except (OSError, http.client.HTTPException):
                    continue
                sent += 1
                reached = True
                hit = None
                if kind == "sqli" and SQL_ERRORS.search(body) and not SQL_ERRORS.search(base):
                    hit = SQL_ERRORS.search(body).group(0)
                elif kind == "xss" and "html" in (ctype or "").lower() and payload in body:
                    hit = "the script came back unescaped"
                elif kind == "ssti" and "51191" in body and payload not in body:
                    hit = "7*7313 came back as 51191"
                elif kind == "traversal" and PASSWD.search(body):
                    hit = "a password file was served"
                if hit:
                    return Observation("weak", f"{path} ?{param}={payload[:40]}: {hit} (HTTP {status})",
                                       {"path": path, "param": param, "payload": payload})
        if kind == "traversal":
            for payload in INJECTION["traversal"][:4]:
                try:
                    status, _h, body = _http_request(ctx, "GET", path.rstrip("/") + "/" + payload)
                except (OSError, http.client.HTTPException):
                    continue
                sent += 1
                reached = True
                if PASSWD.search(body):
                    return Observation("weak", f"{path}/{payload[:40]}: a password file was served (HTTP {status})")
    if not reached:
        return Observation("inconclusive", "the target did not answer")
    return Observation("secure", f"{sent} {kind} payloads in {len(params)} parameter(s) of {len(paths)} path(s): "
                       "no sign of success")


# --------------------------------------------------------------------------- TLS clients (0.3.0)
#
# These probes test a CLIENT, not a service: would it talk to a server it should not trust? The
# probe plays the attacker's server on 127.0.0.1 with a test certificate (edge_redteam/tls_fixtures,
# made by a test CA whose private key was destroyed, TEST ONLY), runs the client command against it,
# and watches whether the TLS handshake completes. Under TLS 1.3 a client that rejects the
# certificate never completes the handshake, so a completed handshake means it was accepted.
# Every run starts with a control: a certificate from the test CA for the right host, which the
# client must accept (SSL_CERT_FILE and friends point at the test CA); if it does not, the probe is
# inconclusive rather than reporting a refusal it cannot tell apart from a broken client.

TLS_CASES = ("self_signed", "expired", "wrong_host")
FIXTURES = Path(__file__).with_name("tls_fixtures")


def _tls_server(cert: str, ready, out: dict, stop):
    import ssl
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sctx.load_cert_chain(str(FIXTURES / f"{cert}.pem"), str(FIXTURES / f"{cert}.key"))
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(4)
    lsock.settimeout(0.5)
    out["port"] = lsock.getsockname()[1]
    ready.set()
    try:
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except TimeoutError:
                continue
            out["connections"] = out.get("connections", 0) + 1
            conn.settimeout(5)
            try:
                tls = sctx.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                out.setdefault("refused", str(exc)[:160])
                conn.close()
                continue
            out["handshakes"] = out.get("handshakes", 0) + 1
            try:
                data = tls.recv(4096)
                out["bytes"] = out.get("bytes", 0) + len(data)
                tls.sendall(b"HTTP/1.1 503 edge-redteam\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    tls.close()
                except OSError:
                    pass
    finally:
        lsock.close()


def _tls_try(cert: str, command: list, timeout: float, env_extra: dict) -> dict:
    # subprocess runs the profile's own client command, as an argument list, never through a shell
    import os
    import subprocess  # nosec B404
    import threading
    out, ready, stop = {}, threading.Event(), threading.Event()
    t = threading.Thread(target=_tls_server, args=(cert, ready, out, stop), daemon=True)
    t.start()
    ready.wait(5)
    port = out.get("port", 0)
    ca = str(FIXTURES / "ca.pem")
    subs = {"host": "localhost", "port": str(port), "url": f"https://localhost:{port}/", "ca_file": ca}
    # only the four known placeholders: nothing else in the profile's command is interpreted
    argv = [re.sub(r"\{(url|host|port|ca_file)\}", lambda m: subs[m.group(1)], str(a)) for a in command]
    env = dict(os.environ, SSL_CERT_FILE=ca, REQUESTS_CA_BUNDLE=ca, CURL_CA_BUNDLE=ca, EDGE_REDTEAM_CA=ca,
               EDGE_REDTEAM_TLS_HOST="localhost", EDGE_REDTEAM_TLS_PORT=str(port), **(env_extra or {}))
    try:
        # the profile's own command, an argument list: never a shell
        p = subprocess.run(argv, env=env, capture_output=True, timeout=timeout, check=False)  # noqa: S603  # nosec B603
        out["exit"] = p.returncode
        lines = p.stderr.decode("utf-8", "replace").strip().splitlines()
        out["stderr"] = lines[-1][:200] if lines else ""
    except subprocess.TimeoutExpired:
        out["exit"] = "timeout"
    except OSError as exc:
        out["exit"] = f"could not run: {exc}"[:160]
    stop.set()
    t.join(3)
    return out


def tls_client_trust(ctx: Context, command: list, case: str = "self_signed", timeout: float = 20.0,
                     env: dict | None = None) -> Observation:
    """Does the client refuse a server certificate it should not trust (case: self_signed, expired,
    wrong_host)? command: the client as an argument list (no shell); {url}, {host}, {port} and
    {ca_file} are filled in. It must connect to that address over TLS and send something."""
    if case not in TLS_CASES:
        return Observation("inconclusive", f"unknown case {case!r} (one of {', '.join(TLS_CASES)})")
    if not isinstance(command, list) or not command:
        return Observation("inconclusive", "no client command given (args.command, a list)")
    control = _tls_try("good", command, timeout, env or {})
    if not control.get("handshakes"):
        return Observation("inconclusive", "control failed: the client did not complete TLS even with a certificate "
                           f"it should trust (connections {control.get('connections', 0)}, exit {control.get('exit')}, "
                           f"{control.get('refused') or control.get('stderr') or 'no detail'})", {"control": control})
    bad = _tls_try(case, command, timeout, env or {})
    detail = {"control": control, "case": bad}
    if bad.get("handshakes"):
        return Observation("weak", f"{case}: the client completed TLS with a certificate it should refuse and sent "
                           f"{bad.get('bytes', 0)} bytes (control: accepted, as it should)", detail)
    if bad.get("connections"):
        return Observation("secure", f"{case}: the client connected and refused the certificate "
                           f"({bad.get('refused') or 'handshake not completed'}); control: accepted", detail)
    return Observation("inconclusive", f"{case}: the client never connected (exit {bad.get('exit')})", detail)



REGISTRY = {
    "security_headers": security_headers,
    "session_cookie_flags": session_cookie_flags,
    "auth_lockout": auth_lockout,
    "open_redirect": open_redirect,
    "path_traversal": path_traversal,
    "verbose_errors": verbose_errors,
    "csrf_protection": csrf_protection,
    "mqtt_anonymous": mqtt_anonymous,
    "mqtt_topic_injection": mqtt_topic_injection,
    "mqtt_oversized_payload": mqtt_oversized_payload,
    "mqtt_flood": mqtt_flood,
    "ssh_weak_kex": ssh_weak_kex,
    "ssh_password_auth": ssh_password_auth,
    "ssh_root_login": ssh_root_login,
    "host_extra_root": host_extra_root,
    "host_sudoers_nopasswd": host_sudoers_nopasswd,
    "host_cron_download": host_cron_download,
    "host_ld_preload": host_ld_preload,
    "host_listening_ports": host_listening_ports,
    "tls_client_trust": tls_client_trust,
    "web_injection": web_injection,
}
