# edge-redteam

The shared security-testing companion for a small open-source edge ecosystem. It bundles a
generic attack runner, versioned attack packs, a shared OWASP ZAP baseline and a release
audit gate, so every repository tests itself the same way.

**It runs only in CI and on disposable test machines, never in production.** Attack tools
never ship to a production server. Standard library only, no third-party dependencies.

![edge-redteam overview](docs/overview.svg)

## The ecosystem it serves

Every product repository calls edge-redteam from its own CI, pinned at a release (`v0.3.0` in
SenseHive, edge-intelligence, StreamBridge and mqtt-heartbeat-service; host-guard moves with its
next pull request; EdgeShell stays on `v0.2.0` while its CI is paused), with a profile that adapts
the packs to its app, and gates its releases on an audit report.

| Repository | What runs on every pull request | Release gate |
| --- | --- | --- |
| EdgeShell (fleet manager) | web pack and ZAP against a disposable stack (nginx, app, broker); mqtt pack against its private broker with a throwaway login | audit gate before the image is published |
| host-guard (server guard) | web pack and ZAP against its panel; ssh and host packs against its hardened test server; its own 79-attack red team as before; the tls pack against its updater's download client is in review | audit gate before PyPI |
| SenseHive (MQTT logger, heartbeat hub) | web pack and ZAP against the dashboard; mqtt pack against a login-required broker; tls pack against its broker links; image secret scan | audit gate before the images and PyPI |
| edge-intelligence (fleet analytics) | web pack and ZAP against its web view on made-up data; image secret scan | audit gate on every tag |
| StreamBridge (camera relay) | web pack in standalone mode and in EdgeShell token mode; ZAP | audit gate on every tag |
| mqtt-heartbeat-service (node agent) | mqtt pack against the recommended private broker setup (it has no web surface); tls pack against the agent's broker connection | audit gate before the GitHub release |

### Results (real runs, not estimates)

Each repository's packs were run against a disposable copy of its app with edge-redteam 0.2.0,
first on 28 Dec 2026 and again on 29 Dec 2026 after the fixes below. The numbers come from those
`report.json` files, added up with `edge-redteam summarize`
([docs/results/2026-12-29.json](docs/results/2026-12-29.json); the first round is
[docs/results/2026-12-28.json](docs/results/2026-12-28.json)).

| Run | Attacks | Held | Known gap | Failed | Could not run | Skipped (reason given) |
| --- | --- | --- | --- | --- | --- | --- |
| EdgeShell web | 7 | 7 | 0 | 0 | 0 | 0 |
| EdgeShell broker | 4 | 2 | 2 | 0 | 0 | 0 |
| host-guard panel | 7 | 7 | 0 | 0 | 0 | 0 |
| host-guard server (ssh, host) | 8 | 8 | 0 | 0 | 0 | 0 |
| SenseHive web | 7 | 5 | 0 | 0 | 0 | 2 |
| SenseHive broker | 4 | 2 | 2 | 0 | 0 | 0 |
| edge-intelligence web | 7 | 5 | 1 | 0 | 0 | 1 |
| StreamBridge standalone | 7 | 6 | 0 | 0 | 0 | 1 |
| StreamBridge behind EdgeShell | 7 | 4 | 0 | 0 | 0 | 3 |
| mqtt-heartbeat-service broker | 4 | 2 | 2 | 0 | 0 | 0 |
| **Total** | **62** | **48** | **7** | **0** | **0** | **7** |

ZAP baseline on the five web apps: 0 FAIL on each (warnings only, listed in each repository's
`docs/SECURITY-TESTING.md`).

The known gaps are the pack's own declared gaps (the three brokers set no message size or
connection limit) and one CSRF check that does not apply to edge-intelligence (no cookie session;
every change needs a bearer token). Skips are checks the probe cannot judge on that app, each with
its reason and a test in the repository that covers it.

**Found and fixed.** The first round found six weaknesses; each was fixed in the same change that
wired the repository, with tests, and the second round shows them held:

| Repository | Found on 28 Dec | Fixed |
| --- | --- | --- |
| EdgeShell | sign-in limits per address answered only after about 20 tries a minute | 429 after 5 failed sign-ins from one address in 10 minutes |
| host-guard | a blocked panel sign-in was answered 401, like a wrong code | 429 with `Retry-After` |
| edge-intelligence | wrong API tokens were never rate-limited | 429 after 10 failures from one address in 5 minutes |
| StreamBridge | no `X-Frame-Options` header | `X-Frame-Options: DENY` on every response |
| StreamBridge | sign-in relied on a custom header only | an anti-CSRF token as well |
| StreamBridge | the session cookie lost `Secure` behind a TLS proxy | proxy headers trusted only from a configured proxy; `Secure` can also be forced |

edge-redteam itself had six confirmed findings fixed before this release, most of them found
while wiring the repositories (see [docs/audits/0.2.0.md](docs/audits/0.2.0.md)). Each fix
removed a false pass or a false finding.

```mermaid
flowchart LR
  subgraph rt["edge-redteam (CI and test machines only)"]
    runner["Attack runner<br/>(stdlib, pack format)"]
    packs["Packs<br/>web, mqtt, ssh, host"]
    zap["Shared ZAP baseline<br/>(reusable workflow)"]
    gate["Release audit gate<br/>(reusable workflow)"]
    runner --> packs
  end
  subgraph repo["Each product repository CI"]
    dast["Own DAST config<br/>and app attacks"]
    pin["edge-redteam pinned<br/>by version"]
    dast --> pin
  end
  packs --> pin
  zap --> dast
  pin --> gate
  gate -->|all stopped or detected,<br/>audit has zero open findings| pub["Publish"]
  gate -.->|any failed defense<br/>or missing audit| blocked["Release blocked"]
```

## The attack runner

A pack is a JSON file with a list of attacks. Each attack carries:

- `id`, a stable identifier;
- `technique`, a [MITRE ATT&CK](https://attack.mitre.org/) id;
- `target`, the kind of target (web, mqtt, ssh, host);
- `steps`, a human-readable description of what the attack does;
- `probe` and `args`, the executable binding the runner runs;
- `expect`, the result a correctly-defended target should produce: `stopped`, `detected` or `gap`.

The runner runs each probe against the target, compares what it observed with `expect`, and
records a result of `stopped`, `detected`, `gap`, `failed` or `error`. It writes a JSON report
and a Markdown report. **The exit code is non-zero when any defense failed** (a weakness the
attack expected to be stopped), so CI blocks on it.

| Observed | expect: stopped or detected | expect: gap |
| --- | --- | --- |
| secure (weakness absent) | the expected result (pass) | stopped (better than expected) |
| weak (weakness present) | **failed** (exit non-zero) | gap (known, allowed) |
| inconclusive (unreachable) | error | error |

### Safety

Every attack is safe only against a throwaway target you own. The runner **refuses any target
that is not local** (loopback, link-local, private or carrier-grade-NAT) unless you pass
`--i-own-this-target`. Documentation ranges and example hostnames are treated as non-local and
also need the flag. Payloads are small and nothing on the target is changed in a lasting way.

### Profiles: one pack, many apps

Apps differ (the sign-in page is `/login` in one and `/auth/login` in another), so each
product repository keeps a small **profile** next to its CI instead of forking a pack. See
[examples/redteam-profile.json](examples/redteam-profile.json).

```json
{
  "name": "example-app",
  "attacks": {
    "WEB-AUTH-LOCKOUT": {"args": {"path": "/auth/login"}},
    "WEB-CSRF": {"expect": "gap", "reason": "a JSON API with token auth and no cookie session"}
  }
}
```

A profile can never quietly hide a weakness:

- `args` only says where to attack (paths, field names); it may not change the arguments that
  decide the verdict (which statuses count as a lockout, which headers are required, the
  payload) and may not lower a number the pack sets (fewer attempts, a smaller payload);
- lowering an attack to `gap`, or skipping it, needs a written `reason`, and the reason is
  printed in every report next to the result;
- an attack id that is not in the selected packs is an error, so a typo cannot pass for a
  decision.

### Usage

```sh
# list the bundled packs
python -m edge_redteam list

# run the web pack against a local test target
python -m edge_redteam run web --target http://127.0.0.1:8080 --out report/

# web and mqtt together, against a disposable target you own
python -m edge_redteam run web mqtt --target 203.0.113.10 --i-own-this-target

# the mqtt pack against a broker that needs a login: give a throwaway test login through the
# environment (never on the command line); MQTT-ANON still connects without it
EDGE_REDTEAM_MQTT_USERNAME=rt EDGE_REDTEAM_MQTT_PASSWORD=... python -m edge_redteam run mqtt --target 127.0.0.1:1883

# the ssh pack reads an sshd config dump for password-auth and root-login
sshd -T > sshd.conf   # on the test host
python -m edge_redteam run ssh --target 127.0.0.1:22 --ssh-config sshd.conf

# the host pack reads a disposable test host under a root prefix
python -m edge_redteam run host --target 127.0.0.1 --host-root /

# adapt the packs to one app with its profile
python -m edge_redteam run web --target http://127.0.0.1:8080 --profile ci/redteam.json --out report/

# add up the reports of several repositories into one table of real results
python -m edge_redteam summarize a/report.json b/report.json --json summary.json

# the release audit gate, also runnable directly
python -m edge_redteam audit-gate --version 0.3.0 --dir docs/audits
```

## The packs

| Pack | Attacks |
| --- | --- |
| `web` | security headers, auth brute force and lockout, session cookie flags, CSRF, open redirect, path traversal, verbose errors; injection (0.3.0, payloads adapted from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), MIT): SQL error disclosure, reflected script, template injection, encoded path traversal |
| `tls` | TLS clients (0.3.0): the probe plays a server and the client must refuse a self-signed certificate, an expired one, and a valid one for another host name, after a control certificate it must accept ([test certificates](edge_redteam/tls_fixtures/README.md)) |
| `mqtt` | anonymous connect, topic injection, oversized payload, connection flood (with an optional test login, so a broker that needs one is tested past the login) |
| `ssh` | weak key exchange (live), password auth offered and root login (from an sshd config dump) |
| `host` | ported from host-guard's red team (ids kept): extra UID 0 account, passwordless sudo, cron that downloads and runs a script, `/etc/ld.so.preload`, exposed service ports |

Why the ssh pack reads a config dump for two checks: judging whether password authentication
or root login is offered means completing the encrypted SSH user-authentication phase, which
needs cryptography this project deliberately does not carry. Reading `sshd -T` on the test host
is the safe, honest way to check them. Weak key exchange is read live from the server KEXINIT,
which is sent before any encryption.

## Reusable workflows

A product repository calls these from its own CI and pins them by tag. Each one starts its own
disposable copy of the app (`start_command`, then waits for `health_url`), because a target
started in another job is not reachable. See [examples/edgeshell-dast.yml](examples/edgeshell-dast.yml).

| Workflow | What it does |
| --- | --- |
| `attack-packs.yml` | installs edge-redteam at the pinned tag, starts the app, runs the packs with the repository's profile, puts the report in the job summary and keeps `report.json` as an artifact; fails on any failed defense |
| `zap-baseline.yml` | starts the app and runs the OWASP ZAP baseline passive scan with the shared rules (`zap/baseline.conf`) plus the repository's own |
| `release-audit.yml` | passes only when `docs/audits/X.Y.Z.md` exists for the tag with the line `Open confirmed findings: 0` |
| `image-secrets.yml` | scans every layer of a container image with TruffleHog (pinned, verification off: nothing is sent anywhere); fails only on a match outside third-party files (system packages, installed Python libraries, the CA store), where matches are library examples |

edge-redteam is not on PyPI: the workflows install it from the pinned tag of this repository.

**Self-tested on every change.** edge-redteam's own CI runs both reusable workflows against
[a deliberately hardened fixture app](tests/fixtures/hardened_app.py), which must hold every
web attack, and runs the web pack against an undefended server, which must show failed
defenses. That proves the probes see weaknesses and the workflows reach the app.

### The tls pack in a repository

The probe needs the client to run, so a repository runs the pack in its own CI with its client:

```json
{
  "name": "my-agent",
  "attacks": {
    "TLS-SELF-SIGNED": {"args": {"command": ["python", "-m", "my_agent", "--once", "--server", "{url}"]}},
    "TLS-EXPIRED":     {"args": {"command": ["python", "-m", "my_agent", "--once", "--server", "{url}"]}},
    "TLS-WRONG-HOST":  {"args": {"command": ["python", "-m", "my_agent", "--once", "--server", "{url}"]}}
  }
}
```

`{url}` is `https://localhost:PORT/`; `{host}`, `{port}` and `{ca_file}` are there too, and the
client's environment points `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` at the test
authority. The command is an argument list, never run through a shell. A profile may not change
which bad certificate an attack uses.

## Shared OWASP ZAP baseline

`zap/baseline.conf` is one ZAP rules file for every web app in the ecosystem; a repository
layers its own rules on top with `rules_file`.

## Release audit gate

`.github/workflows/release-audit.yml` is a reusable workflow that checks `docs/audits/X.Y.Z.md`
exists for the tag and contains the exact line `Open confirmed findings: 0`. This mirrors
host-guard's own release gate, so the whole ecosystem proves, the same way, that every version
was audited with nothing left open.

## Development

```sh
python -m pip install -e .
python -m pytest -q
python -m ruff check .
python -m bandit -r edge_redteam
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
