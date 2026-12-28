# edge-redteam

The shared security-testing companion for a small open-source edge ecosystem. It bundles a
generic attack runner, versioned attack packs, a shared OWASP ZAP baseline and a release
audit gate, so every repository tests itself the same way.

**It runs only in CI and on disposable test machines, never in production.** Attack tools
never ship to a production server. Standard library only, no third-party dependencies.

![edge-redteam overview](docs/overview.svg)

## The ecosystem it serves

| Repository | What it is | How it uses edge-redteam |
| --- | --- | --- |
| host-guard | Linux server security guard | its own red team, plus the shared ZAP baseline and the audit gate |
| EdgeShell | fleet manager (web) | web pack, shared ZAP baseline, audit gate |
| SenseHive | MQTT heartbeat service | mqtt pack, audit gate |
| edge-intelligence | analytics service (web) | web pack, shared ZAP baseline, audit gate |
| StreamBridge | camera relay (web) | web pack, shared ZAP baseline, audit gate |

Each repository keeps its own DAST configuration and its app-specific attacks, and pins
edge-redteam by version like any other dependency. A new edge-redteam version changes
nothing until a repository moves its pin.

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
python -m edge_redteam audit-gate --version 0.1.0 --dir docs/audits
```

## The packs

| Pack | Attacks |
| --- | --- |
| `web` | security headers, auth brute force and lockout, session cookie flags, CSRF, open redirect, path traversal, verbose errors |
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

edge-redteam is not on PyPI: the workflows install it from the pinned tag of this repository.

**Self-tested on every change.** edge-redteam's own CI runs both reusable workflows against
[a deliberately hardened fixture app](tests/fixtures/hardened_app.py), which must hold every
web attack, and runs the web pack against an undefended server, which must show failed
defenses. That proves the probes see weaknesses and the workflows reach the app.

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
