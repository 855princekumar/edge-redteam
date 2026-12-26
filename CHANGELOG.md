# Changelog

All notable changes to edge-redteam are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [0.1.0] - 2026-12-27

First release.

### Added

- A generic attack runner (standard library) with a JSON pack format. Each attack has an id,
  a MITRE ATT&CK technique, a target kind, human-readable steps, a probe and the expected
  result (stopped, detected or gap). It writes a JSON and a Markdown report and exits non-zero
  on any failed defense.
- Target safety: the runner refuses any non-local target unless `--i-own-this-target` is given.
  Documentation ranges and example hostnames count as non-local.
- Packs:
  - `web`: security headers, auth brute force and lockout, session cookie flags, CSRF, open
    redirect, path traversal, verbose errors.
  - `mqtt`: anonymous connect, topic injection, oversized payload, connection flood.
  - `ssh`: weak key exchange (live from the KEXINIT), password auth offered and root login
    (from an sshd config dump).
  - `host`: ported from host-guard's red team (ids kept, origin noted): extra UID 0 account,
    passwordless sudo, cron that downloads and runs a script, `/etc/ld.so.preload`, exposed
    service ports.
- A shared OWASP ZAP baseline (`zap/baseline.conf`) and a reusable GitHub Actions workflow
  (`zap-baseline.yml`, `workflow_call`) that product repositories call with their target URL
  and rules file.
- The release audit gate: a reusable workflow (`release-audit.yml`) and a script that check
  `docs/audits/X.Y.Z.md` exists for the tag and contains `Open confirmed findings: 0`.
- An example of how a product repository pins and calls edge-redteam
  (`examples/edgeshell-dast.yml`).
- Repository hygiene: README with a Mermaid diagram and a hand-written SVG infographic, MIT
  license, security policy, contributing guide, CI (tests, ruff, bandit, gitleaks, CodeQL),
  Dependabot, and tests for the runner, the pack loader, the target-safety refusal, the audit
  gate and a sample of the probes.

[0.1.0]: https://github.com/855princekumar/edge-redteam/releases/tag/v0.1.0
