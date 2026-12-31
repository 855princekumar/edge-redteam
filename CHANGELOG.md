# Changelog

All notable changes to edge-redteam are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [0.3.0] - 2027-01-01

### Added

- **The `tls` pack** (`tls_client_trust`): tests a client, not a service. The probe plays the
  server on 127.0.0.1 with test certificates and runs the client command from the profile: it must
  refuse a self-signed certificate (TLS-SELF-SIGNED), an expired one from a trusted authority
  (TLS-EXPIRED) and a valid one for another host name (TLS-WRONG-HOST). Each run starts with a
  control certificate the client must accept, so a broken client is inconclusive, never "secure".
  The test authority's private key was destroyed after signing (edge_redteam/tls_fixtures).
- **Injection in the `web` pack** (`web_injection`), a fixed subset of payloads adapted from
  PayloadsAllTheThings (MIT): WEB-SQLI-ERRORS (a database error that the page without the payload
  does not show), WEB-XSS-REFLECT (the script reflected unescaped in HTML), WEB-SSTI (`7*7313`
  evaluated to 51191), WEB-TRAVERSAL-ENCODED (single, double and overlong encodings, doubled dots,
  in parameters and in the path).
- **`image-secrets.yml`**, a reusable workflow: TruffleHog over every layer of a container image,
  pinned by digest, verification off; fails only on a match outside third-party files. Self-tested
  in CI on a clean image; checked by hand to fail on keys planted in `/app`.
- Profiles may not change `case` (tls) or `kind` (injection).

## [0.2.0] - 2026-12-29

### Added

- Profiles (`--profile ci/redteam.json`): a product repository adapts the bundled packs to its
  app (paths, ports) without forking them. Lowering an attack to `gap` or skipping it needs a
  written reason, shown in every report; an unknown attack id is an error.
  A profile may not change the arguments that decide a verdict, or lower a number the pack sets.
- A `skipped` result, listed in the reports with its reason; it never fails a run.
- `edge-redteam summarize`: adds up several `report.json` files (one per repository) into one
  table of real results. Reports now carry the run's name and time.
- A reusable workflow, `attack-packs.yml`, that starts the caller's disposable app and runs the
  packs in the same job, with the report in the job summary and as an artifact.
- Self-tests in CI: both reusable workflows run against a deliberately hardened fixture app,
  which must hold every web attack; the web pack runs against an undefended server, which must
  show failed defenses.

### Changed

- `zap-baseline.yml` can start the app itself (`setup_command`, `start_command`, `health_url`).
  In 0.1.0 it could not reach a target started in another job.
- The example workflow uses the reusable workflows and a profile.
- The ZAP baseline action moves from 0.12.0 to 0.15.0 (pinned by commit). 0.12.0 uploads its report
  with a retired GitHub artifact API, which now fails the job even when the scan passes.

### Fixed

- The mqtt probes: an unreachable broker was reported as `stopped` by the topic, size and flood
  checks; it is now `error`. A receive timeout after an oversized PUBLISH counted as a size limit;
  the probes now send a ping after the PUBLISH and judge by whether the broker still answers
  (closed: stopped; answered: weak; no answer: error).
- The audit gate's failure message no longer points to a `docs/RELEASING.md` most repositories
  do not have.

### Added (web)

- `auth_lockout` (WEB-AUTH-LOCKOUT) takes `body_format` ("form" or "json") and `headers`, so it can
  reach sign-in endpoints that accept only JSON or require a custom header before the password
  check. When every try is refused before a password check (400, 403, 404, 405, 415) the result
  is now `error` with a hint, instead of a false "no lockout". Found while wiring StreamBridge and
  SenseHive.
- `auth_lockout` also takes `csrf_from` and `csrf_field`: each try first loads the sign-in page
  like a browser, keeps its cookies and sends the hidden token back, so a per-session or
  double-submit CSRF token no longer stops the probe before the password check. Found while wiring
  EdgeShell and host-guard.

### Added (mqtt)

- An optional throwaway test login for the mqtt pack (`EDGE_REDTEAM_MQTT_USERNAME`,
  `EDGE_REDTEAM_MQTT_PASSWORD`, from the environment only), so a broker that requires a login is
  tested past the login. In a reusable-workflow run, write them to `$GITHUB_ENV` in
  `setup_command`. MQTT-ANON always connects without it.

### Security

- `zap-baseline.yml` and `release-audit.yml` no longer paste caller inputs (the rules file
  path, the version) into shell commands; they pass them as environment variables.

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
