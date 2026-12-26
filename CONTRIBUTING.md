# Contributing

Thank you for helping make edge-redteam better. It is a small, dependency-free project, and
every change is tested, linted and scanned in CI before it can merge.

## Ground rules

- **Standard library only.** No third-party runtime dependencies. This keeps the attack
  surface of a security tool small.
- **Safe by design.** A probe must be safe to run against a disposable test target: small
  payloads, no lasting change to the target, and never reaching a non-local target without the
  owner flag. If a check cannot be done safely from the pre-auth or read-only surface, read a
  config dump or local file instead, as the ssh and host packs do.
- **No real names.** No real company, product, customer, device or node names, and no real IPs
  or hostnames. Use `example.com` and the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24).
- **No em dash** characters anywhere in text or code.
- **No secrets** in the repository.

## Setup

```sh
python -m pip install -e .
python -m pytest -q
python -m ruff check .
python -m bandit -r edge_redteam
```

All three must pass. Python 3.10 and newer are supported.

## Adding a probe

1. Add the function to `edge_redteam/probes.py`. It takes a `Context` and keyword arguments and
   returns an `Observation` with a verdict of `secure`, `weak` or `inconclusive`.
2. Register it in `REGISTRY`.
3. Reference it from a pack with an `id`, a `technique` (a MITRE ATT&CK id), `steps`, the
   `probe` name, `args` and an `expect` of `stopped`, `detected` or `gap`.
4. Add a test. For a live probe, stand up a small local server in the test, as the existing
   tests do.

## Adding a pack

Packs live in `edge_redteam/packs/*.json`. The loader validates that every attack has an id,
a technique, a known probe and a valid `expect`, and that ids are unique.

## Commit and pull request

- Keep pull requests focused. Describe what you changed and why.
- CI runs tests, ruff, bandit, gitleaks and CodeQL. Green CI is required to merge.
- `main` is protected: pull requests only, required checks, no force-push.
