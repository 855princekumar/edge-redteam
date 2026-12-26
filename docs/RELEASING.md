# Releasing edge-redteam

edge-redteam follows the same release discipline as the rest of the ecosystem.

1. Everything for the release is merged to `main` through pull requests with green CI
   (tests, ruff, bandit, gitleaks, CodeQL).
2. `VERSION` holds the new version, and the newest `CHANGELOG.md` entry is
   `## [X.Y.Z] - date`.
3. **Security audit.** Run a full security audit of this version and write
   `docs/audits/X.Y.Z.md` with the exact line `Open confirmed findings: 0` once every
   confirmed finding is fixed. The audit gate refuses a release without this file and that
   line. The gate itself ships in this repository, so edge-redteam gates its own releases
   the way it gates the ecosystem's.
4. Tag `vX.Y.Z` on that commit and push the tag.

## The audit report format

```
# Security audit X.Y.Z

Open confirmed findings: 0

| ID | Severity | Where | Finding | Fixed in |
|---|---|---|---|---|
...
```

## Checking the gate locally

```sh
python -m edge_redteam audit-gate --version X.Y.Z --dir docs/audits
# or, from a plain checkout with no install:
python scripts/audit_gate.py X.Y.Z docs/audits
```
