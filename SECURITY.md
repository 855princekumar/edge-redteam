# Security policy

edge-redteam is a security-testing tool. It is meant to run only in CI and on disposable test
machines that you own. Never run it against a production system or a target you do not own and
have permission to attack. The runner refuses non-local targets unless you pass
`--i-own-this-target`; that flag is your statement that the target is disposable and yours.

## Supported versions

The latest released 0.x line receives security fixes. edge-redteam is pre-1.0 and its format
may change between minor versions.

## Reporting a vulnerability

Please report security issues privately, not in a public issue.

- Use the repository's private vulnerability reporting (GitHub: the **Security** tab, then
  **Report a vulnerability**), which opens a private advisory.
- Include the version, a description, and the smallest steps that reproduce the issue.

We aim to acknowledge a report within a few working days and to agree a disclosure timeline
with you. Please give us reasonable time to release a fix before any public disclosure.

## Scope

In scope: a probe or the runner behaving unsafely (for example, reaching a non-local target it
should refuse, changing a target in a lasting way, or leaking data from the machine it runs on);
the audit gate passing a release it should block.

Out of scope: findings produced by the tool about a target you scanned (those belong to that
target's project), and running the tool against a target you are not authorized to attack.
