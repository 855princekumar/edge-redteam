# Shared OWASP ZAP baseline

`baseline.conf` is one ZAP rules file for every web app in the ecosystem. It is used by the
ZAP baseline passive scan, which crawls a target and reports on headers, cookies, information
disclosure and signs of injection, without launching active attacks.

## How a product repository uses it

Call the reusable workflow and point it at your running test instance:

```yaml
jobs:
  dast:
    uses: 855princekumar/edge-redteam/.github/workflows/zap-baseline.yml@v0.2.0
    with:
      target_url: http://127.0.0.1:8080
      # optional: your own rules file, layered on top of the shared default
      rules_file: ci/zap-rules.conf
```

The caller is responsible for starting the target (for example, bringing the app up in a
container) before the scan, and for only ever pointing the scan at a disposable test instance.

## Editing the rules

Each line is `RULE_ID<TAB>ACTION<TAB>(comment)`, where `ACTION` is `WARN`, `FAIL`, `IGNORE` or
`OUTOFSCOPE`. Set a rule to `FAIL` to block the build on it, `WARN` to report it without
blocking, and `IGNORE` to drop its noise. Keep the shared file conservative; put app-specific
decisions in the product repository's own rules file.
