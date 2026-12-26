#!/usr/bin/env python3
"""Standalone release audit gate, for a plain checkout with no install (used by the workflow).

Usage: python scripts/audit_gate.py VERSION [AUDITS_DIR]

Checks that AUDITS_DIR/X.Y.Z.md exists for the version and contains the exact line
"Open confirmed findings: 0". Exit 0 when it does, 1 otherwise. This mirrors host-guard's
release gate. The same logic ships in the edge_redteam package (edge_redteam.audit_gate).
"""

from __future__ import annotations

import sys
from pathlib import Path

REQUIRED_LINE = "Open confirmed findings: 0"


def check_audit(version: str, audits_dir: str = "docs/audits") -> tuple[bool, str]:
    version = version.lstrip("v")
    path = Path(audits_dir) / f"{version}.md"
    if not path.is_file():
        return False, f"no {path}: write the security audit report for {version} first."
    for line in path.read_text("utf-8").splitlines():
        if line.strip() == REQUIRED_LINE:
            return True, f"audit report {path}: '{REQUIRED_LINE}'"
    return False, f"{path} does not contain the exact line '{REQUIRED_LINE}'"


def main(argv: list | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python scripts/audit_gate.py VERSION [AUDITS_DIR]", file=sys.stderr)
        return 2
    audits_dir = argv[1] if len(argv) > 1 else "docs/audits"
    ok, message = check_audit(argv[0], audits_dir)
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
