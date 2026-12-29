"""The release audit gate.

A release is allowed only when docs/audits/X.Y.Z.md exists for the tag and contains the
exact line "Open confirmed findings: 0". This mirrors host-guard's own release gate, so the
whole ecosystem proves, the same way, that every version was audited with nothing left open.
"""

from __future__ import annotations

import sys
from pathlib import Path

REQUIRED_LINE = "Open confirmed findings: 0"


def check_audit(version: str, audits_dir: str = "docs/audits") -> tuple[bool, str]:
    version = version.lstrip("v")
    path = Path(audits_dir) / f"{version}.md"
    if not path.is_file():
        return False, (
            f"no {path}: write the security audit report for {version} first "
            "(an audit of that version written before it is released), with the line 'Open confirmed findings: 0'."
        )
    text = path.read_text("utf-8")
    for line in text.splitlines():
        if line.strip() == REQUIRED_LINE:
            return True, f"audit report {path}: '{REQUIRED_LINE}'"
    return False, f"{path} does not contain the exact line '{REQUIRED_LINE}'"


def main(argv: list | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 1:
        print("usage: python -m edge_redteam.audit_gate VERSION [AUDITS_DIR]", file=sys.stderr)
        return 2
    version = argv[0]
    audits_dir = argv[1] if len(argv) > 1 else "docs/audits"
    ok, message = check_audit(version, audits_dir)
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
