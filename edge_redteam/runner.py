"""The generic attack runner: load packs, run them against a target, write reports.

A pack is a JSON file with a list of attacks. Each attack has an id, a MITRE ATT&CK
technique, a target kind, human-readable steps, a probe to execute, and the expected result
(stopped, detected or gap). The runner runs each probe, compares what it saw with the
expected result, and writes a JSON and a Markdown report. The process exit code is non-zero
when any defense failed (a weakness the attack expected to be stopped), so CI blocks on it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .probes import REGISTRY, Context, Observation
from .profile import ProfileError, apply_profile, load_profile
from .safety import TargetRefused, guard_target

PACKS_DIR = Path(__file__).resolve().parent / "packs"
EXPECTED_VALUES = {"stopped", "detected", "gap"}


@dataclass
class Result:
    id: str
    technique: str
    target: str
    description: str
    probe: str
    expected: str
    result: str  # stopped | detected | gap | failed | error | skipped
    evidence: str
    origin: str = ""
    reason: str = ""


def bundled_packs() -> dict:
    return {p.stem: p for p in sorted(PACKS_DIR.glob("*.json"))}


def load_pack(ref: str) -> dict:
    """Load a pack by bundled name (web, mqtt, ssh, host) or by path to a JSON file."""
    bundled = bundled_packs()
    path = bundled.get(ref)
    if path is None:
        path = Path(ref)
        if not path.is_file():
            raise FileNotFoundError(
                f"unknown pack {ref!r}: not a bundled pack ({', '.join(bundled)}) or a file"
            )
    data = json.loads(path.read_text("utf-8"))
    _validate_pack(data, ref)
    return data


def _validate_pack(data: dict, ref: str) -> None:
    if not isinstance(data, dict) or "attacks" not in data or not isinstance(data["attacks"], list):
        raise ValueError(f"pack {ref!r}: expected an object with an 'attacks' list")
    ids = set()
    for attack in data["attacks"]:
        for key in ("id", "technique", "probe", "expect"):
            if key not in attack:
                raise ValueError(f"pack {ref!r}: an attack is missing {key!r}")
        if attack["id"] in ids:
            raise ValueError(f"pack {ref!r}: duplicate attack id {attack['id']!r}")
        ids.add(attack["id"])
        if attack["expect"] not in EXPECTED_VALUES:
            raise ValueError(
                f"pack {ref!r}: attack {attack['id']!r} has expect {attack['expect']!r}, "
                f"must be one of {', '.join(sorted(EXPECTED_VALUES))}"
            )
        if attack["probe"] not in REGISTRY:
            raise ValueError(f"pack {ref!r}: attack {attack['id']!r} names unknown probe {attack['probe']!r}")


def _context(target: str, host_root: str, ssh_config: str) -> Context:
    parts = urlsplit(target if "://" in target else "//" + target)
    return Context(
        target=target,
        host=parts.hostname or "",
        port=parts.port or 0,
        host_root=host_root,
        ssh_config=ssh_config,
        # A throwaway test login for the mqtt pack, from the environment so it never appears in
        # a command line, a report or a log. MQTT-ANON always connects without it.
        mqtt_username=os.environ.get("EDGE_REDTEAM_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("EDGE_REDTEAM_MQTT_PASSWORD", ""),
    )


def _classify(expected: str, observation: Observation) -> str:
    if observation.verdict == "inconclusive":
        return "error"
    if expected == "gap":
        return "gap" if observation.verdict == "weak" else "stopped"
    # expected is stopped or detected
    if observation.verdict == "secure":
        return expected
    return "failed"


def run_attack(attack: dict, ctx: Context) -> Result:
    if attack.get("skip"):
        return Result(
            id=attack["id"], technique=attack["technique"], target=attack.get("target", ""),
            description=attack.get("description", ""), probe=attack["probe"], expected=attack["expect"],
            result="skipped", evidence="not run", origin=attack.get("origin", ""), reason=attack["skip"],
        )
    probe = REGISTRY[attack["probe"]]
    args = attack.get("args", {})
    try:
        observation = probe(ctx, **args)
    except Exception as exc:  # a probe crash is an error, not a silent pass
        observation = Observation("inconclusive", f"probe raised {type(exc).__name__}: {exc}")
    return Result(
        id=attack["id"],
        technique=attack["technique"],
        target=attack.get("target", ""),
        description=attack.get("description", ""),
        probe=attack["probe"],
        expected=attack["expect"],
        result=_classify(attack["expect"], observation),
        evidence=observation.evidence,
        origin=attack.get("origin", ""),
        reason=attack.get("reason", ""),
    )


def run_packs(pack_refs: list, ctx: Context, profile: dict | None = None) -> list:
    attacks = []
    for ref in pack_refs:
        attacks.extend(load_pack(ref)["attacks"])
    if profile:
        attacks = apply_profile(attacks, profile)
    return [run_attack(attack, ctx) for attack in attacks]


# --------------------------------------------------------------------------- reporting

ICON = {"stopped": "stopped", "detected": "detected", "gap": "gap",
        "failed": "FAILED", "error": "error", "skipped": "skipped"}


def _mitre_link(technique: str) -> str:
    path = technique.replace(".", "/")
    return f"[{technique}](https://attack.mitre.org/techniques/{path}/)"


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(results: list, target: str, seconds: float, name: str = "") -> str:
    counts = {k: sum(r.result == k for r in results) for k in ICON}
    lines = [f"# edge-redteam report{': ' + name if name else ''}", ""]
    lines.append(
        f"Run {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}, edge-redteam {__version__}, "
        f"{int(seconds // 60)} min {int(seconds % 60)} s against `{target}`."
    )
    lines.append("")
    lines.append("| Result | Count |")
    lines.append("|---|---|")
    lines.append(f"| Stopped or detected as designed | {counts['stopped'] + counts['detected']} |")
    lines.append(f"| Known gaps (expected) | {counts['gap']} |")
    lines.append(f"| Failed defenses | {counts['failed']} |")
    lines.append(f"| Could not run (error) | {counts['error']} |")
    lines.append(f"| Skipped by the profile | {counts['skipped']} |")
    lines.append("")
    by_pack: dict = {}
    for r in results:
        by_pack.setdefault(r.target or "other", []).append(r)
    for pack, rows in by_pack.items():
        lines.append(f"## {pack}")
        lines.append("")
        lines.append("| ID | ATT&CK | Attack | Expected | Result | Evidence | Reason (profile) |")
        lines.append("|---|---|---|---|---|---|---|")
        for r in rows:
            lines.append(
                f"| {r.id} | {_mitre_link(r.technique)} | {_cell(r.description)} | {r.expected} | "
                f"{ICON[r.result]} | {_cell(r.evidence)} | {_cell(r.reason)} |"
            )
        lines.append("")
    return "\n".join(lines)


def to_json(results: list, target: str, seconds: float, name: str = "") -> str:
    counts = {k: sum(r.result == k for r in results) for k in ICON}
    doc = {
        "tool": "edge-redteam",
        "version": __version__,
        "name": name,
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": target,
        "seconds": round(seconds, 2),
        "counts": counts,
        "results": [asdict(r) for r in results],
    }
    return json.dumps(doc, indent=2)


def exit_code(results: list) -> int:
    return 1 if any(r.result == "failed" for r in results) else 0


# --------------------------------------------------------------------------- CLI


def _cmd_list(_args) -> int:
    for name, path in bundled_packs().items():
        data = json.loads(path.read_text("utf-8"))
        print(f"{name:8} {len(data['attacks']):>3} attacks  {data.get('description', '')}")
    return 0


def _cmd_run(args) -> int:
    try:
        guard_target(args.target, args.i_own_this_target)
    except TargetRefused as exc:
        print(f"edge-redteam: {exc}", file=sys.stderr)
        return 2
    ssh_config = Path(args.ssh_config).read_text("utf-8") if args.ssh_config else ""
    ctx = _context(args.target, args.host_root, ssh_config)
    profile = None
    if args.profile:
        try:
            profile = load_profile(args.profile)
        except (ProfileError, OSError, ValueError) as exc:
            print(f"edge-redteam: {exc}", file=sys.stderr)
            return 2
    name = args.name or (profile or {}).get("name", "")
    start = time.time()
    try:
        results = run_packs(args.packs, ctx, profile)
    except ProfileError as exc:
        print(f"edge-redteam: {exc}", file=sys.stderr)
        return 2
    seconds = time.time() - start

    out_dir = Path(args.out) if args.out else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    json_text = to_json(results, args.target, seconds, name)
    md_text = to_markdown(results, args.target, seconds, name)
    if args.json:
        Path(args.json).write_text(json_text, "utf-8")
    if args.md:
        Path(args.md).write_text(md_text, "utf-8")
    if out_dir:
        (out_dir / "report.json").write_text(json_text, "utf-8")
        (out_dir / "report.md").write_text(md_text, "utf-8")
    print(md_text)

    code = exit_code(results)
    errors = sum(r.result == "error" for r in results)
    if args.strict and errors:
        print(f"edge-redteam: {errors} attack(s) could not run and --strict is set", file=sys.stderr)
        return 1
    return code


def summarize(paths: list) -> dict:
    """Add up report.json files (one per repository) into one table of real results."""
    rows = []
    for p in paths:
        doc = json.loads(Path(p).read_text("utf-8"))
        if doc.get("tool") != "edge-redteam":
            raise ValueError(f"{p}: not an edge-redteam report")
        c = doc.get("counts", {})
        rows.append({
            "name": doc.get("name") or Path(p).parent.name,
            "version": doc.get("version", ""),
            "run_at": doc.get("run_at", ""),
            "attacks": len(doc.get("results", [])),
            "held": c.get("stopped", 0) + c.get("detected", 0),
            "gap": c.get("gap", 0),
            "failed": c.get("failed", 0),
            "error": c.get("error", 0),
            "skipped": c.get("skipped", 0),
        })
    total = {k: sum(r[k] for r in rows) for k in ("attacks", "held", "gap", "failed", "error", "skipped")}
    return {"tool": "edge-redteam", "version": __version__, "repositories": rows, "total": total}


def _cmd_summarize(args) -> int:
    doc = summarize(args.reports)
    text = json.dumps(doc, indent=2)
    if args.json:
        Path(args.json).write_text(text, "utf-8")
    print(text)
    return 0


def _cmd_audit_gate(args) -> int:
    from .audit_gate import check_audit

    ok, message = check_audit(args.version, args.dir)
    print(message)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="edge-redteam", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"edge-redteam {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run packs against a target")
    run.add_argument("packs", nargs="+", help="bundled pack names (web, mqtt, ssh, host) or paths")
    run.add_argument("--target", required=True, help="URL (web) or host[:port] (mqtt, ssh, host)")
    run.add_argument("--i-own-this-target", action="store_true",
                     help="attack a non-local target you own and may attack")
    run.add_argument("--host-root", default="/", help="root prefix for the host pack's file checks")
    run.add_argument("--ssh-config", default="", help="path to an sshd config dump (sshd -T) for the ssh pack")
    run.add_argument("--out", help="directory for report.json and report.md")
    run.add_argument("--json", help="write the JSON report to this path")
    run.add_argument("--md", help="write the Markdown report to this path")
    run.add_argument("--strict", action="store_true", help="also fail when an attack could not run")
    run.add_argument("--profile", default="", help="a repository profile (JSON) that adapts the packs to one app")
    run.add_argument("--name", default="", help="the name shown in the reports (default: the profile's name)")
    run.set_defaults(func=_cmd_run)

    summ = sub.add_parser("summarize", help="add up several report.json files into one table")
    summ.add_argument("reports", nargs="+", help="report.json files")
    summ.add_argument("--json", help="write the summary to this path")
    summ.set_defaults(func=_cmd_summarize)

    lst = sub.add_parser("list", help="list the bundled packs")
    lst.set_defaults(func=_cmd_list)

    gate = sub.add_parser("audit-gate", help="check a release audit report exists with zero open findings")
    gate.add_argument("--version", required=True, help="the version X.Y.Z to check")
    gate.add_argument("--dir", default="docs/audits", help="the audits directory")
    gate.set_defaults(func=_cmd_audit_gate)
    return parser


def main(argv: list | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
