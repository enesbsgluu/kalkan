"""kalkan CLI.

  kalkan scan [PATH] [--format md|json|sarif] [--out FILE] [--fail-on high] [--baseline OLD.json]
  kalkan checks                 list the checks with their OWASP and CWE mapping
  kalkan explain K002           print the remediation playbook for a check
  kalkan diff OLD.json NEW.json new and fixed findings between two JSON reports
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import catalog
from .diff import diff, load_findings
from .engine import scan
from .model import SEVERITIES
from .report import to_json, to_markdown, to_sarif
from .suppress import SuppressionError

SKILLS = Path(__file__).with_name("skills")


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)


def cmd_scan(a) -> int:
    try:
        r = scan(Path(a.path), only=set(a.only.split(",")) if a.only else None)
    except SuppressionError as e:
        print(f"kalkan: {e}", file=sys.stderr)
        return 2
    text = {"md": to_markdown, "json": to_json, "sarif": to_sarif}[a.format](r)
    _write(text, a.out)
    for w in r.warnings:
        print(f"kalkan warning: {w}", file=sys.stderr)
    failing = r.at_or_above(a.fail_on) if a.fail_on != "never" else []
    if a.baseline:
        base = load_findings(Path(a.baseline))
        new_fps = {d["fingerprint"] for d in diff(base, {f.fingerprint: f.to_dict() for f in r.active})["new"]}
        failing = [f for f in failing if f.fingerprint in new_fps]          # with a baseline, only new findings fail the build
    if failing:
        print(f"kalkan: {len(failing)} finding(s) at or above '{a.fail_on}'", file=sys.stderr)
        return 1
    return 0


def cmd_checks(a) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    for c in catalog().values():
        print(f"{c.id}  {c.severity:<8} {c.owasp:<11} {c.cwe:<9} {c.name}")
    return 0


def cmd_explain(a) -> int:
    p = SKILLS / f"{a.check.upper()}.md"
    if not p.exists():
        print(f"kalkan: no check named {a.check}", file=sys.stderr)
        return 2
    _write(p.read_text(encoding="utf-8"), None)
    return 0


def cmd_diff(a) -> int:
    d = diff(load_findings(Path(a.old)), load_findings(Path(a.new)))
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps({k: [f"{f['check']} {f['path']}:{f['line']} {f['message']}" for f in v] for k, v in d.items() if k != "unchanged"}
                     | {"unchanged": len(d["unchanged"])}, indent=1, ensure_ascii=False))
    return 1 if d["new"] else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kalkan", description="Static security auditor for AI-agent projects.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    p.add_argument("--out")
    p.add_argument("--fail-on", choices=list(SEVERITIES) + ["never"], default="high")
    p.add_argument("--baseline", help="previous JSON report; only findings new since then fail the build")
    p.add_argument("--only", help="comma-separated check ids")
    p.set_defaults(fn=cmd_scan)
    sub.add_parser("checks").set_defaults(fn=cmd_checks)
    p = sub.add_parser("explain")
    p.add_argument("check")
    p.set_defaults(fn=cmd_explain)
    p = sub.add_parser("diff")
    p.add_argument("old")
    p.add_argument("new")
    p.set_defaults(fn=cmd_diff)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
