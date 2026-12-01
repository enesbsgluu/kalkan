"""Reports: JSON (machine), Markdown (people), SARIF 2.1.0 (GitHub code scanning)."""
from __future__ import annotations

import json
from collections import Counter

from .engine import ScanResult
from .model import SEVERITIES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
REPO_URL = "https://github.com/enesbsgluu/kalkan"


def to_json(r: ScanResult) -> str:
    return json.dumps({
        "tool": "kalkan", "version": r.version, "root": r.root, "files_scanned": r.files_scanned,
        "summary": dict(Counter(f.severity for f in r.active)),
        "findings": [f.to_dict() for f in r.findings], "warnings": r.warnings,
    }, indent=1, ensure_ascii=False)


def to_markdown(r: ScanResult) -> str:
    counts = Counter(f.severity for f in r.active)
    lines = ["# Kalkan report", "",
             f"{r.files_scanned} agent-relevant files scanned · " +
             " · ".join(f"{counts.get(s, 0)} {s}" for s in reversed(SEVERITIES)) +
             f" · {sum(1 for f in r.findings if f.suppressed_by)} suppressed", ""]
    if not r.active:
        lines.append("No active findings.")
    else:
        lines += ["| Severity | Check | Location | Finding | Evidence |", "|---|---|---|---|---|"]
        for f in r.active:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {f.severity} | {f.check} {f.owasp} {f.cwe} | `{f.path}:{f.line}` | {f.message} | `{ev}` |")
        lines += ["", "Run `kalkan explain <check>` for the remediation playbook of any check."]
    if r.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in r.warnings]
    return "\n".join(lines) + "\n"


def to_sarif(r: ScanResult) -> str:
    used = sorted({f.check for f in r.findings})
    rules = []
    for cid in used:
        c = r.checks[cid]
        rules.append({
            "id": cid, "name": c.name.replace(" ", ""),
            "shortDescription": {"text": c.name}, "fullDescription": {"text": c.summary},
            "helpUri": f"{REPO_URL}/blob/main/src/kalkan/skills/{cid}.md",
            "help": {"text": c.summary},
            "defaultConfiguration": {"level": _SARIF_LEVEL[c.severity]},
            "properties": {"tags": ["security", c.owasp, c.cwe], "security-severity": _SECURITY_SEVERITY[c.severity]},
        })
    index = {cid: i for i, cid in enumerate(used)}
    results = []
    for f in r.findings:
        res = {
            "ruleId": f.check, "ruleIndex": index[f.check], "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message}: {f.evidence}" if f.evidence else f.message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                                                "region": {"startLine": max(f.line, 1)}}}],
            "partialFingerprints": {"kalkanFingerprint/v1": f.fingerprint},
        }
        if f.suppressed_by:
            res["suppressions"] = [{"kind": "external", "justification": f.suppressed_by}]
        results.append(res)
    return json.dumps({
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Kalkan", "version": r.version, "informationUri": REPO_URL, "rules": rules}},
                  "results": results}],
    }, indent=1, ensure_ascii=False)
