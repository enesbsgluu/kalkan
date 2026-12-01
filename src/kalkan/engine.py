"""Scan lifecycle: collect -> run checks -> dedupe -> suppress -> result."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .checks import catalog, implementations
from .collect import collect
from .model import CheckInfo, Finding, severity_rank
from .suppress import apply, load


@dataclass
class ScanResult:
    root: str
    files_scanned: int
    findings: list[Finding]
    checks: dict[str, CheckInfo]
    warnings: list[str] = field(default_factory=list)
    version: str = __version__

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed_by]

    def at_or_above(self, severity: str) -> list[Finding]:
        return [f for f in self.active if severity_rank(f.severity) >= severity_rank(severity)]


def scan(root: Path, only: set[str] | None = None, today: dt.date | None = None) -> ScanResult:
    root = root.resolve()
    infos = catalog()
    impls = implementations()
    files = collect(root)
    findings: list[Finding] = []
    for sf in files:
        for cid, info in infos.items():
            if only and cid not in only:
                continue
            if not set(info.kinds) & set(sf.kinds):
                continue
            findings.extend(impls[cid](sf, info))
    # dedupe: one finding per (check, file, line, evidence)
    seen, unique = set(), []
    for f in findings:
        key = (f.check, f.path, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-severity_rank(f.severity), f.path, f.line, f.check))
    warnings = apply(unique, load(root), today)
    return ScanResult(str(root), len(files), unique, infos, warnings)
