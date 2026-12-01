"""Suppressions: the defensive counterpart of a scanner's false-positive replay.

A finding is silenced only by an entry in `.kalkan-ignore.yaml` that names the
check, the path (glob) and a written reason. Entries may expire. An entry that
matches nothing is reported, so stale suppressions do not pile up silently.

    suppressions:
      - check: K005
        path: tests/fixtures/**
        reason: deliberately fake keys used by the secret-detector tests
        expires: 2027-06-30          # optional
"""
from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass
from pathlib import Path

import yaml

from .model import Finding

FILE = ".kalkan-ignore.yaml"


@dataclass
class Suppression:
    check: str
    path: str
    reason: str
    expires: dt.date | None = None
    used: int = 0

    def matches(self, f: Finding) -> bool:
        return (self.check in ("*", f.check)) and fnmatch.fnmatch(f.path, self.path)


class SuppressionError(ValueError):
    pass


def load(root: Path) -> list[Suppression]:
    p = root / FILE
    if not p.exists():
        return []
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    out = []
    for i, e in enumerate(raw.get("suppressions", []) or []):
        if not isinstance(e, dict) or not e.get("check") or not e.get("path"):
            raise SuppressionError(f"{FILE} entry {i}: 'check' and 'path' are required")
        if not str(e.get("reason", "")).strip():
            raise SuppressionError(f"{FILE} entry {i}: a written 'reason' is required")
        exp = e.get("expires")
        if isinstance(exp, str):
            exp = dt.date.fromisoformat(exp)
        out.append(Suppression(str(e["check"]), str(e["path"]), str(e["reason"]).strip(), exp))
    return out


def apply(findings: list[Finding], sups: list[Suppression], today: dt.date | None = None) -> list[str]:
    """Mark suppressed findings; return warnings about expired and unused entries."""
    today = today or dt.date.today()
    warnings = []
    active = []
    for s in sups:
        if s.expires and s.expires < today:
            warnings.append(f"suppression for {s.check} on '{s.path}' expired on {s.expires}; it no longer applies")
        else:
            active.append(s)
    for f in findings:
        for s in active:
            if s.matches(f):
                f.suppressed_by = s.reason
                s.used += 1
                break
    warnings += [f"suppression for {s.check} on '{s.path}' matched nothing" for s in active if not s.used]
    return warnings
