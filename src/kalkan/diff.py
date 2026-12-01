"""Baseline diff: which findings are new since the last scan, and which were fixed.

Identity is the finding fingerprint (check + file + evidence, not the line), so
moving code does not make an old finding look new.
"""
from __future__ import annotations

import json
from pathlib import Path


def load_findings(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {f["fingerprint"]: f for f in data["findings"] if not f.get("suppressed_by")}


def diff(baseline: dict[str, dict], current: dict[str, dict]) -> dict[str, list[dict]]:
    return {
        "new": [current[k] for k in current.keys() - baseline.keys()],
        "fixed": [baseline[k] for k in baseline.keys() - current.keys()],
        "unchanged": [current[k] for k in current.keys() & baseline.keys()],
    }
