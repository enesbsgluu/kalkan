"""Check registry: metadata from catalog.yaml, implementations registered by id."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

import yaml

from ..collect import SourceFile
from ..model import CheckInfo, Finding

CATALOG = Path(__file__).with_name("catalog.yaml")

Impl = Callable[[SourceFile, CheckInfo], list[Finding]]
_IMPLS: dict[str, Impl] = {}


def register(check_id: str):
    def deco(fn: Impl) -> Impl:
        _IMPLS[check_id] = fn
        return fn
    return deco


def catalog() -> dict[str, CheckInfo]:
    raw = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))["checks"]
    return {c["id"]: CheckInfo(c["id"], c["name"], c["severity"], c["owasp"], c["cwe"], tuple(c["kinds"]),
                               " ".join(c["summary"].split())) for c in raw}


def implementations() -> dict[str, Impl]:
    from . import code_checks, config_checks, exec_checks, text_checks  # noqa: F401  (registration side effects)
    return dict(_IMPLS)


def finding(info: CheckInfo, sf: SourceFile, offset: int, message: str, evidence: str, **extra) -> Finding:
    return Finding(info.id, info.name, info.severity, sf.path, sf.line_of(offset), message, evidence,
                   info.owasp, info.cwe, extra=extra)
