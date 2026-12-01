from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

SEVERITIES = ("low", "medium", "high", "critical")


def severity_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass(frozen=True)
class CheckInfo:
    id: str
    name: str
    severity: str
    owasp: str          # OWASP Top 10 for LLM Applications 2025 ID, e.g. "LLM01:2025"
    cwe: str            # e.g. "CWE-1427"
    kinds: tuple[str, ...]
    summary: str


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    path: str           # repository-relative, forward slashes
    line: int
    message: str
    evidence: str = ""
    owasp: str = ""
    cwe: str = ""
    suppressed_by: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identity across scans: check, file and evidence, not the line number,
        so moving code up or down does not turn an old finding into a 'new' one."""
        ev = re.sub(r"\s+", " ", self.evidence).strip().lower()
        return hashlib.sha256(f"{self.check}|{self.path}|{ev}".encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


def snippet(text: str, limit: int = 160) -> str:
    one = re.sub(r"\s+", " ", text).strip()
    return one if len(one) <= limit else one[: limit - 1] + "…"
