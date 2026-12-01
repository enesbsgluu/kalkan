"""K010: coding agents run with every permission prompt disabled.

Only executable contexts are scanned (workflows, scripts, Makefiles, package.json
scripts, Dockerfiles). Documentation that warns against the flag is not code and
is not reported.
"""
from __future__ import annotations

import re

from ..collect import SourceFile
from ..model import CheckInfo, Finding, snippet
from . import finding, register

# Claude Code: --dangerously-skip-permissions, or --permission-mode bypassPermissions (code.claude.com/docs/en/cli-reference)
_BYPASS = re.compile(r"--dangerously-skip-permissions\b|--permission-mode[ =]+bypassPermissions\b")
_COMMENT = re.compile(r"^\s*(#|//|rem\b|::)", re.I)


@register("K010")
def permission_bypass(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    out = []
    ci = sf.path.lower().startswith(".github/workflows/")
    for m in _BYPASS.finditer(sf.text):
        line_start = sf.text.rfind("\n", 0, m.start()) + 1
        line = sf.text[line_start: sf.text.find("\n", m.start()) if "\n" in sf.text[m.start():] else len(sf.text)]
        if _COMMENT.match(line):
            continue
        f = finding(info, sf, m.start(), "coding agent runs with all permission prompts disabled" + (" in CI" if ci else ""), snippet(line))
        if ci:
            f.severity = "high"
        out.append(f)
    return out
