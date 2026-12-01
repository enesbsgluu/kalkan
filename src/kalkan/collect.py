"""Target collection: find the files that shape what an AI agent sees and may do.

Every file is read as data. Kalkan never executes, imports or follows anything
it scans, which is the point: run it on a repository before an agent opens it.
"""
from __future__ import annotations

import fnmatch
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache", ".pytest_cache", ".next"}
MAX_BYTES = 1_000_000

# kind -> filename globs (matched against the repository-relative path, case-insensitive)
KINDS: dict[str, tuple[str, ...]] = {
    "instruction": (
        "claude.md", "*/claude.md", "claude.local.md", "*/claude.local.md", "agents.md", "*/agents.md", "gemini.md", "*/gemini.md",
        ".cursorrules", "*/.cursorrules", ".windsurfrules", "*.mdc", "*/skill.md", ".claude/agents/*.md", ".claude/commands/*.md",
        ".github/copilot-instructions.md", ".github/instructions/*.md", "*system_prompt*.md", "*system_prompt*.txt",
        "*system-prompt*.md", "*system-prompt*.txt", "prompts/*.md", "prompts/*.txt", "*/prompts/*.md", "*/prompts/*.txt",
    ),
    "mcp_config": (".mcp.json", "*/.mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json", "*/claude_desktop_config.json"),
    "agent_settings": (".claude/settings.json", ".claude/settings.local.json", "*/.claude/settings.json", "*/.claude/settings.local.json"),
    "code": ("*.py", "*.js", "*.mjs", "*.cjs", "*.ts", "*.tsx", "*.mts", "*.cts", "*.jsx"),
    "exec_config": (".github/workflows/*.yml", ".github/workflows/*.yaml", "*.sh", "*.ps1", "*.bat", "makefile", "*/makefile", "dockerfile", "*/dockerfile", "package.json", "*/package.json"),
    "env": (".env", ".env.*", "*/.env", "*/.env.*"),
}


@dataclass
class SourceFile:
    path: str            # relative, forward slashes
    abspath: Path
    kinds: tuple[str, ...]
    text: str

    def line_of(self, offset: int) -> int:
        return self.text.count("\n", 0, offset) + 1


def _kinds_for(rel: str) -> list[str]:
    low = rel.lower()
    out = [k for k, pats in KINDS.items() if any(fnmatch.fnmatch(low, p) for p in pats)]
    return out


def _looks_like_tool_manifest(text: str, rel: str) -> bool:
    """JSON/YAML files that define tools: a list of objects with a name and a description."""
    if not rel.lower().endswith((".json", ".yaml", ".yml")):
        return False
    if '"description"' not in text and "description:" not in text:
        return False
    return any(k in text for k in ("inputSchema", "input_schema", '"parameters"', "parameters:", "tools"))


_FRONTMATTER = re.compile(r"\A﻿?---\r?\n(.*?)\r?\n---", re.S)


def _is_agent_definition(text: str, rel: str) -> bool:
    """Markdown with YAML frontmatter naming and describing itself: the shape of agent,
    subagent, skill and command definitions wherever they are stored."""
    if not rel.lower().endswith((".md", ".mdc")):
        return False
    m = _FRONTMATTER.match(text)
    return bool(m and re.search(r"^name\s*:", m.group(1), re.M) and re.search(r"^description\s*:", m.group(1), re.M))


def _git_ignored(root: Path, rels: list[str]) -> set[str]:
    if not (root / ".git").exists() or not rels:
        return set()
    try:
        r = subprocess.run(["git", "-C", str(root), "check-ignore", "--stdin"], input="\n".join(rels),
                           capture_output=True, text=True, timeout=60)
        return {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}
    except (OSError, subprocess.SubprocessError):
        return set()


def collect(root: Path) -> list[SourceFile]:
    root = root.resolve()
    candidates: list[tuple[str, Path]] = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]) or not p.is_file():
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        candidates.append((p.relative_to(root).as_posix(), p))
    # secrets in an ignored .env never leave the machine; only tracked or untracked-but-not-ignored ones matter
    ignored = _git_ignored(root, [r for r, _ in candidates if "env" in _kinds_for(r)])
    files = []
    for rel, p in candidates:
        kinds = _kinds_for(rel)
        if "env" in kinds and rel in ignored:
            kinds.remove("env")
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if _looks_like_tool_manifest(text, rel):
            kinds.append("tool_manifest")
        if "instruction" not in kinds and _is_agent_definition(text, rel):
            kinds.append("instruction")
        if kinds:
            files.append(SourceFile(rel, p, tuple(kinds), text))
    return files


def load_json(sf: SourceFile) -> object | None:
    try:
        return json.loads(sf.text)
    except json.JSONDecodeError:
        return None
