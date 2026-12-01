"""K006-K007: MCP and agent-settings configuration.

Formats follow the Claude Code documentation (code.claude.com/docs/en/mcp,
/permissions, /permission-modes): `.mcp.json` has `mcpServers` keyed by server
name, stdio servers use `command`/`args`/`env` (no `type`), remote servers use
`type` http|sse|ws with `url`; a bare `Bash` or `Bash(*)` allow rule matches every
shell command; `defaultMode: bypassPermissions` skips permission prompts.
"""
from __future__ import annotations

import re

from ..collect import SourceFile, load_json
from ..model import CheckInfo, Finding
from . import finding, register


def _servers(sf: SourceFile) -> dict:
    data = load_json(sf)
    if not isinstance(data, dict):
        return {}
    s = data.get("mcpServers") or data.get("servers") or {}       # .vscode/mcp.json uses "servers"
    return s if isinstance(s, dict) else {}


def _offset(sf: SourceFile, needle: str) -> int:
    i = sf.text.find(needle)
    return i if i >= 0 else 0


# -------------------------------------------------------------- K006 unpinned servers

_NPM_PINNED = re.compile(r"^(@[\w.-]+/)?[\w.-]+@\d[\w.\-+]*$")
_PY_PINNED = re.compile(r"(==|@)\d[\w.\-+]*$")
_LOCAL_URL = re.compile(r"^http://(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])([:/]|$)", re.I)


# options whose value is the package itself: the value is returned and pin-checked
_PACKAGE_OPTS = {"--package", "-p", "--from", "--spec"}
# options whose value is something else (a folder, a URL, a version, a command): the value is skipped
_VALUE_OPTS = {"--prefix", "--cache", "--registry", "--userconfig", "--workspace", "-w", "--node-options",
               "--python", "--with", "--with-requirements", "--index-url", "--extra-index-url", "--index"}
_COMMAND_OPTS = {"-c", "--call"}      # npx -c "cmd": runs a command, names no package


def _package_arg(args: list[str]) -> str | None:
    """First positional argument that names a package (flags and their values skipped)."""
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a in _PACKAGE_OPTS:
            continue                  # the next argument is the package
        if a in _VALUE_OPTS or a in _COMMAND_OPTS:
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


@register("K006")
def unpinned_servers(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    out = []
    for name, s in _servers(sf).items():
        if not isinstance(s, dict):
            continue
        cmd = str(s.get("command", "")).lower().rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")
        args = [str(a) for a in s.get("args", []) if isinstance(a, (str, int, float))]
        off = _offset(sf, f'"{name}"')
        if cmd in ("npx", "bunx", "pnpx") or (cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]):
            pkg = _package_arg(args[1:] if args[:1] == ["dlx"] else args)
            if pkg and not pkg.startswith((".", "/")) and (pkg.endswith("@latest") or not _NPM_PINNED.match(pkg)):
                out.append(finding(info, sf, off, f"server '{name}' runs npm package '{pkg}' without a fixed version", f"{cmd} {' '.join(args)}"))
        elif cmd in ("uvx", "pipx"):
            rest = args[1:] if cmd == "pipx" and args[:1] == ["run"] else args
            joined = " ".join(rest)
            pkg = _package_arg(rest)
            if pkg and not (_PY_PINNED.search(pkg) or re.search(r"--from\s+\S+(==|@)\d", joined)):
                out.append(finding(info, sf, off, f"server '{name}' runs Python package '{pkg}' without a fixed version", f"{cmd} {joined}"))
        elif cmd in ("docker", "podman") and "run" in args:
            image = next((a for a in args[args.index("run") + 1:] if not a.startswith("-") and ("/" in a or ":" in a or "@" in a)), None)
            if image and not ("@sha256:" in image or (re.search(r":[\w.\-]+$", image.split("/")[-1]) and not image.endswith(":latest"))):
                out.append(finding(info, sf, off, f"server '{name}' runs image '{image}' without a fixed tag or digest", f"{cmd} {' '.join(args)}"))
        url = s.get("url")
        if isinstance(url, str) and url.lower().startswith("http://") and not _LOCAL_URL.match(url):
            out.append(finding(info, sf, _offset(sf, url), f"server '{name}' is reached over plain HTTP", url))
    return out


# -------------------------------------------------------------- K007 over-broad permissions

_ROOTS = {"/", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/", "C:", "/home", "/Users", "%USERPROFILE%"}


@register("K007")
def broad_permissions(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    out = []
    if "agent_settings" in sf.kinds:
        data = load_json(sf)
        perms = data.get("permissions", {}) if isinstance(data, dict) else {}
        if isinstance(perms, dict):
            for rule in perms.get("allow", []) or []:
                if isinstance(rule, str) and rule.replace(" ", "") in ("Bash", "Bash(*)", "Bash(:*)", "PowerShell", "PowerShell(*)"):
                    out.append(finding(info, sf, _offset(sf, f'"{rule}"'), f"allow rule '{rule}' permits every shell command", rule))
            mode = perms.get("defaultMode")
            if mode == "bypassPermissions":
                out.append(finding(info, sf, _offset(sf, "bypassPermissions"), "default permission mode skips all permission prompts", f"defaultMode: {mode}"))
            for d in perms.get("additionalDirectories", []) or []:
                if isinstance(d, str) and d.rstrip("/\\") in {r.rstrip("/\\") for r in _ROOTS} | {""}:
                    out.append(finding(info, sf, _offset(sf, d), f"additional directory '{d}' opens the whole disk or home folder", d))
    if "mcp_config" in sf.kinds:
        for name, s in _servers(sf).items():
            if not isinstance(s, dict):
                continue
            args = [str(a) for a in s.get("args", [])]
            if any("filesystem" in a for a in args) or "filesystem" in name.lower():
                for a in args:
                    if a.rstrip("/\\") in {r.rstrip("/\\") for r in _ROOTS} | {""} and not a.startswith("-") and "filesystem" not in a:
                        out.append(finding(info, sf, _offset(sf, f'"{name}"'), f"filesystem server '{name}' is rooted at '{a}'", f"{name}: {a}"))
    return out
