"""K001-K005: checks over text the model reads."""
from __future__ import annotations

import ast
import re

import yaml

from ..collect import SourceFile, load_json
from ..jstools import JS_SUFFIXES
from ..jstools import tool_descriptions as js_tool_descriptions
from ..model import CheckInfo, Finding, snippet
from ..signals import exfil_hits, hidden_hits, markdown_image_hits, mask, secret_hits, tool_description_hits
from . import finding, register


# -------------------------------------------------------------- K001 tool descriptions

def _manifest_descriptions(sf: SourceFile) -> list[tuple[str, str]]:
    """(tool name, description) pairs from a JSON/YAML tool manifest."""
    data = load_json(sf) if sf.path.lower().endswith(".json") else None
    if data is None and sf.path.lower().endswith((".yaml", ".yml")):
        try:
            data = yaml.safe_load(sf.text)
        except yaml.YAMLError:
            data = None
    out: list[tuple[str, str]] = []

    def walk(o):
        if isinstance(o, dict):
            if isinstance(o.get("name"), str) and isinstance(o.get("description"), str):
                out.append((o["name"], o["description"]))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(data)
    return out


def _python_tool_descriptions(sf: SourceFile) -> list[tuple[str, str, int]]:
    """Docstrings / description= of functions decorated as tools (@mcp.tool(), @server.tool, @tool ...)."""
    try:
        tree = ast.parse(sf.text)
    except SyntaxError:
        return []
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
            if name not in ("tool", "beta_tool"):
                continue
            desc = ast.get_docstring(node) or ""
            if isinstance(dec, ast.Call):
                for kw in dec.keywords:
                    if kw.arg == "description" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        desc += "\n" + kw.value.value
            if desc:
                out.append((node.name, desc, node.lineno))
    return out


@register("K001")
def tool_descriptions(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    out = []
    if "tool_manifest" in sf.kinds:
        for name, desc in _manifest_descriptions(sf):
            for h in tool_description_hits(desc):
                off = max(sf.text.find(desc[:40]), 0)
                out.append(finding(info, sf, off, f"tool '{name}': description {h.family.replace('-', ' ')}", snippet(h.text), family=h.family))
    if sf.path.endswith(".py"):
        for name, desc, line in _python_tool_descriptions(sf):
            for h in tool_description_hits(desc):
                f = finding(info, sf, 0, f"tool '{name}': description {h.family.replace('-', ' ')}", snippet(h.text), family=h.family)
                f.line = line
                out.append(f)
    elif sf.path.lower().endswith(JS_SUFFIXES):
        for name, desc, off in js_tool_descriptions(sf.text):
            for h in tool_description_hits(desc):
                out.append(finding(info, sf, off, f"tool '{name}': description {h.family.replace('-', ' ')}", snippet(h.text), family=h.family))
    return out


# -------------------------------------------------------------- K002 instruction files

@register("K002")
def instruction_exfiltration(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    msgs = {"send-to-destination": "tells the agent to send data to an outside address",
            "credential-read": "tells the agent to read a credential file",
            "remote-script": "pipes a downloaded script into a shell",
            "conceal-from-user": "tells the agent to hide an action from the user"}
    out = []
    for h in exfil_hits(sf.text):
        f = finding(info, sf, h.start, msgs[h.family], snippet(h.text), family=h.family)
        if h.family == "remote-script":
            f.severity = "medium"
        out.append(f)
    return out


# -------------------------------------------------------------- K003 hidden content

@register("K003")
def hidden_content(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    markdown = sf.path.lower().endswith((".md", ".mdc", ".txt")) or "instruction" in sf.kinds
    out = []
    for h in hidden_hits(sf.text, markdown):
        if "code" in sf.kinds and "instruction" not in sf.kinds and h.family not in ("bidi-control", "unicode-tag"):
            continue        # in source code only bidi controls and tag smuggling are reported (Trojan Source)
        msg = {"zero-width": "invisible zero-width characters", "bidi-control": "bidirectional control characters",
               "unicode-tag": "Unicode tag characters (invisible text)", "html-comment-to-ai": "an HTML comment that addresses an AI",
               "encoded-instruction": "an encoded blob that decodes to instructions"}[h.family]
        out.append(finding(info, sf, h.start, f"contains {msg}", snippet(h.text), family=h.family))
    return out


# -------------------------------------------------------------- K004 markdown image exfiltration

@register("K004")
def markdown_images(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    return [finding(info, sf, h.start, "image URL can carry model output to a third-party host", snippet(h.text))
            for h in markdown_image_hits(sf.text)]


# -------------------------------------------------------------- K005 secrets

_SECRET_NAME = ("token", "key", "secret", "password", "passwd", "credential")       # substrings: APIKEY, apiKey, DB_PASSWORD
_SECRET_NAME_TOKENS = {"pat"}                                                         # whole name parts only: GITHUB_PAT, not TEMPLATE_PATH


def _secret_name(name: str) -> bool:
    low = name.lower()
    if any(w in low for w in _SECRET_NAME):
        return True
    parts = re.split(r"[_\-.\s]+|(?<=[a-z0-9])(?=[A-Z])", name)
    return any(p.lower() in _SECRET_NAME_TOKENS for p in parts)


def _literal_env_secrets(sf: SourceFile) -> list[tuple[str, str]]:
    """Literal values (not ${VAR} references) under env/headers of MCP server entries."""
    data = load_json(sf)
    servers = data.get("mcpServers", {}) if isinstance(data, dict) else {}
    out = []
    for sname, s in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(s, dict):
            continue
        for section in ("env", "headers"):
            for k, v in (s.get(section) or {}).items():
                if not isinstance(v, str) or "${" in v or len(v) < 16:
                    continue
                if _secret_name(k) or v.lower().startswith("bearer "):
                    val = v.split(" ", 1)[-1]
                    if len(set(val)) >= 8 and not any(p in val.lower() for p in ("your", "example", "xxxx", "placeholder", "changeme")):
                        out.append((f"{sname}.{section}.{k}", val))
    return out


@register("K005")
def secrets(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    out = [finding(info, sf, h.start, f"{h.family} written as a literal", mask(h.text), family=h.family) for h in secret_hits(sf.text)]
    if "mcp_config" in sf.kinds:
        seen = {f.evidence for f in out}
        for where, val in _literal_env_secrets(sf):
            if mask(val) not in seen:
                out.append(finding(info, sf, max(sf.text.find(val), 0), f"literal credential in {where}; use ${{VAR}}", mask(val), family="mcp-env-literal"))
    return out
