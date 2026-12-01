"""K008-K009: how application code moves text into and out of a model.

Python is analysed with the standard-library AST and a small intra-function
taint pass. JavaScript/TypeScript gets a lighter pattern check, reported at the
same severity but labelled as a pattern match in the finding.
"""
from __future__ import annotations

import ast
import re

from ..collect import SourceFile
from ..model import CheckInfo, Finding, snippet
from . import finding, register

# calls whose result is model output
_LLM_CALL = re.compile(r"(messages\.(create|stream|parse)|chat\.completions\.(create|parse)|responses\.create|completions\.create|"
                       r"generate_content|\.invoke|\.ainvoke|\bcompletion|\bacompletion|\bgenerate|\.predict|\.run_sync|\.complete)$")
# attribute reads that pull text out of a response
_LLM_ATTR = {"content", "text", "output_text", "choices", "message", "completion", "output", "generations"}
_SINKS = {"eval": "eval", "exec": "exec", "os.system": "os.system", "os.popen": "os.popen",
          "subprocess.getoutput": "subprocess.getoutput", "subprocess.getstatusoutput": "subprocess.getstatusoutput"}
_SHELL_SINKS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
_UNTRUSTED_NAME = re.compile(r"(user|input|query|question|request|req|message|msg|body|param|comment|email|ticket|prompt_from|payload|form|text_from|data_from)", re.I)


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_llm_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and bool(_LLM_CALL.search(_dotted(node.func)))


def _tainted_expr(node: ast.AST, tainted: set[str]) -> bool:
    for n in ast.walk(node):
        if _is_llm_call(n):
            return True
        if isinstance(n, ast.Name) and n.id in tainted:
            return True
    return False


def _scopes(tree: ast.Module):
    yield tree
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield n


def _taint(scope: ast.AST) -> set[str]:
    """Names assigned (directly or transitively) from model output within one scope, to a fixed point."""
    tainted: set[str] = set()
    assigns = [n for n in ast.walk(scope) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))]
    changed = True
    while changed:
        changed = False
        for a in assigns:
            value = a.value
            if value is None:
                continue
            targets = a.targets if isinstance(a, ast.Assign) else [a.target]
            hit = _tainted_expr(value, tainted)
            if not hit:
                # resp.content[0].text where resp is tainted is covered above; also catch attribute reads like
                # completion.choices[0].message.content on a tainted base
                hit = any(isinstance(n, ast.Attribute) and n.attr in _LLM_ATTR and _names(n) & tainted for n in ast.walk(value))
            if hit:
                for t in targets:
                    for nm in _names(t):
                        if nm not in tainted:
                            tainted.add(nm)
                            changed = True
    return tainted


def _python_k008(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    try:
        tree = ast.parse(sf.text)
    except SyntaxError:
        return []
    out, seen = [], set()
    for scope in _scopes(tree):
        tainted = _taint(scope)
        for node in ast.walk(scope):
            if not isinstance(node, ast.Call) or node.lineno in seen:
                continue
            name = _dotted(node.func)
            args = list(node.args) + [k.value for k in node.keywords if k.arg in (None, "args", "source", "cmd", "command")]
            sink = _SINKS.get(name)
            if sink is None and name in _SHELL_SINKS:
                shell = next((k for k in node.keywords if k.arg == "shell"), None)
                if shell and isinstance(shell.value, ast.Constant) and shell.value.value is True:
                    sink = f"{name}(shell=True)"
            if sink and any(_tainted_expr(a, tainted) for a in args):
                seen.add(node.lineno)
                f = finding(info, sf, 0, f"model output flows into {sink}", snippet(ast.get_source_segment(sf.text, node) or name))
                f.line = node.lineno
                out.append(f)
    return out


_JS_SINK = re.compile(r"\b(eval|new\s+Function|execSync|exec|spawnSync)\s*\(\s*([A-Za-z_$][\w$.\[\]]*)", re.M)
_JS_LLM_VAR = re.compile(r"(completion|response|resp|result|output|answer|llm|reply|generated|message)\w*", re.I)
_JS_LLM_SOURCE = re.compile(r"(messages\.create|chat\.completions\.create|responses\.create|generateContent|generateText|streamText)\s*\(")


def _js_k008(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    if not _JS_LLM_SOURCE.search(sf.text):
        return []
    out = []
    for m in _JS_SINK.finditer(sf.text):
        if _JS_LLM_VAR.search(m.group(2)):
            out.append(finding(info, sf, m.start(), f"model output appears to flow into {m.group(1)} (pattern match)", snippet(sf.text[m.start(): m.start() + 120]), confidence="pattern"))
    return out


@register("K008")
def output_to_exec(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    if sf.path.endswith(".py"):
        return _python_k008(sf, info)
    return _js_k008(sf, info)


# -------------------------------------------------------------- K009

def _interpolates_untrusted(node: ast.AST) -> str | None:
    """Name of an untrusted-looking value formatted into a string expression, if any."""
    if isinstance(node, ast.JoinedStr):
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                d = _dotted(v.value) or next(iter(_names(v.value)), "")
                if d and _UNTRUSTED_NAME.search(d):
                    return d
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        for side in (node.left, node.right):
            if isinstance(side, (ast.Name, ast.Attribute, ast.Subscript)):
                d = _dotted(side) if not isinstance(side, ast.Subscript) else _dotted(side.value)
                if d and _UNTRUSTED_NAME.search(d):
                    return d
            r = _interpolates_untrusted(side)
            if r:
                return r
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        for a in list(node.args) + [k.value for k in node.keywords]:
            d = _dotted(a) if isinstance(a, (ast.Name, ast.Attribute)) else ""
            if d and _UNTRUSTED_NAME.search(d):
                return d
    return None


@register("K009")
def untrusted_in_system(sf: SourceFile, info: CheckInfo) -> list[Finding]:
    if not sf.path.endswith(".py"):
        return []
    try:
        tree = ast.parse(sf.text)
    except SyntaxError:
        return []
    out = []
    for node in ast.walk(tree):
        # system="..." keyword on a model call
        if isinstance(node, ast.Call) and _is_llm_call(node):
            for kw in node.keywords:
                if kw.arg in ("system", "system_prompt", "instructions", "system_instruction"):
                    vals = [kw.value]
                    if isinstance(kw.value, ast.List):             # system=[{"type": "text", "text": ...}]
                        vals = [v for el in kw.value.elts if isinstance(el, ast.Dict) for k, v in zip(el.keys, el.values)
                                if isinstance(k, ast.Constant) and k.value == "text"]
                    for v in vals:
                        bad = _interpolates_untrusted(v)
                        if bad:
                            f = finding(info, sf, 0, f"'{bad}' is formatted into the {kw.arg} prompt", snippet(ast.get_source_segment(sf.text, v) or ""))
                            f.line = v.lineno
                            out.append(f)
        # {"role": "system", "content": f"...{user_input}..."}
        if isinstance(node, ast.Dict):
            kv = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            role = kv.get("role")
            if isinstance(role, ast.Constant) and role.value in ("system", "developer") and "content" in kv:
                bad = _interpolates_untrusted(kv["content"])
                if bad:
                    f = finding(info, sf, 0, f"'{bad}' is formatted into a {role.value}-role message", snippet(ast.get_source_segment(sf.text, kv['content']) or ""))
                    f.line = kv["content"].lineno
                    out.append(f)
    return out
