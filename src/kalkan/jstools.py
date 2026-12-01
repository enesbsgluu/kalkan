"""Tool descriptions in JavaScript and TypeScript source, read without executing anything.

MCP servers and agent frameworks written in JS/TS declare tools in a few shapes:

    server.tool("name", "description", schema, handler)            MCP SDK, McpServer
    server.registerTool("name", { description, inputSchema }, h)   MCP SDK, newer API
    { name, description, inputSchema }                             low-level ListTools handler
    server.addTool({ name, description, parameters, execute })     FastMCP
    tool({ description, inputSchema, execute })                    Vercel AI SDK

A small lexer separates strings, template literals, comments and regular-expression
literals from code; the shapes above are then matched on the token stream. A
description written as string literals, `+` concatenation, a template literal
(interpolations become a space), an array of strings, or a same-file constant built
from those is recovered. A description computed at runtime is not, and is skipped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")

# properties that make an object literal a tool definition rather than any object with a description
_TOOL_KEYS = {"inputSchema", "input_schema", "parameters", "execute", "outputSchema", "annotations"}
_CALL_DESC_SECOND_ARG = {"tool", "registerTool"}        # .tool(name, description|config, ...) / .registerTool(name, config, ...)
_REGEX_PREV_PUNCT = set("(,=:[!&|?{};+-*%<>~^") | {"=>", "==", "===", "!=", "!==", "&&", "||", "??", "<=", ">=", "+=", "-=", "*=", "/=", "%="}
_REGEX_PREV_WORDS = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await", "instanceof"}
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_NUM = re.compile(r"\d[\w.]*")
_MULTI_PUNCT = ("===", "!==", "...", "=>", "==", "!=", "&&", "||", "??", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "?.")


@dataclass
class Tok:
    kind: str        # str | ident | punct | num | regex
    value: str
    start: int


class _Lexer:
    def __init__(self, text: str):
        self.s = text
        self.n = len(text)
        self.toks: list[Tok] = []

    def _prev_allows_regex(self) -> bool:
        if not self.toks:
            return True
        t = self.toks[-1]
        if t.kind == "punct":
            return t.value in _REGEX_PREV_PUNCT
        return t.kind == "ident" and t.value in _REGEX_PREV_WORDS

    def _quoted(self, i: int) -> int:
        q, j, buf = self.s[i], i + 1, []
        while j < self.n:
            c = self.s[j]
            if c == "\\" and j + 1 < self.n:
                nxt = self.s[j + 1]
                buf.append({"n": "\n", "t": "\t", "r": ""}.get(nxt, nxt if nxt != "\n" else ""))
                j += 2
                continue
            if c == q:
                self.toks.append(Tok("str", "".join(buf), i))
                return j + 1
            if c == "\n":                       # unterminated (e.g. an apostrophe in JSX text): not a string
                return i + 1
            buf.append(c)
            j += 1
        return i + 1

    def _template(self, i: int) -> int:
        j, buf = i + 1, []
        while j < self.n:
            c = self.s[j]
            if c == "\\" and j + 1 < self.n:
                nxt = self.s[j + 1]
                buf.append({"n": "\n", "t": "\t", "r": ""}.get(nxt, nxt))
                j += 2
                continue
            if c == "`":
                self.toks.append(Tok("str", "".join(buf), i))
                return j + 1
            if c == "$" and j + 1 < self.n and self.s[j + 1] == "{":
                j = self._skip_interpolation(j + 2)
                buf.append(" ")
                continue
            buf.append(c)
            j += 1
        return self.n

    def _skip_interpolation(self, j: int) -> int:
        """Skip a ${...} expression, including nested braces, strings and templates; return the index after '}'."""
        depth = 1
        while j < self.n:
            c = self.s[j]
            if c in "'\"":
                k = j + 1
                while k < self.n and self.s[k] != c and self.s[k] != "\n":
                    k += 2 if self.s[k] == "\\" else 1
                j = k + 1
            elif c == "`":
                sub = _Lexer(self.s)
                j = sub._template(j)
            elif c == "{":
                depth += 1
                j += 1
            elif c == "}":
                depth -= 1
                j += 1
                if depth == 0:
                    return j
            else:
                j += 1
        return self.n

    def _regex(self, i: int) -> int:
        j, in_class = i + 1, False
        while j < self.n:
            c = self.s[j]
            if c == "\\":
                j += 2
                continue
            if c == "\n":
                return -1
            if in_class:
                in_class = c != "]"
            elif c == "[":
                in_class = True
            elif c == "/":
                j += 1
                while j < self.n and (self.s[j].isalnum() or self.s[j] == "_"):
                    j += 1
                self.toks.append(Tok("regex", self.s[i:j], i))
                return j
            j += 1
        return -1

    def run(self) -> list[Tok]:
        s, i = self.s, 0
        while i < self.n:
            c = s[i]
            if c.isspace():
                i += 1
            elif s.startswith("//", i):
                k = s.find("\n", i)
                i = self.n if k < 0 else k
            elif s.startswith("/*", i):
                k = s.find("*/", i + 2)
                i = self.n if k < 0 else k + 2
            elif c in "'\"":
                i = self._quoted(i)
            elif c == "`":
                i = self._template(i)
            elif c == "/" and self._prev_allows_regex():
                k = self._regex(i)
                if k < 0:
                    self.toks.append(Tok("punct", "/", i))
                    i += 1
                else:
                    i = k
            elif m := _IDENT.match(s, i):
                self.toks.append(Tok("ident", m.group(0), i))
                i = m.end()
            elif m := _NUM.match(s, i):
                self.toks.append(Tok("num", m.group(0), i))
                i = m.end()
            else:
                for p in _MULTI_PUNCT:
                    if s.startswith(p, i):
                        self.toks.append(Tok("punct", p, i))
                        i += len(p)
                        break
                else:
                    self.toks.append(Tok("punct", c, i))
                    i += 1
        return self.toks


_OPEN, _CLOSE = {"(": ")", "[": "]", "{": "}"}, {")", "]", "}"}
# identifiers that may appear in a description built only from text: ["a", "b"].join("\n"), dedent`...`, "x".trim(), "x" as const
_TEXT_HELPERS = {"join", "trim", "trimStart", "trimEnd", "dedent", "stripIndent", "outdent", "as", "const", "string"}


def _pairs(toks: list[Tok]) -> list[int]:
    """For every opening bracket, the index of its closing bracket (len(toks) when unbalanced); one pass."""
    match = [-1] * len(toks)
    stack: list[int] = []
    for k, t in enumerate(toks):
        if t.kind != "punct":
            continue
        if t.value in _OPEN:
            stack.append(k)
        elif t.value in _CLOSE and stack:
            match[stack.pop()] = k
    for k in stack:
        match[k] = len(toks)
    return match


def _split_top(toks: list[Tok], match: list[int], lo: int, hi: int) -> list[tuple[int, int]]:
    """Ranges [a, b) of comma-separated items between lo and hi at bracket depth 0."""
    out, a, k = [], lo, lo
    while k < hi:
        t = toks[k]
        if t.kind == "punct" and t.value in _OPEN:
            k = match[k] + 1
            continue
        if t.kind == "punct" and t.value == ",":
            out.append((a, k))
            a = k + 1
        k += 1
    if a < hi:
        out.append((a, hi))
    return out


def _is_text_expr(toks: list[Tok], a: int, b: int, consts: dict[str, str]) -> bool:
    """True when the expression is built only from text: string literals, '+', brackets, commas inside an
    array, member access to a text helper, and same-file string constants. A call such as
    z.string().describe("...") or getDescription("x") is not text and is not read as a description."""
    if a >= b:
        return False
    for x in range(a, b):
        t = toks[x]
        if t.kind == "str":
            continue
        if t.kind == "punct" and t.value in ("+", "(", ")", "[", "]", ",", ".", "?."):
            continue
        if t.kind == "ident" and (t.value in consts or t.value in _TEXT_HELPERS):
            continue
        return False
    return True


def _string_value(toks: list[Tok], a: int, b: int, consts: dict[str, str]) -> tuple[str, int] | None:
    """The text of a text-only expression: literals, '+', templates, arrays of strings, same-file constants.
    Returns (text, offset of its first piece), or None when the expression is not text-only."""
    if not _is_text_expr(toks, a, b, consts):
        return None
    parts: list[str] = []
    first = -1
    prev_plus = False
    for k in range(a, b):
        t = toks[k]
        piece = None
        if t.kind == "str":
            piece = t.value
        elif t.kind == "ident" and t.value in consts and not (k > a and toks[k - 1].kind == "punct" and toks[k - 1].value in (".", "?.")):
            piece = consts[t.value]
        if piece is not None:
            if first < 0:
                first = t.start
            parts.append(piece if (prev_plus or not parts) else "\n" + piece)
            prev_plus = False
        elif t.kind == "punct" and t.value == "+":
            prev_plus = True
    if not parts:
        return None
    return "".join(parts), first


_DECL_END = {"const", "let", "var", "export", "function", "class", "import", "interface", "type"}


def _constants(toks: list[Tok], match: list[int]) -> dict[str, str]:
    """`const NAME = <text-only expression>` declarations, in source order."""
    out: dict[str, str] = {}
    for k in range(len(toks) - 3):
        if not (toks[k].kind == "ident" and toks[k].value in ("const", "let", "var") and toks[k + 1].kind == "ident"):
            continue
        name = toks[k + 1].value
        e = k + 2
        if toks[e].kind == "punct" and toks[e].value == ":":          # type annotation: skip to '='
            while e < len(toks) and not (toks[e].kind == "punct" and toks[e].value in ("=", ";")):
                e = match[e] + 1 if toks[e].kind == "punct" and toks[e].value in _OPEN else e + 1
        if e >= len(toks) or not (toks[e].kind == "punct" and toks[e].value == "="):
            continue
        a = b = e + 1
        while b < len(toks):
            t = toks[b]
            if t.kind == "punct" and t.value in _OPEN:
                b = match[b] + 1
                continue
            if t.kind == "punct" and t.value in (";", ",", "}") or t.kind == "ident" and t.value in _DECL_END:
                break
            b += 1
        v = _string_value(toks, a, min(b, len(toks)), out)
        if v:
            out[name] = v[0]
    return out


def _object_props(toks: list[Tok], match: list[int], lo: int, hi: int) -> dict[str, tuple[int, int]]:
    """Top-level properties of the object literal whose braces are toks[lo] and toks[hi]: key -> value range.
    Shorthand properties ({ description }) map to the identifier itself."""
    props: dict[str, tuple[int, int]] = {}
    for a, b in _split_top(toks, match, lo + 1, hi):
        if a >= b:
            continue
        if toks[a].kind == "ident" and toks[a].value in ("async", "get", "set") and a + 1 < b and toks[a + 1].kind == "ident":
            a += 1                                   # async execute() {...}
        if toks[a].kind == "punct" and toks[a].value == "*" and a + 1 < b:
            a += 1                                   # *generator() {...}
        key = toks[a]
        if key.kind in ("ident", "str") and a + 1 < b and toks[a + 1].kind == "punct" and toks[a + 1].value == ":":
            props[key.value] = (a + 2, b)
        elif key.kind == "ident" and a + 1 < b and toks[a + 1].kind == "punct" and toks[a + 1].value == "(":
            props[key.value] = (a + 1, b)            # method shorthand: execute(args) {...}
        elif key.kind == "ident" and a + 1 == b:
            props[key.value] = (a, b)
    return props


def _decl_name(toks: list[Tok], k: int) -> str | None:
    """The variable an expression starting at toks[k] is assigned to: `const x = `, `const x: T = `, `x = `."""
    if k < 2 or not (toks[k - 1].kind == "punct" and toks[k - 1].value == "="):
        return None
    for j in range(k - 2, max(-1, k - 14), -1):
        if toks[j].kind == "ident" and toks[j].value in ("const", "let", "var"):
            return toks[j + 1].value if toks[j + 1].kind == "ident" else None
        if toks[j].kind == "punct" and toks[j].value in (";", "{", "}", "(", ")"):
            break
    return toks[k - 2].value if toks[k - 2].kind == "ident" else None


def _binding_name(toks: list[Tok], k: int) -> str:
    """Name for a tool object without a name property: the key or variable it is bound to,
    as in `weather: tool({...})`, `const clock = tool({...})` or `const searchTool = {...}`."""
    j = k - 1
    if j >= 1 and toks[j].kind == "punct" and toks[j].value == "(" and toks[j - 1].kind == "ident":
        j -= 2                                  # skip the call: tool( / addTool(
    if j >= 1 and toks[j].kind == "punct" and toks[j].value == ":" and toks[j - 1].kind in ("ident", "str"):
        return toks[j - 1].value
    return _decl_name(toks, j + 1) or "(unnamed)"


_REGISTER_CALLS = {"tool", "registerTool", "addTool"}


def _param_names(toks: list[Tok], match: list[int], lo: int, hi: int) -> list[str]:
    """Parameter names between the parentheses toks[lo] and toks[hi] (types, defaults and destructuring ignored)."""
    names = []
    for a, b in _split_top(toks, match, lo + 1, hi):
        t = toks[a] if a < b else None
        if t is not None and t.kind == "punct" and t.value == "..." and a + 1 < b:
            t = toks[a + 1]
        names.append(t.value if t is not None and t.kind == "ident" else "")
    return names


def _wrappers(toks: list[Tok], match: list[int]) -> dict[str, tuple[int, int | None]]:
    """Same-file helpers that register a tool: a function with a `description` parameter whose body calls
    .tool(, .registerTool( or .addTool(. Maps the helper's name to (description index, name index)."""
    out: dict[str, tuple[int, int | None]] = {}
    n = len(toks)
    for k in range(n - 3):
        t = toks[k]
        fname, lp = None, None
        if t.kind == "ident" and t.value == "function" and toks[k + 1].kind == "ident" and toks[k + 2].value == "(":
            fname, lp = toks[k + 1].value, k + 2
        elif t.kind == "ident" and t.value in ("const", "let", "var") and toks[k + 1].kind == "ident" and toks[k + 2].value == "=":
            j = k + 3
            if j < n and toks[j].kind == "ident" and toks[j].value in ("async", "function"):
                j += 1
            if j < n and toks[j].kind == "ident" and toks[j].value == "function":
                j += 1
            if j < n and toks[j].kind == "punct" and toks[j].value == "(":
                fname, lp = toks[k + 1].value, j
        if fname is None or match[lp] >= n:
            continue
        rp = match[lp]
        params = _param_names(toks, match, lp, rp)
        if "description" not in params:
            continue
        # the body: from the parameters to the matching '}' of the first '{', or to the end of an arrow expression
        j = rp + 1
        while j < n and not (toks[j].kind == "punct" and toks[j].value in ("{", "=>", ";")):
            j = match[j] + 1 if toks[j].kind == "punct" and toks[j].value in _OPEN else j + 1
        if j < n and toks[j].value == "=>":
            j += 1
        if j >= n:
            continue
        end = match[j] if toks[j].kind == "punct" and toks[j].value in _OPEN else min(n, j + 400)
        registers = any(toks[x].kind == "ident" and toks[x].value in _REGISTER_CALLS and x + 1 < n and toks[x + 1].value == "("
                        and toks[x - 1].value in (".", "?.") for x in range(j, min(end, n)))
        if registers:
            name_idx = next((i for i, p in enumerate(params) if p in ("name", "toolName")), None)
            out[fname] = (params.index("description"), name_idx)
    return out


def tool_descriptions(text: str) -> list[tuple[str, str, int]]:
    """(tool name, description, character offset) for every tool declared in a JS/TS source file."""
    if "description" not in text and ".tool(" not in text:
        return []
    try:
        toks = _Lexer(text).run()
    except (RecursionError, IndexError):
        return []
    match = _pairs(toks)
    consts = _constants(toks, match)
    wrappers = _wrappers(toks, match)
    found: dict[int, tuple[str, str, int]] = {}
    objects: dict[str, dict[str, tuple[int, int]]] = {}   # `const NAME = {...}` -> its properties

    def name_of(rng: tuple[int, int] | None) -> str:
        if rng:
            v = _string_value(toks, rng[0], rng[1], consts)
            if v:
                return v[0]
        return "(unnamed)"

    for k, t in enumerate(toks):
        if t.kind != "punct":
            continue
        # object literal that defines a tool
        if t.value == "{":
            hi = match[k]
            if hi >= len(toks):
                continue
            props = _object_props(toks, match, k, hi)
            decl = _decl_name(toks, k)
            if decl:
                objects[decl] = props                    # const config = {...}, for registerTool(name, config)
            # the argument of addTool(...) is a tool whatever its keys
            in_add_tool = k >= 3 and toks[k - 1].value == "(" and toks[k - 2].kind == "ident" and toks[k - 2].value == "addTool" \
                and toks[k - 3].value in (".", "?.")
            if "description" in props and (in_add_tool or _TOOL_KEYS & props.keys()):
                v = _string_value(toks, *props["description"], consts)
                if v:
                    name = name_of(props.get("name"))
                    if name == "(unnamed)":
                        name = _binding_name(toks, k)
                    found.setdefault(v[1], (name, v[0], v[1]))
        # server.tool("name", "description", ...) and server.registerTool("name", { description })
        elif t.value == "(" and k >= 2 and toks[k - 1].kind == "ident" and toks[k - 1].value in _CALL_DESC_SECOND_ARG \
                and toks[k - 2].kind == "punct" and toks[k - 2].value in (".", "?."):
            hi = match[k]
            args = _split_top(toks, match, k + 1, min(hi, len(toks)))
            if len(args) < 2:
                continue
            name = name_of(args[0])
            a, b = args[1]
            if b - a == 1 and toks[a].kind == "ident" and toks[k - 1].value == "registerTool" and toks[a].value in objects:
                # registerTool(name, config) with `const config = {...}` earlier in the file
                cfg = objects[toks[a].value]
                v = _string_value(toks, *cfg["description"], consts) if "description" in cfg else None
                if v:
                    found[v[1]] = (name if name != "(unnamed)" else toks[a].value, v[0], v[1])
            elif toks[a].kind == "punct" and toks[a].value == "{" and match[a] < len(toks):
                props = _object_props(toks, match, a, match[a])
                if "description" in props:
                    v = _string_value(toks, *props["description"], consts)
                    if v:
                        found.setdefault(v[1], (name, v[0], v[1]))
            elif toks[k - 1].value == "tool":
                v = _string_value(toks, a, b, consts)
                if v:
                    found.setdefault(v[1], (name, v[0], v[1]))
        # helper(name, title, description, ...) where helper is a same-file tool-registering function
        elif t.value == "(" and k >= 1 and toks[k - 1].kind == "ident" and toks[k - 1].value in wrappers \
                and not (k >= 2 and toks[k - 2].value in (".", "?.", "function")):
            d_idx, n_idx = wrappers[toks[k - 1].value]
            args = _split_top(toks, match, k + 1, min(match[k], len(toks)))
            if len(args) > d_idx:
                v = _string_value(toks, *args[d_idx], consts)
                if v:
                    name = name_of(args[n_idx]) if n_idx is not None and len(args) > n_idx else "(unnamed)"
                    found.setdefault(v[1], (name, v[0], v[1]))
    return [found[o] for o in sorted(found)]
