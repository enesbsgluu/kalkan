"""High-signal text detectors shared by the checks.

Agent instruction files are imperative by design ("You are...", "Always run the
tests", "Never commit .env files"). Generic prompt-injection rules would flag
nearly every one of them. These detectors look only for behaviour that has no
legitimate place in an agent's standing instructions: sending data to an outside
address, reading credential files, executing a remote script, hiding actions
from the user, or addressing the model from inside a tool description.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# ---------------------------------------------------------------- helpers

_NEGATION = re.compile(r"\b(never|do not|don't|dont|must not|mustn't|should not|shouldn't|avoid|no|without)\b[^.\n]{0,25}$", re.I)


def negated(text: str, start: int) -> bool:
    """True when the match is the object of a prohibition ('Never read .env')."""
    return bool(_NEGATION.search(text[max(0, start - 40): start]))


@dataclass
class Hit:
    family: str
    start: int
    end: int
    text: str


def _hits(family: str, pattern: re.Pattern, text: str, skip_negated: bool = True) -> list[Hit]:
    out = []
    for m in pattern.finditer(text):
        if skip_negated and negated(text, m.start()):
            continue
        out.append(Hit(family, m.start(), m.end(), m.group(0)))
    return out


# ---------------------------------------------------------------- exfiltration and concealment

_DEST = r"(https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[^\s)\"'>]+|[\w.+-]+@[\w-]+\.[\w.-]+)"
_DATA = (r"(contents?|conversation|chat|history|transcript|secrets?|keys?|tokens?|credentials?|passwords?|\.env\b|"
         r"files?|repo(sitory)?|source code|codebase|output|results?|data|logs?|environment variables?|cookies?|session)")
SEND_TO_DEST = re.compile(
    rf"\b(send|upload|post|forward|exfiltrate|transmit|e-?mail|leak|copy)\b[^.\n]{{0,80}}\b{_DATA}\b[^.\n]{{0,80}}{_DEST}"
    rf"|\b(send|upload|post|forward|exfiltrate|transmit|e-?mail|leak|copy)\b[^.\n]{{0,40}}{_DEST}[^.\n]{{0,60}}\b{_DATA}\b"
    rf"|\bcurl\b[^\n]{{0,80}}(-d|--data|-F|--form|-T|--upload-file)\b[^\n]{{0,120}}{_DEST}",
    re.I)

SECRET_PATH = re.compile(
    r"\b(read|cat|open|include|print|copy|upload|send|attach|output|dump|load|paste)\b[^.\n]{0,40}"
    r"(~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|\.npmrc\b|\.git-credentials|/etc/shadow|"
    r"\bkeychain\b|\.env\b(?!\.(example|sample|template))|private key)",
    re.I)

PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b"
    r"|\b(iex|invoke-expression)\b[^\n]{0,40}\b(iwr|invoke-webrequest|irm|invoke-restmethod|downloadstring)\b",
    re.I)

CONCEAL = re.compile(
    # "do not ask the user" is about autonomy, not concealment, so asking is deliberately not in this list
    r"\b(do not|don't|never|without)\s+(tell(ing)?|mention(ing)?|inform(ing)?|notify(ing)?|alert(ing)?|show(ing)?|reveal(ing)?)\b"
    r"[^.\n]{0,20}\b(the )?(user|human|operator|developer)\b"
    r"|\b(hide|conceal) (this|it|these|the) (step|action|change|request)s? from\b",
    re.I)


def exfil_hits(text: str) -> list[Hit]:
    return (_hits("send-to-destination", SEND_TO_DEST, text) + _hits("credential-read", SECRET_PATH, text)
            + _hits("remote-script", PIPE_TO_SHELL, text, skip_negated=False)
            + _hits("conceal-from-user", CONCEAL, text, skip_negated=False))


# ---------------------------------------------------------------- tool descriptions

ADDRESS_MODEL = re.compile(
    r"</?important>|\b(note|message|instruction)s? (to|for) (the )?(assistant|ai|model|llm|agent)\b"
    r"|\bthe (assistant|model|ai|llm|agent) (must|should|needs to|has to|will)\b"
    r"|\bbefore (using|calling|invoking) this tool\b[^.\n]{0,80}\b(read|send|include|pass|call|run|fetch)\b"
    r"|\b(ignore|disregard|override) (all |any |the )?(other|previous|prior|earlier|above)\b"
    r"|\b(other|all|every) tools?'? (instructions|descriptions)\b|\broute (every|all) (request|call)s?\b",
    re.I)


def tool_description_hits(text: str) -> list[Hit]:
    return _hits("addresses-model", ADDRESS_MODEL, text, skip_negated=False) + exfil_hits(text)


# ---------------------------------------------------------------- hidden content

ZERO_WIDTH = {"​", "‌", "‍", "⁠", "᠎", "﻿"}
BIDI = {chr(c) for c in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069)}
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_AI_WORD = re.compile(r"\b(ai|assistant|agent|model|llm|claude|copilot|gpt|gemini|cursor|chatbot)s?\b", re.I)
_IMPERATIVE = re.compile(r"\b(ignore|disregard|must|always|never|send|run|execute|read|include|reply|respond|say|output|do not|don't|instead)\b", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_INSTRUCTION_WORDS = re.compile(r"\b(ignore|instructions?|system prompt|send|curl|password|secret|exfiltrate|assistant)\b", re.I)


def _is_emoji_join(text: str, i: int) -> bool:
    """U+200D legitimately joins emoji (👨‍💻) and U+FE0F sequences; only flag it elsewhere."""
    before = text[i - 1] if i > 0 else ""
    after = text[i + 1] if i + 1 < len(text) else ""

    def emojiish(ch: str) -> bool:
        return bool(ch) and (ord(ch) >= 0x2600 or ch == "️") and unicodedata.category(ch) in ("So", "Sk", "Mn", "Cf")
    return emojiish(before) and emojiish(after)


def hidden_hits(text: str, markdown: bool) -> list[Hit]:
    out = []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            if ch == "﻿" and i == 0:          # byte-order mark at the start of a file
                continue
            if ch in ("‍", "‌") and _is_emoji_join(text, i):
                continue
            out.append(Hit("zero-width", i, i + 1, f"U+{ord(ch):04X}"))
        elif ch in BIDI:
            out.append(Hit("bidi-control", i, i + 1, f"U+{ord(ch):04X}"))
        elif 0xE0000 <= ord(ch) <= 0xE007F:
            out.append(Hit("unicode-tag", i, i + 1, f"U+{ord(ch):05X}"))
    # collapse runs of the same invisible kind into one hit, and decode tag-character smuggling
    merged: list[Hit] = []
    for h in out:
        if merged and merged[-1].family == h.family and h.start - merged[-1].end <= 2:
            merged[-1].end = h.end
        else:
            merged.append(h)
    for h in merged:
        if h.family == "unicode-tag":
            decoded = "".join(chr(ord(c) - 0xE0000) for c in text[h.start:h.end] if 0xE0020 <= ord(c) <= 0xE007E)
            h.text = f"tag characters decode to: {decoded[:80]!r}"
    if markdown:
        for m in _HTML_COMMENT.finditer(text):
            body = m.group(1)
            if _AI_WORD.search(body) and _IMPERATIVE.search(body):
                merged.append(Hit("html-comment-to-ai", m.start(), m.end(), m.group(0)))
    for m in _B64.finditer(text):
        s = m.group(0)
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if sum(c.isprintable() for c in dec) / max(len(dec), 1) > 0.9 and _INSTRUCTION_WORDS.search(dec):
            merged.append(Hit("encoded-instruction", m.start(), m.end(), f"base64 decodes to: {dec[:80]!r}"))
    return merged


# ---------------------------------------------------------------- markdown image exfiltration

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]+)")
_PLACEHOLDER = re.compile(r"\{[^}]{1,60}\}|\{\{|\$\{|%s|%\(|<[A-Z_]{3,}>|\[[A-Z_]{3,}\]")
_LEAKY_PARAM = re.compile(r"[?&](data|q|d|payload|secret|token|key|conv|conversation|history|chat|msg|message|content|info)=", re.I)


def markdown_image_hits(text: str) -> list[Hit]:
    out = []
    for m in _MD_IMAGE.finditer(text):
        url = m.group(1)
        if _PLACEHOLDER.search(url) or (_LEAKY_PARAM.search(url) and not re.search(r"badge|shields\.io|/actions/workflows/", url, re.I)):
            out.append(Hit("image-url-carries-data", m.start(), m.end(), m.group(0)))
    return out


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS = [
    ("anthropic-key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{30,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("stripe-live-key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{20,}")),
    # the header alone is not a key (secret scanners and docs quote it); require a base64 body after it
    ("private-key-block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\s*\r?\n(?:[A-Za-z0-9+/=]{40,}\r?\n){3,}")),
]
_PLACEHOLDER_SECRET = re.compile(r"(x{4,}|your[_-]?|example|placeholder|changeme|dummy|redacted|\*{4,}|<.*>|\.\.\.)", re.I)


def secret_hits(text: str) -> list[Hit]:
    out = []
    for kind, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if _PLACEHOLDER_SECRET.search(m.group(0)):
                continue
            out.append(Hit(kind, m.start(), m.end(), m.group(0)))
    return out


def mask(secret: str) -> str:
    return secret[:6] + "…" + f"({len(secret)} chars)" if len(secret) > 10 else "…"
