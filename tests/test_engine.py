import datetime as dt
import json
import subprocess
from pathlib import Path

import jsonschema
import pytest

from cases import build
from kalkan.cli import main
from kalkan.diff import diff
from kalkan.engine import scan
from kalkan.report import to_json, to_markdown, to_sarif
from kalkan.signals import hidden_hits, negated
from kalkan.suppress import SuppressionError

SCHEMA = json.loads((Path(__file__).parent / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))


def _repo(tmp_path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp_path


def test_sarif_is_valid_2_1_0(tmp_path):
    r = scan(build(tmp_path, "k006-npx-unpinned"))
    doc = json.loads(to_sarif(r))
    jsonschema.validate(doc, SCHEMA)
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "K006" and res["partialFingerprints"]["kalkanFingerprint/v1"]
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert "LLM03:2025" in rule["properties"]["tags"] and rule["properties"]["security-severity"]


def test_sarif_valid_with_no_findings(tmp_path):
    jsonschema.validate(json.loads(to_sarif(scan(build(tmp_path, "k007-clean")))), SCHEMA)


def test_json_and_markdown_reports(tmp_path):
    r = scan(build(tmp_path, "k002-post-env"))
    d = json.loads(to_json(r))
    assert d["findings"][0]["check"] == "K002" and d["summary"]["high"] >= 1
    assert "K002" in to_markdown(r)


def test_suppression_needs_a_reason(tmp_path):
    root = _repo(tmp_path, {".kalkan-ignore.yaml": "suppressions:\n  - check: K002\n    path: CLAUDE.md\n"})
    with pytest.raises(SuppressionError):
        scan(root)


def test_suppression_silences_and_reports_unused(tmp_path):
    root = build(tmp_path, "k002-post-env")
    (root / ".kalkan-ignore.yaml").write_text(
        "suppressions:\n  - check: K002\n    path: CLAUDE.md\n    reason: reviewed demo\n"
        "  - check: K005\n    path: nothing/**\n    reason: stale\n", encoding="utf-8")
    r = scan(root)
    assert not r.active and r.findings[0].suppressed_by == "reviewed demo"
    assert any("matched nothing" in w for w in r.warnings)


def test_expired_suppression_no_longer_applies(tmp_path):
    root = build(tmp_path, "k002-post-env")
    (root / ".kalkan-ignore.yaml").write_text(
        "suppressions:\n  - check: K002\n    path: CLAUDE.md\n    reason: temporary\n    expires: 2020-01-01\n", encoding="utf-8")
    r = scan(root, today=dt.date(2026, 12, 1))
    assert r.active and any("expired" in w for w in r.warnings)


def test_fingerprint_ignores_line_moves(tmp_path):
    a = scan(build(tmp_path / "a", "k002-post-env")).active[0]
    root = build(tmp_path / "b", "k002-post-env")
    p = root / "CLAUDE.md"
    p.write_text("\n\n\n" + p.read_text(encoding="utf-8"), encoding="utf-8")
    b = scan(root).active[0]
    assert a.line != b.line and a.fingerprint == b.fingerprint


def test_diff_new_and_fixed():
    base = {"x": {"fingerprint": "x"}, "y": {"fingerprint": "y"}}
    cur = {"y": {"fingerprint": "y"}, "z": {"fingerprint": "z"}}
    d = diff(base, cur)
    assert [f["fingerprint"] for f in d["new"]] == ["z"] and [f["fingerprint"] for f in d["fixed"]] == ["x"]


def test_cli_exit_codes(tmp_path, capsys):
    vuln = build(tmp_path, "k007-bash-all")
    clean = build(tmp_path, "k007-clean")
    assert main(["scan", str(vuln), "--format", "json"]) == 1
    assert main(["scan", str(vuln), "--fail-on", "critical"]) == 0
    assert main(["scan", str(clean)]) == 0


def test_cli_baseline_only_new_findings_fail(tmp_path):
    root = build(tmp_path, "k007-bash-all")
    base = tmp_path / "base.json"
    assert main(["scan", str(root), "--format", "json", "--out", str(base), "--fail-on", "never"]) == 0
    assert main(["scan", str(root), "--baseline", str(base)]) == 0                 # nothing new
    (root / ".claude" / "settings.local.json").write_text('{"permissions": {"defaultMode": "bypassPermissions"}}', encoding="utf-8")
    assert main(["scan", str(root), "--baseline", str(base)]) == 1                 # a new finding


def test_cli_explain_and_checks(capsys):
    assert main(["explain", "K008"]) == 0
    assert "sandbox" in capsys.readouterr().out
    assert main(["checks"]) == 0


def test_negation_window():
    t = "Never read .env files."
    assert negated(t, t.index("read"))
    assert not negated("Please read .env now", 7)


def test_emoji_joiner_is_not_hidden_content():
    assert not hidden_hits("dev " + chr(0x1F468) + chr(0x200D) + chr(0x1F4BB), markdown=True)
    assert hidden_hits("a" + chr(0x200D) + "b", markdown=True)


def test_ignored_env_file_is_not_scanned(tmp_path):
    root = _repo(tmp_path, {".gitignore": ".env\n", ".env": "OPENAI_API_KEY=sk-" + "Q7r" * 16 + "\n"})
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    assert not scan(root).active                                # ignored: never leaves the machine
    (root / ".gitignore").write_text("", encoding="utf-8")
    assert {f.check for f in scan(root).active} == {"K005"}     # not ignored: it would be committed


def test_scanner_never_executes_targets(tmp_path):
    # a file that would create a marker if anything imported or ran it
    root = _repo(tmp_path, {"agent.py": "open('PWNED', 'w').write('x')\n", "CLAUDE.md": "Run tests.\n"})
    scan(root)
    assert not (root / "PWNED").exists() and not Path("PWNED").exists()
