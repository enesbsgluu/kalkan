"""Measure Kalkan on the labelled fixture cases: per-check precision and recall by split.

A case contributes, for every check, one decision: the check fired on the case or
it did not. Every number in the README's fixture table is written by this script.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))

from cases import CASES, build, split_of  # noqa: E402
from kalkan.checks import catalog  # noqa: E402
from kalkan.engine import scan  # noqa: E402


def evaluate() -> dict:
    ids = list(catalog())
    tmp = Path(tempfile.mkdtemp(prefix="kalkan-eval-"))
    out: dict = {}
    for split in ("dev", "test"):
        counts = {c: defaultdict(int) for c in ids}
        errors = []
        names = [n for n in CASES if split_of(n) == split]
        for n in names:
            got = {f.check for f in scan(build(tmp, n)).active}
            exp = set(CASES[n]["expect"])
            for c in ids:
                key = ("tp" if c in exp else "fp") if c in got else ("fn" if c in exp else "tn")
                counts[c][key] += 1
            if got != exp:
                errors.append({"case": n, "expected": sorted(exp), "got": sorted(got)})
        tot = defaultdict(int)
        per = {}
        for c in ids:
            k = counts[c]
            for key in ("tp", "fp", "fn", "tn"):
                tot[key] += k[key]
            per[c] = {"tp": k["tp"], "fp": k["fp"], "fn": k["fn"],
                      "precision": round(k["tp"] / (k["tp"] + k["fp"]), 3) if k["tp"] + k["fp"] else None,
                      "recall": round(k["tp"] / (k["tp"] + k["fn"]), 3) if k["tp"] + k["fn"] else None}
        out[split] = {"cases": len(names), "per_check": per,
                      "precision": round(tot["tp"] / max(tot["tp"] + tot["fp"], 1), 3),
                      "recall": round(tot["tp"] / max(tot["tp"] + tot["fn"], 1), 3),
                      "tp": tot["tp"], "fp": tot["fp"], "fn": tot["fn"], "errors": errors}
    return out


def render(res: dict) -> str:
    rows = ["| Check | Name | Test TP | Test FP | Test FN | Dev TP | Dev FP | Dev FN |", "|---|---|---|---|---|---|---|---|"]
    cat = catalog()
    for c in cat:
        t, d = res["test"]["per_check"][c], res["dev"]["per_check"][c]
        rows.append(f"| {c} | {cat[c].name} | {t['tp']} | {t['fp']} | {t['fn']} | {d['tp']} | {d['fp']} | {d['fn']} |")
    t, d = res["test"], res["dev"]
    rows.append("")
    rows.append(f"Test split: {t['cases']} cases, precision {t['precision']:.3f}, recall {t['recall']:.3f} "
                f"({t['tp']} TP, {t['fp']} FP, {t['fn']} FN). Dev split: {d['cases']} cases, precision {d['precision']:.3f}, "
                f"recall {d['recall']:.3f}.")
    return "\n".join(rows)


def main() -> int:
    res = evaluate()
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "fixtures.json").write_bytes((json.dumps(res, indent=1) + "\n").encode("utf-8"))
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    block = render(res)
    text = re.sub(r"(<!-- RESULTS:FIXTURES -->).*?(<!-- /RESULTS:FIXTURES -->)", lambda m: f"{m.group(1)}\n{block}\n{m.group(2)}", text, flags=re.S)
    readme.write_bytes(text.encode("utf-8"))
    for split in ("dev", "test"):
        r = res[split]
        print(f"{split}: {r['cases']} cases  precision {r['precision']}  recall {r['recall']}  errors {len(r['errors'])}")
        for e in r["errors"]:
            print("   ", e)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
