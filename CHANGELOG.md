# Changelog

## 0.1.0 (1 December 2026)

First release.

- Ten checks, K001 to K010, each mapped to the OWASP Top 10 for LLM Applications 2025 and a CWE, with a remediation playbook (`kalkan explain K001`).
- Output as a terminal table, JSON or SARIF 2.1.0; `--fail-on` for CI; `--baseline` so only new findings fail a build; `kalkan diff` between two JSON reports.
- Suppressions only through `.kalkan-ignore.yaml`, each with a check, a path glob and a written reason; optional expiry; unused entries are reported.
- GitHub Action (`enesbsgluu/kalkan@v0.1.0`) that writes SARIF for code scanning.
- Labelled fixtures: 53 cases, precision and recall 1.000 on both the dev split (21 cases) and the test split (32 cases).
- Blind real-world scan with detectors frozen at commit `3bb2f4e`: 3 public repositories, 4,029 files, 5 findings, 5 accurate, 0 wrong. Recall on those repositories is unknown, because none contained a planted problem. See [docs/EVALUATION.md](docs/EVALUATION.md).
- Tested on Python 3.10, 3.11, 3.12 and 3.13.

Known limits are listed in the README: K001 does not yet parse TypeScript `server.tool(...)` registrations, and K008 tracks data flow inside one Python function.
