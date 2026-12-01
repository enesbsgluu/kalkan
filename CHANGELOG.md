# Changelog

## 0.2.0 (1 December 2026)

K001 now reads tool descriptions in JavaScript and TypeScript.

- New reader (`src/kalkan/jstools.py`). It is a small lexer that tells strings, template literals, comments and regular-expression literals apart. It recognises these declarations:
  - `server.tool(...)` and `registerTool(...)`, including a config object declared earlier in the file;
  - tool objects with `inputSchema`, `parameters`, `execute`, `outputSchema` or `annotations`;
  - FastMCP `addTool(...)` and the AI SDK's `tool({...})`;
  - same-file helpers that wrap any of these.
- It recovers descriptions written as literals, concatenation, template literals, joined arrays, `dedent` or same-file constants. `.mts` and `.cts` files are now collected as code.
- K005: `pat` in an MCP server's env name matches only as a whole name part (`GITHUB_PAT`), so `..._TEMPLATE_PATH` is no longer reported.
- K006: values of `npx`/`uvx` options such as `--prefix`, `--cache`, `--registry` and `--python` are no longer read as the package; `-p`, `--package`, `--from` and `--spec` still are.
- Labelled fixtures: 70 cases, precision and recall 1.000 on the dev split (28 cases) and the test split (42 cases). There are 21 lexer and declaration tests.
- Second blind real-world scan: detectors frozen at commit `9d3270e`, and the repository list pushed before cloning. 12 public TypeScript MCP repositories, 5,089 files, 42 findings: 7 accurate, 29 accurate but intentional, 6 wrong.
  - The two K005 and K006 bugs above caused three of the six wrong findings and were fixed after the phase.
  - The other three are wording false positives, now listed in the README's Limits.
  - The reader read 469 tool descriptions with no false positive. It missed one server's 36 tools registered through a local helper; such helpers are read since this release.
  - See [docs/EVALUATION.md](docs/EVALUATION.md).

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
