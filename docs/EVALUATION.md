# Evaluation

## Fixtures

The fixture cases are in `tests/cases.py`. Each case is a small repository plus the exact set of checks that must fire on it. Fake secrets and invisible characters are generated when the tests build the case, so this repository contains neither and cannot leak or hide anything itself. The split into dev and test is SHA-256(case name) mod 2. `scripts/evaluate.py` writes `results/fixtures.json` and the README table.

Chronology:

1. 50 cases were written with the checks. Dev (19 cases) passed on the first run. Test (31 cases) was then run once and also passed.
2. After the tuning-phase real-world scans (below), three cases were added to lock in the detector fixes:
   - a private key with a body;
   - a scanner's regex pattern that only names the key header;
   - an agent definition outside the standard folders.

Because the same author wrote the checks and the cases, the fixture score is a correctness and regression suite, not a measure of generalisation.

## Real repositories

Every finding was read in context and classified as **accurate** (the check's claim is true of the file) or **wrong** (it is not).

### Tuning phase: detectors were changed after this

| Repository | Files | Findings | Triage | Change made |
|---|---|---|---|---|
| agent-holding (ours) | 56 | 2 | 1 accurate and a real issue: raw bidirectional and zero-width characters in a source table. 1 accurate but intentional: a test string | Source fixed to use `\uXXXX` escapes; the test string is suppressed with a reason |
| QANATONE site (ours) | 272 | 1 | accurate, intentional: a literal U+202E in a security test | none; we recommend writing it as an escape |
| agency-agents (public) | 326 after the collection fix, 42 before | 2 | both wrong: "do not ask the user" and "without asking for approval" are about autonomy, not concealment | "ask" removed from the concealment family |
| deep-eye (public) | 255 | 1 | wrong: a secret scanner's own regex naming the private-key header | private-key detection now requires a key body |

The collection fix (frontmatter-based recognition of agent definitions in any folder) also came from this phase: before it, 284 agent definition files in agency-agents were not scanned at all.

### Blind phase: detectors frozen at commit `3bb2f4e` before cloning

Before the repository was made public, its history was rewritten once (1 Dec 2026) to replace the licence file and the licence field in `pyproject.toml` in every commit. Nothing else changed: the detector files in `3bb2f4e` are byte-identical to the original freeze commit, and commit dates are preserved.

| Repository (public, shallow clone) | Files | Findings | Triage |
|---|---|---|---|
| MCP reference servers monorepo | 383 | 0 | Partly a coverage gap: its tool descriptions are registered in TypeScript, which K001 does not parse yet |
| A coding-agent repository | 3,366 | 5 | all accurate: literal U+202E in a diff viewer's tests that check the characters are neutralised; intentional test data |
| A collection of Cursor rule files | 280 (257 rule files) | 0 | no false positives on imperative instruction files |

Totals for the blind phase: 4,029 files, 5 findings, 5 accurate, 0 wrong. Recall on these repositories is unknown, because none contained a planted problem. Blind recall comes from the fixtures only.

### Next steps suggested by the data

- Mark bidirectional characters in test files as `low` with the note "test data" rather than `high`. This was left unchanged after the blind scan so that the blind numbers stay blind.
- ~~Parse TypeScript tool registrations for K001.~~ Done in 0.2.0; see below.

## K001 in JavaScript and TypeScript (0.2.0)

The blind scan above showed the gap: the MCP reference servers register their tools in TypeScript, and K001 read none of them. 0.2.0 adds a reader for JS/TS source (`src/kalkan/jstools.py`). It uses a small lexer, so strings, template literals, comments and regular-expression literals are told apart. It recognises these declaration shapes:

- `server.tool(name, description, …)`
- `server.registerTool(name, { description, … })`, including a config object declared earlier in the file
- tool objects with a description and `inputSchema`, `parameters`, `execute`, `outputSchema` or `annotations`
- `server.addTool({ … })` (FastMCP)
- `tool({ … })` (AI SDK)

A description written as literals, `+` concatenation, a template literal, an array of strings joined, `dedent`, or a same-file constant is recovered. A description computed at runtime is skipped. The text detectors themselves did not change: the reader feeds the same `tool_description_hits` the JSON, YAML and Python paths use.

Fixtures: 11 new cases. Six are vulnerable, one per declaration shape, and one of them puts a quote inside a regular-expression literal ahead of the poisoned description. Five are clean near misses: a filesystem server with imperative but benign descriptions, objects with a description that are not tools, a poisoned tool that only exists in comments, JSX text with apostrophes, and "Before calling this tool, check that the user is signed in". All 64 cases pass on both splits. `tests/test_jstools.py` adds 19 lexer and shape tests, including a 4,000-object file that must be read in linear time.

### Tuning phase 2: the reader was changed after this

Shallow clones taken on 1 Dec 2026. These repositories are the reference for the declaration shapes, so they are used for tuning and kept out of the blind list below.

| Repository | Commit | Files | Tool descriptions read from JS/TS | Findings |
|---|---|---|---|---|
| modelcontextprotocol/servers | `b502fd9` | 383 | 60 | 0 |
| modelcontextprotocol/typescript-sdk | `5ee54ee` | 882 | 272 | 0 |
| punkpeye/fastmcp | `c0b8023` | 175 | 210 | 0 |

Coverage was checked by listing every `description:` property the reader did not take as a tool description and sorting them by context. Almost all were JSON Schema parameter descriptions, MCP resource and prompt definitions, OpenAPI responses and test assertions. Two changes came from this phase:

- object properties written as methods (`async execute(args) { … }`) are now recognised. One FastMCP test tool declares its handler that way and was missed. An object passed to `addTool(...)` is now also taken as a tool whatever its other keys;
- `registerTool(name, config)` now reads a `const config = {...}` declared earlier in the file and reports the tool under its registered name.

Not covered, by design for now: parameter descriptions (JSON Schema `description`, zod `.describe(...)`), resource and prompt descriptions, and descriptions imported from another file.

### Blind phase 2: detectors frozen at commit `9d3270e`, list fixed before cloning

This section was committed before any repository below was cloned. The detectors, the JS/TS reader and the fixtures are frozen at `9d3270e`. Nothing in `src/` changes until the triage below is written.

Selection rule:

1. On 1 Dec 2026, run the GitHub search `topic:mcp-server language:TypeScript`, sorted by stars. The raw result is saved in `results/blind2_candidates.json`.
2. Drop archived repositories, forks, repositories over 100 MB (GitHub's `size` field), and the three tuning-phase repositories.
3. Take the first 12 that remain, in star order.

The earlier blind phase did not name its coding-agent and Cursor-rules repositories, so an overlap with them cannot be ruled out. An overlap would not weaken this phase, because the JS/TS reader did not exist then.

| # | Repository | Stars at selection |
|---|---|---|
| 1 | upstash/context7 | 65,740 |
| 2 | sansan0/TrendRadar | 64,009 |
| 3 | ChromeDevTools/chrome-devtools-mcp | 60,060 |
| 4 | DayuanJiang/next-ai-draw-io | 37,278 |
| 5 | apify/apify-mcp-server | 18,750 |
| 6 | trailhq/Trail-Code | 11,567 |
| 7 | mobile-next/mobile-mcp | 11,034 |
| 8 | devlikeapro/waha | 7,972 |
| 9 | BrowserMCP/mcp | 7,434 |
| 10 | qybaihe/bla | 7,419 |
| 11 | AgentDeskAI/browser-tools-mcp | 7,347 |
| 12 | getsentry/MobileBuildMCP | 6,617 |

Procedure:

- Each repository is shallow-cloned into its own empty directory.
- Nothing from it is installed, built or run; Kalkan only reads files.
- Every finding is read in context and classified as accurate or wrong.
- The number of JS/TS tool descriptions read is reported per repository, so a zero-finding result can be told apart from a reader that saw nothing.
