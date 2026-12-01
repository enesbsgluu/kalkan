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

### Blind phase 2: results (detectors at `9d3270e`)

All repositories were cloned on 1 Dec 2026 after the list above was pushed. One clone failed on Windows path length and was repeated with `core.longpaths`.

Every finding is classified in one of three ways:

- **accurate**: the check's claim is true and worth the owner's attention;
- **accurate, intentional**: the claim is true, but the content is there on purpose (test data, canary tokens);
- **wrong**: the claim is false.

| Repository | Commit | Files | JS/TS tool descriptions read | Findings | Triage |
|---|---|---|---|---|---|
| upstash/context7 | `51ccead` | 262 | 12 | 0 | |
| sansan0/TrendRadar | `02a448c` | 190 | 0 (its 31 tools are Python, read by the Python path) | 0 | |
| ChromeDevTools/chrome-devtools-mcp | `63a02cd` | 341 | 150 | 3 | K005 accurate: a Google API key in a CrUX API URL in `src/tools/performance.ts`; it may be a deliberately public, restricted key, which the repository cannot show. K002 wrong: "Do not tell the user that the page is ready" stops a false status message; it hides nothing. K006 wrong: `npx --prefix ${PLUGIN_DATA} chrome-devtools-mcp@1.14.0` is pinned, but the check read the value of `--prefix` as the package |
| DayuanJiang/next-ai-draw-io | `f89e9c6` | 490 | 22 | 0 | |
| apify/apify-mcp-server | `2faf8e3` | 408 | 48 | 2 | both K001 wrong, from the JSON manifest path rather than the new reader. `docs/claude-code-tools.json` copies the description of a tool that launches sub-agents; "send additional messages to the agent" and "the agent should return" are about the sub-agent, not the reading model |
| trailhq/Trail-Code | `d8a59c1` | 961 | 28 | 13 | K006 accurate: `.mcp.json` runs `npx -y @trailhq/trail-code` unpinned. 8 K005 and 4 K003 accurate, intentional: fake tokens and U+202E in tests of the tool's own scrubbing and diff display. These match the coding-agent repository of the first blind phase, so the two are probably the same repository |
| mobile-next/mobile-mcp | `d1e9469` | 60 | **0 of 36** | 3 | 2 K010 accurate: CI runs `claude --dangerously-skip-permissions -p` on a prompt file from the repository. K006 accurate: `@mobilenext/mobile-mcp@latest`. **Coverage gap**: all 36 tools are registered through a local helper, `tool(name, title, description, …)`, which the reader does not recognise |
| devlikeapro/waha | `c42f68a` | 712 | 150 | 4 | K003 accurate: raw bidirectional characters in a production sanitiser regex (`IsGroupMemberTag.ts`); escapes would be safer. 3 accurate, intentional: test inputs |
| BrowserMCP/mcp | `a51ddc4` | 125 | 11 | 0 | |
| qybaihe/bla | `7eb258f` | 459 | 31 | 12 | K005 accurate, intentional: 11 canary tokens planted in reverse-engineering challenge artefacts, 1 fake key in a test |
| AgentDeskAI/browser-tools-mcp | `2b30d11` | 108 | 11 | 2 | K005 accurate, intentional: fake tokens in redaction tests |
| getsentry/MobileBuildMCP | `2998ac7` | 973 | 6 | 3 | K006 accurate: `.vscode/mcp.json` runs `mobilebuildmcp@latest`. 2 K005 wrong: `..._TEMPLATE_PATH` values are folder paths, matched because the secret-name list contains `pat`, which is also a substring of `PATH` |

Totals:

- 5,089 files scanned, 42 findings: 7 accurate, 29 accurate but intentional, 6 wrong.
- Precision: 36 of 42 (0.857) counting intentional findings as accurate; 7 of 13 (0.538) counting only findings that need action.
- New JS/TS reader: 469 tool descriptions read, no K001 finding from it, so no false positive. It missed the 36 tools of one repository (above). Recall on these repositories is still unknown, because none contained a planted problem.

Of the six wrong findings:

- Three come from two parsing bugs with a clear fix: K005 matching `pat` inside `PATH` (two findings), and K006 reading an option's value as the package (one).
- Three are about wording: two K001 findings in a sub-agent tool's description, and one K002 finding that forbids a false message. These are judgement calls about English, and one sample is not enough to retune a detector on.

No detector was changed before this table was written.

### After blind phase 2: fixes and rerun (not blind)

Everything in this subsection happened after the table above was committed (`b5f009f`). It is a regression check on known data, so its numbers do not replace the blind ones.

Three fixes, each locked in by a fixture pair: one case the fix must change, and one guard that it must not break.

| Fix | Must now pass (failed at `9d3270e`) | Guard (passes before and after) |
|---|---|---|
| K005: `pat` matches only as a whole part of the name (`GITHUB_PAT`), not inside `TEMPLATE_PATH`. The other names stay substrings, so `APIKEY` and `apiKey` still match | `k005-clean-template-path` | `k005-mcp-env-pat` |
| K006: the values of options such as `--prefix`, `--cache`, `--registry` and `--python` are skipped. `-p`, `--package`, `--from` and `--spec` still name the package, which is pin-checked | `k006-clean-prefix-option` | `k006-npx-package-option` |
| JS/TS reader: a same-file helper with a `description` parameter, whose body calls `.registerTool(`, `.tool(` or `.addTool(`, is read positionally at its call sites | `k001-ts-local-helper` | `k001-ts-clean-unrelated-helper` (a helper with a description parameter that registers nothing) |

Fixtures: 70 cases (dev 28, test 42), precision and recall 1.000 on both splits.

Rerun on the same clones:

- Tuning repositories: unchanged (60, 272 and 210 descriptions; 0 findings).
- Blind repositories:
  - The three parsing-bug findings are gone: chrome-devtools-mcp K006, and MobileBuildMCP K005 twice.
  - No other finding changed, and none was added.
  - mobile-mcp now yields 36 tool descriptions, with no finding.
  - browser-tools-mcp yields 15 instead of 11. The extra four are its Lighthouse audit tools, registered through a local helper.
  - Total JS/TS descriptions read: 509, up from 469.

The three wording false positives (two K001, one K002) are left as they are and listed as known limits in the README.
