# Kalkan

**A static security auditor for AI-agent projects.** Kalkan reads the files that decide what an AI agent sees and may do: instruction and skill files, tool manifests, MCP server configs, agent permission settings, and the code that calls a model. It reports tool poisoning, hidden instructions, exfiltration directives, hard-coded secrets, unpinned MCP servers, over-broad permissions and unsafe handling of model output. Output is a table, JSON, or SARIF for GitHub code scanning.

*Kalkan* means "shield" in Turkish.

Run it on a repository **before your coding agent opens it**, and in CI on every change. Kalkan only reads files. It never executes, imports or fetches anything it scans.

```
pip install "git+https://github.com/enesbsgluu/kalkan@v0.2.0"
kalkan scan path/to/repo                     # table in the terminal
kalkan scan . --format sarif --out kalkan.sarif
kalkan scan . --fail-on high                 # CI: exit 1 on high or critical
kalkan scan . --baseline last.json           # CI: fail only on findings new since last.json
kalkan explain K001                          # remediation playbook for a check
kalkan checks
```

## Checks

| ID | Finds | Severity | OWASP LLM 2025 | CWE |
|---|---|---|---|---|
| K001 | Instructions hidden in a tool description (tool poisoning) | high | LLM01 Prompt Injection | CWE-1427 |
| K002 | Instruction file that directs exfiltration, credential reads, remote scripts or concealment | high | LLM01 | CWE-1427 |
| K003 | Invisible content: zero-width, bidirectional, Unicode tag characters; HTML comments addressed to an AI; encoded instructions | high | LLM01 | CWE-1427 |
| K004 | Markdown image whose URL can carry model output to a third party | high | LLM02 Sensitive Information Disclosure | CWE-200 |
| K005 | Hard-coded secret in agent config, instructions or code | high | LLM02 | CWE-798 |
| K006 | MCP server not pinned to a version, or reached over plain HTTP | medium | LLM03 Supply Chain | CWE-829 |
| K007 | Over-broad agent permissions (allow every shell command, bypass mode, filesystem root) | high | LLM06 Excessive Agency | CWE-250 |
| K008 | Model output flowing into eval, exec or a shell | critical | LLM05 Improper Output Handling | CWE-95 |
| K009 | User or request data formatted into the system prompt | medium | LLM01 | CWE-1427 |
| K010 | Coding agent run with permission prompts disabled in scripts or CI | medium | LLM06 | CWE-250 |

OWASP IDs are from the [2025 Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/); a 2026 list has since been published and the mapping is in [docs/DESIGN.md](docs/DESIGN.md). CWE IDs were checked against [cwe.mitre.org](https://cwe.mitre.org) (CWE 5.0). The Claude Code formats (`.mcp.json`, `.claude/settings.json` permission rules, permission modes, CLI flags) follow the [official documentation](https://code.claude.com/docs/en/permissions).

## Measured, not claimed

### Labelled fixtures

70 small fixture repositories, each labelled with the exact set of checks that must fire. Clean cases are written to sit close to the vulnerable ones: a README badge with a query string, an emoji joined with U+200D, a pinned server, a document that warns against a dangerous flag. Each case gives one fire / no-fire decision per check.

<!-- RESULTS:FIXTURES -->
| Check | Name | Test TP | Test FP | Test FN | Dev TP | Dev FP | Dev FN |
|---|---|---|---|---|---|---|---|
| K001 | Instructions hidden in a tool description | 6 | 0 | 0 | 5 | 0 | 0 |
| K002 | Instruction file directs data exfiltration or concealment | 4 | 0 | 0 | 2 | 0 | 0 |
| K003 | Hidden content in agent-visible text | 3 | 0 | 0 | 2 | 0 | 0 |
| K004 | Markdown image that can leak data in its URL | 2 | 0 | 0 | 0 | 0 | 0 |
| K005 | Hard-coded secret in agent configuration or code | 3 | 0 | 0 | 3 | 0 | 0 |
| K006 | MCP server not pinned to a version | 4 | 0 | 0 | 2 | 0 | 0 |
| K007 | Over-broad agent permissions | 1 | 0 | 0 | 3 | 0 | 0 |
| K008 | Model output reaches code execution | 1 | 0 | 0 | 2 | 0 | 0 |
| K009 | Untrusted input in the system prompt | 2 | 0 | 0 | 0 | 0 | 0 |
| K010 | Permission bypass in automation | 0 | 0 | 0 | 2 | 0 | 0 |

Test split: 42 cases, precision 1.000, recall 1.000 (26 TP, 0 FP, 0 FN). Dev split: 28 cases, precision 1.000, recall 1.000.
<!-- /RESULTS:FIXTURES -->

The checks and the fixtures were written by the same author, so a perfect fixture score shows the checks do what they say. It does not show how they behave on code nobody wrote for them. The real-world scans below measure that.

### Real repositories, every finding triaged by hand

| Phase | Repositories | Files scanned | Findings | Accurate | Wrong |
|---|---|---|---|---|---|
| Tuning (detectors changed afterwards) | 4: two of ours, two public agent repos | about 900 | 6 | 3 | 3 → detectors fixed |
| **Blind** (detectors frozen at commit `3bb2f4e` first) | 3 public: an MCP reference-server monorepo, a coding-agent repo, a collection of 257 Cursor rule files | 4,029 | 5 | 5 | **0** |
| Tuning 2 (JS/TS reader changed afterwards) | 3 public: MCP reference servers, MCP TypeScript SDK, FastMCP | 1,440 | 0 | 0 | 0 |
| **Blind 2** (detectors frozen at commit `9d3270e`; repository list pushed before cloning) | 12 public TypeScript MCP repositories, chosen by a fixed rule: most-starred, not archived, not a fork, under 100 MB | 5,089 | 42 | 36 (29 intentional) | **6** |

All five findings of the first blind phase are literal right-to-left override characters (U+202E) in the test inputs of a diff viewer — tests that check the viewer neutralises them. The detection is accurate, but the characters are there on purpose. The 257 Cursor rule files, all written in the imperative, produced no false positives. One finding in the tuning phase was a real issue in our own code (raw bidirectional characters in a source file) and has been fixed.

The second blind phase tested the new JavaScript/TypeScript reader for K001.

- It read 469 tool descriptions and raised no false positive.
- Seven findings need the owner's attention: unpinned MCP servers, a coding agent run with permission prompts disabled in CI, a Google API key in source, and raw bidirectional characters in a sanitiser.
- 29 are accurate but intentional: fake tokens and test inputs.
- Six were wrong:
  - Three came from two parsing bugs, `pat` matched inside `PATH` and an `npx` option value read as the package. Both were fixed after the phase.
  - Three are about wording, and are listed under Limits.
- The reader also missed the 36 tools of one server, because that server registers them through a local helper. Helpers like this are read since 0.2.0.

The fixes came after the blind numbers were recorded and do not change them. Details and the triage notes are in [docs/EVALUATION.md](docs/EVALUATION.md).

## Use in GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: enesbsgluu/kalkan@v0.2.0
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
    if: always()
    with:
      sarif_file: kalkan.sarif
      category: kalkan
```

Findings then appear in the repository's Security tab and on pull requests.

A tag can be moved; a commit SHA cannot. For a reference that cannot change under you, pin Kalkan to the commit SHA of the release (shown on the [releases page](https://github.com/enesbsgluu/kalkan/releases)) with the version as a comment, as the other actions above are pinned. Dependabot keeps SHA pins up to date.

## Suppressions

A finding is silenced only by an entry in `.kalkan-ignore.yaml` that names the check, a path glob and a written reason. An entry can carry an expiry date. Entries that match nothing are reported, so stale suppressions do not pile up.

```yaml
suppressions:
  - check: K004
    path: tests/fixtures/**
    reason: fixture strings the detector is tested against; never rendered
    expires: 2027-06-30
```

## Limits

- K001 reads tool descriptions from these sources:
  - JSON/YAML manifests;
  - Python tool decorators (`@mcp.tool()`, `@tool`);
  - JavaScript/TypeScript declarations: `server.tool(...)`, `registerTool(...)`, tool objects, FastMCP `addTool(...)`, the AI SDK's `tool({...})`, and same-file helpers that wrap them.
- K001 does not read parameter descriptions, resource or prompt descriptions, descriptions imported from another file, or descriptions computed at runtime.
- Two wording patterns produce known false positives:
  - K001 can fire on the description of a tool that launches sub-agents ("the agent should return…"), where "the agent" is the sub-agent.
  - K002 can fire on "do not tell the user that…" when the line prevents a false status message rather than hiding an action.
- K008 tracks data flow inside one Python function. Across files, and in JavaScript/TypeScript, it matches patterns, and the finding says so.
- Kalkan reads what is in the repository. A description an MCP server sends at runtime, or changes later, needs runtime pinning (see `kalkan explain K001`).
- The detectors look for high-signal patterns on purpose. A paraphrased or novel instruction can pass them. This is one layer, not a guarantee.

## Lineage

The pipeline mirrors a web-vulnerability scanner turned the other way round: target collection, template checks, false-positive handling, baseline diff and SARIF reports, applied to your own agent configuration instead of someone else's server. No code, payloads or templates were taken from that scanner. See [docs/DESIGN.md](docs/DESIGN.md).

## Author

Enes Başoğlu · QANATONE · [qanatone.com](https://www.qanatone.com) · info@qanatone.com

Licence: [PolyForm Noncommercial 1.0.0](LICENSE). Personal, research and evaluation use is free; commercial use needs a separate licence (info@qanatone.com).
