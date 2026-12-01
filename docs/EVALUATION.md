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
- Parse TypeScript tool registrations for K001.
