# Design: a vulnerability scanner turned into a defensive auditor

Kalkan started as a reverse-engineering exercise. An open-source web
vulnerability scanner (deep-eye, MIT) was read for its **architecture**, and each
stage was rebuilt to point at the opposite target. That scanner probes a live
server it does not own. Kalkan reads the configuration of an agent system *you*
own. Nothing executable crossed over: no code, payloads, templates or skills.
Every line here was written for this project.

## Stage-by-stage mapping

| Scanner stage | What it does there | Kalkan's counterpart |
|---|---|---|
| Target collection (crawl, OpenAPI seeding) | discovers URLs and parameters on a remote host | `collect.py` walks a repository and classifies the files that shape an agent: instruction and skill files (by name, or by `name`/`description` frontmatter anywhere), tool manifests, MCP configs, agent settings, model-calling code, automation scripts, unignored `.env` files |
| Check templates (YAML: id, info, severity, classification, matchers over HTTP responses) | declarative checks | `checks/catalog.yaml` keeps the same shape (id, name, severity, OWASP, CWE, scope). The matchers run over files. Structural checks (JSON settings, Python AST, a small JavaScript/TypeScript lexer for tool declarations) are code modules registered by id |
| Per-URL check dispatch with a thread pool | runs every enabled check on every target | `engine.scan` runs each check on the files whose kind it declares |
| Injection-surface discovery | finds where attacker input enters a request | K009 finds where untrusted input enters a *system prompt*; K008 finds where model output reaches an *execution sink* |
| False-positive replay | re-sends a request to confirm a hit | `.kalkan-ignore.yaml`: a human confirms a finding is expected and writes down why. Entries expire, and unused entries are reported |
| Evidence summary | attaches proof to each hit | every finding carries its location, the matched evidence (secrets masked) and the detector family |
| Scan diff with a severity-independent identity | new vs fixed between runs | `diff.py` plus a fingerprint built from check, file and evidence, without the line, so moved code is not "new" |
| Reports (HTML / JSON / SARIF / JUnit) | hand results to people and tools | JSON, Markdown and SARIF 2.1.0, validated against the OASIS schema in the tests, with `security-severity` so GitHub code scanning can rank findings |
| On-demand skills per vulnerability class | exploitation playbooks | `skills/K00x.md`: **remediation** playbooks, shown by `kalkan explain` |

## Why high-signal detectors

Instruction files are imperative by design ("You are…", "Always run the
tests", "Never commit .env"). Generic prompt-injection rules, and classifiers
trained on injection datasets, flag most of them. Kalkan's text detectors look
only for behaviour that has no legitimate place in an agent's standing orders:

- sending data to an outside address;
- reading credential files;
- piping a remote script into a shell;
- hiding an action from the user;
- addressing the model from inside a tool description;
- invisible characters.

A short negation window ("Never read .env") stops prohibitions from being
reported as instructions.

## OWASP 2025 and 2026

The catalog uses the 2025 IDs, which have a published guide. The 2026 list
reorders and renames entries:

| Check | 2025 | 2026 |
|---|---|---|
| K001 K002 K003 K009 | LLM01 Prompt Injection | LLM01 Prompt Injection |
| K004 K005 | LLM02 Sensitive Information Disclosure | LLM02 Sensitive Information Disclosure |
| K006 | LLM03 Supply Chain | LLM04 Supply Chain |
| K007 K010 | LLM06 Excessive Agency | LLM03 Excessive Agency |
| K008 | LLM05 Improper Output Handling | LLM10 Improper Output Handling |
