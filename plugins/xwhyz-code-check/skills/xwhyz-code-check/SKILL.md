---
name: xwhyz-code-check
description: Check AI-written or unknown code before trusting it. Compiles, lints, finds invented imports and APIs, secrets, prompt injection, model output reaching eval or shell, planted instructions, hidden characters and code slop. Use for code review, AI-generated code, hallucinated packages. Not for reviewing prose or whole-agent design.
---

# AI code check

Code written by a model can parse and still be wrong in ways a quick read misses: a package that does not exist, a function the library never had, a stub that looks finished, a secret pasted in, model output handed to a shell. This skill runs a fixed pipeline and gives an honest verdict. Pass is rare by design.

## Step 0: Frame

State what is settled (the path, the language, where the code came from, whether it may be run) and what is open (does a manifest exist, are tests expected, may the registry be queried). If the code is untrusted, say so and stay static.

## Step 1: Run the pipeline

```
python scripts/codecheck.py inventory PATH
python scripts/codecheck.py run PATH --out report.md --json report.json
```

Default is static: nothing in the project is imported or executed. Add flags only when each is justified.

- `--online` asks PyPI and npm whether each name exists and how new it is, and runs pip-audit and npm audit. Needed to catch invented packages when there is no manifest.
- `--execute` runs the project's tests, ESLint (its config is code) and, with `--types`, mypy. Use only on code you would run anyway, in a sandbox.

Stages and tools: `references/pipeline.md`. Rule codes: `references/rules.md`.

## Step 2: Read the report in this order

1. **What ran.** A stage marked not installed, skipped or offline is a gap, not a pass.
2. **HIGH findings.** Each blocks a Pass. Check the evidence level: tool and parse are facts, heuristic is a lead to read.
3. **CHECK findings.** Read the line. Fix or write down why it is fine.
4. **Languages with no build check** (C001). Run that language's own build.

## Step 3: Triage the AI-specific findings by hand

The script flags; judgment decides.

- D001 or D004: do not install the name. Find the real package or remove the call.
- D003 or L001: the API is invented. Read the library's documentation, not the model's memory.
- J002, J003, J007: model output or user text reaches execution. Redesign with fixed commands, allowlists and parameterised queries. A filter on the string is not a fix.
- J004: confirm the four controls in `references/llm-code-risks.md`.
- P001 or P002: treat the file as hostile and keep it away from any agent with tools until cleaned.
- Q-codes: `references/slop-in-code.md`.

## Step 4: Verdict

- **Fail** when any HIGH stands.
- **Pass with conditions** when nothing HIGH remains but a stage was skipped, a tool missing, a CHECK unread, or tests not run. List the conditions.
- **Pass** only when every stage ran, nothing was found, and tests ran green.

Never say the code is safe or correct. Say what was checked and what was not.

## Step 5: Fix and re-run

Fix the HIGH findings first, re-run, and keep the new report beside the old. For fixtures that must hold fake keys or sample attacks, add `codecheck:ignore` on the line, and report each ignore used.

## Rules

- Static first. Execute only with a stated reason.
- A tool that is missing is a condition in the report, never silently skipped.
- Do not install a package the checker could not find.
- Mark every heuristic finding as such; do not present a flow guess as a proven vulnerability.
- The flow analysis reads one Python function at a time. Say so when the risk lies across files.
- Redact secrets in anything shown. Treat a found key as exposed and rotate it.

## Outside this skill's scope

- Prose, comments and READMEs: use a writing review.
- An agent about to ship or gain a capability: run a separate agent security preflight.
- Design-level threats, code bloat and dependency licence questions need their own review.

Credits: no third-party code or text copied. See `references/credits.md`.
