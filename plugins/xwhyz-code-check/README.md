# XWHYZ Code Check

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-orange)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

A Claude Code plugin that checks AI-written or unfamiliar code before you trust it.

Code produced by a model can parse cleanly and still be wrong: it may import a package that does not exist, call a function the library never had, ship a stub that looks finished, include a pasted secret, or pass model output to a shell. AI Code Check runs a fixed pipeline over the code and returns an evidence-backed verdict that states what was checked and what was not.

## What it checks

| Area | Examples of what it finds |
|---|---|
| Build | Files that do not parse or compile |
| Lint | Undefined names, risky calls, type errors on attributes |
| Dependencies | Imports that cannot be resolved, undeclared packages, standard-library functions that do not exist, package names missing from PyPI or npm, very new packages, known vulnerabilities |
| Secrets | Keys in known formats, placeholder credentials (redacted in the report) |
| LLM data flows | Untrusted text reaching a model call; model output reaching `eval`, a shell, SQL or a function chosen by name |
| Planted content | Instructions aimed at an AI reader, hidden or bidirectional characters |
| Code slop | Chat leftovers, truncation markers, empty bodies, swallowed errors, tests that assert nothing, duplicated blocks, dead code |
| Tests | The project's own test suite (only when you allow execution) |

Each finding carries a rule code (37 in total), a severity (HIGH, CHECK or INFO) and an evidence level (tool, parse or heuristic).

## Verdicts

| Verdict | Meaning |
|---|---|
| **Fail** | At least one HIGH finding |
| **Pass with conditions** | No HIGH findings, but a stage was skipped, a tool was missing, a CHECK finding needs reading, or tests were not run |
| **Pass** | Every stage ran, nothing was found, and tests ran green |

A missing tool is reported as a gap, never counted as a pass. The plugin does not declare code safe or correct; it reports what was checked.

## Installation

In Claude Code:

```
/plugin marketplace add XwhyZ-WHYLD/xwhyz-plugins
/plugin install xwhyz-code-check@xwhyz-plugins
```

## Usage

Ask Claude in plain language, for example:

- "Check this code before I use it."
- "Review this AI-generated repo."
- "Is this package real?"

Claude runs the checker, triages the findings and gives the verdict with the fixes to make first.

### Running the checker directly

```
python scripts/codecheck.py inventory PATH
python scripts/codecheck.py run PATH --out report.md --json report.json
python scripts/codecheck.py rules
python scripts/codecheck.py selftest
```

| Option | Effect |
|---|---|
| *(none)* | Static analysis only. No project code is imported or executed. |
| `--online` | Queries PyPI and npm for each package name and its age, and runs pip-audit and npm audit |
| `--execute` | Runs the project's tests and ESLint. Use only on code you would run anyway, in a sandbox. |
| `--types` | With `--execute`, also runs mypy |

## Requirements

- Python 3.11 or newer
- Optional, used when installed: ruff, bandit, detect-secrets, pip-audit, mypy, Node.js, ESLint, TypeScript (`tsc`), Go (`gofmt`)

## Limitations

- Data-flow analysis reads one Python function at a time; flows across files, classes or frameworks can be missed.
- JavaScript and TypeScript are checked with patterns, not full data-flow analysis.
- Heuristic findings are leads to read, not proven vulnerabilities.
- Prose in comments and documentation is not reviewed.

## Security

The checker treats the code under review as untrusted. By default it never imports or runs project code; `--online` and `--execute` are opt-in. Secrets found in code are redacted in reports.

## Licence

Released under the [MIT Licence](LICENSE). Maintained by [XWHYZ](https://github.com/XwhyZ-WHYLD).
