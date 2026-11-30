# Pipeline

Order matters: a file that does not parse cannot be linted, and an import that does not exist makes later findings about it noise.

| Stage | Question | Tools used when present | Static by default? |
|---|---|---|---|
| build | Does it parse or compile? | Python ast, node --check, tsc, bash -n, gofmt -e, JSON | yes |
| lint | Undefined names, risky calls, type errors on attributes | ruff, bandit, eslint (--execute), mypy (--execute --types) | ruff and bandit yes |
| deps | Does every import and every standard-library attribute exist? | importlib, isolated `python -I` child, PyPI and npm (--online), pip-audit, npm audit | yes offline; registry needs --online |
| secrets | Is a key in the code? | built-in formats, detect-secrets | yes |
| llm | Can untrusted text or model output reach a dangerous sink? | built-in flow analysis (Python), patterns (JS, TS) | yes |
| content | Is there text written to steer an AI reader, or hidden characters? | built-in scan | yes |
| slop | Chat leftovers, stubs, swallowed errors, empty tests, duplicates, dead code | built-in | yes |
| tests | Do the project's own tests pass? | pytest, npm test | no: --execute only |

## Why static by default

Importing or testing a project runs its code. Code an AI wrote, or that came from an unknown source, is the case where that is least safe. `--execute` is for code you would run anyway, in a sandbox. The standard-library attribute check runs only `import <stdlib module>` in an isolated child, never project code.

## Verdict logic

- Fail: any HIGH.
- Pass: no HIGH, no CHECK, every stage ran, tests ran and passed.
- Pass with conditions: everything else. A static run of clean code lands here by design, because tests were not run.

## What a missing tool means

A stage whose tool is absent is listed as "not installed" and becomes a condition. It is never skipped quietly.
