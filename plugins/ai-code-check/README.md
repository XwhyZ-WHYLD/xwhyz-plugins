# ai-code-check

Checks AI-written or unknown code before you trust it. Finds packages and functions that don't exist, leaked secrets, prompt injection, model output reaching a shell or database, and unfinished "looks done" code. Gives a Pass, Pass with conditions or Fail verdict and says what it could not check.

## Install

In Claude Code:

```
/plugin marketplace add XwhyZ-WHYLD/xwhyz-plugins
/plugin install ai-code-check@xwhyz-plugins
```

## Use

Ask Claude: "Check this code before I use it", "Review this AI-generated repo", or "Is this package real?".

It is static by default: it reads the code and runs nothing. It only queries package registries or runs tests when you allow it.

## Requirements

Python 3.11 or newer. Optional tools it uses if installed: ruff, bandit, detect-secrets, pip-audit, mypy, eslint, tsc. A missing tool is listed in the report as a gap, not counted as a pass.

## Licence

MIT. See [LICENSE](LICENSE).
