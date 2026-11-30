# XWHYZ plugins for Claude

## Install

In Claude Code:

```
/plugin marketplace add XwhyZ-WHYLD/xwhyz-plugins
/plugin install ai-code-check@xwhyz-plugins
```

## Plugins

| Plugin | What it does |
|---|---|
| ai-code-check | Checks AI-written or unknown code before you trust it. Finds packages and functions that don't exist, leaked secrets, prompt injection, model output reaching a shell or database, and unfinished "looks done" code. Gives a Pass, Pass with conditions or Fail verdict and says what it could not check. |

## How to use ai-code-check

Ask Claude: "Check this code before I use it", "Review this AI-generated repo", or "Is this package real?".

It is static by default: it reads the code and runs nothing. It only queries package registries or runs tests when you allow it.

Requires Python 3.11 or newer. Optional tools it uses if installed: ruff, bandit, detect-secrets, pip-audit, mypy, eslint, tsc.

## Licence

MIT. See [LICENSE](LICENSE).
