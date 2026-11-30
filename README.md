# XWHYZ Plugins for Claude

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Claude Code plugins published by [XWHYZ](https://github.com/XwhyZ-WHYLD).

## Plugins

| Plugin | Category | Description |
|---|---|---|
| [xwhyz-code-check](plugins/xwhyz-code-check) | Security | Checks AI-written or unfamiliar code before you trust it: invented packages and APIs, leaked secrets, prompt injection, model output reaching a shell or database, and unfinished code. Returns a Pass, Pass with conditions or Fail verdict and lists what it could not check. |

## Installation

Add this marketplace in Claude Code, then install a plugin from it:

```
/plugin marketplace add XwhyZ-WHYLD/xwhyz-plugins
/plugin install xwhyz-code-check@xwhyz-plugins
```

See each plugin's README for usage, requirements and limitations.

## Issues

Report problems through [GitHub Issues](https://github.com/XwhyZ-WHYLD/xwhyz-plugins/issues).

## Licence

Released under the [MIT Licence](LICENSE).
