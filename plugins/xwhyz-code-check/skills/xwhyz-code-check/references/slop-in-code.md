# Slop in code

Prose slop needs a separate writing review. These are the code equivalents the script can find.

| Sign | Rule | Why it matters |
|---|---|---|
| Markdown fence or "Here's the updated file" inside a source file | Q001 | Pasted from a chat; the file may not run |
| "... rest of the code ...", "existing code here" | Q001 | The model elided code and it was never restored |
| `pass`, `...`, `NotImplementedError`, TODO, "implement later" | Q002 | A gap that looks like a feature |
| `except Exception: pass`, empty `catch {}` | Q003 | Failures disappear |
| Test with no assertion, or `assert True` | Q004 | Passes whatever the code does |
| Comment that restates the next line | Q005 | Noise that goes stale |
| Eight-line block repeated | Q006 | Copies drift apart |
| Function nothing calls | Q007 | Invented helper or leftover |

Also read by eye, which the script cannot judge: invented parameters on a real function, a library used in a way its documentation does not support, error handling that catches and re-raises the same thing, and tests that mock the thing under test.
