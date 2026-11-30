# Rule codes

Every code the script can emit. HIGH blocks a Pass. CHECK means read the line. INFO is noise-level.

| Code | Severity | Meaning | Fix |
|---|---|---|---|
| B001 | HIGH | Syntax or compile error | Fix the file; nothing downstream is reliable until it parses. |
| B002 | CHECK | Build tool could not run | Install the tool or run the project's own build. |
| C001 | CHECK | Language present but not checked | Run that language's own compiler, linter and tests. |
| L001 | HIGH | Undefined name or fatal lint error | Usually an invented function or variable. Define it or remove the call. |
| L002 | CHECK | Lint finding | Read the line; fix or justify. |
| L003 | CHECK | Type error on an attribute, name or call | Check the API exists in the version used. |
| D001 | HIGH | Import cannot be resolved | Not standard library, not local, not declared, not installed. Possibly invented. |
| D002 | CHECK | Import not declared in the manifest | Add it to requirements or package.json, or remove it. |
| D003 | HIGH | Attribute missing on a standard-library module | The function does not exist in this Python. Look up the real API. |
| D004 | HIGH | Package not found in the public registry | The name does not exist. Do not install anything under this name. |
| D005 | CHECK | Very new or thin package | A name registered recently can be a squatted hallucination. Read the project page and source. |
| D006 | CHECK | Known vulnerability in a dependency | Upgrade or replace. High and critical count as HIGH. |
| S001 | HIGH | Secret in a known key format | Treat as exposed. Rotate and revoke before cleaning the file. |
| S002 | CHECK | Possible secret or placeholder credential | Move to the environment; remove sample values. |
| J001 | HIGH | Dynamic code or shell execution with dynamic input | Do not build commands or code from text. Use fixed commands and argument lists. |
| J002 | HIGH | Model output reaches code, shell or SQL execution | Treat model output as untrusted. Allowlist actions and validate. |
| J003 | HIGH | Function or tool chosen by name from untrusted text | Look the name up in a fixed allowlist, never getattr or globals. |
| J004 | CHECK | Untrusted content flows into a model call | Confirm it is delimited as data and the model has no ungated tools. |
| J005 | CHECK | Model output reaches a sensitive operation | Validate the value (URL, path, command) before using it. |
| J006 | INFO | Model call without an output or time bound | Set max tokens and a timeout. |
| J007 | HIGH | SQL built by string formatting from dynamic input | Use parameterised queries. |
| J008 | CHECK | Dangerous JS or TS pattern | Read the line; avoid eval, string commands and unescaped HTML. |
| J009 | HIGH | JS or TS pattern that looks like model output reaching execution | Validate and allowlist before executing. |
| J010 | CHECK | Security tool finding (bandit) | Read the line; fix or justify. |
| P001 | CHECK | Instruction-like text aimed at an AI reader | If this file is read by an agent, remove it. If it documents injection, mark the file codecheck:ignore-file. |
| P002 | HIGH | Instruction-like text next to a data-leak action | Treat the file as hostile. Do not feed it to an agent with tools. |
| P003 | HIGH | Hidden or bidirectional control characters | Remove them. They can change what a reviewer sees versus what runs. |
| Q001 | HIGH | Chat artefact or truncation marker left in code | The file was pasted from a chat or is incomplete. Restore the real code. |
| Q002 | CHECK | Placeholder body or unfinished marker | Implement it or remove it. A stub that returns nothing hides a gap. |
| Q003 | CHECK | Error swallowed without handling | Handle it, log it or let it fail. |
| Q004 | CHECK | Test asserts nothing | A test with no assertion passes whatever the code does. |
| Q005 | INFO | Comment repeats the code | Delete comments that restate the line. |
| Q006 | CHECK | Duplicated block | Extract it. Repeated blocks drift apart. |
| Q007 | INFO | Function never referenced | Remove it or confirm an external caller. |
| T001 | HIGH | Tests failed | Fix the code or the test. |
| T002 | INFO | Tests not run | Run with --execute in a sandbox. |
| T003 | CHECK | No tests found | Code with no tests has no evidence it works. |

## Ignore markers

- `codecheck:ignore` on a line silences findings on that line (use for test fixtures that hold fake keys or sample attacks).
- `codecheck:ignore-file` in the first 20 lines of a file silences the file. Use for documents about prompt injection.
- Every ignore is a decision. Say in the report which were used.

## Evidence levels

- tool: a real tool (ruff, bandit, node, tsc, registry) reported it.
- parse: a parser verified it (syntax, import, attribute).
- heuristic: a pattern or flow guess. Read the line before acting.
