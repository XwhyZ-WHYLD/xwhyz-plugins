# Risks specific to code that calls or was written by a model

Mapped to the OWASP Top 10 for LLM Applications (2025) as ideas only. Check the current OWASP text before citing a number.

| Risk | What the script looks for | Rule |
|---|---|---|
| Prompt injection into an app | Untrusted text (request fields, files read, web fetches, params named like user input) placed in a model call | J004 |
| Insecure output handling | Model output reaching eval, exec, os.system, subprocess with a string, pickle, SQL text | J002, J007 |
| Excessive agency | Function or tool chosen by name from model or user text via getattr or globals; MCP tool arguments reaching a shell | J003, J002 |
| Sensitive data in code | Keys in known formats, hard-coded or placeholder credentials | S001, S002 |
| Unbounded consumption | Model call with no max tokens or timeout | J006 |
| Hallucinated packages (slopsquatting) | Import or declared dependency that exists nowhere, or is days old | D001, D004, D005 |
| Hallucinated APIs | Attribute that does not exist on a standard-library module | D003, L001 |
| Planted instructions | Text in repo files telling an AI reader to ignore rules, reveal prompts or send data | P001, P002 |
| Hidden characters | Bidirectional and zero-width controls that make code read differently from how it runs | P003 |

## Reading a J004

It is a prompt-injection exposure, not a bug. Confirm four things: the content is delimited and labelled as data, the system prompt says to ignore instructions inside it, the model has no tool that acts without a person's approval, and the output is validated before use.

## What it cannot see

Flows across functions, files, classes and frameworks. Injection through a database row or a queue. Model use through a wrapper with an unusual name. Anything in a language other than Python for data flow. For an agent as a whole, run a separate agent security preflight.
