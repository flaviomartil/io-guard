# io-guard

In-process IO Sanitizer and Guard for Claude Code and AI Harness.

## What It Does

1. **Smart in-memory truncation**: truncates tool outputs over 150 lines while preserving the header and footer (first 50 and last 50 lines). Preserves automated test reports up to 300 lines.
2. **In-memory secret redaction**: masks API keys (OpenAI, Anthropic, GitHub PATs, AWS, Google AI), JWTs, connection strings with passwords, and private keys before they reach the model context.
3. **Writing guardrail (Rule 875)**: intercepts terminal command execution (`git commit`, `git push`) and blocks violations involving em-dashes, emojis, and typographic quotes.
4. **Protected branch guard**: reads `targets.yaml` and blocks `git push --force` or pushes targeting protected branches (`main`, `master`, `develop`).
5. **`/cleanwriting` slash command**: quickly sanitizes any text passed as an argument.

## Structure

- `.claude-plugin/`: Claude Code plugin manifest and marketplace definition.
- `hooks/`: Event handlers for `tool.call`, `session.start`, and `command.run`.
- `test/`: Unit tests executed with Bun (`bun test`).

## Validation

```bash
bun test
claude plugin validate .
```
