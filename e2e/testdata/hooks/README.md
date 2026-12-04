# Hook inputs

The JSON each agent writes on the stdin of a session-start hook, fed to `agent-tag attach` by
`TestAttachContract`. Read from the vendors' documentation on 2026-12-04; none was captured from a
live agent.

| File | Agent and event | Source | Form |
| --- | --- | --- | --- |
| `claude-code.json` | Claude Code `SessionStart` | https://code.claude.com/docs/en/hooks | The documentation's example, verbatim |
| `codex.json` | Codex `SessionStart` | `codex-rs/hooks/schema/generated/session-start.command.input.schema.json` in openai/codex | Built from the schema (all seven required members); the documentation has no example |
| `gemini-cli.json` | Gemini CLI `SessionStart` | https://geminicli.com/docs/hooks/reference/ | Built from the documented base members plus `source` |
| `copilot-cli.json` | GitHub Copilot CLI `sessionStart` (camelCase event) | https://docs.github.com/en/copilot/reference/hooks-configuration | Built from the documented members |
| `cursor.json` | Cursor `sessionStart` | https://cursor.com/docs/hooks | Built from the documented common and `sessionStart` members |
| `opencode.json` | OpenCode `session.created` | The plugin `agent-tag integrate opencode` generates | What that plugin writes |

`attach` reads only the session id: `session_id`, or `sessionId` for Copilot CLI's camelCase
events. Everything else must be ignored, including members a later version adds.
