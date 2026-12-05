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

Added in version 24, read on 2026-12-05 from each project's own documentation and source (the
page or file is named in `agent-tag catalog show <kind>`). Several have no documented example, so
the members are built from the documented fields; the key that carries the session id differs per
agent, which is why `attach` accepts `session_id`, `sessionId`, `sessionID`, `conversationId` and
`taskId`.

| File | Agent and event | Session id member |
| --- | --- | --- |
| `goose.json` | Goose `SessionStart` | `session_id` |
| `crush.json` | Crush `SessionStart` | `session_id` |
| `kiro.json` | Kiro CLI `SessionStart` | `session_id` |
| `qwen-code.json` | Qwen Code `SessionStart` (run under `node`) | `session_id` |
| `cline.json` | Cline `TaskStart` (the hook's name in the payload is `agent_start`) | `taskId` |
| `amp.json` | Amp `session.start`, as the generated plugin passes it | `session_id` |
| `droid.json` | Droid `SessionStart` | `session_id` |
| `kimi-cli.json` | Kimi Code `SessionStart` | `session_id` |
| `mistral-vibe.json` | Mistral Vibe `session_start` (below `vibe-rs`) | `session_id` |
| `antigravity.json` | Antigravity CLI `SessionStart` | `conversationId` |
| `windsurf.json` | Windsurf (Devin) `SessionStart` | `session_id` |

`attach` reads only the session id: `session_id`, or `sessionId` for Copilot CLI's camelCase
events, or one of the keys above. Everything else must be ignored, including members a later version adds.
