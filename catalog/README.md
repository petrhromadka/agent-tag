# Agent catalog

[`agents.json`](agents.json) lists the AI agent products that agent-tag knows. It is used in two
places:

- `agent-tag reconcile` reports a process the catalog recognizes, outside any agent-tag launch, as
  an `untagged` agent ([docs/reconcile.md](../docs/reconcile.md)), and so do `agent-tag scan` and
  `watch` ([docs/scan.md](../docs/scan.md)). The catalog is embedded in the binary;
  `--catalog <file>` on these commands reads another file of the same format instead.
- The detection rules in [rules/](../rules/) list the same process names and command-line
  markers. `go test ./rules` fails when a rule file misses one.

The facts come from the vendors' documentation and the sources named per agent, read on
2026-12-04. They have **not** been checked against live endpoints. Install paths, binary names and
signers change between releases, so confirm them on your own fleet.

## Agents

| Kind | Agent | Process names | Command-line markers | Shims | Signers |
| --- | --- | --- | --- | --- | --- |
| `claude-code` | Claude Code | `claude`, `claude.exe` | `@anthropic-ai/claude-code` | `claude.cmd`, `claude.ps1` | Windows "Anthropic, PBC"; macOS "Anthropic PBC", team `Q6L2SF6YDW` |
| `codex` | Codex CLI | `codex`, `codex.exe` | `@openai/codex` | `codex.cmd`, `codex.ps1` | macOS "OpenAI OpCo, LLC", team `2DC432GLL2` |
| `gemini-cli` | Gemini CLI | `gemini`, `gemini.exe` | `@google/gemini-cli` | `gemini.cmd`, `gemini.ps1` | none (a node package) |
| `copilot-cli` | GitHub Copilot CLI | `copilot`, `copilot.exe` | `@github/copilot` | `copilot.cmd`, `copilot.ps1` | not known |
| `antigravity` | Antigravity CLI | `agy`, `agy.exe` | none | none | Windows "Google LLC" |
| `opencode` | OpenCode | `opencode`, `opencode.exe`, `opencode2`, `opencode2.exe` | `opencode-ai`, `@opencode/cli` | `opencode.cmd`, `opencode.ps1`, `opencode2.cmd`, `opencode2.ps1` | not known |
| `cursor-agent` | Cursor CLI agent | `cursor-agent`, `cursor-agent.exe` | `cursor-agent` | none | not known |

Editors are not listed: the Cursor editor (`Cursor.exe`), the Antigravity IDE and VS Code are
editors, not launched agents, and listing them would flag every IDE session. Cursor's newer
`agent` command is not listed either, because the name is too generic. `cursor-agent` is still
shipped and is recognized.

## Members

Top level:

| Member | Meaning |
| --- | --- |
| `v` | Format version, `2`. Version 1 was `rules/agents.json`, with names and markers only. |
| `_comment` | Free text. |
| `agents` | The agents, below. |
| `launchers` | Image names of the agent-tag launcher, for the rules. Reconcile identifies launchers by their command line and hash, never by name. |
| `interpreters` | Runtimes that run agents written as scripts (`node`, `bun`, `python`, `deno`). Such a process is an agent when its command line contains a command-line marker. |
| `script_hosts` | Hosts of the shim scripts that package managers install (`cmd.exe`, `powershell.exe`, `pwsh`). Such a process is an agent when its command line names a shim as a whole file name. |

Per agent:

| Member | Meaning |
| --- | --- |
| `kind` | The value a tag's `kind` uses for this agent. Reconcile notes a launch whose tag kind differs from the agent it launched. |
| `name` | Display name. |
| `process_names` | Image file names of the agent's own binary. They are also compared with the original file name in a Windows image's version resource, which survives a rename. |
| `cmdline_markers` | Text that identifies the agent on an interpreter's command line, usually the npm package name. Matching ignores case and treats `\` as `/`. |
| `shims` | File names of the scripts that start the agent (`claude.cmd` runs `node` with the package). |
| `signers` | The vendor's code signing identities: `os` (`windows` or `macos`), `publisher` (the Authenticode subject common name, or the Developer ID certificate name), `team_id` (Apple), `source`. Information for bindings (`issue --signer`) and for v8 content; reconcile does not use them yet. |
| `llm_domains` | Model API hosts the agent calls by default, for v8 content. Information only. |
| `sources` | Where the facts come from. |

Kinds and process names must be unique. Reconcile refuses a catalog with an unknown version or
member, so a typo never silently drops an agent.

## Adding an agent

1. Add an entry to `agents.json` with its sources.
2. Add its process names and command-line markers to the rules, at the spots marked `EXTEND HERE`:
   - [`rules/kql/untagged-agent.kql`](../rules/kql/untagged-agent.kql)
   - [`rules/kql/reconcile-export.kql`](../rules/kql/reconcile-export.kql)
   - [`rules/sigma/untagged-ai-agent.yml`](../rules/sigma/untagged-ai-agent.yml)
   - [`rules/crowdstrike/untagged-agent.txt`](../rules/crowdstrike/untagged-agent.txt)
   - [`rules/osquery/agent-tag.conf`](../rules/osquery/agent-tag.conf), query `agent_tag_agents`
     (no marker, JSON has no comments): names in `p.name IN (...)`, markers as
     `LIKE '%<marker>%'` with `_` for `/`
3. Run `go test ./rules ./internal/reconcile`. The first checks the rules against the catalog,
   the second loads the embedded catalog.
