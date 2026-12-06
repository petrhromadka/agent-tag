# Attach: tag agents that `run` did not start

`agent-tag run` tags an agent by starting it. Most agents are started by something else: an IDE
extension starts its bundled `claude` or `codex`, a desktop app starts its own agent, a
developer types `claude` in a terminal. Version 6 reaches those agents in three ways:

| Command | How the tag gets to the agent | What EDR records |
| --- | --- | --- |
| `agent-tag attach` | The agent's own session-start hook runs it. It finds the agent among the processes above it, verifies the tag against that process and records the attachment. | `agent-tag attach --agent <kind> --tag <id>` as a **child** of the agent (or of a shell the agent started) |
| `agent-tag wrap` | An agent product's process wrapper setting runs it with the agent binary and its arguments, which it starts unchanged, like `run`. | `agent-tag wrap --tag <id> -- <binary> ...` as the agent's **parent** |
| `agent-tag integrate` | Prints the hook or wrapper configuration for an agent, with what that agent can and cannot enforce. | Nothing: it writes configuration |

`run` and `wrap` also add the tag to `OTEL_RESOURCE_ATTRIBUTES`, so an agent that exports
OpenTelemetry labels its own telemetry with the tag.

Everything agent-specific here follows each vendor's documentation as read on 2026-12-04. **None
of it has been tested against a live agent installation**; CI runs `attach` against the documented
hook inputs and validates the generated files (see [Validation](#validation)). Use the
[manual checklist](#manual-validation-checklist) before you rely on it.

## Quick start: Claude Code on a managed machine

Issue a tag that may only be attached to Claude Code, by your account, from Anthropic's signed
binary (on Linux, where there are no code signatures, bind the account and host instead, see
[Bindings](#bindings-for-attached-agents)):

```sh
agent-tag issue --owner "Platform team" --agent dev-assistant --kind claude-code \
    --this-user --signer "Anthropic, PBC" --launch attach:claude-code --ttl 90d
# issued agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
```

Generate the managed configuration and install it as an administrator:

```sh
agent-tag integrate claude-code --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 \
    --managed --bin /usr/local/bin/agent-tag --out ./claude
# wrote ./claude/managed-settings.json   -> /etc/claude-code/managed-settings.json
# wrote ./claude/agent-tag-claude-wrapper, ./claude/vscode-settings.json (optional, see wrap)
```

The managed settings run `agent-tag attach` on every `SessionStart` and set
`allowManagedHooksOnly`, so users cannot remove the hook. Start Claude Code, then:

```sh
agent-tag list
# TAG ID                                                  OWNER          AGENT          COMMAND  LAUNCH              PID    STARTED               STATE
# agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815  Platform team  dev-assistant  claude   attach:claude-code  41234  2026-12-04T10:00:00Z  attached
```

The launch log has an `attach` record with the agent's process id and start time and Claude
Code's session id. Reconcile your EDR export to verify it (see [Reconcile](#reconcile)).

Besides the session-start hook, `integrate --audit` adds the agent's tool hooks, which run `agent-tag
hook` before and after every tool call and write an action log ([Action audit](audit.md)).

## How attach works

1. **Hook input.** `attach` reads the first JSON value the agent writes on the hook's stdin (at
   most 1 MiB, waiting at most 2 seconds for it, not for the end of stdin) and keeps only the
   session id (`session_id`, or `sessionId` for Copilot CLI's camelCase events). It does not read
   stdin from a terminal.
2. **The agent.** It walks up the processes above itself, at most 16, and stops at a parent that
   started after its child (a reused process id). The agent is:
   - for `--agent` with a kind the [catalog](../catalog/README.md) knows (`claude-code`, `codex`,
     `gemini-cli`, `copilot-cli`, `opencode`, ...), or without `--agent`: the nearest process the
     catalog recognizes as that kind (any kind without `--agent`), by image name or, for agents
     that run on Node or Bun, by command line;
   - for another kind (`cursor`, whose agent runs inside the editor, or your own): the nearest
     process that is not a shell or a command runner such as `timeout`, `nohup` or `sudo`, under
     its catalog kind when the catalog recognizes it (`cursor-agent` for Cursor's command line
     agent).
3. **The tag.** `--tag <id>` or, without it, the machine policy's `default_tags` entry for the
   agent kind and the account (see [Machine policy](#machine-policy)).
4. **Verification.** Exactly as `run`: signature, trusted key, validity, host, revocation, machine
   policy rules, then the bindings: the account running the hook, the agent's executable image
   (its SHA-256 and code signature, read only when the tag has such a binding), and the launch
   mode `attach:<kind>`.
5. **Configuration gate.** For a session that is not attached yet, `attach` reads the agent's
   hooks, MCP servers, skills and rules files (your account's and the project's, the project taken
   from the hook input's `cwd`) and compares them with the signed allow-lists: `--config-gate report`
   (default) records what no list approves in a `config-findings` record; `--config-gate refuse`, the
   machine policy's `config_gate` or a tag with `config: approved` stop the attach (no tag, no marker,
   a `refused` record with the reason `config`, exit status 2 whatever `--fail-closed` says). A hook
   that exits 2 does not stop most agents from starting, so this makes the session untagged and
   visible; start the agent with `run` or `wrap` to keep it from starting at all
   ([the launch gate](inventory.md#the-launch-gate)).
6. **Records.** A marker `<tag id>.<agent pid>.json` in the marker directory, with `launch`,
   `agent_pid`, `agent_start` and `session_id`, and an `attach` record in the launch log with the
   same facts plus the attach process's own id and start time. A later hook of the same session
   (or `UserPromptSubmit` under fail-closed) re-verifies the tag and records nothing new; a new
   session in the same process (`/clear`) is recorded again. Markers of exited agents (or of a
   process id another process now has) are removed by the next attach and by `list --prune`.
7. **Response.** Nothing on stdout, exit status 0. Agents read hook stdout as context (Claude
   Code, Codex) or as JSON (Gemini CLI, Cursor), so `attach` never writes to it. A failure is a
   `note:` on stderr and exit status 0: the session goes on untagged. With `--fail-closed`, or
   `attach_fail_closed` in the machine policy, a failure is exit status 2, which blocks the
   hooked event where the agent lets that event be blocked.

`attach` targets 100 ms, process start included; CI fails an agent whose hook takes more than a
second, because a shared runner cannot hold a 100 ms limit. Hashing a large
agent binary for a `sha256:` binding, or reading its signature on macOS for a `signer:` binding,
takes longer; it happens once per agent process, because later hooks reuse the hash from the
marker.

## Which agents can be tagged this way

`agent-tag integrate <agent> --tag <id> [--managed] [--fail-closed] [--os linux|darwin|windows]
[--bin <path>] [--out <dir>]` prints, or writes into `--out`, the files for one agent, each with
where it goes and what it enforces. `--bin` is the path of agent-tag on the target machines
(default: the running executable when `--os` is this machine's). `agent-tag catalog show <kind>`
prints the same statement for one agent: its hook, whether it is enforced and every way around it.

Every agent in the [catalog](../catalog/README.md) is in this table, and a test fails for an agent
that is missing from it. **Enforced** means that, per the vendor's documentation, an
administrator-owned file forces the hook and a user cannot remove it. **no** means a user, a
project or the agent itself can switch the hook off, or no machine-wide level exists: an attached
session is then a claim, not a gate. `--managed` is refused (with the reason) for an agent that has
no machine-wide place for hooks.

<!-- GENERATED BEGIN md-attach-table: written from internal/integrate/support.go and the catalog (go run ./cmd/rulegen) -->
| Agent | Hook or plugin | Event | `integrate` | `--managed` | Enforced | Fail-closed |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Code | hook | `SessionStart` | `claude-code` | yes | yes, per vendor docs | yes |
| Codex CLI | hook | `SessionStart` | `codex` | yes | yes, per vendor docs | yes |
| Gemini CLI | hook | `SessionStart` | `gemini-cli` | yes | **no** | no |
| GitHub Copilot CLI | hook | `sessionStart` | `copilot-cli` | yes | yes, per vendor docs | no |
| Antigravity CLI | hook | `SessionStart` | `antigravity` | no | **no** | no |
| OpenCode | plugin | `session.created` | `opencode` | yes | yes, per vendor docs | no |
| Cursor CLI agent | hook | `sessionStart` | `cursor` | yes | **no** | no |
| Aider | none | - | - | - | - | - |
| Goose | hook | `SessionStart` | `goose` | no | **no** | no |
| Crush | hook | `SessionStart` | `crush` | yes | **no** | no |
| Amp | plugin | `session.start` | `amp` | no | **no** | no |
| Cline | hook | `TaskStart` | `cline` | no | **no** | no |
| Continue | none | - | - | - | - | - |
| Roo Code | none | - | - | - | - | - |
| Kiro CLI | hook | `SessionStart` | `kiro` | no | **no** | yes |
| Qwen Code | hook | `SessionStart` | `qwen-code` | yes | **no** | no |
| Windsurf (Devin Desktop and Devin CLI) | hook | `SessionStart` | `windsurf` | no | **no** | yes |
| Droid | hook | `SessionStart` | `droid` | yes | yes, per vendor docs | no |
| Mistral Vibe | hook | `session_start` | `mistral-vibe` | no | **no** | no |
| Kimi Code CLI | hook | `SessionStart` | `kimi-cli` | yes | yes, per vendor docs | no |
| VS Code (GitHub Copilot agent mode) | none | - | - | - | - | - |
| Ollama | none | - | - | - | - | - |
| LM Studio | none | - | - | - | - | - |
| llama.cpp server (llama-server) | none | - | - | - | - | - |
| vLLM | none | - | - | - | - | - |
| Jan | none | - | - | - | - | - |
| GPT4All | none | - | - | - | - | - |
<!-- GENERATED END md-attach-table -->

Agents without a hook or plugin (Aider, Continue, Roo Code, ...) can still be tagged by what starts
them: `agent-tag run` or `agent-tag wrap` in front of the command (a shell alias, a launcher
script, an IDE's process wrapper setting), or `scan` and `reconcile`, which report them as
`untagged`. Such a wrapper is bypassed by running the agent's own binary or script directly, which
is why a hookless agent can never be enforced from the agent's side.

The agents whose hook an administrator can enforce, per their documentation, are Claude Code,
Codex, GitHub Copilot CLI, OpenCode, Droid and Kimi Code. Droid and Kimi Code were added in
version 24 and, like the others, are **not live-tested**. For every other agent a user can remove
the hook or start the agent in a mode that skips it: the bypasses are listed per agent below and
in `agent-tag catalog show`.

### Managed files, generated and verified

For Claude Code and Codex, `agent-tag managed generate` writes the whole administrator-owned file (the hooks of
`integrate --managed --audit` plus the ban on the bypass mode), and `agent-tag managed verify` reports a machine where
it is missing, weaker or changed: see [Managed settings](managed.md).

### Managed configuration in detail (the first agents)

| Agent | What `--managed` generates | Enforced | Fail-closed | OpenTelemetry |
| --- | --- | --- | --- | --- |
| Claude Code (`claude-code`) | `managed-settings.json`: a `SessionStart` hook in exec form (no shell), `allowManagedHooksOnly: true`, `env` with `OTEL_RESOURCE_ATTRIBUTES`. On Linux and macOS also a wrapper script for the VS Code extension | Yes, per vendor docs: managed hooks run, user, project and plugin hooks are blocked, only managed settings can disable managed hooks | Yes, through a second hook on `UserPromptSubmit`, where exit 2 blocks the prompt (`SessionStart` cannot block a session) | Documented; set through managed `env` |
| Codex (`codex`) | `requirements.toml`: `allow_managed_hooks_only = true`, `[features] hooks = true`, a `SessionStart` hook | Yes, per vendor docs: user, project, session and plugin hooks are skipped; managed hooks need no review. The IDE extension and desktop app share the layers; enforcement there is not verified | Yes, through `UserPromptSubmit` (a failing `SessionStart` hook is only reported) | No config key; environment support not verified |
| GitHub Copilot CLI (`copilot-cli`) | A policy hook file in `/etc/github-copilot/policy.d/` (Windows `C:\ProgramData\GitHub\Copilot\policy.d\`) | Yes, per vendor docs: policy hooks load first, `disableAllHooks` does not disable them, end users cannot modify them | No: `sessionStart` cannot block and hook timeouts are fail-open | Reported (second-hand) |
| Gemini CLI (`gemini-cli`) | The system `settings.json` with a `SessionStart` hook | **No**: a user can disable the hook by name in `hooksConfig.disabled`, point `GEMINI_CLI_SYSTEM_SETTINGS_PATH` elsewhere, and hooks do not run in untrusted folders | No: `SessionStart` is advisory | Own telemetry settings |
| Cursor (`cursor`) | The system `hooks.json` with a `sessionStart` hook | **No**: `sessionStart` is fire-and-forget, users with administrator rights can remove the file, and it is not dispatched in ACP or cloud agents | No | No client-side OpenTelemetry |
| OpenCode (`opencode`) | A server plugin (`index.ts`, OpenCode 2.x API) and a system `opencode.json` that loads it | Yes, per vendor docs: managed settings (`/etc/opencode`, `/Library/Application Support/opencode`, `%ProgramData%\opencode`) have the highest precedence, so users and projects cannot override them. The plugin API it targets is not verified | No | Documented, on the background service (`opencode service set env`) |

Without `--managed` it generates the per-user file (`~/.claude/settings.json`,
`~/.codex/hooks.json`, `~/.gemini/settings.json`, `~/.copilot/hooks/agent-tag.json`,
`~/.cursor/hooks.json`, an OpenCode user plugin), which tags the sessions of users who keep it and
enforces nothing. Codex asks users to review and trust such hooks before they run.

Notes per agent:

- **Claude Code.** The exec form (`command` plus `args`) needs Claude Code 2.1.139 or later and
  makes `agent-tag attach` a direct child of `claude`. Managed `env` replaces an
  `OTEL_RESOURCE_ATTRIBUTES` the user sets; merge your own attributes into the generated value.
  Claude Code removes `OTEL_*` variables from the processes it starts, hooks and tools included.
  `--header` also puts `X-Agent-Tag: <signed tag>` into `ANTHROPIC_CUSTOM_HEADERS`: the settings
  file then holds a replayable credential every local user can read, sent to whatever
  `ANTHROPIC_BASE_URL` points to. Use it only with a gateway you control.
- **Codex.** Hooks run through `$SHELL -lc` (Unix) and `%COMSPEC% /C` (Windows), so `attach`
  is a grandchild of `codex`; it skips the shell. Quoting of a Windows path with spaces through
  `cmd.exe` is not verified; if the hook does not start, install agent-tag at a path without
  spaces.
- **Copilot CLI.** VS Code agent mode shares Copilot's hook harness, so the policy hook may run
  there too. No Copilot CLI process is above it then, so `attach` finds no agent and changes
  nothing: an agent built into the editor is not tagged.
- **Cursor.** The editor's agent runs inside the editor, so `attach --agent cursor` attaches to
  the editor process that ran the hook (launch mode `attach:cursor`), or to `cursor-agent` when
  the command line agent runs it (`attach:cursor-agent`). Issue the tag with `--launch attach` to
  allow both. Vendor pages now also describe a renamed product with a new terminal app and a
  different hook layout; that app is not covered.
- **OpenCode.** OpenCode has no command hooks. The generated plugin runs `agent-tag attach` on
  `session.created` from inside the OpenCode server process, which `attach` finds as the agent.
  OpenCode 1.x plugins do not run in 2.x; the plugin targets the 2.x API and is not verified.
  The vendor's configuration page says managed settings have the highest precedence, so users and
  projects cannot override them; that is why `--managed` counts as enforced.

### The agents added in version 24

Version 23 added their catalog entries and version 24 added the hook generation, read from each
project's documentation and source on 2026-12-05. Per-user files (`~/.kiro/hooks/agent-tag.json`,
`~/.qwen/settings.json`, ...) tag the sessions of users who keep them. Where the table above says
`--managed: no`, `integrate --managed` stops with the reason, because a file in a user's home
directory is the only place the agent reads: install it per account (for new accounts, from
`/etc/skel`) with your configuration management.

- **Goose** (`goose`). A plugin: `plugin.json` and `hooks/hooks.json` under
  `~/.agents/plugins/agent-tag/`. Hooks run with `sh -c` on every OS, so Windows needs `sh` (Git for
  Windows) or the hook fails open. A `disabledPlugins` setting, a project plugin of the same name or
  `GOOSE_PATH_ROOT` turns it off. Goose honours `OTEL_RESOURCE_ATTRIBUTES`.
- **Crush** (`crush`). A `hooks` member in `crush.json` (user: `~/.config/crush/crush.json`; machine:
  `/etc/crush/crush.json`, Unix only). The system file has the **lowest** priority, `crush --clean`
  skips every configuration and `CRUSH_GLOBAL_CONFIG` moves it, so even the machine-wide file is
  bypassable. Hooks run in Crush's embedded POSIX shell on every OS.
- **Kiro CLI** (`kiro`). `~/.kiro/hooks/agent-tag.json`. Kiro CLI 3 is the single `kiro-cli` binary;
  the Kiro IDE is another product whose `SessionStart` hooks were reported not to run, so it is not
  covered. Kiro has no administrator-owned hook level. `--fail-closed` adds the attach on
  `UserPromptSubmit`, where exit status 2 blocks the prompt (Kiro CLI 3.7 or later).
- **Qwen Code** (`qwen-code`). A Claude-style `hooks` member in `settings.json` (user, or the system
  file in `/etc/qwen-code`). Qwen Code has no binary of its own, so the catalog finds it by command
  line (`@qwen-code/qwen-code`, or its standalone `qwen-code/lib/cli.js`). `--safe-mode`, `--bare`,
  `disableAllHooks` and `QWEN_CODE_SYSTEM_SETTINGS_PATH` all get around it.
- **Cline** (`cline`). An executable file named `TaskStart` in `~/.cline/hooks`, for the CLI only
  (the VS Code extension runs inside the editor's extension host and has no process of its own). The
  CLI starts the hook detached and never waits for it, hooks are switched off in `--yolo` runs (the
  default of one-shot and piped runs), and the hook has to print `{}`, which the script does after
  `attach`.
- **Amp** (`amp`). A TypeScript plugin, `~/.config/amp/plugins/agent-tag.ts`, that spawns
  `agent-tag attach` on `session.start`. Amp has no command hooks; the plugin API and the spawn call
  are not verified against a live Amp, and a project plugin of the same name takes precedence.
- **Droid** (`droid`). `~/.factory/hooks.json`, or with `--managed` the `hooks` member of the
  system-managed `settings.json` (`/etc/factory`, `/Library/Application Support/Factory`,
  `C:\Program Files\Factory`), which the vendor documents as authoritative and not weakenable by
  users. An organization's `allowManagedHooksOnly` drops user hooks, so use `--managed` there.
- **Kimi Code** (`kimi-cli`). A `[[hooks]]` table in `config.toml` (user: `~/.kimi-code`; managed:
  `/etc/kimi/code`, `/Library/Application Support/Kimi/Code`, `C:\Program Files\Kimi\Code`). Managed
  hooks run before user hooks and users cannot disable them; on Linux and macOS the managed file
  must be owned by root and not group-writable, or Kimi Code skips it. The archived Python
  `kimi-cli` (now `kimi-legacy`) reads `~/.kimi/config.toml` and is not covered.
- **Mistral Vibe** (`mistral-vibe`). `~/.vibe/hooks.toml`. A hook's stdout must be empty or a JSON
  object, or the hook counts as failed; `attach` writes nothing to stdout. The hook runs under the
  `vibe-app-server` Python process, a child of `vibe-rs`, which `attach` finds as the agent.
- **Antigravity CLI** (`antigravity`). `~/.gemini/config/hooks.json`. Hooks answer with a JSON object
  on stdout, so the command prints `{}` after `attach`. No administrator-owned location, trust gate
  or lock is documented; hooks in the CLI's `settings.json` are silently not loaded.
- **Windsurf** (`windsurf`, now Devin Desktop and the Devin CLI). The `hooks` member of
  `~/.config/devin/config.json`. The agent is the `devin` harness; the editor's own names stay on
  the catalog's editor list. Exit status 2 on `SessionStart` refuses the session locally, so
  `--fail-closed` is a gate here: the only agent where a session start itself can be stopped.
- **Not hookable:** Aider (no hook, no plugin API, no administrator level), Continue (the CLI's hook
  engine exists, but no released version calls it) and Roo Code (an editor extension without hooks,
  archived upstream).

## Machine policy

Two `policy.json` members (spec section 9) serve attach:

```json
{
  "v": 1,
  "default_tags": [
    {"kind": "claude-code", "users": ["uid:1001"], "tag": "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"},
    {"kind": "*", "tag": "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002"}
  ],
  "attach_fail_closed": true
}
```

- `default_tags`: the tag `attach` (and `wrap`) use when given none. The first entry whose `kind`
  is the agent's kind or `*`, and whose `users` (binding syntax: `uid:`, `sid:`, `user:`, `upn:`)
  match the account or are empty, wins. With default tags one managed configuration can tag every
  user's sessions with that user's tag: generate it with `integrate` and remove `--tag` from the
  command. The tag id is then not on the attach command line; EDR sees the attach, and the launch
  log (or reconcile) supplies the tag.
- `attach_fail_closed`: a failure exits with status 2, as `--fail-closed` does. It only blocks
  where the agent's hook can block (see the table above).

A policy that a non-administrator can write is refused, and `attach` then treats every failure as
fail-closed.

## Bindings for attached agents

An attach is checked like a launch, against the process `attach` found:

- `--launch attach:<kind>` allows only attaches to that kind; `--launch attach` allows any kind.
  A tag for `run` only is refused by `attach` and `wrap`.
- `--this-user`, `--user`: the account that runs the hook, which is the agent's.
- `--signer`, `--exe team:`: the agent's executable. Claude Code is signed "Anthropic, PBC" on
  Windows and team `Q6L2SF6YDW` on macOS (catalog sources, not checked on live endpoints).
- `--exe-file`, `--exe sha256:`: the agent's executable by hash. Agents update themselves often,
  and each update changes the hash; prefer signer bindings where the operating system has them.
  Agents that run on Node or Bun (Gemini CLI, npm installs) run as the interpreter, so a hash
  binding would name the interpreter.
- `--host`: as for `run`.

## wrap

`agent-tag wrap [--tag <id>] [--] <agent binary> [args...]` is `run` for process wrapper
settings: it starts the binary with its arguments unchanged, as its child, under launch mode
`wrap`. Without `--tag` it takes the machine policy's default tag for the agent kind the catalog
recognizes by the binary's name.

The Claude Code VS Code extension has such a setting, `claudeCode.claudeProcessWrapper`: it starts
the wrapper with the bundled `claude` binary's path and its arguments. The setting takes a single
executable, so `integrate claude-code` writes a two-line script for Linux and macOS:

```sh
#!/bin/sh
exec '/usr/local/bin/agent-tag' wrap --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- "$@"
```

and the setting that points to it. With a wrapper set the extension skips its update check and
some features (reported in Claude Code issues). On Windows no wrapper is generated: a `.cmd`
script may not start from the extension. The managed `SessionStart` hook covers the extension
anyway, because it runs the same `claude` binary. Codex's IDE setting `chatgpt.cliExecutable` is
documented as development-only, so `integrate` does not use it.

## OpenTelemetry

`run` and `wrap` merge these resource attributes into `OTEL_RESOURCE_ATTRIBUTES` for the agent:

| Attribute | Value |
| --- | --- |
| `agent_tag.id` | the tag id |
| `agent_tag.kid` | the tag's key fingerprint |
| `agent_tag.launch_id` | the launch id, as in the marker and the launch log |
| `gen_ai.agent.id` | the tag id, the agent's stable identifier ([OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai), stability "development") |
| `gen_ai.agent.name` | the tag's agent name (same conventions) |

Attributes already in the variable are kept as they are, in order, and a `gen_ai.agent.id` or
`gen_ai.agent.name` that is already set wins. Inherited `agent_tag.*` attributes are replaced: they belong to an outer
launch. Values are percent-encoded outside the RFC 3986 unreserved characters; the specification
requires it for `,` and `=`. `--no-otel` leaves the variable alone.

`attach` cannot change the environment of an agent that is already running. For attached agents
the attributes (without a launch id) come from the configuration `integrate` generates: Claude
Code's managed `env`, and the `opencode service set env` command it prints for OpenCode.

## Reconcile

`agent-tag reconcile` treats an attach as lineage evidence (see [reconcile.md](reconcile.md)):

- A process whose command line is `... attach ... --tag <id>` (or `agent-tag attach` without a
  tag, whose tag the launch log names) claims the tag for the agent above it. The agent is found
  the way `attach` finds it, along the parents the telemetry recorded, or the process the launch
  log's `attach` record names, if that process is among them.
- The claim is checked like a launch: the attach process must run a genuine agent-tag build; the
  tag's validity and revocation are judged as of the attach; the bindings are checked against the
  agent process the EDR recorded, with launch mode `attach:<kind>` (the kind the catalog gives
  the recorded agent).
- The agent and every process it starts get the verdict. The attach process has its own row, role
  `launcher`, and every row has `launch` (`run`, `wrap` or `attach:<kind>`).
- Several attaches of one agent: the first that holds decides; the others are notes on the agent.
  An attach to an agent that `run` or `wrap` started does not change that launch's verdict, and
  is noted on the agent when it does not hold or claims another tag.
- An attach known only from the launch log is `launcher-not-genuine`, as a launch is.

The EDR rules in [rules/](../rules/) match one process event at a time and do not look at a
process's children, so the untagged-agent rules still flag an attached agent. Reconcile verdicts, joined in your SIEM, are what separate them
(detection content that uses them is planned, see the [roadmap](roadmap.md)).

## Limits

- **A hook is a claim until it is enforced.** Where the agent cannot enforce its hooks (Gemini
  CLI, Cursor, Antigravity, Goose, Crush, Amp, Cline, Kiro, Qwen Code, Windsurf, Mistral Vibe, VS
  Code agent mode, and every per-user file), a user can remove the hook, and an attached session
  proves only that the hook ran. Where it can (Claude Code, Codex, Copilot CLI, OpenCode, Droid and
  Kimi Code, per their documentation), a user still cannot be stopped from running another copy of
  the agent with a different configuration directory or an older version; reconcile reports such an
  agent as `untagged`.
- **Agents without any hook** (Aider, Continue, Roo Code) cannot be attached at all: only a wrapper
  in front of them, or `reconcile` reporting them as `untagged`, covers them.
- **Same-user code is you.** Code running as your account can run `agent-tag attach` itself,
  below your agent, with your tag. Reconcile can only establish that a genuine attach ran below
  the bound agent binary, as the bound account, on the bound host.
- **Fail-closed blocks prompts, not sessions** (with one exception). Fail-closed for Claude Code,
  Codex and Kiro blocks each prompt until an attach succeeds. Windsurf (Devin) lets exit status 2
  on `SessionStart` refuse the session itself.
- **Agents inside editors, browsers and clouds** are not processes `attach` can find, except as
  the editor process itself.
- **`agent-tag scan` cannot verify an attach.** The attach process is gone before any process
  table snapshot, and the launch log record that names it is self-reported, so scan and watch
  report an attached agent as `claim-invalid` (`launcher-not-genuine`), saying why. Only
  telemetry that records process starts, through `reconcile`, verifies it
  ([scan.md](scan.md#what-scan-cannot-verify)).
- **Not live-tested.** Hook inputs, configuration paths and enforcement come from vendor
  documentation read on 2026-12-04 and, for the agents of version 24, 2026-12-05. Vendors change
  them often.

## Validation

What CI checks, on Linux, macOS and Windows unless noted:

- **Contract tests** (`e2e/attach_test.go`): the documented hook input of every agent
  ([e2e/testdata/hooks](../e2e/testdata/hooks/README.md)) is fed to `attach` below a process
  named like the agent, through `sh -c` for the agents that use a shell (Linux and macOS). It
  must exit 0 within a second (the target is 100 ms) with empty stdout and stderr, write one `attach` record and marker per
  session, and `list` must show the agent `attached`, then `stale` once it exits. An agent that
  runs under an interpreter (Qwen Code) is started as `node` with its package path on the command
  line, so the test also covers the catalog's command line markers.
- **Catalog and support** (`internal/integrate`): every catalog agent has an attach statement in
  `support.go`, `--managed` is refused exactly where the agent has no machine-wide level, a plan is
  `Enforced` exactly where the statement says so, and `--fail-closed` is accepted exactly where it
  blocks something.
- **Detection content** (`rules`): the rules are what `go run ./cmd/rulegen` writes from the
  catalog, so an agent that is in the catalog is in every "known agent without a tag" rule. On the
  Windows runner `TestSysmonChainsaw` starts one untagged fake of **every** catalog agent that has
  a `.exe` name and requires the Sigma rule to fire for each.
- **Refusals**: a tag for another kind, an unknown tag, no agent above the hook; fail-open and
  fail-closed exit statuses; default tags and `attach_fail_closed` from a machine policy.
- **Reconcile**: a fake agent attaches from its hook; an EDR export built from the recorded facts
  verifies it and its MCP child, and reports an agent without the hook as `untagged`, a fake
  attach as `launcher-not-genuine` and a run-only tag as `binding-mismatch:launch`.
- **wrap**: arguments reach the binary unchanged; `OTEL_RESOURCE_ATTRIBUTES` is merged with a
  pre-existing value.
- **Generated configuration** (`internal/integrate`, `scripts/validate-integrations.sh`, Linux):
  snapshots of every agent's files; Claude Code settings validate against the published schema
  `https://json.schemastore.org/claude-code-settings.json`; Codex `requirements.toml` parses and
  sets `allow_managed_hooks_only = true`; every JSON file parses.

## Manual validation checklist

Hooks need a signed-in agent session, which CI does not have. Before you rely on attach, check it
once per agent and version on a test machine. Run each step and compare with the expected result.

### Claude Code

1. `claude --version` is 2.1.139 or later (exec form hooks).
2. Issue a tag with `--launch attach:claude-code --this-user`, then
   `agent-tag integrate claude-code --tag <id> --managed --out ./cc` and install
   `managed-settings.json` (as an administrator) at the path `integrate` printed.
3. Start `claude` in a terminal. Expected: no hook error is shown, and `agent-tag list` shows the
   tag with `LAUNCH attach:claude-code`, `STATE attached`, and `PID` the `claude` process (check
   with `ps -o pid,ppid,comm` or Task Manager).
4. The launch log has one `attach` record whose `session_id` is the session id in
   `~/.claude/projects/.../<session>.jsonl`.
5. `/clear` in the session. Expected: a second `attach` record, same `agent_pid`, new
   `session_id`.
6. Add a user hook to `~/.claude/settings.json` that writes a file on `SessionStart`. Expected:
   the file is not written (`allowManagedHooksOnly`).
7. Fail-closed: regenerate with `--fail-closed`, install, revoke the tag (`agent-tag revoke`, then
   `pull` where needed), start `claude` and type a prompt. Expected: the prompt is blocked and
   the `not attached:` reason is shown.
8. OpenTelemetry: with `CLAUDE_CODE_ENABLE_TELEMETRY=1` and `OTEL_METRICS_EXPORTER=console`,
   the exported resource carries `agent_tag.id`.
9. VS Code extension (Linux, macOS): install the wrapper script and setting. Start a session.
   Expected: `agent-tag list` shows `LAUNCH wrap` for the extension's `claude`, and the
   extension works normally.
10. Reconcile an EDR export of the session (or Sysmon / osquery on the test machine) with the
    launch log. Expected: `claude` is `verified` with `launch attach:claude-code`.

### Codex

1. `codex --version` is 0.124.0 or later (stable hooks, managed `requirements.toml` hooks).
2. Issue a tag with `--launch attach:codex --this-user`, then
   `agent-tag integrate codex --tag <id> --managed --out ./codex` and install `requirements.toml`
   (merged into an existing one) at the path `integrate` printed.
3. Start `codex`. Expected: no failed-hook message; `/hooks` lists the managed hook as trusted by
   policy; `agent-tag list` shows `LAUNCH attach:codex`, `STATE attached`, `PID` the `codex`
   process (not the shell).
4. The launch log's `attach` record has Codex's session id.
5. Add a hook to `~/.codex/hooks.json`. Expected: it does not run (`allow_managed_hooks_only`).
6. Fail-closed: regenerate with `--fail-closed`, install, revoke the tag, start `codex` and send
   a prompt. Expected: the prompt is blocked with the `not attached:` reason.
7. Repeat steps 3 and 4 in the Codex IDE extension and the desktop app, which share the
   configuration layers; enforcement there is not verified by any document.
8. On Windows, check that the hook starts with agent-tag installed under `C:\Program Files`
   (a path with a space); if it does not, install it at a path without spaces.
