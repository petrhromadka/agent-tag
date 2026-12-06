# Agent catalog

[`agents.json`](agents.json) lists the AI agent products that agent-tag knows: how to recognize each
one in process telemetry, where it is installed, which model hosts it calls, and how a tag can get
to it. It is used in three places:

- `agent-tag reconcile` reports a process the catalog recognizes, outside any agent-tag launch, as
  an `untagged` agent ([docs/reconcile.md](../docs/reconcile.md)), and so do `agent-tag scan` and
  `watch` ([docs/scan.md](../docs/scan.md)). The catalog is embedded in the binary;
  `--catalog <file>` on these commands reads another file of the same format instead.
- The detection rules in [rules/](../rules/) list the same process names, command-line markers,
  shims and model hosts. **They are generated from this file** (`go run ./cmd/rulegen`), and
  `go test ./rules` fails when a rule file differs from what the generator writes.
- `agent-tag attach` and `agent-tag integrate` use it to find the agent above a hook
  ([docs/attach.md](../docs/attach.md)).

You read it with `agent-tag catalog` (see [docs/catalog.md](../docs/catalog.md)):

```sh
agent-tag catalog                      # every agent, with how it can be attached
agent-tag catalog search python        # the agents with a term in a name, process, package, host or path
agent-tag catalog show goose           # install paths, hosts, bypasses and sources of one agent
agent-tag catalog --attach --json      # the agents with a hook, for scripts
```

The facts come from each project's own documentation and source, read on 2026-12-04 and
2026-12-05, and the sources are named per agent (and per install path). They have **not** been
checked against live endpoints, with a few measured exceptions that say so. Install paths, binary
names and signers change between releases, so confirm them on your own fleet.

## Agents

<!-- GENERATED BEGIN md-agents-table: written from agents.json (go run ./cmd/rulegen) -->
| Kind | Agent | Class | Process names | Command-line markers | Model hosts of its own | Attach |
| --- | --- | --- | --- | --- | --- | --- |
| `claude-code` | Claude Code | cli | `claude`, `claude.exe` | `@anthropic-ai/claude-code` | `api.anthropic.com` | hook, enforced |
| `codex` | Codex CLI | cli | `codex`, `codex.exe` | `@openai/codex` | `api.openai.com`, `chatgpt.com` | hook, enforced |
| `gemini-cli` | Gemini CLI | cli | `gemini`, `gemini.exe` | `@google/gemini-cli` | `cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com` | hook, bypassable |
| `copilot-cli` | GitHub Copilot CLI | cli | `copilot`, `copilot.exe` | `@github/copilot` | `*.githubcopilot.com`, `copilot-proxy.githubusercontent.com` | hook, enforced |
| `antigravity` | Antigravity CLI | cli | `agy`, `agy.exe` | - | `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `generativelanguage.googleapis.com`, `businessaicode.googleapis.com`, `businessaicode.us.rep.googleapis.com`, `businessaicode.eu.rep.googleapis.com` | hook, bypassable |
| `opencode` | OpenCode | cli | `opencode`, `opencode.exe`, `opencode2`, `opencode2.exe` | `opencode-ai`, `@opencode/cli` | `opencode.ai` | plugin, enforced |
| `cursor-agent` | Cursor CLI agent | cli | `cursor-agent`, `cursor-agent.exe` | `cursor-agent` | `api2.cursor.sh`, `api5.cursor.sh`, `*.api5.cursor.sh` | hook, bypassable |
| `aider` | Aider | cli | - | `-m aider`, `aider-chat/bin/` | - | none (run, wrap) |
| `goose` | Goose | cli | `goose`, `goose.exe` | - | - | hook, bypassable |
| `crush` | Crush | cli | `crush`, `crush.exe` | `@charmland/crush`, `run-crush.js` | `hyper.charm.land` | hook, bypassable |
| `amp` | Amp | cli | `amp`, `amp.exe` | `.amp/bin/amp`, `@ampcode/cli`, `cli-wrapper.cjs` | `ampcode.com` | plugin, bypassable |
| `cline` | Cline | cli | `cline`, `.cline`, `cline.exe` | `--cline-hub-daemon`, `@cline/cli-`, `node_modules/cline/bin/cline` | `api.cline.bot` | hook, bypassable |
| `continue` | Continue | cli | `continue-binary`, `continue-binary.exe` | `@continuedev/cli/dist/cn.js` | `api.continue.dev` | none (run, wrap) |
| `roo-code` | Roo Code | extension | - | `.roo/cli/bin/roo` | - | none (run, wrap) |
| `kiro` | Kiro CLI | cli | `kiro-cli`, `kiro-cli.exe`, `kiro-cli-chat`, `kiro-cli-term` | - | `runtime.us-east-1.kiro.dev`, `runtime.eu-central-1.kiro.dev`, `q.us-east-1.amazonaws.com`, `q.eu-central-1.amazonaws.com` | hook, bypassable |
| `qwen-code` | Qwen Code | cli | - | `@qwen-code/qwen-code`, `qwen-code/lib/cli.js`, `.local/lib/qwen-code/`, `qwen-code/node/` | - | hook, bypassable |
| `windsurf` | Windsurf (Devin Desktop and Devin CLI) | desktop | `devin`, `devin.exe` | `extensions/windsurf/devin/bin/devin`, `.local/bin/devin` | `api.devin.ai`, `app.devin.ai`, `*.codeium.com` | hook, bypassable |
| `droid` | Droid | cli | `droid`, `droid.exe` | `node_modules/droid/bin/droid`, `@factory/cli-` | `api.factory.ai`, `api.eu.factory.ai` | hook, enforced |
| `mistral-vibe` | Mistral Vibe | cli | `vibe-rs`, `vibe-rs.exe` | - | `api.mistral.ai` | hook, bypassable |
| `kimi-cli` | Kimi Code CLI | cli | `kimi`, `kimi.exe`, `kimi-legacy`, `kimi-legacy.exe` | `@moonshot-ai/kimi-code`, `.kimi-code/bin/kimi`, `kimi_cli` | `api.kimi.com`, `auth.kimi.com` | hook, enforced |
| `vscode` | VS Code (GitHub Copilot agent mode) | editor | - | - | - | none (run, wrap) |
| `copilot-cloud-agent` | GitHub Copilot cloud agent | cloud | - | - | - | none (cloud agent: no process on an endpoint) |
| `cursor-cloud-agent` | Cursor Cloud Agents | cloud | - | - | - | none (cloud agent: no process on an endpoint) |
| `devin` | Devin | cloud | - | - | - | none (cloud agent: no process on an endpoint) |
| `jules` | Jules | cloud | - | - | - | none (cloud agent: no process on an endpoint) |
| `codex-cloud` | Codex cloud | cloud | - | - | - | none (cloud agent: no process on an endpoint) |
| `ollama` | Ollama | runner | `ollama`, `ollama.exe` | - | - | none (run, wrap) |
| `lm-studio` | LM Studio | runner | `lms`, `lms.exe`, `llmster`, `llmster.exe`, `LM Studio`, `LM Studio.exe`, `lm-studio` | - | - | none (run, wrap) |
| `llama-server` | llama.cpp server (llama-server) | runner | `llama-server`, `llama-server.exe` | - | - | none (run, wrap) |
| `vllm` | vLLM | runner | `vllm` | `bin/vllm serve`, `vllm.entrypoints.openai.api_server`, `vllm.entrypoints.cli.main serve` | - | none (run, wrap) |
| `jan` | Jan | runner | `Jan`, `Jan.exe` | - | - | none (run, wrap) |
| `gpt4all` | GPT4All | runner | `gpt4all`, `gpt4all.exe` | - | - | none (run, wrap) |
<!-- GENERATED END md-agents-table -->

Editors are not listed as agents by their process names: the Cursor editor (`Cursor.exe`), the
Antigravity IDE, Windsurf's editor and VS Code are editors, not launched agents, and listing their
process names would flag every IDE session. VS Code has an entry of class `editor` with no process
names, only so that the configuration files of its agent mode have a place (see [config](#config)). They are in `editors`, which the LLM-egress rules leave alone. Agents that live inside an
editor (`class` `extension`, like Roo Code) have no process names for the same reason. Cursor's newer
`agent` command is not listed either, because the name is too generic.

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
| `llm_api_domains` | Further model API hosts (`host`, `provider`, `source`) of a catalog file. The built-in catalog lists none: the providers' hosts are in the [endpoint catalog](#the-endpoint-catalog) (`endpoints.json`), which the LLM-egress rules and `reconcile`'s network join read. |
| `browsers` | Process names of web browsers, including the helper processes that make their connections. The LLM-egress rules leave them alone: a person using a chat website is not an agent. |
| `editors` | Process names of editors with built-in AI features (VS Code, Cursor, Windsurf, Antigravity, Zed, JetBrains IDEs), including their extension hosts. The LLM-egress rules leave them alone too: editor-embedded agents run inside these processes, out of reach of a per-process tag. |

A model API host is a lower case DNS name that may hold one `*`, which stands for one or more
characters: `*.openai.azure.com` (any Azure OpenAI resource), `bedrock-runtime.*.amazonaws.com`
(any region). Rules match such a host by its prefix and suffix.

The hosts come from each provider's API documentation (the source is named per host). The browser and
editor names come from issue trackers and practitioners' descriptions of their own machines, because
no EDR vendor documents them; some helper names (Brave, Opera, Vivaldi, the Windsurf and VS Code
renderer helpers) follow the Chromium and Electron naming rule and were not seen in telemetry. Names
are compared ignoring case and must be unique that way. `Electron`, `node` and `language_server*` are
deliberately not listed: they would hide any Electron app or script. VS Code's macOS main process was
called `Electron` before about version 1.111 (2026-03), so older installs show up under that name. A
renamed binary evades every list.

Per agent:

| Member | Meaning |
| --- | --- |
| `kind` | The value a tag's `kind` uses for this agent. Reconcile notes a launch whose tag kind differs from the agent it launched. |
| `name` | Display name. |
| `class` | `cli` (the default when left out), `desktop`, `editor` or `extension`. An `editor` or an `extension` runs inside an editor and has no process names. |
| `process_names` | Image file names of the agent's own binary. They are also compared with the original file name in a Windows image's version resource, which survives a rename. An agent that is a script (Aider, Qwen Code) has none: it is found by its command line. |
| `cmdline_markers` | Text that identifies the agent on an interpreter's command line, usually the npm package name or a path fragment. Matching ignores case and treats `\` as `/`. A marker is a substring, so it carries no leading slash. |
| `shims` | File names of the scripts that start the agent (`claude.cmd` runs `node` with the package). |
| `signers` | The vendor's code signing identities: `os` (`windows` or `macos`), `publisher` (the Authenticode subject common name, or the Developer ID certificate name), `team_id` (Apple), `source`. Information for bindings (`issue --signer`); neither reconcile nor the rules use them yet. Only identities that a source states are listed. |
| `llm_domains` | Model API hosts the agent calls through its own service. Every one has an entry in `endpoints.json` too (a test fails otherwise), where its source and confidence are. An agent that calls whichever provider the user configures (Aider, Goose) lists none. |
| `executables` | Where the agent's program is installed, per OS: `os` (`linux`, `macos` or `windows`), `path` (`~` is the home directory, `%VAR%` a Windows variable, `<npm prefix>` where the package manager decides), `via` (the install method), `source`. |
| `defender_name` | The name Microsoft Defender's `AgentsInfo` table gives the agent, when it lists it. |
| `config` | The files and directories the agent reads MCP servers, skills, hooks and rules from, per OS and scope: see [config](#config). Read by [`agent-tag inventory`](../docs/inventory.md). |
| `hook_order`, `hook_order_source` | How the agent runs the handlers of one hook event that several scopes define: `parallel`, `project-first`, `user-first` or `unspecified`, and where the vendor says so. Decides whether a project hook may run before agent-tag's attach hook. |
| `unsafe_modes` | Flags that skip or lower the agent's permission prompts: see [unsafe modes](#unsafe-modes). |
| `unsafe_settings` | Environment variables and settings keys that do the same. |
| `managed` | The administrator-owned settings files the vendor documents, per OS: see [managed](#managed). Read by [`agent-tag managed`](../docs/managed.md). |
| `sources` | Where the facts come from: a URL and what it proves. |

### The sensitive path catalog

`sensitive-paths.json` classifies the paths an agent should not touch without a reason: classes of category `credential` (SSH keys, cloud
credentials, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, kube and Vault configs, browser credential stores, the logins of AI tools) and, derived
when the catalog loads, the class `agent-config/<kind>` for the `config` paths of every agent (hooks, MCP servers, skills, rules files) and `vscode-tasks`.
A path is `~/...` (the home of any account), absolute, or relative (matched by its tail), with `*`, `?` and `**`, case-insensitive. Every path has a
`source` URL or a `reason` (a test). `trusted_writers` names the programs whose writes to agent configuration are left alone (git, agent-tag; the editors and
browsers come from this catalog). The hook (`secret-access` on action records, the `sensitive` policy matcher), `reconcile`'s file inputs and the generated
`agent-config-written` rules all read it: [Secret access and agent configuration writes](../docs/reconcile.md#secret-access-and-agent-configuration-writes).

### The endpoint catalog

`endpoints.json` lists the hosts of model APIs and AI services: what an agent talks to. The LLM-egress detection rules
list its model and agent backends (`go run ./cmd/rulegen` writes them), and `reconcile --input sysmon-net:`,
`defender-net:`, `elastic-net:`, `zeek:` and `proxy:` match network telemetry against all of it ([AI egress
attribution](../docs/reconcile.md#ai-egress-attribution)). Top level: `v` (`1`), `_comment`, `base_url_vars` and `endpoints`.

| Member of an endpoint | Meaning |
| --- | --- |
| `host` | A lower case DNS name with at most one `*`, which stands for one or more characters (`*.openai.azure.com`). |
| `provider` | Who runs it. |
| `category` | `model-provider`, `inference-platform`, `aggregator`, `gateway`, `relay`, `dev-tool`, `agent-backend`, `web-assistant`, `agent-infra` or `model-download`. The first seven are listed by the rules; reconcile counts traffic to all ten. |
| `shared` | `true` for a host that also serves traffic that is not AI (a model hub, a website that is also an API, a cloud AI service that is not only a model API). A connection to it never makes a reconcile finding on its own; the rules still list it, as they did before. |
| `confidence` | `high`: the provider documents the host. `medium`: the vendor source of an agent, or the Agent Detector catalog ([arXiv 2611.12377](https://arxiv.org/html/2611.12377), version 2026.11.09), names it and nobody here checked it against the provider. `low`: that catalog lists it as a reseller or relay. |
| `source` | A URL, optionally followed by a note in parentheses. Required for every entry (a test fails otherwise). |
| `ranges`, `ranges_source` | Address ranges (CIDR) that serve the host, as the provider documents them, for telemetry that records an address and no name. Anthropic documents its inbound ranges; a connection to one of them is attributed without a DNS answer. |

`base_url_vars` names the environment variables (`name`, or a `pattern` regular expression) that point an SDK or agent at another API
host, each with its source; reconcile's `relay-candidate` finding reads them from command lines. Adding a host is one line in
`endpoints.json` and `go run ./cmd/rulegen`. The catalog is a snapshot of a fast-moving ecosystem: entries of medium and low
confidence have not been checked against the live providers, and a host that is not in it is invisible to every rule and join that reads it.

### unsafe modes

`unsafe_modes` is read by `agent-tag run` and `attach` (a tag's `modes` binding limits them), by
`reconcile`, `scan` and `watch` (the finding `unsafe-mode`) and by the generated detection rules.

| Member | Meaning |
| --- | --- |
| `mode` | `auto-approve` (the agent asks less: accept edits, a classifier, a list of tools) or `bypass` (it does not ask, or it leaves its sandbox). |
| `flag` | The long flag as the agent spells it, `--dangerously-skip-permissions`. |
| `short` | An optional short flag (`-y`). It counts only as a whole argument, so `-yes` is not it. |
| `value` | An optional value the flag needs, as `--permission-mode bypassPermissions` or `--permission-mode=bypassPermissions`. A flag without `value` matches whatever follows it. |
| `note` | What it does, when the name does not say. |
| `source` | The vendor document the fact comes from. Required, and an `http` URL. |

`unsafe_settings` has `mode`, `env` (a variable) or `path` and `key` (a settings file and a dotted
member), `value`, `note` and `source`. The command line and the environment of a launch are read,
not the settings files (they are listed so that a person and a later version of the inventory can).
The top level member `lifecycle` names the package managers (`package_managers`, the `runners` such as
`node` and the `markers` that identify the package manager's CLI script behind a runner), the
`verbs` that run the lifecycle scripts of packages and the `scripts` that are lifecycle scripts.

`go test ./rules` fails when a flag of the catalog is missing from a generated rule, when an agent
that is not an editor has neither flags nor settings, and when a flag has no source. Read the
vendor's document, not a blog post, when you add one, and say what you read.

### managed

`managed` lists the files a vendor reads from a place only an administrator can write, which `agent-tag managed generate`
writes and `managed verify` reads. Only agents whose vendor documents a system file that holds hooks and can forbid
the bypass mode have it (Claude Code, Codex).

| Member | Meaning |
| --- | --- |
| `os` | `linux`, `macos` or `windows`. |
| `role` | `settings` (the file `generate` writes and `verify` reads; JSON or TOML), `mdm-profile` (a configuration profile `generate` also writes; `path` is its preference domain) or `mdm-deployed` (where the OS keeps the preferences of an installed profile; `verify` reads it when the settings file is not there). Every OS that has an entry has a `settings` entry. |
| `path` | The file; `%VAR%` is a Windows variable. |
| `format` | `json` or `toml` for a settings file, `mobileconfig` or `plist` for the roles of a profile. |
| `key` | For a profile or a plist: the member that holds the base64 encoded settings (`requirements_toml_base64`). |
| `note` | What the file is, when the path does not say. |
| `source` | The vendor page the fact comes from. Required, and an `http` URL. |

`go test ./internal/managed` fails when the path a generated file is written to differs from the catalog's, and when
the catalog lists a bypass setting that the generated file does not forbid.

### config

Each entry of an agent's `config` is one place the agent reads configuration from:

| Member | Meaning |
| --- | --- |
| `kind` | `mcp` (MCP servers), `hooks`, `skills` or `rules`. |
| `os` | `linux`, `macos` or `windows`; left out when the path is the same everywhere. |
| `scope` | `user` (below the home directory), `project` (relative to a project directory) or `managed` (machine-wide, owned by an administrator). A project entry whose path starts with `~` (Claude Code keeps a project's own MCP servers in `~/.claude.json`) is read only when a project is named. |
| `path` | `~` is the home directory, `%VAR%` a Windows variable. A rules or hooks path may hold `*` in its file name and `**` for any directory depth (`.cursor/rules/**/*.mdc`). A skills path is a directory whose subdirectories with a `SKILL.md` are the skills. |
| `format` | `json`, `jsonc` (comments and trailing commas), `toml` for `mcp` and `hooks`; `markdown` for `rules`; `dir` for `skills`. |
| `key` | The member that holds the entries, dotted (`mcpServers`, `mcp_servers`, `hooks`); `{project}` stands for the absolute project path as one element. |
| `schema` | `servers` (an object of MCP servers by name: `command`, `args`, `env`, `url` or `httpUrl`, `type`), `hooks-nested` (events, each a list of matcher groups with `hooks` handlers: Claude Code, Codex, Gemini CLI) or `hooks-flat` (events, each a list of handlers: Cursor, Copilot). |
| `source` | The vendor page the fact comes from. Required. |

The catalog test and the loader refuse an entry without a source or with an unknown kind, scope,
format or schema. To add a product, add its entries and a fixture home with a golden inventory in
`internal/inventory/testdata` ([Inventory](../docs/inventory.md#tested)).

Kinds and process names must be unique. Reconcile refuses a catalog with an unknown version or
member, so a typo never silently drops an agent.

How a tag gets to an agent without `agent-tag run` is not in this file: it is in
[`internal/integrate/support.go`](../internal/integrate/support.go), next to the code that generates
each agent's hook configuration, and `go test ./internal/integrate` fails for a catalog agent that
has no entry there.

## Adding an agent

1. Add an entry to `agents.json` with its sources, install paths and model hosts. Use the project's
   own documentation or source, and say where you read each fact.
2. Add its attach support to [`internal/integrate/support.go`](../internal/integrate/support.go) in
   catalog order: a hook or plugin that `agent-tag integrate` generates (then add the plan in
   `internal/integrate`, a hook input in `e2e/testdata/hooks` and a case in `TestAttachContract`),
   or `MechNone` with a note.
3. Run `go run ./cmd/rulegen`. It rewrites every detection rule from the catalog: the KQL queries, the
   Sigma rules, the Sysmon configuration, the CrowdStrike searches, the osquery pack, the Elastic
   rules and the tables in this file and in [docs/attach.md](../docs/attach.md).
4. Run `go test ./catalog ./rules ./internal/... ./e2e`. They check the catalog (every agent sourced,
   no editor name among the process names), that the rules are what the generator writes, that every
   agent has attach support, and that a hook of every agent attaches within its time budget.
