# The agent catalog

agent-tag knows 20 AI coding and desktop agents: how to recognize each in process telemetry, where it
is installed, which model hosts it calls, and how a tag can reach it without `agent-tag run`. The
data is [`catalog/agents.json`](../catalog/agents.json) (format in
[catalog/README.md](../catalog/README.md)); the command below reads it.

## Look an agent up

```sh
agent-tag catalog                    # every agent, one line each
agent-tag catalog --attach           # only the agents `agent-tag integrate` can hook
agent-tag catalog --class extension  # cli, desktop, editor, extension or cloud
agent-tag catalog search python      # every term must match: name, process, package, host or path
agent-tag catalog show goose         # install paths, hosts, bypasses and sources of one agent
agent-tag catalog show kiro --json   # the same, for scripts (every command takes --json)
```

```
KIND          AGENT                                   CLASS      PROCESS                    ATTACH
claude-code   Claude Code                             cli        claude                     hook, enforced
...
goose         Goose                                   cli        goose                      hook, bypassable
aider         Aider                                   cli        -                          none (run, wrap)
roo-code      Roo Code                                extension  -                          none (run, wrap)
```

`show` prints, per agent: the class, process names (and the command line markers of agents that run
under `node` or `python`), the model hosts it calls through its own service, the install path per OS
with how it got there, the configuration files it reads MCP servers, skills, hooks and rules from (what
[`agent-tag inventory`](inventory.md) lists), the attach statement, every documented way around the hook, and the sources.
`--catalog <file>` reads another catalog.

The `ATTACH` column has three values:

| Value | Meaning |
| --- | --- |
| `hook, enforced` (or `plugin`) | An administrator-owned file forces the hook and users cannot remove it, **per the vendor's documentation**. `agent-tag integrate <kind> --managed` writes it. |
| `hook, bypassable` | There is a hook, but a user, a project or the agent can switch it off, or the only file is in the user's home directory. An attach is then a claim, not a gate. `show` lists the ways around it. |
| `none (run, wrap)` | No hook or plugin exists (Aider, Continue, Roo Code). Only `agent-tag run`, `wrap`, or `scan` and `reconcile` reporting the agent as `untagged`, cover it. |

[docs/attach.md](attach.md) has the per-agent notes and the manual checklist.

## What the facts are worth

Every entry cites where its process names, install paths and model hosts come from: the project's own
documentation, package manifests and source, read on 2026-12-04 and 2026-12-05. Nothing was checked
against a live installation of the agent, except where an entry says it was measured. Vendors rename
binaries and move files between releases, and a renamed binary evades every list. Confirm the
entries on your own fleet before you alert on them.

Some agents have no process of their own, and the catalog says so instead of guessing:

- **Aider** and **Qwen Code** are scripts: they run as `python` or `node` and are found by their
  command line (`-m aider`, `@qwen-code/qwen-code`).
- **Roo Code** is an editor extension (`class extension`) with no process names, so it does not
  appear in the untagged rules. The command line tools of **Cline** (`cline`) and **Continue**
  (`cn`, which runs under `node`) are listed by their binaries and command line markers; the VS
  Code extensions of both run inside the editor and cannot be told apart from it.
- **Cloud agents** (`class cloud`: Copilot's coding agent, Cursor's Cloud Agents, Devin, Jules, Codex cloud) run on a
  vendor's servers and have no process, install path, model host or hook, so they are in no rule and no attach table. Their entry has an
  `identity` member instead: the audit log actors, bot accounts, commit authors and trailers their vendor documents, each with its source,
  or "no identity documented" with what was read. `agent-tag catalog show copilot-cloud-agent` prints it;
  [Cloud agents](cloud-agents.md) says how reconcile uses it. Claude Code and the Copilot CLI have an `identity` of trailers only.
- **Local model runners** (`class runner`: Ollama, LM Studio and `lms`, llama-server, vLLM, Jan, GPT4All) are servers, not agents: they are in no untagged-agent rule and have no
  integration. Their entry has a `runner` member (default ports, bind variables and flags, model directories per operating system,
  each with its source), which `scan` uses for the findings `exposed-listener` and `runner-untagged`, `inventory` for the model
  directories, and the generated Sigma, KQL and osquery rules for the exposed-bind detections. An agent entry can have `daemons`
  (`codex app-server`, the Cline hub, `vibe-app-server`): the documented long-lived shape, with its arguments or marker and its
  port. [Runners](runners.md) says how they are judged.
- **Windsurf**: the editor's process names stay on the editors list, which the LLM-egress rules
  leave alone; the catalog entry is the Devin harness (`devin`) that its agent runs as.

## The endpoint catalog

Next to the agent catalog there is a second one, [`catalog/endpoints.json`](../catalog/endpoints.json): the
hosts of the model APIs and AI services that agents talk to (about 200 of them: model providers, inference
platforms, aggregators, gateways, relays, developer tools, web assistants), each with its provider, category,
confidence, source and, where the provider documents them, address ranges, and the `shared` mark for hosts that
also serve other traffic. The LLM-egress rules list its model and agent backends, and `reconcile` matches
network telemetry against it ([AI egress attribution](reconcile.md#ai-egress-attribution)). Its members and what
the confidence levels mean are in [catalog/README.md](../catalog/README.md#the-endpoint-catalog); it is a
snapshot, mostly taken from the Agent Detector paper's catalog and the agents' vendor sources, and it has not
been checked against live endpoints. `agent-tag reconcile --endpoints <file>` reads another one.

## Detection content comes from it

The "known agent without a tag" rules and the LLM-egress model host lists in [`rules/`](../rules/)
are generated from the catalogs:

```sh
go run ./cmd/rulegen          # rewrite the lists of every rule
go run ./cmd/rulegen -check   # fail when a rule file is out of date (CI runs this as a test)
```

The generator rewrites the text between `GENERATED BEGIN` and `GENERATED END` comment lines in the KQL
queries, Sigma rules, Sysmon configuration and CrowdStrike searches, the agent query of the osquery
pack, the host lists of the Elastic rules, and the agent tables of the docs. Adding an agent is a
catalog entry, an attach statement and one `go run ./cmd/rulegen`; the steps are in
[catalog/README.md](../catalog/README.md#adding-an-agent).

## What CI checks

- The catalog parses, every agent has sources and install paths, and no agent's process name is also
  an editor or browser name that the egress rules skip (`catalog`).
- The endpoint catalog parses, every entry has a source (and every range a source of its own), every
  host an agent calls and every host the rules listed before it is in it, and the generated rules list
  all of them (`catalog`, `rules`: `go test ./catalog ./rules -run Endpoints`).
- Every rule file is what the generator writes, and every agent, shim, marker and host is in every
  rule that should list it (`rules`, including the Kusto emulator job on the KQL).
- Every catalog agent has an attach statement, and the generated plans match it (`internal/integrate`).
- A fake of every Windows agent image, started without a launcher, makes the Sigma rule fire in the
  Sysmon job on the Windows runner (`TestSysmonChainsaw`).
- `agent-tag catalog` itself, end to end (`e2e/catalog_test.go`).
