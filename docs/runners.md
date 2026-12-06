# Local model runners, exposed listeners and detached daemons

v62 looks at the agents that stay up: the local model runners (Ollama, LM Studio, llama.cpp's
`llama-server`, vLLM, Jan, GPT4All) and the agent daemons that outlive the command that started them
(`codex app-server`, the Cline hub, `vibe-app-server`). A runner binds loopback by default and is one
environment variable (`OLLAMA_HOST=0.0.0.0`) from answering the network, with an API that needs no
credentials. A daemon that forked away from its launcher is no longer a child of anything that can vouch
for it. Nothing in v1 to v61 saw either: both are long-lived, both listen, and a process snapshot read
only names and parents.

`scan` and `watch` now read the listening sockets of the agent processes, join a daemon to its launch,
and report three findings. Nothing here is a verdict: the four verdicts (`verified`, `other-owner`,
`claim-invalid`, `untagged`) are unchanged, and a daemon that is attributed to a launch is still
`untagged` unless something that can be verified says otherwise.

## The catalog

`catalog/agents.json` has a class `runner` (`catalog/README.md` lists them, with the sources). A runner
has a `runner` member: the default ports, whether it binds loopback by default, the variables and flags
that set the bind address, the variables that move its model directories, and the model directories
per operating system. Each value cites the vendor page it was read from. A runner is not an agent: it
is in no untagged-agent rule, no integration (`integrate` has no hook for it) and no unsafe-mode list.

| Runner | Process | Default | Bind |
| --- | --- | --- | --- |
| Ollama | `ollama` | 127.0.0.1:11434 | `OLLAMA_HOST` |
| LM Studio | `LM Studio`, `lms`, `llmster` | port 1234 | `lms server start --bind` |
| llama.cpp server | `llama-server` | 127.0.0.1, port 8080 (9931 in the current README) | `--host`, `LLAMA_ARG_HOST` |
| vLLM | `vllm`, or `python -m vllm...` | port 8000 | `--host` |
| Jan | `Jan` | 127.0.0.1:1337 | its settings |
| GPT4All | `gpt4all` | port 4891 | its settings |

An agent entry can also carry `daemons`: a documented long-lived shape of the agent, with the
arguments or marker that tell it from the interactive process. The catalog has `codex app-server`, the
Cline hub (`--cline-hub-daemon`, port 25463) and `vibe-app-server`.

## Listening sockets

`scan` and `watch` read the TCP sockets each agent process listens on and put them in the row
(`listens` in `scan --json`, "listens" in the text output, the `listens` member of a `ProcessEvent`):

| Platform | Read from |
| --- | --- |
| Linux | `/proc/net/tcp` and `/proc/net/tcp6`, matched to a process by the socket inodes of `/proc/<pid>/fd` |
| Windows | `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_LISTENER`) through `golang.org/x/sys/windows` |
| macOS | `lsof -nP -iTCP -sTCP:LISTEN` (see [limits](limits.md#runners-listeners-and-detached-daemons)) |

A socket is exposed when its address is not loopback (`127.0.0.0/8`, `::1`, or an IPv4 address mapped
into IPv6 that is loopback). An address that does not parse counts as exposed. Only processes that the
scan keeps (an agent, a launcher, a runner, a daemon, and what they started) have their sockets read.

## Findings

| Finding | When | Allowed by |
| --- | --- | --- |
| `exposed-listener` | an agent process listens on a non-loopback address | a valid tag with `listen: any` |
| `runner-untagged` | a catalogued runner runs with no launch behind it | nothing: start it with `agent-tag run` |
| `detached-agent` | a catalogued daemon runs below PID 1 or a service manager and no launch's marker accounts for it | nothing |

`scan --json` lists the sockets in the row (`listens`) and in the finding, with the bound address:

```json
{"finding": "exposed-listener", "listens": [{"addr": "::", "port": 11434, "exposed": true}],
 "detail": "ollama listens on [::]:11434, reachable from other machines, and no valid tag allows it (a listen binding of any)"}
```

The findings carry framework ids (`AML.T0132` Misconfigured or Publicly Exposed AI Services,
`AML.M0024`, `ASI10`, `NHI5:2025`; `rules/frameworks.json`).

## The listen binding

A tag can say how its agent may listen:

```sh
agent-tag issue --owner "Platform team" --agent local-llm --kind ollama --listen loopback
agent-tag issue --owner "Platform team" --agent shared-llm --kind ollama --listen any
```

`loopback` says the agent must listen on loopback addresses only; `any` says every address is
meant, which is what an owner writes when the server is shared. The check is on the process that runs
under the tag, by `scan`, `watch` and `reconcile` (when the telemetry has the sockets):

- a `loopback` tag whose agent listens on another address gives the verdict `claim-invalid` with the
  reason `binding-mismatch:listen`, and the finding `exposed-listener`;
- an `any` tag allows it: the finding is still listed, marked allowed by the tag;
- a tag without `listen` makes no claim about sockets: the verdict is not touched, and the finding
  `exposed-listener` is reported as not allowed.

`watch --enforce` treats `binding-mismatch:listen` as it treats the other bindings (enforcement is
opt-in; it reports unless you pass `--enforce=stop`). `run` cannot check it at launch: the socket does
not exist yet.

## Detached daemons

An agent that double-forks or is started by a service manager has no launcher among its ancestors,
and `scan` used to call it `untagged`. The launcher puts the launch id into the child's environment
(`AGENT_TAG_LAUNCH_ID`), and the launch log records the id, the host, the account and the start
times of the launcher and the child. `scan` joins a process to a launch when:

1. the process was reparented (its parent is PID 1, is gone, or is a service manager: `init`, `systemd`,
   `launchd`, `upstart`, `services.exe`, `wininit.exe`);
2. its environment has the launch id of a launch the log records for this host;
3. the account is the one that launched, and the process started after the launched process did
   (the launched process and the launcher themselves are not their own daemons).

The row then says `detached` (the launch id, tag, owner, and launcher) and the process is shown under
that launch in `top` and the dashboard. This is attribution, not verification: the launch log is the
launcher's own record and anyone who can write an environment can write the marker; the launcher is
dead, so its process cannot be checked any more. The verdict does not use it, and `scan` says so on
the line. A process with a launch id that the
log does not know, or one that started before the launch, gets no join.

A daemon that is catalogued (`codex app-server`) and has no launch gets `detached-agent`.

## Inventory

`scan --inventory` and `inventory` list the model directories of the runners: the path (and the
variable that moved it), the number of files and bytes, and the number of models (`.gguf`, `.safetensors`,
`.onnx`, ... and Ollama's manifests). The walk follows no links, reads no file, and stops at 500,000
entries (the numbers are then lower bounds). A model is not judged or hashed: the inventory says that
they are there, not what is in them.

## Rules

The three rule families come from the catalog (`go run ./cmd/rulegen`, `go test ./rules` fails on
drift):

- [`rules/sigma/ai-runner-exposed-bind.yml`](../rules/sigma/ai-runner-exposed-bind.yml): process
  creation with `OLLAMA_HOST=0.0.0.0` (or the other runners' variable) on the command line, or a runner
  started with `--host 0.0.0.0`.
- [`rules/kql/ai-runner-listening.kql`](../rules/kql/ai-runner-listening.kql): `DeviceNetworkEvents`
  with `ActionType == "ListeningConnectionCreated"` on a non-loopback address of a runner, by name,
  by marker or by default port.
- The osquery query `agent_tag_runner_listeners` in
  [`rules/osquery/agent-tag.conf`](../rules/osquery/agent-tag.conf): `listening_ports` joined to
  `processes`.

## Not covered

See [limits](limits.md#runners-listeners-and-detached-daemons).
