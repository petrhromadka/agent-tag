# Examples

Four small scenarios you can run in a minute each, from a checkout, with nothing installed but Go
and a POSIX shell. Each one prints what it does, as a transcript, and checks nothing but what you
can read in it. Nothing touches your own keys, tags or launch log, no API key is needed and no
request leaves your machine.

```sh
examples/01-tag-a-session.sh
examples/02-verify-and-scan.sh
examples/03-reconcile.sh
examples/04-gateway.sh
```

| Scenario | What it shows | Where to go on |
| --- | --- | --- |
| [`01-tag-a-session.sh`](01-tag-a-session.sh) | Tag a Claude Code and a Codex session: an owner key, a signed tag, `agent-tag run`, what a launch leaves for an EDR (the command line with the tag id, a marker file, a launch log), the hook for sessions that something else starts, and revocation. | [Getting started](../docs/getting-started.md), [What EDR sees](../docs/edr-traces.md), [Attach](../docs/attach.md) |
| [`02-verify-and-scan.sh`](02-verify-and-scan.sh) | Verify a tag bound to an account and an executable, then scan the machine: one agent under the tag, the same program started by hand, and another agent nobody launched, each with its verdict. | [Bindings](../docs/reference/bindings.md), [Scan and watch](../docs/scan.md) |
| [`03-reconcile.sh`](03-reconcile.sh) | Reconcile sample EDR telemetry ([`data/process-events.ndjson.tmpl`](data/process-events.ndjson.tmpl)) against your tags, offline: a genuine launch, a fake launcher that copies the tag id, a revoked tag and an agent without a launcher. | [Reconcile](../docs/reconcile.md), [Connectors](../docs/connectors.md) |
| [`04-gateway.sh`](04-gateway.sh) | The gateway in `require` mode in front of a fake model API: a launched agent reaches the model, the same agent started by hand is refused, and the provider never sees the proof. | [Gateway](../docs/gateway.md) |

The same story in containers, started with one command, is the [demo lab](../docs/demo-lab.md).

## What they need

- Linux or macOS, with `sh`. On Windows, use WSL: the scripts are POSIX shell.
- The [Go toolchain](https://go.dev/dl/) named in `go.mod`. The scripts build `agent-tag` and two
  helper programs into a temporary directory (a few seconds), put that directory first on `PATH`
  and remove it, and every process they started, when they end. To use a build you already have,
  set `AGENT_TAG_BIN=/path/to/agent-tag`.
- `AGENT_TAG_EXAMPLE_KEEP=1` keeps the temporary directory (keys, tags, logs, the report of
  scenario 3) and prints where it is.

## The helper programs

Both are small Go programs with the standard library only, in this directory, and they are what
makes the scenarios run without an account anywhere:

- [`sample-agent`](sample-agent/main.go) stands for an AI agent. It sends one message to the
  Anthropic or the OpenAI API at the base URL the launcher gives it, with a fake API key, and prints
  the answer or the gateway's refusal. With `--idle 30s` it only stays alive: scenarios 1 and 2 copy
  it to a file called `claude` or `codex` so that `agent-tag scan` recognizes it by name.
- [`fake-model-api`](fake-model-api/main.go) stands for the model provider. It answers
  `POST /v1/messages` and `POST /v1/chat/completions` with a fixed text and prints which agent-tag
  fields each request carried (behind the gateway: none).

## With the real agents

The stand-ins are there so that the scenarios run anywhere. To tag the real thing, use the same
commands with the real program:

```sh
agent-tag keygen
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code --purpose "release automation" --ttl 90d
agent-tag run --tag agt2_... -- claude
agent-tag run --tag agt2_... -- codex
```

Scenario 4 with a real agent needs a gateway whose routes point at the real model API, and the
agent's own API key; [Gateway](../docs/gateway.md) has the commands. Codex does not read
`OPENAI_BASE_URL` (the page says how to point it at the sidecar).

## Keeping them true

`go test ./e2e -run TestExamples` runs all four with `sh` on Linux and macOS and checks that each
prints what this page promises, so a change to a command's output or flags that breaks an example
fails CI. The telemetry template is sample data in the format of
[`docs/schema/process-event.schema.json`](../docs/schema/process-event.schema.json), not an export
from a live EDR.
