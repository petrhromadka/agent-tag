# agent-tag

Mark the AI agents you run with a signed owner tag that any EDR can see, so you can tell
**your** agents from **someone else's** and from **untagged** ones.

An agent tag is a small Ed25519-signed statement: *this agent belongs to this owner, for this
purpose, until this date.* The owner is free text: a person, a team, a company, anyone. The
`agent-tag` CLI issues tags, verifies them, revokes them, and launches any agent command under a
tag in a way endpoint tools record: on the launcher's command line, in a marker file at a
well-known path, and in the environment. Detection rules for Microsoft Defender, Sigma and
CrowdStrike Falcon flag known agents that run without a tag and inventory the ones that do.

- Single static Go binary for Linux, Windows and macOS. No dependencies outside the Go standard library.
- No server, no telemetry, no network access. Keys, tags and revocation lists are files.
- Works with any agent, including ones you built yourself, because it wraps the process rather
  than integrating with the agent.
- Open, versioned format: [docs/spec.md](docs/spec.md).

> **Status: first working version (v0).** The CLI is tested on all three operating systems in CI.
> The detection rules are **not tested against live EDR tenants**; see [rules/](rules/).
> No releases are published yet: build from source.

## Quick start

Build (Go 1.26 or newer):

```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
```

Create an owner key and a tag, then launch an agent under it:

```sh
agent-tag keygen
# key id:      56475aa75463
# private key: ~/.config/agent-tag/keys/56475aa75463.key   (keep it secret)

agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
    --purpose "release automation" --ttl 90d
# issued agt_56475aa75463_9f2c41d07be3 (expires 2027-03-04T14:58:44Z)
# agt1.eyJ2Ijox...            <- the signed tag, on stdout

agent-tag run --tag agt_56475aa75463_9f2c41d07be3 -- claude
```

While the agent runs, from another terminal:

```sh
agent-tag list                  # running tagged agents
agent-tag list --tags           # all tags you issued and their status
agent-tag verify agt_56475aa75463_9f2c41d07be3
```

Revoke a tag; from then on `verify` and `run` refuse it:

```sh
agent-tag revoke agt_56475aa75463_9f2c41d07be3 --reason "agent retired"
agent-tag run --tag agt_56475aa75463_9f2c41d07be3 -- claude
# agent-tag: refusing to run: tag revoked: agt_56475aa75463_9f2c41d07be3
```

`run` verifies the signature, expiry, host restriction and revocation **before** it starts the
agent and refuses otherwise. Pass the tag **id** to `--tag` so the id is on the launcher's command
line; a file path or the token also works but then EDR sees the id only through the marker file.

## Commands

| Command | What it does |
| --- | --- |
| `keygen` | Create an Ed25519 owner key pair and trust the public key on this machine. |
| `issue --owner --agent [--kind --purpose --ttl --host --key --out]` | Sign a tag and print it. Stored under its id. `--ttl` takes `90d`, `24h`, ... |
| `verify <id\|file\|token\|->` | Check signature, trusted key, validity window, host and revocation. Exit 0 valid, 1 invalid. `--json` for scripts. |
| `revoke <id> [--reason --out]` | Add the tag to your signed revocation list for that key. `--out` writes the list to a file for distribution. |
| `run --tag <ref> [--header-env NAME] -- <command...>` | Verify, write the marker file, start the command with the tag in its environment, remove the marker when it exits. Exit code is the agent's; 125 means the launcher refused or failed. |
| `list [--tags] [--json] [--prune]` | Running tagged agents (from marker files, stale ones flagged), or issued tags with status. |
| `trust <file.pub>` | Trust another owner's public key, so their tags verify here. |

State lives in `$AGENT_TAG_HOME` (default: your user config directory, `agent-tag/`):
`keys/`, `trusted/`, `tags/`, `revocations/`. To use someone else's tags, `agent-tag trust` their
public key. To distribute revocations, copy the `.rl` file (or use `--revocations <file>` on
`verify` and `run`).

## What EDR sees

`agent-tag run` is the parent of the agent, and leaves three traces:

1. **Launcher command line**: `agent-tag run --tag agt_56475aa75463_9f2c41d07be3 -- claude`. The
   tag id contains the owner key id, so the owner is readable from process telemetry.
2. **Marker file** `<tag id>.<launcher pid>.json` in a well-known directory, created before the
   agent starts and deleted when it exits (so EDR gets start and stop events), if your EDR records
   file events:

   | OS | Directory |
   | --- | --- |
   | Linux | `~/.local/state/agent-tag/active` |
   | macOS | `~/Library/Application Support/agent-tag/active` |
   | Windows | `%LOCALAPPDATA%\agent-tag\active` |

   The content has the owner, agent, purpose, expiry and the full signed token.
3. **Environment** of the agent: `AGENT_TAG_ID`, `AGENT_TAG_OWNER`, `AGENT_TAG_TOKEN`, ... and
   `AGENT_TAG_HEADER`, ready to use as an HTTP header (`X-Agent-Tag: <token>`) so a proxy can
   attribute and verify the traffic. agent-tag cannot add headers to traffic by itself. SDK-built
   agents can read the variable. `--header-env NAME` also puts the header line into a variable of
   your choice, for tools that read custom headers from the environment; for example Claude Code
   reads `ANTHROPIC_CUSTOM_HEADERS` ([docs](https://code.claude.com/docs/en/llm-gateway-connect))
   so `agent-tag run --tag <id> --header-env ANTHROPIC_CUSTOM_HEADERS -- claude` sends the tag to
   your gateway (this replaces any value already set in that variable).

Full details are in [docs/spec.md](docs/spec.md).

## Detection rules

[rules/](rules/) has the same three checks for three platforms. All are **untested against live
tenants**: they follow the documented schemas and the Sigma files pass `sigma check`, but nobody
has run them on a real Defender or Falcon deployment yet. Treat them as a starting point and run
them as hunting queries first.

| Check | Microsoft Defender (KQL) | Sigma | CrowdStrike Falcon |
| --- | --- | --- | --- |
| Known agent running without an agent-tag launcher | [`kql/untagged-agent.kql`](rules/kql/untagged-agent.kql) | [`sigma/untagged-ai-agent.yml`](rules/sigma/untagged-ai-agent.yml) | [`crowdstrike/untagged-agent.txt`](rules/crowdstrike/untagged-agent.txt) |
| Tag from an owner key that is not yours | [`kql/foreign-tag.kql`](rules/kql/foreign-tag.kql) | [`sigma/foreign-agent-tag.yml`](rules/sigma/foreign-agent-tag.yml) | [`crowdstrike/foreign-tag.txt`](rules/crowdstrike/foreign-tag.txt) |
| Inventory of tagged agents by tag id and owner | [`kql/inventory.kql`](rules/kql/inventory.kql) | [`sigma/agent-tag-inventory.yml`](rules/sigma/agent-tag-inventory.yml), [`sigma/agent-tag-marker.yml`](rules/sigma/agent-tag-marker.yml) | [`crowdstrike/inventory.txt`](rules/crowdstrike/inventory.txt) |

The agent list covers Claude Code, Codex CLI, Gemini CLI, GitHub Copilot CLI, Antigravity,
OpenCode and the Cursor CLI agent (`cursor-agent`). It is [rules/agents.json](rules/agents.json);
each rule marks its list with `EXTEND HERE`, and `go test ./rules` fails when a rule file is
missing an agent from `agents.json`. Process names are best-effort and should be checked on your
fleet. The Cursor editor itself (`Cursor.exe`) is not in the list: it is an editor, not a
launched agent, and would flag every IDE session.

Two things to set before the owner rules are useful: replace the placeholder key id
(`000000000000`) with the key ids `agent-tag keygen` printed, and decide how you want to map key
ids to owner names (`OwnerKeys` in the inventory query).

## How this relates to Defender and Entra Agent ID

Short version: Microsoft tells you **which** agent is running. agent-tag adds **whose** it is.

- **Microsoft Defender** now discovers local AI agents on onboarded devices. Microsoft announced
  general availability on 2026-10-29 for Windows and macOS, with a list of supported agents that
  includes Claude Code, Codex CLI, Gemini CLI, GitHub Copilot CLI, Antigravity and Cursor
  ([announcement](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216)).
  That inventory is keyed by agent type, device and account. It does not know whether the agent
  is yours, your colleague's, or one a stranger started on your machine, and an agent built on
  your own SDK is not on the list at all.
- **Microsoft Entra Agent ID** (preview at the time of writing) gives agents identities in your
  tenant. It is the right tool when agents authenticate to Microsoft resources. It is Microsoft
  specific, needs a tenant, and does not label a process you start from a terminal on a laptop.
- **agent-tag** is smaller and sits next to both. It is a signed label you attach at launch,
  independent of the agent product and of the EDR vendor. It does not replace Defender discovery
  or Entra identities. It adds an owner to what the EDR already records, works for custom agents
  and for non-Microsoft EDRs through the generic Sigma and Falcon rules, and lets you write the
  rule "agent running without my tag".
- **What agent-tag does not do.** It is not integrated with Defender's agent inventory or with
  Entra, and it does not feed them. The rules query raw telemetry you already have (advanced
  hunting, Falcon events). They have not been run against a live tenant. Whether a given EDR
  records the marker file creation depends on its file-event coverage; the launcher command line
  is the most reliable signal. And EDR cannot check signatures: the launcher verifies the tag at
  launch, but a hostile process on the same device can fake a launcher name or a tag id. agent-tag
  is for attribution and inventory of honest processes, not a defence against an attacker who
  already runs code on the device. See the security considerations in [docs/spec.md](docs/spec.md).

Check Microsoft's current documentation for the exact supported agents and platforms; these
change.

## Development

```sh
scripts/check.sh      # gofmt, go vet and all tests; CI runs the same on Linux, Windows and macOS
```

- `internal/tag`: the format, signing, verification and revocation lists (the spec).
- `internal/store`, `internal/marker`, `internal/cli`: state directory, marker files, commands.
- `e2e/`: drives the real binary through keygen, issue, run (marker visible), verify, revoke and a refused run.
- CI also cross-builds static binaries for Linux, macOS and Windows on amd64 and arm64.

## License

Apache-2.0, see [LICENSE](LICENSE).
