# agent-tag

Mark the AI agents you run with a signed owner tag, so that endpoint telemetry and your own tools
show **whose** each agent claims to be, and so that agents running **without** a tag stand out.

An agent tag is a small Ed25519-signed statement: *this agent belongs to this owner, for this
purpose, until this date.* The owner is free text: a person, a team, a company, anyone. The
`agent-tag` CLI issues tags, verifies them, revokes them, and launches any agent command under a
tag in a way endpoint tools record: on the launcher's command line, as the agent's parent
process, in a marker file and in a local launch log. Detection rules for Microsoft Defender,
Sigma and CrowdStrike Falcon flag known agents that run without a tag and inventory the ones
that do.

- Single static Go binary for Linux, Windows and macOS. Depends only on the Go standard library
  and `golang.org/x/sys`.
- No server, no telemetry, no network access. Keys, tags and revocation lists are files.
- Works with any agent, including ones you built yourself, because it wraps the process rather
  than integrating with the agent.
- Open, versioned format: [docs/spec.md](docs/spec.md).

> **Status: early.** The CLI is tested on all three operating systems in CI. The detection rules
> are **not tested against live EDR tenants**; see [rules/](rules/). No releases are published
> yet: build from source. What is planned next, and why, is in [docs/roadmap.md](docs/roadmap.md).

**What a tag is, and what it is not.** A tag is a signed *claim* of ownership that the launcher
checks before it starts the agent. It is attribution and inventory, not authentication: an EDR
cannot check signatures, and code running as you on your machine can do what you can. Read
[Limits](#limits) before you rely on it.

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
agent-tag list                  # running tagged agents, each launcher process checked
agent-tag list --tags           # all tags you issued and their status
agent-tag verify agt_56475aa75463_9f2c41d07be3
```

Revoke a tag; from then on `verify` and `run` refuse it on machines that have your new
revocation list:

```sh
agent-tag revoke agt_56475aa75463_9f2c41d07be3 --reason "agent retired"
agent-tag run --tag agt_56475aa75463_9f2c41d07be3 -- claude
# agent-tag: refusing to run: tag revoked: agt_56475aa75463_9f2c41d07be3
```

`run` verifies the signature, expiry, host restriction and revocation **before** it starts the
agent and refuses otherwise. Pass the tag **id** to `--tag`: the id then shows on the launcher's
command line, which every EDR records. A tag file also works. Passing the signed tag itself puts
a replayable credential on the command line, so `run` warns about it.

## Commands

| Command | What it does |
| --- | --- |
| `keygen` | Create an Ed25519 owner key pair and trust the public key on this machine. |
| `issue --owner --agent [--kind --purpose --ttl --host --key --out]` | Sign a tag and print it. Stored under its id. `--ttl` takes `90d`, `24h`, ... |
| `verify <id\|file\|token\|->` | Check signature, trusted key, validity window, host and revocation. Exit 0 valid, 1 invalid. `--json` for scripts. |
| `revoke <id> [--reason --out]` | Add the tag to your signed revocation list for that key. `--out` writes the list to a file for distribution. |
| `run --tag <ref> [--export-token] [--header-env NAME] -- <command...>` | Verify, write the marker file and the launch log, start the command with the tag id in its environment, remove the marker when it exits. Exit code is the agent's; 125 means the launcher refused or failed. |
| `list [--tags] [--json] [--prune]` | Running tagged agents from marker files, each checked against the live process (`running`, `unverified` or `stale`), or issued tags with status. `--prune` removes stale markers. |
| `trust <file.pub>` | Trust another owner's public key, so their tags verify here. |

State lives in `$AGENT_TAG_HOME` (default: your user config directory, `agent-tag/`):
`keys/`, `trusted/`, `tags/`, `revocations/`, `state/`. To use someone else's tags,
`agent-tag trust` their public key. To distribute revocations, copy the `.rl` file (or use
`--revocations <file>` on `verify` and `run`). Each machine remembers the newest revocation list
it has seen per key and refuses an older one, so an old list cannot be swapped in to un-revoke a
tag.

## What EDR sees

`agent-tag run` is the parent of the agent and leaves these traces. How visible each one is
depends on the product; this is what vendor documentation and practitioner measurements show
(late 2026):

| Trace | Defender for Endpoint | CrowdStrike Falcon | SentinelOne | Elastic Defend | Sysmon | osquery |
| --- | --- | --- | --- | --- | --- | --- |
| Launcher command line with the tag id | yes | yes | yes | yes | yes (Event 1) | yes |
| Agent's parent is `agent-tag` | yes | yes | yes | yes | yes | yes |
| Marker file created | partly (file events are capped and sampled) | no generic event | yes | yes | if configured (Event 11) | if configured |
| Marker file deleted (agent stopped) | unreliable | no | yes | yes | if configured (Event 23/26) | if configured |
| `AGENT_TAG_*` environment variables | no | no | not documented | opt-in on Linux and macOS, up to 5 variables | no | yes (`process_envs`) |
| `X-Agent-Tag` HTTP header over HTTPS | no | no | no | no | no | no |

1. **Launcher command line**: `agent-tag run --tag agt_56475aa75463_9f2c41d07be3 -- claude`. The
   tag id contains the owner key id, so the claimed owner key is readable from process
   telemetry. This, and the parent-child link from the launcher to the agent, are the traces
   every EDR records.
2. **Marker file** `<tag id>.<launcher pid>.json` in a well-known directory, created before the
   agent starts and deleted when it exits, readable only by you:

   | OS | Directory |
   | --- | --- |
   | Linux | `~/.local/state/agent-tag/active` |
   | macOS | `~/Library/Application Support/agent-tag/active` |
   | Windows | `%LOCALAPPDATA%\agent-tag\active` |

   It holds the tag id, owner, agent, purpose and expiry, plus launch metadata: a random
   `launch_id`, the launcher's process id and creation time, the launched executable's path and
   SHA-256, and the account. It does **not** hold the signed tag.
3. **Launch log** `launches.jsonl` next to the marker directory (or `$AGENT_TAG_LAUNCH_LOG`): one
   JSON line per `start`, `stop` and `refused` launch, with the same metadata plus the agent's
   process id and creation time and its exit code. Ship it with any log collector (Elastic
   Agent, Wazuh, Azure Monitor Agent, Splunk, Fluent Bit). A `refused` line for a revoked or
   expired tag is worth an alert.
4. **Environment** of the agent: `AGENT_TAG_ID`, `AGENT_TAG_KID`, `AGENT_TAG_OWNER`,
   `AGENT_TAG_AGENT`, `AGENT_TAG_EXPIRES`, `AGENT_TAG_MARKER` and `AGENT_TAG_LAUNCH_ID`. Most EDRs
   do not record environment variables, so this is for the agent and its tools, not for EDR.

The signed tag itself stays out of the agent's environment unless you pass `--export-token`.
Every process the agent starts (tools, MCP servers, package scripts) inherits that environment,
and anyone holding the signed tag can launch under it. `--export-token` sets `AGENT_TAG_TOKEN`
and `AGENT_TAG_HEADER` (`X-Agent-Tag: <token>`) for agents that must forward the tag to a
gateway you control. `--header-env NAME` (which implies `--export-token`) also puts the header
line into a variable of your choice. For example Claude Code reads `ANTHROPIC_CUSTOM_HEADERS`
([docs](https://code.claude.com/docs/en/llm-gateway-connect)), so
`agent-tag run --tag <id> --header-env ANTHROPIC_CUSTOM_HEADERS -- claude` sends the tag to your
gateway. Without a gateway it goes to the model provider, which can then read your owner and
purpose and replay the tag. EDR does not see HTTPS headers at all.

`agent-tag list` does not trust marker files: anything can write one. A marker is shown as
`running` only when its process is alive, started at the recorded time, and runs the same
`agent-tag` binary as `list` itself. Otherwise it is `unverified`, with the reason, and its owner
is only a claim.

Full details are in [docs/spec.md](docs/spec.md).

## Detection rules

[rules/](rules/) has the same three checks for three platforms. All are **untested against live
tenants**: they follow the documented schemas and the Sigma files pass `sigma check`, but nobody
has run them on a real Defender or Falcon deployment yet. Treat them as a starting point and run
them as hunting queries first.

| Check | Microsoft Defender (KQL) | Sigma | CrowdStrike Falcon |
| --- | --- | --- | --- |
| Known agent running without an agent-tag launcher | [`kql/untagged-agent.kql`](rules/kql/untagged-agent.kql) | [`sigma/untagged-ai-agent.yml`](rules/sigma/untagged-ai-agent.yml) | [`crowdstrike/untagged-agent.txt`](rules/crowdstrike/untagged-agent.txt) |
| Launch that claims an owner key that is not yours | [`kql/foreign-tag.kql`](rules/kql/foreign-tag.kql) | [`sigma/foreign-agent-tag.yml`](rules/sigma/foreign-agent-tag.yml) | [`crowdstrike/foreign-tag.txt`](rules/crowdstrike/foreign-tag.txt) |
| Inventory of tagged launches by tag id and claimed owner | [`kql/inventory.kql`](rules/kql/inventory.kql) | [`sigma/agent-tag-inventory.yml`](rules/sigma/agent-tag-inventory.yml), [`sigma/agent-tag-marker.yml`](rules/sigma/agent-tag-marker.yml) | [`crowdstrike/inventory.txt`](rules/crowdstrike/inventory.txt) |

The rules read tag ids from command lines and file names. A tag id is not signed: any process
can put any tag id, including one with your key id, on its command line. A match is a claim to
investigate, not proof of ownership.

The agent list covers Claude Code, Codex CLI, Gemini CLI, GitHub Copilot CLI, Antigravity,
OpenCode and the Cursor CLI agent (`cursor-agent`). It is [rules/agents.json](rules/agents.json);
each rule marks its list with `EXTEND HERE`, and `go test ./rules` fails when a rule file is
missing an agent from `agents.json`. Process names are best-effort and should be checked on your
fleet. The Cursor editor itself (`Cursor.exe`) is not in the list: it is an editor, not a
launched agent, and would flag every IDE session.

Two things to set before the owner rules are useful: replace the placeholder key id
(`000000000000`) with the key ids `agent-tag keygen` printed, and decide how you want to map key
ids to owner names (`OwnerKeys` in the inventory query).

## Limits

State these plainly to anyone who relies on agent-tag:

1. **EDR cannot verify signatures.** A rule that reads a tag id from a command line or a file name
   matches a claim. The launcher checks the signature before it starts the agent, and
   `agent-tag list` checks that a marker belongs to a live agent-tag launcher, but nothing checks
   the claims inside your EDR yet. An owner-controlled verifier that does is on the
   [roadmap](docs/roadmap.md).
2. **Code running as you is indistinguishable from you.** Anything that runs under your account
   on your machine can start the genuine launcher with your tag, or write its own command line
   and marker. agent-tag makes honest agents visible and makes careless or foreign launches
   stand out; it does not stop an attacker who already runs code as you.
3. **Only agents started through `agent-tag run` carry a tag.** Agents started by an IDE
   extension, agents built into an editor or browser, desktop apps and cloud agents do not,
   unless you route them through `run`.
4. **Cloud and SaaS agents never appear in endpoint telemetry.** Use identity (for example
   Microsoft Entra Agent ID, bot accounts), SaaS audit logs or an LLM gateway for those.
5. **Environment variables and HTTPS headers are mostly invisible to EDR** (see the table above),
   and Defender caps file events and can lose marker deletions.
6. **The detection rules have not been run against a live tenant.**
7. **Revocation and expiry are checked at launch**, on machines that have your current
   revocation list. A running agent is not stopped.
8. **Privacy.** Tags carry owner and purpose, readable by EDR administrators, by anyone you give
   the tag to and, if you send the header, by every endpoint that receives it.
9. **Key ids are fingerprints, not authentication.** They are 48 bits and copied by whoever
   writes the command line.

## How this relates to Defender and Entra Agent ID

- **Microsoft Defender** discovers local AI agents on onboarded devices (generally available since
  2026-10-29 for Windows and macOS, Defender for Endpoint Plan 2,
  [announcement](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216)).
  Its inventory (`AgentsInfo` in advanced hunting) records which agent, its version, MCP servers,
  the device and the account it runs under. On a managed device with one user per account,
  Defender therefore already tells you whose account runs the agent. agent-tag adds what the
  account does not: which of your agents it is and what it is for (release-bot versus
  triage-bot under the same account), owners on shared and service accounts, build servers and
  contractor machines, agents Defender's list does not know, and EDRs other than Defender or no
  EDR at all. It does not feed or change Defender's inventory.
- **Microsoft Entra Agent ID** (generally available since 2026-06-02) gives agents identities in
  your tenant. It is the right tool when agents authenticate to Microsoft resources. It is
  Microsoft specific, needs a tenant, and does not label a process you start from a terminal on
  a laptop.
- **agent-tag** sits next to both: a signed label you attach at launch, independent of the agent
  product and of the EDR vendor, with rules for Defender, Sigma and Falcon that query raw
  telemetry you already have.

Check Microsoft's current documentation for the exact supported agents and platforms; these
change.

## Development

```sh
scripts/check.sh      # gofmt, go vet and all tests; CI runs the same on Linux, Windows and macOS
```

- `internal/tag`: the format, signing, verification and revocation lists (the spec).
- `internal/store`, `internal/marker`, `internal/launchlog`, `internal/cli`: state directory,
  marker files, launch log, commands.
- `internal/proc`: process facts (creation time, executable and its hash, liveness, account)
  read from the operating system.
- `e2e/`: drives the real binary through keygen, issue, run (marker and launch log visible),
  verify, revoke, refused runs, forged and stale markers, and revocation rollback.
- CI also cross-builds static binaries for Linux, macOS and Windows on amd64 and arm64.

## License

Apache-2.0, see [LICENSE](LICENSE).
