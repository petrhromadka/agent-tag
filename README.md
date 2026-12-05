# agent-tag

Mark the AI agents you run with a signed owner tag, so that endpoint telemetry and your own tools
show **whose** each agent claims to be, and so that agents running **without** a tag stand out.

An agent tag is a small Ed25519-signed statement: *this agent belongs to this owner, for this
purpose, until this date*, and optionally *only on these hosts, as these accounts, from this
executable*. The owner is free text: a person, a team, a company, anyone. The
`agent-tag` CLI issues tags, verifies them, revokes them, publishes them and the revocations to
other machines as a static signed registry, and launches any agent command under a tag in a way
endpoint tools record: on the launcher's command line, as the agent's parent
process, in a marker file and in a local launch log. Agents that something else starts (an IDE
extension, a desktop app, a terminal) get their tag from their own session-start hook instead,
through `agent-tag attach`. Detection rules for Microsoft Defender,
Sigma (with a Sysmon configuration), CrowdStrike Falcon and Elastic flag known agents that run
without a tag, launchers that are not your builds, revoked tags and unknown processes that talk to
model APIs, and inventory the tagged ones. `agent-tag reconcile` then checks those claims
offline: it reads the process telemetry your EDR exported and tells, per agent process, whether it
is verifiably yours, another trusted owner's, a claim that does not hold, or untagged; Defender
rules join those verdicts back onto the EDR's own events and onto its inventory of AI agents.
Connectors run that loop on a schedule: `reconcile --from` pulls the telemetry from Defender,
Elastic, Wazuh, Falcon or osquery logs, and `--push` sends the verdicts back as a Sentinel
watchlist, an `externaldata` CSV, an Elastic lookup index, a Wazuh CDB list or a Falcon lookup
file.
Without an EDR, `agent-tag scan` and `agent-tag watch` reach the same verdicts from the process
table of the machine they run on, and an osquery pack and Wazuh rules carry them to fleets that
run those.
On the network side, `agent-tag run --proxy` starts a loopback sidecar that signs every model API
request of the agent (RFC 9421) with a key made for that launch, and `agent-tag gateway` verifies
that proof, so that a request cannot be replayed from a capture and can be tied to one tag, one
owner and one launch. It covers only the traffic that goes through the sidecar and a gateway.

- Single static Go binary for Linux, Windows and macOS. Depends only on the Go standard library
  and `golang.org/x/sys`.
- No telemetry, and no server software unless you want the gateway. Only `agent-tag pull` and
  `reconcile --registry` use the network to GET static registry files, and `reconcile --from` and
  `--push` talk to the EDR and SIEM APIs you configure, with credentials read from the
  environment or files. `run --proxy` sends the agent's model API requests to the gateway you
  name, and `agent-tag gateway` (optional) forwards them to the model provider. Keys, tags,
  revocation lists and registries are files.
- Works with any agent, including ones you built yourself, because it wraps the process rather
  than integrating with the agent. For Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor and
  OpenCode it can also attach from the agent's hooks ([docs/attach.md](docs/attach.md)).
- Open, versioned format: [docs/spec.md](docs/spec.md).

> **Status: early.** The CLI is tested on all three operating systems in CI. The detection rules
> and the telemetry readers of `reconcile` are **not tested against live EDR tenants**; see
> [rules/](rules/) and [docs/reconcile.md](docs/reconcile.md). CI runs every KQL rule in a Kusto
> emulator on synthetic Defender tables and the Sigma rules on real Sysmon events of a Windows
> runner; the Falcon and Elastic content is only checked to parse. The agent hook integrations of
> `attach` and `integrate` are **not tested against live agents**; see
> [docs/attach.md](docs/attach.md). The osquery pack and the Wazuh rules run in CI against
> `osqueryi` and `wazuh-logtest`, but **not on a live osquery fleet or Wazuh deployment**; see
> [docs/scan.md](docs/scan.md). The connectors of `reconcile --from` and `--push` are **connector
> contract-tested, not live-tested**: they run against servers replaying the vendors' documented
> responses, and the Elastic ones against a real Elasticsearch container in CI; see
> [docs/connectors.md](docs/connectors.md). The gateway and the signing sidecar are tested against
> local fake upstreams, and CI checks their signatures with an independent Python RFC 9421
> implementation, but they are **not tested against live vendor APIs**; see
> [docs/gateway.md](docs/gateway.md). No releases are published yet:
> build from source. What is planned next, and why, is in [docs/roadmap.md](docs/roadmap.md).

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
# fingerprint: 56475aa75463474c0285df5dbf2bcab7
# private key: ~/.config/agent-tag/keys/56475aa75463.key   (keep it secret)

agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
    --purpose "release automation" --ttl 90d
# issued agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 (expires 2027-03-04T14:58:44Z)
# eyJhbGciOiJFZERTQSIs...     <- the signed tag (a JWS), on stdout

agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

While the agent runs, from another terminal:

```sh
agent-tag list                  # running tagged agents, each launcher process checked
agent-tag list --tags           # all tags you issued and their status
agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
```

Revoke a tag; from then on `verify` and `run` refuse it on machines that have your new
revocation list:

```sh
agent-tag revoke agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --reason "agent retired"
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
# agent-tag: refusing to run: tag revoked: agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
```

`run` verifies the signature, expiry, host restriction, revocation and the tag's bindings
**before** it starts the agent and refuses otherwise. Pass the tag **id** to `--tag`: the id then
shows on the launcher's command line, which every EDR records. A tag file also works. Passing the
signed tag itself puts a replayable credential on the command line, so `run` warns about it.

To use your tags and revocations on other machines without copying files by hand, see
[Registry: publish and pull](#registry-publish-and-pull).

### Bind a tag to an account and an executable

A tag without bindings works for anyone who holds it. Bindings narrow that down, and `run`
refuses (exit 125, recorded as `refused` in the launch log) when the launch does not match:

```sh
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
    --this-user --signer "Anthropic, PBC" --launch run --host build-1.example.com
```

| Flag | Binds the tag to |
| --- | --- |
| `--host <name>` | host names, `*.example.com` allowed |
| `--this-user`, `--user uid:<n>\|sid:<S-1-...>\|user:<name>\|upn:<name@domain>` | the accounts that may run it |
| `--exe-file <path>`, `--exe sha256:<hex>` | an exact executable (or script) by SHA-256 |
| `--signer <publisher>`, `--exe team:<id>` | executables with a valid code signature of that publisher (Windows Authenticode, macOS) or Apple team id |
| `--launch run\|wrap\|attach\|attach:<kind>` | how the tag may be applied: by `run`, by `wrap`, by `attach` to any agent kind or to one (`attach:claude-code`) |
| `--link name=value` | ids of the same agent elsewhere, for example `entra_agent_id=...` (information only) |

`run` checks what the operating system will actually execute: for a `#!` script that is the
interpreter (the script is recorded next to it), for a `.cmd` file `cmd.exe`. Linux has no
code signatures, so a `--signer` tag never runs there; use `--exe-file`. Check a binding without
running anything with `agent-tag verify --exe <program> <tag>`.

## Commands

| Command | What it does |
| --- | --- |
| `keygen` | Create an Ed25519 owner key pair and trust the public key on this machine. Prints the short key id (for EDR rules and file names) and the full fingerprint. |
| `issue --owner --agent [--kind --purpose --ttl --key --out] [bindings]` | Sign a tag and print it. Stored under its id. `--ttl` takes `90d`, `24h`, ... Bindings: see above. |
| `verify <id\|file\|token\|->` | Check signature, trusted key, validity window, host and revocation. `--exe <program>` also checks the executable bindings. A tag id is looked up in your store, then in the verified cached registry of the key in the id. Exit 0 valid, 1 invalid. `--json` for scripts; it gains `registry`, the source the tag came from. |
| `revoke <id> [--reason --out]`, `revoke --refresh` | Add the tag to your signed revocation list for that key. `--out` writes the list to a file for distribution. `--refresh` re-signs the list unchanged, for machines that require a recent list. |
| `revoke agd_...` | The same for a device delegation (below): it goes into the `delegations` member of the list, which older verifiers ignore. |
| `device [init\|show\|install <file\|->]` | `init` creates this machine's device key (`device/device.key`, mode 0600) and prints the public key file to send to the owner. `show` (the default, `--json`) lists the key and the installed delegations with their status. `install` verifies a delegation and stores it under `delegations/`. See [Network](#network-sign-model-api-requests-verify-them-at-a-gateway). |
| `delegate --device <device.pub> --host <name>... [--tag <id>]... [--ttl 30d] [--key <ref>] [--out <file>]` | Owner side: sign a delegation that lets that device key certify launches of your tags on those hosts (`*.example.com` allowed). Without `--tag` it covers every tag of the key. |
| `gateway [--listen 127.0.0.1:8443] [--mode observe\|require] [--route /prefix/=URL]... [--log FILE] [--tls-cert F --tls-key F] [--public-url URL] [--authz ...]` | Verify the launch proof of each model API request and forward it, or with `--authz` answer allow or deny for Envoy `ext_authz` and LiteLLM. One JSON log line per request. See [docs/gateway.md](docs/gateway.md). |
| `run --tag <ref> [--export-token] [--header-env NAME] [--no-otel] [--proxy <gateway URL> [--proxy-ca F] [--proxy-cert-ttl 1h] [--proxy-listen ADDR] [--proxy-max-body 64MiB]] -- <command...>` | Verify, check bindings, write the marker file and the launch log, start the command with the tag id in its environment and in `OTEL_RESOURCE_ATTRIBUTES`, remove the marker when it exits. A tag id is resolved as for `verify`. Exit code is the agent's; 125 means the launcher refused or failed. With `--proxy` it also starts the signing sidecar for the gateway and points the agent's API base URLs at it (format 2 tags only; the `--proxy-*` flags need `--proxy`). |
| `wrap [--tag <ref>] [run options] [--] <binary> [args...]` | `run` for an agent product's process wrapper setting: starts the binary with its arguments unchanged, launch mode `wrap`; it takes the `--proxy*` flags too. Without `--tag`, the machine policy's default tag. See [Attach, wrap and integrate](#agents-that-run-does-not-start-attach-wrap-and-integrate). |
| `attach [--tag <id>] [--agent <kind>] [--fail-closed]` | Run from an agent's session-start hook: find the agent among the processes above, verify the tag against it, record the attachment. Silent on stdout; exit 0 also on failure unless fail-closed (exit 2). |
| `integrate <agent> --tag <id> [--managed] [--fail-closed] [--os ...] [--bin <path>] [--out <dir>]` | Print or write the hook (or wrapper) configuration for `claude-code`, `codex`, `gemini-cli`, `copilot-cli`, `cursor` or `opencode`, and what that agent can enforce. |
| `list [--tags] [--json] [--prune]` | Running tagged agents from marker files, each checked against the live process (`running`, `unverified`, `stale`, or `attached` for an agent `attach` tagged), or issued tags with status. `--tags` also lists tags from verified cached registries (column `SOURCE`, JSON `source`: `store` or the registry source). A marker also counts as `running` when its launcher hash is in the verified registry index of the marker's own key. `--prune` removes stale markers. |
| `list --revoked [--format text\|json\|cdb\|csv\|falcon\|elastic]` | The revoked tag ids of every revocation list this machine verifies, as a table, JSON, a Wazuh CDB list, a CSV for Defender `externaldata` and SIEM lookups, Falcon Custom IOA regexes or Elastic `_bulk` lines for an indicator index. `--json` and `--cdb` still work. |
| `scan [--json] [--events <file>] [--me <kid>]... [--launcher <file or sha256:hex>]... [--catalog <file>]` | Verify the agents running on this machine from its process table, with reconcile's verdicts, and list them with the processes they started. See [Scan and watch](#without-an-edr-scan-and-watch). |
| `watch [--interval 10s] [scan options]` | Scan every interval and append `agent-start`, `agent-change` and `agent-stop` records to the launch log. |
| `trust [--org] <file.pub>` | Trust another owner's public key, so their tags verify here (not under a machine policy). `--org` trusts the key to sign org trust bundles instead. |
| `publish --to <dir> [--key <ref>] [--ttl 7d] [--next-update 24h] [--launcher <file or sha256:hex>]...` | Write your registry (public key, tags, revocation list, signed index) into a directory. See [Registry](#registry-publish-and-pull). |
| `pull [--machine] [<source>...]` | Fetch, verify and cache registries and org trust bundles. Without sources, it pulls the sources it already knows. `--machine` writes the machine cache. |
| `bundle --key <ref> --owner <file.pub>... [--registry <source>]... [--name <org>] [--ttl 30d] [--next-update 7d] [--out <file>]` | Sign an org trust bundle that lists owner keys and registries. |
| `reconcile --input <format>:<file>... [--registry <source>]... [--me <kid>]... [--launcher <file or sha256:hex>]... [--out <dir>] [--format md\|json\|csv]` | Verify the agent launches in exported EDR process telemetry, offline. See [Reconcile](#reconcile-verify-what-edr-recorded). |
| `reconcile --from <source>... [--push <target>]... [--connectors <file>] [--interval 1h \| --since <time>] [reconcile options]` | Pull the telemetry from EDR and SIEM APIs (or osquery logs), reconcile it, and push the verdicts where the rules read them; once, or every interval. See [Connectors](#connectors-pull-telemetry-push-verdicts). |

State lives in `$AGENT_TAG_HOME` (default: your user config directory, `agent-tag/`):
`keys/`, `trusted/`, `org/`, `tags/`, `revocations/`, `registries/` (the pull cache), `device/`
(this machine's device key), `delegations/` (installed device delegations) and `state/`
(including `published-seq.json`). To use someone else's tags, `agent-tag trust` their public key
or pull a registry from them. To distribute revocations, publish them in your registry and let
other machines pull. Copying the `.rl` file (or `--revocations <file>` on `verify` and `run`)
still works. Each machine remembers the newest revocation list it has seen per key and refuses an
older one, so an old list cannot be swapped in to un-revoke a tag.

Tags issued by earlier versions (`agt_...` ids, `agt1.` tokens) keep verifying. They have no
bindings; re-issue them to use bindings, and a machine policy can refuse them.

## Agents that `run` does not start: attach, wrap and integrate

Most agents are started by something other than you: an IDE extension, a desktop app, a shell
alias. `agent-tag attach` tags them from the agent's own session-start hook. It runs as a child
of the agent, finds the agent among the processes above it, verifies the tag (including the
launch binding `attach:<kind>`) against that process, and writes a marker for the agent and an
`attach` record to the launch log, with the agent's process id, its start time and the agent's
session id. It prints nothing on stdout, because agents read hook output, and must finish within
100 ms, which CI checks. A failure lets the session go on untagged unless fail-closed is asked
for. EDR records `agent-tag attach --agent claude-code --tag agt2_...` as a child of the agent.

`agent-tag integrate` writes the configuration for each agent and says what it enforces:

```sh
agent-tag issue --owner "Platform team" --agent dev-assistant --kind claude-code \
    --this-user --signer "Anthropic, PBC" --launch attach:claude-code
agent-tag integrate claude-code --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 \
    --managed --out ./claude   # managed-settings.json, for /etc/claude-code/ (as administrator)
```

| Agent | Managed hook | Can users remove it? (per vendor docs) | Fail-closed |
| --- | --- | --- | --- |
| Claude Code | `managed-settings.json` with `allowManagedHooksOnly` | No | Yes, by blocking prompts (`UserPromptSubmit`) |
| Codex | `requirements.toml` with `allow_managed_hooks_only = true` | No | Yes, by blocking prompts |
| GitHub Copilot CLI | policy hook in `policy.d/` | No | No |
| Gemini CLI | system `settings.json` | **Yes** | No |
| Cursor | system `hooks.json` | **Yes** | No |
| OpenCode | system plugin | Not documented, treat as yes | No |

Where users can remove the hook, and for every per-user configuration, an attached session is a
claim that the hook ran, nothing more. None of this has been tested against live agents yet: the
contract tests feed each vendor's documented hook input to `attach`, and
[docs/attach.md](docs/attach.md) has the manual checklist to run before you rely on it, plus the
details per agent.

`agent-tag wrap` is `run` for wrapper settings such as `claudeCode.claudeProcessWrapper` of the
Claude Code VS Code extension: the extension calls it with the bundled `claude` binary and its
arguments, which `wrap` passes on unchanged, under launch mode `wrap`.

`run` and `wrap` add `agent_tag.id`, `agent_tag.kid`, `agent_tag.launch_id` and
`gen_ai.agent.name` to `OTEL_RESOURCE_ATTRIBUTES`, keeping the attributes already set, so an
agent that exports OpenTelemetry labels its traces and metrics with the tag. For attached
agents, `integrate` sets them in the agent's configuration where the agent supports it (Claude
Code's managed `env`).

## Registry: publish and pull

A registry is a directory of your public material: your public key, your tags, your revocation
list and a signed `index.jws` that lists every file with its SHA-256. It is plain static files.
Serve it with any static HTTPS server, a file share or a git repository; agent-tag has no server
and no git client.

Owner side:

```sh
agent-tag publish --to ./registry
```

Put `./registry` where others can read it. Publish again after you issue or revoke tags. Each
publication is signed with a higher sequence number and an expiry (`--ttl`, default 7 days), and
`--next-update` says when the next one is due. A publication keeps the tags already in the
directory, and its revocation list when that one is newer than your store's (your store then takes
it over), so publishing from a second machine never drops a tag or un-revokes one.

Other machine:

```sh
agent-tag trust alice.pub                  # the owner's public key, obtained out of band
agent-tag pull https://example.com/alice/registry
agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

The registry also serves the owner's public key as `keys/<key id>.pub`. Before you trust it,
compare the fingerprint that `trust` prints with the one the owner gave you: the registry's
signature only proves that the registry and the key belong together.

`verify` and `run` find the tag by its id in the cached registry, so the signed tag never has to
be copied to the machine. A source ending in `.jws` names the document itself; anything else is a
registry directory. Only `http://`, `https://` and local paths are supported. `pull` refuses, and
caches nothing for, a source whose signature is wrong, whose signer is not trusted, that has
expired, that is older than one already seen, whose files do not match their hashes, or that is
larger than the limits (64 KiB per tag, 64 MiB per registry). Over plain `http://` it says so:
anyone on the path can read the tags.

Revocation: `agent-tag revoke <id>`, then `agent-tag publish --to ./registry`; after the next
`pull` on another machine, `run` refuses the tag there. That machine learns nothing until it
pulls, so schedule it. With no arguments `agent-tag pull` fetches every source it already knows,
which suits cron, a systemd timer or the Windows Task Scheduler (a scheduled pull and a manual one
wait for each other):

```sh
agent-tag pull      # for example hourly
```

A published tag is public. Anyone who can read the registry can run the genuine launcher under an
unbound tag on a machine that trusts your key. Bind tags (`--this-user`, `--exe-file`, `--signer`,
`--host`) before you publish them; `publish` warns about every valid tag with neither a user nor an
executable binding.

### Org trust bundle

To avoid copying every owner's key to every machine, an organisation key can sign a bundle that
lists the owner keys to trust and the registries to pull:

```sh
agent-tag bundle --key <org key> --owner alice.pub --owner bob.pub \
    --registry https://example.com/alice/registry --name "Example Org" --out bundle.jws
agent-tag trust --org org.pub               # on each machine: trust the org key
agent-tag pull https://example.com/bundle.jws
```

Bundles are pulled first; their owners become trusted and their registries are pulled in the same
run. A registry path in a bundle may be relative to where the bundle is served, so one static site
or git repository can hold the bundle and all registries. A bundle served over HTTP can only point
at URLs, never at local files, and a bundle lists registries only, not other bundles. Sign a new
bundle to add or remove an owner: only the newest bundle of an org key counts, so a removed owner
stops being trusted as soon as a machine pulls the new bundle. A bundle expires like an index
(`--ttl`, default 30 days), and an expired bundle trusts nobody, so a machine that stops pulling
loses the owners at the latest then. Under a machine policy the org keys are those in the
policy's `org/` directory.

## Machine policy

By default each user decides whose tags to accept (`trust`). On managed machines an
administrator can take that decision away from users with a machine policy, a directory only
administrators can write:

| OS | Directory |
| --- | --- |
| Linux | `/etc/agent-tag` |
| macOS | `/Library/Application Support/agent-tag` |
| Windows | `C:\ProgramData\agent-tag` (the ProgramData known folder) |

```
policy.json          {"v": 1, "min_version": 2, "require_revocations": {"max_age": "7d"},
                      "registries": ["https://example.com/alice/registry"]}
trusted/*.pub        the owner public keys this machine accepts
org/*.pub            org keys whose trust bundles this machine accepts
revocations/*.rl     revocation lists you distribute
registries/          machine cache, written by `agent-tag pull --machine`
```

When `policy.json` exists, only `trusted/` and the owners of bundles signed by a key in `org/`
count: keys users trusted, the user's `org/` and `--pub` are ignored. `min_version: 2` refuses
tags of the old format. `require_revocations` refuses a tag unless a revocation list of its key
signed within `max_age` is present (owners re-sign with `revoke --refresh`), so a machine that
stops receiving lists fails closed. A fresh, unexpired registry index of the key that carries the
same list also makes it current, so an owner who keeps publishing keeps machines current; this
reuses `max_age` instead of adding a second setting. `registries` lists the sources that
`agent-tag pull` without arguments fetches. Run `agent-tag pull --machine` as administrator on a
schedule: it writes the verified data to `registries/` in the policy directory, which every
user's `verify` and `run` read, so users do not have to pull themselves. `launcher_hashes` lists
the SHA-256 of other agent-tag builds that `list` should accept as genuine launchers.
`default_tags` (`[{"kind": "claude-code", "users": ["uid:1001"], "tag": "agt2_..."}]`) is the tag
`attach` and `wrap` use when given none, by agent kind and account, so one managed hook can tag
every user's sessions with that user's tag. `attach_fail_closed: true` makes a failed attach fail
the hook. The
directory and its files must be owned by root (Windows: SYSTEM or Administrators) and writable by
nobody else; otherwise `verify` and `run` refuse to work rather than ignore a tampered policy. On
Windows, remove the inherited `Users` write permission from the new folder. The location cannot
be changed through the environment. Details: [docs/spec.md](docs/spec.md), sections 9 to 11.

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

1. **Launcher command line**: `agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude`. The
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
   `launch_id`, the launcher's process id and creation time, the path and SHA-256 of the
   executable image the agent runs as (and of the script, for a script), and the account. It
   does **not** hold the signed tag.
3. **Launch log** `launches.jsonl` next to the marker directory (or `$AGENT_TAG_LAUNCH_LOG`): one
   JSON line per `start`, `stop` and `refused` launch, with the same metadata plus the agent's
   process id and creation time and its exit code. Ship it with any log collector (Elastic
   Agent, Wazuh, Azure Monitor Agent, Splunk, Fluent Bit). A `refused` line for a revoked or
   expired tag is worth an alert. `agent-tag watch` adds `agent-start`, `agent-change` and
   `agent-stop` lines with its verdicts; the [Wazuh rules](rules/wazuh/agent-tag_rules.xml) alert
   on both kinds.
4. **Environment** of the agent: `AGENT_TAG_ID`, `AGENT_TAG_KID`, `AGENT_TAG_OWNER`,
   `AGENT_TAG_AGENT`, `AGENT_TAG_EXPIRES`, `AGENT_TAG_MARKER` and `AGENT_TAG_LAUNCH_ID`. Most EDRs
   do not record environment variables, so this is for the agent and its tools, not for EDR.

An attached agent leaves different traces: `agent-tag attach ... --tag <id>` as a **child** of the
agent (or of the shell the agent runs hooks through), a marker `<tag id>.<agent pid>.json` that
nothing deletes when the agent exits (the next attach and `list --prune` remove it), and an
`attach` line in the launch log. The agent's environment is not changed: the agent is already
running.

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

A bare `X-Agent-Tag` header is a replayable bearer credential: whoever reads it can attach it to
any request. The v10 gateway therefore does not accept it. It accepts only the signed launch
proof of `run --proxy` ([Network](#network-sign-model-api-requests-verify-them-at-a-gateway)); a
request with `X-Agent-Tag` and no proof is a claim the gateway does not trust (`claim-invalid`,
reason `malformed`: refused with 403 in `require` mode, forwarded and logged in `observe` mode),
and the gateway removes the header before it forwards the request.

`agent-tag list` does not trust marker files: anything can write one. A marker is shown as
`running` only when its process is alive, started at the recorded time, and runs the same
`agent-tag` binary as `list` itself. Otherwise it is `unverified`, with the reason, and its owner
is only a claim. An attach marker is `attached` when its agent is alive and started at the
recorded time; who wrote it cannot be checked on the machine, only by `reconcile`.

Full details are in [docs/spec.md](docs/spec.md).

## Detection rules

[rules/](rules/) holds two kinds of rules. **Claim rules** read what a process shows: a tag id on a
command line, a marker file name, an image name or hash, a DNS name. A tag id is not signed and
EDR cannot verify signatures, so a match is a claim to investigate, not proof of ownership.
**Verdict rules** join the lookup table of [`agent-tag reconcile`](#reconcile-verify-what-edr-recorded)
back onto the EDR's process events, so the alert carries a verified result instead of a claim.
None of them has run against a live tenant; [docs/detection.md](docs/detection.md) explains how to
deploy them, and [rules/README.md](rules/README.md) lists every rule with its cadence and how CI
validates it.

| Check | Microsoft Defender (KQL) | Sigma (Sysmon) | CrowdStrike Falcon | Elastic |
| --- | --- | --- | --- | --- |
| Agent whose launch claim failed, or that is untagged, by reconcile's verdict | [`kql/verdicts/claim-invalid`, `agent-not-verified`](rules/kql/verdicts/) | - | - | - |
| Defender's own AI agent inventory with verified owners | [`kql/verdicts/agentsinfo-owners`](rules/kql/verdicts/) | - | - | - |
| Launcher that is not a build you publish | [`kql/launcher-hash-not-published.kql`](rules/kql/launcher-hash-not-published.kql) (NRT) | [`sigma/agent-tag-launcher-hash-not-published.yml`](rules/sigma/agent-tag-launcher-hash-not-published.yml) | - | - |
| Revoked tag id | [`kql/revoked-id.kql`](rules/kql/revoked-id.kql) | [`sigma/agent-tag-revoked-tag-id.yml`](rules/sigma/agent-tag-revoked-tag-id.yml) | [Custom IOA](rules/crowdstrike/revoked-tag-ioa.txt) | [indicator match](rules/elastic/revoked-tag.ndjson) |
| Unknown process talking to a model API (custom agents) | [`kql/verdicts/llm-egress`](rules/kql/verdicts/) | [`sigma/llm-egress-unknown-process.yml`](rules/sigma/llm-egress-unknown-process.yml) | [`crowdstrike/llm-egress.txt`](rules/crowdstrike/llm-egress.txt) | [ES\|QL](rules/elastic/llm-egress.ndjson) |
| Known agent running without an agent-tag launcher | [`kql/untagged-agent.kql`](rules/kql/untagged-agent.kql) | [`sigma/untagged-ai-agent-windows.yml`](rules/sigma/untagged-ai-agent-windows.yml), [`-linux`](rules/sigma/untagged-ai-agent-linux.yml), [`-macos`](rules/sigma/untagged-ai-agent-macos.yml) | [`crowdstrike/untagged-agent.txt`](rules/crowdstrike/untagged-agent.txt) | - |
| Launch that claims an owner key that is not yours | [`kql/foreign-tag.kql`](rules/kql/foreign-tag.kql) | [`sigma/foreign-agent-tag.yml`](rules/sigma/foreign-agent-tag.yml) | [`crowdstrike/foreign-tag.txt`](rules/crowdstrike/foreign-tag.txt) | - |
| Inventory of tagged launches by tag id and claimed owner | [`kql/inventory.kql`](rules/kql/inventory.kql), [`kql/verdicts/inventory-owners`](rules/kql/verdicts/) | [`sigma/agent-tag-inventory.yml`](rules/sigma/agent-tag-inventory.yml), [`sigma/agent-tag-marker.yml`](rules/sigma/agent-tag-marker.yml) | [`crowdstrike/inventory.txt`](rules/crowdstrike/inventory.txt) | - |

What CI proves: every KQL file runs in an Azure Data Explorer (Kusto) emulator on synthetic
Defender tables that hold every attack case of the reconcile scenario, and returns exactly the
expected rows; on a Windows runner with Sysmon and
[`rules/sysmon/agent-tag-sysmon.xml`](rules/sysmon/agent-tag-sysmon.xml), the Sigma rules fire for
the lab's fake launcher, an untagged agent, a refused launch of a revoked tag and a program that
resolves a model API host, and stay silent for a genuine `run` or `wrap` launch; every Sigma rule passes `sigma
check` and converts to Kusto, Splunk and ES|QL. The Falcon and Elastic rules are only checked to
parse; the Elastic connector job in CI creates the lookup index from
[`rules/elastic/verdicts-index.json`](rules/elastic/verdicts-index.json) in a real Elasticsearch
and joins it with `LOOKUP JOIN`, but runs its own query, not the shipped rules. Only the two
launcher rules can run near real time in Defender: everything that joins the verdicts is a
scheduled rule, at best hourly.

The untagged-agent rules look for an agent-tag parent, so they still flag an agent that `attach`
tagged from its hook: they match one process event at a time and do not look at a process's
children. The verdict rules (`kql/verdicts/agent-not-verified`) tell attached agents apart,
because reconcile judges the attach below the agent.

For fleets without one of those EDRs, [`osquery/agent-tag.conf`](rules/osquery/agent-tag.conf)
is an osquery pack (catalog agents with their parents and claimed tag, launchers, processes with
`AGENT_TAG_ID` in their environment, marker files), and
[`wazuh/agent-tag_rules.xml`](rules/wazuh/agent-tag_rules.xml) holds Wazuh rules for the launch
log, including `watch` verdicts, a rule for tag ids in a CDB list of revoked tags, and rules for
launches whose reconcile verdict the `wazuh-cdb` connector pushed as a CDB list by launch id. See
[docs/scan.md](docs/scan.md#osquery-pack) and [docs/connectors/wazuh.md](docs/connectors/wazuh.md).

The agent list covers Claude Code, Codex CLI, Gemini CLI, GitHub Copilot CLI, Antigravity CLI
(`agy`), OpenCode and the Cursor CLI agent (`cursor-agent`). It is the agent catalog,
[catalog/agents.json](catalog/agents.json), which `reconcile` reads too; see
[catalog/README.md](catalog/README.md). The model API hosts, browsers and editors of the
LLM-egress rules are in the catalog too. Each rule marks its lists with `EXTEND HERE`, and
`go test ./rules` fails when a rule file is missing an entry of the catalog. Process names are
best-effort and should be checked on your fleet. The Cursor editor itself (`Cursor.exe`) and the
Antigravity editor are not in the list: they are editors, not launched agents, and would flag
every IDE session.

## Reconcile: verify what EDR recorded

The rules above find claims. `agent-tag reconcile` checks them, off the endpoint, against what the
EDR recorded from the operating system: the image hash or signer of the launcher and of the
agent, the parent chain, the account, the device and the start time. It reads exports of
Microsoft Defender `DeviceProcessEvents`, Sysmon event 1, CrowdStrike Falcon `ProcessRollup2`,
osquery `process_events` and `es_process_events`, Elastic (ECS) process events, and agent-tag's own
launch log. It needs no network beyond the registries you name.

```sh
agent-tag publish --to ./registry --launcher "$(command -v agent-tag)"   # vouch for your launcher build
agent-tag reconcile --registry https://example.com/alice/registry \
    --input defender:processes.csv --input launchlog:launches.jsonl --out verdicts/
# 12 agents: 9 verified (7 mine), 1 other owner, 1 claim invalid, 1 untagged
```

Each agent process, and every process it starts, gets one verdict:

- `verified`: a valid launch of your tag;
- `other-owner`: a valid launch of another trusted owner's tag;
- `claim-invalid`, with a reason: `launcher-not-genuine` (the "launcher" is not a known agent-tag
  build), `unknown-tag`, `bad-signature`, `expired`, `not-yet-valid`, `revoked` (as of the
  process start, not today), or `binding-mismatch:host|user|exe|launch`;
- `untagged`: a known agent with no launcher above it and no attach below it, including through
  shims such as `claude.cmd -> node`.

An `agent-tag attach` process vouches for the agent above it: the agent and its children get the
attach's verdict, checked against the agent the EDR recorded, with the tag's validity and
revocation judged as of the attach. Each row has `launch` (`run`, `wrap` or `attach:<kind>`).

`--out` writes `reconcile.json` (the full report, [schema](docs/schema/reconcile.schema.json)),
`lookup.csv` (`device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine`, for a watchlist
or lookup join in your SIEM; the Defender verdict rules in [rules/kql/verdicts](rules/kql/verdicts/)
read it, see [docs/detection.md](docs/detection.md)) and `summary.md`. The export queries are
[`rules/kql/reconcile-export.kql`](rules/kql/reconcile-export.kql) and
[`rules/crowdstrike/reconcile-export.txt`](rules/crowdstrike/reconcile-export.txt); the other
products' export steps, the verdict rules and what each product does not record are in
[docs/reconcile.md](docs/reconcile.md). The readers follow each vendor's documented schema and are
tested with synthetic exports only.

Two things to set before the owner rules are useful: replace the placeholder key id
(`000000000000`) with the 12 character key ids `agent-tag keygen` printed (they match both the old
`agt_` and the new `agt2_` tag ids), and decide how you want to map key ids to owner names
(`OwnerKeys` in the inventory query).

## Connectors: pull telemetry, push verdicts

Exporting telemetry by hand and uploading `lookup.csv` by hand does not keep the verdict rules
fresh. The connectors do both, as one command you schedule:

```sh
agent-tag reconcile --from defender --push watchlist --push lookup-csv \
    --registry https://example.com/alice/registry
# agent-tag: source defender: 412 events from 2026-12-03T10:00:00Z .. 2026-12-04T10:00:00Z
# 12 agents: 9 verified (7 mine), 1 other owner, 1 claim invalid, 1 untagged
# agent-tag: target watchlist: pushed 57 rows
# agent-tag: target lookup-csv: pushed 57 rows
```

`defender`, `watchlist` and `lookup-csv` are names from a connector configuration file
(`connectors.json` in the state directory, or `--connectors <file>`), where each names a type and
its options:

| Sources (`--from`) | Targets (`--push`) |
| --- | --- |
| `defender`: Microsoft Graph advanced hunting (`runHuntingQuery`) | `sentinel-watchlist`: the watchlist the `.watchlist.kql` verdict rules read |
| `elastic`: ES\|QL | `https-csv`: `lookup.csv` at an HTTPS URL (Azure Blob SAS) for the `.externaldata.kql` rules |
| `wazuh`: the Wazuh indexer (Sysmon event 1, launch log records) | `elastic-lookup`: the lookup index of the Elastic `LOOKUP JOIN` rule |
| `falcon`: a Falcon Next-Gen SIEM or LogScale query job | `wazuh-cdb`: a CDB list by launch id, for Wazuh rules 100830-100833 |
| `osquery`: osqueryd results log files | `falcon-lookup`: the lookup file of the Falcon LLM-egress query |
| | `defender-detections`: deploys the verdict rules as Defender custom detections (optional) |

Each source pulls only what is new since its checkpoint (in slices or pages, backing off on 429 as
`Retry-After` asks) into a spool of normalized events, and the verdicts cover the whole lookback (24
hours by default, the window of the Defender verdict rules). Each target replaces what the previous
run put there; when a source fails, nothing is pushed and the targets keep the last complete run.
`--interval 1h` repeats the run; [deploy/](deploy/) has recipes for a scheduled GitHub Actions
workflow, an Azure Function and a systemd timer. `--since` and `--until` pull one fixed window
without checkpoints.

Secrets are never in the configuration: each is `env:NAME` or `file:PATH` (a systemd credential
works), a literal secret is refused, and everything the command prints is redacted, so an API error
that quotes a token or a signed URL shows `[redacted]`. Connectors talk HTTPS only (plain http only
to loopback), with no option to skip certificate checks.

**Connector contract-tested, not live-tested.** Every connector is tested against servers that
replay the vendor's documented responses (paging, 429 with `Retry-After`, expired tokens, partial
failures), and the Elastic connectors run in CI against a real Elasticsearch, ending in a `LOOKUP
JOIN` that returns exactly the unverified agents of the test scenario. No connector has run against
a live Defender, Sentinel, Falcon, Elastic or Wazuh tenant; the Defender and Falcon runbooks describe
the first live run. Configuration, permissions per connector and limits:
[docs/connectors.md](docs/connectors.md).

## Without an EDR: scan and watch

`agent-tag scan` verifies the agents running on this machine. It reads the process table (Linux
`/proc`, macOS `sysctl`, Windows Toolhelp32), hashes the images of the agents and launchers, reads
code signatures on macOS and Windows, and runs it all through the reconciler with what this
machine trusts. The verdicts mean the same as reconcile's:

```sh
agent-tag scan
# 3 agents on build-1 at 2026-12-04T10:00:05Z: 1 verified (1 mine), 0 other owner, 1 claim invalid, 1 untagged
#
# Mine
#   claude  pid 4243  started 2026-12-04T10:00:00.11Z  run by pid 4242
#     tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815: Platform team, release-bot (release automation)
#     account builder (1001)
#     node  pid 4250
# ...
```

`scan --json` prints reconcile's JSON report. `agent-tag watch` scans every 10 seconds (or
`--interval`) and appends a record to the launch log when an agent starts, when its verdict
changes, and when it stops, so log shippers, osquery and Wazuh see verdicts as they happen.
`scan --events <file>` writes the snapshot for `reconcile --input events:<file>`.

Scan verifies what `run` and `wrap` started, but an attached agent shows as `claim-invalid`: the
attach process ran for a moment from the agent's hook and is gone, and the launch log that names
it is self-reported. Run scan as root or administrator to verify other accounts' agents. Details,
the service setup for `watch`, the record format, the osquery pack and the Wazuh rules:
[docs/scan.md](docs/scan.md).

## Network: sign model API requests, verify them at a gateway

The `X-Agent-Tag` header is a replayable credential. A **launch proof** is not: `run --proxy`
starts a loopback sidecar next to the agent and points the agent's base URL variables at it. The
sidecar signs every request (method, target URI and body digest, with a timestamp and a nonce,
RFC 9421) with a key generated for this launch and kept in its memory, and sends it to a gateway
together with the chain that vouches for the key: the tag, an optional device delegation and a
short-lived launch certificate. `agent-tag gateway` checks the chain and the signature, accepts
each request once, strips the proof, and forwards the request to the model provider. Formats:
[docs/spec.md](docs/spec.md) section 14. Deployment, Envoy `ext_authz` and LiteLLM:
[docs/gateway.md](docs/gateway.md) and [docs/integrations/](docs/integrations/).

**Personal mode**: the owner key is on the machine that runs the agent.

```sh
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 \
    --proxy https://gateway.example.com -- claude
```

The agent gets `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL` and
`AGENT_TAG_PROXY` pointing at the sidecar (`http://127.0.0.1:<port>/<random secret>`). Codex does
not read `OPENAI_BASE_URL`; the launcher replaces the text `{agent-tag-proxy}` in the agent's
arguments with that base, which puts the secret on the command line:

```sh
agent-tag run --tag <id> --proxy https://gateway.example.com -- codex -c 'openai_base_url={agent-tag-proxy}/openai/v1'
```

**Delegated device mode**: the owner key stays with the owner. The device only holds its own key
and a delegation.

```sh
agent-tag device init                                   # on the device: key and public key file
agent-tag delegate --device device.pub --host build-1 \
    --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --ttl 30d --out build-1.jws   # owner
agent-tag device install build-1.jws                    # on the device
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --proxy https://gateway.example.com -- claude
```

Without an installed delegation and without the owner key on the machine, `run --proxy` refuses
with exit code 125. `agent-tag revoke agd_...` revokes a delegation.

**The gateway** trusts the owner keys of its store (`agent-tag trust <owner.pub>`) and starts in
`observe` mode, which forwards everything and logs the verdict. Read the log first, then use
`require`, which answers untagged requests with 401 and invalid proofs with 403:

```sh
agent-tag gateway --mode observe --listen :8443 --tls-cert gw.pem --tls-key gw.key --log gateway.jsonl
agent-tag gateway --mode require --listen :8443 --tls-cert gw.pem --tls-key gw.key --log gateway.jsonl
```

One JSON line per request (no bodies, no API keys, no signed tag):

```json
{"v":1,"time":"2026-12-04T09:15:02.318204Z","gateway":"gw-1","mode":"observe","decision":"forwarded","status":200,"verdict":"verified","mine":true,"method":"POST","path":"/anthropic/v1/messages","route":"/anthropic/","upstream":"https://api.anthropic.com","tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Platform team","agent":"release-bot","launch_id":"00112233445566778899aabbccddeeff","launch":"run","host":"build-1","device":"03396219237f75a64f12aeb7f39723ab","delegation":"agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210","session_id":"b3a1c0de-0b1c-4e1b-9d3d-5a77f6a1c0aa","request_bytes":1873,"response_bytes":20412,"duration_ms":2913}
```

`launch_id` is the join key. `agent-tag reconcile --gateway-log gateway.jsonl ...` joins it with
the launch log and the EDR telemetry, and reports per launch the requests, bytes and sessions
that went through the gateway, launches the gateway saw that nothing else knows, hosts that
differ from the telemetry, and launches that announced a gateway but sent nothing
([docs/reconcile.md](docs/reconcile.md)). The Envoy file and the LiteLLM hook of
[docs/integrations/](docs/integrations/) run the checks as an authorization service (`--authz`);
the Envoy YAML has not been run through `envoy --mode validate`.

## Limits

State these plainly to anyone who relies on agent-tag:

1. **EDR cannot verify signatures.** A rule that reads a tag id from a command line or a file name
   matches a claim, and so does every row of the osquery pack and every self-reported launch log
   record a Wazuh rule matches. Verified ownership comes only from `agent-tag reconcile`,
   afterwards and off the endpoint, and only as far as the exported telemetry goes (a launch the
   EDR did not record, or recorded without an image hash, cannot be verified), or from
   `agent-tag scan` and `watch` on the endpoint, which trust that endpoint (limit 13). They report;
   they block nothing, and nothing checks claims inside the EDR itself: the verdict rules bring
   reconcile's results into Defender, as fresh as the last reconcile run and at best hourly, and
   the near-real-time launcher rules compare hashes, which is a claim check too. The launcher checks the
   signature before it starts the agent, and `agent-tag list` checks that a marker belongs to a
   live agent-tag launcher.
2. **Code running as you is indistinguishable from you.** Anything that runs under your account
   on your machine can start the genuine launcher with your tag, or write its own command line
   and marker. Bindings limit a tag to an account and an executable, and a machine policy stops
   users from trusting their own keys, but neither stops code that already runs as the bound
   account from launching the bound executable. `reconcile` can only establish that a launch used
   the genuine launcher with the allowed executable, account, device and time window; such a
   launch is `verified` whoever started it. agent-tag makes honest agents visible and makes
   careless or foreign launches stand out; it does not stop an attacker who already runs code as
   you.
3. **A tag reaches only agents that `run` or `wrap` starts, or whose hook runs `attach`.** A hook
   is only as strong as the agent's hook configuration. Per vendor documentation, managed hooks
   of Claude Code, Codex and Copilot CLI cannot be removed by users; Gemini CLI, Cursor and
   OpenCode hooks can be, and so can every per-user configuration, so an attached session there
   is a claim that the hook ran. Even with a managed hook a user can start another copy of the
   agent with its own configuration: that copy is `untagged`. Agents built into an editor or
   browser (VS Code agent mode, the Cursor editor's agent beyond its process) and cloud agents are
   not covered. No agent lets a session-start hook stop a session: fail-closed blocks prompts.
   None of the hook integrations has been tested against a live agent yet.
4. **Cloud and SaaS agents never appear in endpoint telemetry.** Use identity (for example
   Microsoft Entra Agent ID, bot accounts), SaaS audit logs or an LLM gateway for those. The
   agent-tag gateway does not cover them either: it sees only requests from agents that a launcher
   started with `--proxy` (limit 14).
5. **Environment variables and HTTPS headers are mostly invisible to EDR** (see the table above),
   and Defender caps file events and can lose marker deletions. A bare `X-Agent-Tag` header is
   replayable; the v10 gateway does not accept it as proof (limit 14).
6. **The detection rules, the export queries and reconcile's telemetry readers have not been run
   against a live tenant.** They follow the vendors' documented schemas and are tested with
   synthetic exports. In CI the KQL rules run in a Kusto emulator on synthetic Defender tables,
   which proves they parse and return the intended rows but not that Defender's portal accepts
   them as custom detections (or as near real time) or that a live tenant's tables look like the
   documentation; the Sigma rules run with Chainsaw on Sysmon events of a Windows runner, not in a
   SIEM; the Falcon and Elastic content is only checked to parse. The osquery pack runs in CI with
   `osqueryi` on Linux and macOS (not Windows), and the Wazuh rules with `wazuh-logtest` on sample
   lines; neither has run on a live fleet. The LLM-egress rules are a heuristic, with false
   positives (desktop chat apps, one-off CLI tools) and misses (gateways, unlisted hosts). The
   connectors are contract-tested against documented API responses (the Elastic ones also against
   an Elasticsearch container), not live-tested: a live tenant may differ from its documentation in
   field types, limits or error shapes.
7. **Revocation and expiry are checked at launch**, on machines that have your current
   revocation list. Registries distribute the list, but only to machines that run `pull`; a
   machine that does not keeps its old data. Only a machine policy with
   `require_revocations.max_age` turns stale data into a refusal. A running agent is not stopped;
   `reconcile` reports launches that started after their tag was revoked or had expired. A
   gateway checks the tag again on every request, with whatever revocation list it has loaded
   (limit 16).
8. **Privacy.** Tags carry owner and purpose, readable by EDR administrators, by anyone you give
   the tag to and, if you send the header, by every endpoint that receives it. Everyone who can
   read a registry sees owner, agent, purpose and bindings of every tag in it, including expired
   and revoked ones, and over plain `http://` so does the network path.
9. **Key ids on a command line are claims, not authentication.** The verifier signs and looks up
   the full 128 bit fingerprint, but a tag id on a command line is copied by whoever writes it.
10. **Bindings are checked at launch, by path.** Someone who can write the agent's executable can
    swap it between the check and the start; keep agent binaries where only administrators can
    write. `--signer` compares the publisher name of a signature the OS accepts. On Windows that
    includes root certificates the user added, and revocation is not checked; on macOS the chain
    must end at Apple's root.
11. **Published tags are public material.** Whoever can read your registry can run the genuine
    launcher under an unbound tag on any machine that trusts your key. Bindings are what limit a
    published tag.
12. **The user cache can be rolled back by the user.** A process running as you can swap the
    pulled registry for an older one that is still valid. The bound is the index expiry and, under
    a machine policy, `max_age`; the machine cache is administrator-owned.
13. **`scan` and `watch` trust the machine they run on.** They read the kernel's process table
    with the agent-tag binary that runs them; root, or anything that can replace that binary,
    can make them lie. They cannot verify an attached agent (its attach process is gone, and the
    launch log that names it is self-reported), they see only a moment every interval, and
    without root or administrator rights they cannot read other accounts' agents. For an
    endpoint you do not trust, use an EDR and `reconcile`.
14. **The launch proof covers only requests that go through the sidecar and a gateway.** An agent
    that talks to the vendor directly, or ignores the base URL variables, is `untagged` at the
    gateway (or never reaches it). A gateway in `require` mode is an enforcement point only where
    egress to the model APIs is blocked except through it; in `observe` mode it only reports.
    The gateway also does not see agents the endpoint never starts with `--proxy`, and its log is
    only as complete as the routes it serves.
15. **The proof says "this launch, through this sidecar", not "this exact process".** The
    per-launch key lives in the sidecar's memory, and the sidecar signs whatever reaches its
    loopback port with the path secret. A process running as the same user on the same machine
    that can read the agent's environment (or its command line, with the Codex form) can send
    requests through the sidecar and they are attributed to the launch. The secret protects
    against other accounts, not against your own processes. The device key is a user file
    (mode 0600): whoever reads it can certify launches of what its delegation covers until the
    delegation expires or is revoked.
16. **The gateway's replay protection is bounded.** The nonce cache is in memory and per gateway
    instance: a restart forgets it, and instances do not share it, so a request captured before a
    restart, or replayed to another instance, can be accepted again within the freshness window
    (`--max-age`, 5 minutes by default). A full cache fails closed. A revoked tag or delegation is
    refused only after the gateway reloaded the owner's new list (`--reload`, 1 minute by
    default), and an already issued launch certificate otherwise lives up to its expiry (1 hour
    by default, 24 at most). The log file is not reopened on rotation.
17. **Gateway deployment details matter.** Behind a TLS terminator the gateway needs
    `--public-url`, or every signature fails to verify. A gateway without TLS on a non-loopback
    address sends proofs and API keys in clear. The gateway and the sidecar are tested against
    local fake upstreams and an independent RFC 9421 implementation, not against live vendor
    APIs, and the Envoy configuration has not been run through `envoy --mode validate`.
18. **No signed releases, no paid code signing.** Binaries are built from source; there are no
    published releases, and release signing and Windows or macOS code signing of the binary are
    still open ([docs/roadmap.md](docs/roadmap.md)).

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
  EDR at all. It does not feed or change Defender's inventory; the hunting query
  [`agentsinfo-owners`](rules/kql/verdicts/) joins reconcile's verified owners onto it by device,
  account and agent.
- **Microsoft Entra Agent ID** (generally available since 2026-06-02) gives agents identities in
  your tenant. It is the right tool when agents authenticate to Microsoft resources. It is
  Microsoft specific, needs a tenant, and does not label a process you start from a terminal on
  a laptop.
- **agent-tag** sits next to both: a signed label you attach at launch, independent of the agent
  product and of the EDR vendor, with rules for Defender, Sigma, Falcon and Elastic that query
  raw telemetry you already have, and `reconcile` to verify exports of it.

Check Microsoft's current documentation for the exact supported agents and platforms; these
change.

## Development

```sh
scripts/check.sh      # gofmt, go vet and all tests; CI runs the same on Linux, Windows and macOS
```

- `internal/tag`: the formats, signing, verification and revocation lists (the spec).
- `internal/binding`, `internal/codesign`: binding checks, and code signatures as Windows
  (WinVerifyTrust) and macOS (`codesign`) verify them.
- `internal/policy`: the machine policy and its administrator-ownership checks.
- `internal/registry`: the publish layout, fetching from URLs and paths, and the pull cache.
- `internal/httpsig`: RFC 9421 signing and verification with the Ed25519 profile of spec section
  14.4, and the spec's worked example as a test vector.
- `internal/sidecar`: the loopback signing proxy of `run --proxy`. `gateway`: the public Go
  package of the gateway (verifier, reverse proxy, authorization endpoint, log); `docs/integrations/`
  has the Envoy `ext_authz` configuration and the LiteLLM auth hook.
- `internal/store`, `internal/marker`, `internal/launchlog`, `internal/cli`: state directory,
  marker files, launch log, commands.
- `internal/proc`: process facts (creation time, executable and its hash, script interpreter,
  liveness, account) and the process table, read from the operating system.
- `internal/scan`: the process snapshot of `scan` and `watch` as normalized process events, the
  image hash cache, and the incremental launch log reader.
- `catalog`: the agent catalog (`agents.json`, embedded in the binary) and its matcher.
- `internal/telemetry`: the normalized process event, and one reader per input format in
  `internal/telemetry/<format>`, each with synthetic exports and golden outputs in `testdata/`
  (run a package's tests with `-update` to rewrite them, then review the diff).
- `internal/reconcile`: process trees, launch claims and verdicts. `scenario/` holds the shared
  keys, tags and expected verdicts that every reader's fixtures describe. A benchmark
  reconciles a million events (CI fails it above a minute).
- `internal/connector`: the connectors of `reconcile --from` and `--push`. The package holds what
  they share (configuration, secrets and redaction, the HTTP client with back-off and token
  refresh, checkpoints and spools, the runner); `internal/connector/<product>` holds one package
  per product, each with contract tests against `httptest` servers that replay the documented
  responses (`connectortest` has the shared fakes). `deploy/` has the scheduling recipes and an
  example configuration that `internal/connector/all` checks builds every connector.
- `e2e/`: drives the real binary through keygen, issue, run (marker and launch log visible),
  verify, revoke, refused runs, forged and stale markers, revocation rollback, executable,
  account and signer bindings, and machine policies (built with a test-only policy directory).
  Registry coverage: publish, serve over HTTP, pull into a second home, verify and run by id,
  a revocation reaching the second home, tampered, older and expired indexes rejected, trust
  bundles, and a machine policy with `registries`. Reconcile coverage: a real launch reconciled
  from a second home through `--registry`, with a forged launcher, an untagged agent and a later
  revocation. Scan coverage: four stub agents at once (genuine, fake launcher, stolen tag with the
  wrong binary, untagged), `watch` records across a registry pull and restarts, and the osquery
  pack run with `osqueryi` where it is installed. Revoked-id coverage: every
  `list --revoked --format` output from a real revocation. Connector coverage: no secret reaches
  any output when the APIs echo credentials in their errors (`connectors_test.go`), and, with
  `AGENT_TAG_ELASTIC_URL` set, a pull, reconcile and push against a real Elasticsearch ending in
  a `LOOKUP JOIN` (`elastic_test.go`; CI runs it through `scripts/validate-elastic.sh`).
- `rules/`: `go test ./rules` checks every rule against the catalog, the Wazuh samples against
  the launch log format, the JSON content, and that the two variants of each verdict rule differ
  only in their source. In CI (Linux):
  - `scripts/validate-kql.sh` runs every KQL rule in the Azure Data Explorer (Kusto) emulator on
    the synthetic Defender tables of `rules/kql/testdata` and compares the full result with
    `rules/kql/testdata/expected` (`-update-kql` rewrites them; review the diff);
  - `scripts/validate-sigma.sh` runs `sigma check` and converts every Sigma rule to Kusto, Splunk
    and ES|QL with pinned pySigma backends;
  - `scripts/validate-wazuh.sh` runs the Wazuh rules in a `wazuh-manager` container;
  - `scripts/validate-elastic.sh` starts a single-node Elasticsearch container and runs
    `e2e/elastic_test.go` against it;
  - `scripts/validate-httpsig.sh` is the RFC 9421 interop job: it verifies the signed requests
    that the sidecar sent to the gateway in an e2e run, and the spec's test vector, with the
    Python library `http-message-signatures` (`scripts/httpsig_verify.py`), independently of the
    Go implementation.

  On Windows, `e2e/sysmon_test.go` runs the scan scenarios under Sysmon with
  `rules/sysmon/agent-tag-sysmon.xml` and hunts through the exported log with Chainsaw and the
  Sigma rules (`AGENT_TAG_SYSMON=1`; CI installs Sysmon and Chainsaw).
- CI also cross-builds static binaries for Linux, macOS and Windows on amd64 and arm64.

## License

Apache-2.0, see [LICENSE](LICENSE).
