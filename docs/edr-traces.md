# What EDR sees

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
   `agent-stop` lines with its verdicts; the [Wazuh rules](../rules/wazuh/agent-tag_rules.xml) alert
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
proof of `run --proxy` ([Gateway](gateway.md)); a
request with `X-Agent-Tag` and no proof is a claim the gateway does not trust (`claim-invalid`,
reason `malformed`: refused with 403 in `require` mode, forwarded and logged in `observe` mode),
and the gateway removes the header before it forwards the request.

`agent-tag list` does not trust marker files: anything can write one. A marker is shown as
`running` only when its process is alive, started at the recorded time, and runs the same
`agent-tag` binary as `list` itself. Otherwise it is `unverified`, with the reason, and its owner
is only a claim. An attach marker is `attached` when its agent is alive and started at the
recorded time; who wrote it cannot be checked on the machine, only by `reconcile`.

Full details are in [the specification](spec.md).
