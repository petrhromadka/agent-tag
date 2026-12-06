# `agent-tag doctor`

`agent-tag doctor` checks the local setup and prints a checklist: `pass`, `warn` or `FAIL` for each
check, and under every warning and failure a `fix:` line. It changes nothing (it only creates and
removes a temporary file to test that a directory is writable). Run it first when something does
not work, and in a login script or CI step with `--strict` to keep a machine in shape.

```text
$ agent-tag doctor
agent-tag doctor  dev  linux/amd64
state directory: /home/petr/.config/agent-tag

Keys
  pass  state directory           /home/petr/.config/agent-tag, writable
  pass  owner key 3fa9c2e41b07    valid, mode 0600

Trust
  pass  machine policy            none (no policy.json in /etc/agent-tag): trust is per user
  pass  trusted keys              1

Registries and revocations
  pass  registry 3fa9c2e41b07     signed 3h ago, next update in 21h, seq 12 (https://example.com/agent-tag/)
  warn  revocations 3fa9c2e41b07  seq 4, 2 revoked, signed 31d ago: a list this old can miss recent revocations
                                  fix: run 'agent-tag pull' to fetch the owner's current list; the owner can re-sign an unchanged one with 'agent-tag revoke --refresh'

Attach hooks
  warn  claude-code               found at /usr/bin/claude, but no attach hook: its sessions run untagged
                                  fix: agent-tag integrate claude-code --tag <tag id>, and merge it into ~/.claude/settings.json (add --managed for the whole machine)

Launch log
  pass  launch log                /home/petr/.local/state/agent-tag/launches.jsonl, writable, 12.0 KiB, last written 4m ago
  pass  markers                   0 in /home/petr/.local/state/agent-tag/active, none stale

Clock
  pass  system clock              2026-12-05T10:00:00Z; not before anything this machine recorded (no network time check is made)

works, with warnings: 8 passed, 2 warnings, 0 failed
```

## What it checks

| Section | What it checks | Fails when | Warns when |
| --- | --- | --- | --- |
| Keys | The state directory exists and is writable. Every owner private key (and the device key) parses and no other account can read it. | The directory is not writable, a key is unreadable or invalid, or a private key is readable by group or others. | The directory does not exist yet, is writable by others, or there is no owner key. |
| Trust | The machine policy loads (owned by an administrator, valid `policy.json`). Trusted keys and trust bundles load. | The policy or the trust cannot be loaded, or a trust bundle has expired. | No key is trusted, or an org key is trusted but no bundle was pulled. |
| Registries and revocations | The age of every pulled registry index, and of every revocation list against the machine policy's `require_revocations.max_age` (30 days without one); every status list ([Token Status List](standards.md#token-status-list-revocation-rfc-to-be-10100)) with how many of its entries are revoked, against the same limit, and whether it has expired. | A registry has expired, a list is older than the policy allows, or the policy requires lists and none exists. | A registry is past its next update, a list is past 75 percent of the policy's limit (or past 30 days), or a cache file is damaged. |
| Attach hooks | For each supported agent found here (on `PATH` or by its directory in your home), whether a settings file named by `agent-tag integrate` holds an `agent-tag attach` hook, per user or managed. | Never. | An agent is installed without the hook, so its sessions run untagged. |
| Managed settings | For each agent found here that has an administrator-owned file (Claude Code, Codex): whether it is deployed, still holds the attach and tool hooks, forbids the bypass mode and keeps user hooks out, and is the file you signed ([Managed settings](managed.md)). | The file is weaker than `agent-tag managed generate` writes it. | The agent has no managed file and no attach hook, or the file is not the one you signed. A user hook with no managed file is a pass that says so. |
| Launch log | The log file can be appended to (or its directory created), and no stale markers are left by dead launchers. | The log or the marker directory cannot be written. | Stale markers exist (`agent-tag list --prune` removes them). |
| Wazuh | Only on a machine with a Wazuh agent: its `ossec.conf` or shared `agent.conf` has a `localfile` that collects this account's launch log (and the active response script is noted when installed). | Never. | The agent installed here does not collect the launch log: add `deploy/wazuh/agent.conf` to the group's shared configuration ([Wazuh](connectors/wazuh.md)). |
| Event forwarding | Only on a machine that has an event target in `connectors.json` or a `forward/` cursor: for each target of [`agent-tag forward`](connectors.md#event-targets-agent-tag-forward) when it last accepted events, how many records are behind, the last error, whether the endpoint answers (a health request, a token, a connection; `--offline` skips it, and UDP syslog cannot be checked) and a chain break. | A chain break stopped the forward and nobody accepted it, or a cursor's line is gone from its log. | A target is configured and no forward has run, the last attempt failed, records are waiting with nothing sending them (a minute without a success), or the endpoint does not answer. |
| Clock | The clock is not before 2025 and not behind anything this machine recorded: a revocation list or registry signed in the future, the launch log's last write. | The clock is unset or behind. | Never. |

The clock check uses only local evidence; it makes no network request, so a clock that is wrong
but consistent with everything on the machine passes.

## JSON

`--offline` leaves the event sinks alone (their cursors are still read); everything else is local anyway.

`--json` prints `{version, platform, home, checked_at, ok, summary: {pass, warn, fail}, checks:
[{section, name, status, detail, fix}]}`. Exit status: 0 when no check fails, 1 when one does
(`--strict`: also when one warns).

Output conventions, `--json` and exit codes of every command: [Output and exit codes](reference/output.md).
