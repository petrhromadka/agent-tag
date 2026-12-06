# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| events.ndjson | events | 57 |
| gateway.launches.jsonl | launchlog | 6 |
| gateway.jsonl | gatewaylog | 11 |

63 events, 55 processes on 2 devices. **19 agents**: 5 verified (5 mine), 1 other owner, 11 claim invalid, 2 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 2002 | 2026-12-01T10:02:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launcher /usr/local/bin/agent-tag (sha256 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) is not a known agent-tag build |
| build-1.example.com | 3002 | 2026-12-01T10:03:00.25Z | claude | run | binding-mismatch:exe | AML.T0010.001 AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs /opt/claude/bin/claude (sha256:e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1; signature not recorded); the tag allows sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1 |
| build-1.example.com | 4002 | 2026-12-01T10:04:00.25Z | claude | run | binding-mismatch:user | AML.T0012 AML.T0091 AML.M0027 ASI03 NHI9:2025 NHI10:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs as intruder / 1002; the tag allows sid:S-1-5-21-1000-1000-1000-1001; uid:1001; user:EXAMPLE\builder |
| build-1.example.com | 6002 | 2026-12-01T10:06:00.25Z | claude | run | revoked | AML.T0012 AML.M0026 ASI03 NHI1:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | the tag was revoked at 2026-11-20T00:00:00Z, before the launched process started at 2026-12-01T10:06:00.25Z |
| build-1.example.com | 7002 | 2026-12-01T10:07:00.25Z | claude | run | unknown-tag | AML.T0073 AML.T0074 AML.M0026 ASI03 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | tag agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef is in no trusted registry or store the reconciler read |
| build-1.example.com | 11002 | 2026-12-01T10:11:00.25Z | claude | run | expired | AML.T0012 AML.M0026 ASI03 NHI1:2025 NHI7:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000004` | Platform team | the tag expired at 2026-11-15T00:00:00Z, before the launched process started at 2026-12-01T10:11:00.25Z |
| build-1.example.com | 13002 | 2026-12-01T10:13:00.25Z | claude | run | bad-signature | AML.T0073 AML.T0074 AML.M0013 AML.M0014 ASI03 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | the signature of tag agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001 does not verify with key 56475aa75463 |
| build-1.example.com | 14002 | 2026-12-01T10:14:00.25Z | claude | run | unknown-tag | AML.T0073 AML.T0074 AML.M0026 ASI03 NHI4:2025 | `agt2_519cae93e93ad011d785355894405ed8_0000000000000014` |  | tag agt2_519cae93e93ad011d785355894405ed8_0000000000000014 is signed by key 519cae93e93a, which the reconciler does not trust |
| build-1.example.com | 16002 | 2026-12-01T10:16:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1.example.com | 18002 | 2026-12-01T10:18:00.25Z | claude | run | binding-mismatch:mode | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI03 ASI05 LLM06:2025 NHI5:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000007` | Platform team | the agent is started in bypass mode (--dangerously-skip-permissions); the tag allows interactive (the default: the tag has no modes binding) |
| build-2.example.com | 5002 | 2026-12-01T10:05:00.25Z | claude | run | binding-mismatch:host | AML.T0012 AML.T0091 AML.M0026 AML.M0027 ASI03 NHI8:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launch ran on build-2.example.com; the tag allows build-1.example.com |

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 8002 | 2026-12-01T10:08:00.25Z | node | Claude Code | builder / 1001 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by interpreter command line) with no agent-tag launcher among its recorded ancestors |
| build-1.example.com | 19002 | 2026-12-01T10:19:00.25Z | claude | Claude Code | builder / 1001 | AML.T0011.001 AML.T0053 AML.T0103 AML.M0024 AML.M0026 AML.M0029 AML.M0037 ASI02 ASI03 ASI05 ASI10 LLM06:2025 NHI4:2025 NHI5:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |
| build-1.example.com | 10002 | 2026-12-01T10:10:00.25Z | codex | run | other-owner | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | etl-bot | nightly ETL fixes |
| build-1.example.com | 12002 | 2026-12-01T10:12:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000005` | Platform team | docs-bot |  |
| build-1.example.com | 15002 | 2026-12-01T10:15:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |
| build-1.example.com | 17002 | 2026-12-01T10:17:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000006` | Platform team | sandbox-bot | runs in a disposable VM |
| build-1.example.com | 20002 | 2026-12-01T10:20:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000008` | Platform team | refactor-bot | refactoring |

## Findings

A finding says how an agent was started; it does not change its verdict. `unsafe-mode`: the command line asks for a mode that skips or lowers the agent's permission prompts (with a valid tag it is allowed by the tag's modes binding; one that is not allowed is a claim that does not hold, reason `binding-mismatch:mode`). `lifecycle-ancestor`: an untagged agent that a package manager's install script started.

| Device | PID | Started | Process | Verdict | Finding | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 17002 | 2026-12-01T10:17:00.25Z | claude | verified | unsafe-mode (bypass) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | claude was started in bypass mode (--dangerously-skip-permissions); the tag allows it |
| build-1.example.com | 18002 | 2026-12-01T10:18:00.25Z | claude | claim-invalid: binding-mismatch:mode | unsafe-mode (bypass) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | claude was started in bypass mode (--dangerously-skip-permissions); the tag allows interactive (the tag has no modes binding) |
| build-1.example.com | 19002 | 2026-12-01T10:19:00.25Z | claude | untagged | unsafe-mode (bypass) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | claude was started in bypass mode (--dangerously-skip-permissions) and no valid tag allows it |
| build-1.example.com | 20002 | 2026-12-01T10:20:00.25Z | claude | verified | unsafe-mode (auto-approve) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | claude was started in auto-approve mode (--permission-mode acceptEdits); the tag allows it |

## Linked identities

The tag's owner linked these verified agents to ids in other identity systems. A link is claimed until the launch log says the launcher verified an identity token against it offline (verified; the launcher's own word, not something the reconciler checked) or found that the token says something else (mismatch). Nothing asked SPIRE or Microsoft Entra.

| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de [claimed] |
| build-1.example.com | 15002 | 2026-12-01T10:15:00.25Z | claude | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de [claimed] |

## LLM usage through the gateway

| Device | Launcher | Agent process | Verdict | Tag | Owner | Requests | Forwarded | Rejected | Gateway verdicts | First | Last | Bytes in | Bytes out | Sessions |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1001 (2026-12-01T10:01:00Z) | 1002 (2026-12-01T10:01:00.25Z) | verified | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | 4 | 3 | 1 | claim-invalid 1, verified 3 | 2026-12-01T10:01:30.1Z | 2026-12-01T10:03:00.9Z | 6600 | 16600 | sess-a, sess-b |
| build-2.example.com | 5001 (2026-12-01T10:05:00Z) | 5002 (2026-12-01T10:05:00.25Z) | claim-invalid: binding-mismatch:host | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | 1 | 1 | 0 | verified 1 | 2026-12-01T10:05:20Z | 2026-12-01T10:05:20Z | 900 | 1500 | sess-m |

### Gateway findings

| Finding | Launch | Device | Detail |
| --- | --- | --- | --- |
| unknown-launch | `9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d` |  | the gateway saw 2 requests under launch id 9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d, and no launch log record or telemetry knows that launch: a valid chain used from a process the endpoint never recorded launching |
| host-mismatch | `5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a` | build-2.example.com | the gateway recorded the launch on build-1.example.com, the telemetry on build-2.example.com |
| no-gateway-traffic | `7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c` | build-1.example.com | the launch (launcher pid 12001) says it pointed its agent at https://gw.example.com/anthropic, and no gateway record names launch id 7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c |

### Gateway requests without a launch id

| Gateway | Verdict | Requests |
| --- | --- | --- |
| gw-1.example.com | claim-invalid | 1 |
| gw-1.example.com | untagged | 2 |
| gw-2.example.com | untagged | 1 |

## Notes

- build-1.example.com pid 12002: the tag was revoked at 2026-12-01T12:00:00Z, after this launch
- build-1.example.com pid 13002: the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it
- build-1.example.com pid 14002: the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it
- build-1.example.com pid 15002: the command line names a tag file; the tag id comes from the launch log

## Input problems

- gatewaylog gateway.jsonl: line 5: skipped: not a gateway log record: invalid character 'h' in literal true (expecting 'r')
- gatewaylog gateway.jsonl: line 10: skipped: unsupported gateway log record version 2
- gatewaylog gateway.jsonl: line 11: skipped: launch_id "NOT-A-LAUNCH-ID" is not 32 lowercase hex digits
