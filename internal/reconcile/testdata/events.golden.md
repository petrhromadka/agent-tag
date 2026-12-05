# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| events.ndjson | events | 46 |

46 events, 44 processes on 2 devices. **15 agents**: 3 verified (3 mine), 1 other owner, 10 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 2002 | 2026-12-01T10:02:00.25Z | claude | run | launcher-not-genuine | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launcher /usr/local/bin/agent-tag (sha256 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) is not a known agent-tag build |
| build-1.example.com | 3002 | 2026-12-01T10:03:00.25Z | claude | run | binding-mismatch:exe | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs /opt/claude/bin/claude (sha256:e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1; signature not recorded); the tag allows sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1 |
| build-1.example.com | 4002 | 2026-12-01T10:04:00.25Z | claude | run | binding-mismatch:user | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs as intruder / 1002; the tag allows sid:S-1-5-21-1000-1000-1000-1001; uid:1001; user:EXAMPLE\builder |
| build-1.example.com | 6002 | 2026-12-01T10:06:00.25Z | claude | run | revoked | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | the tag was revoked at 2026-11-20T00:00:00Z, before the launched process started at 2026-12-01T10:06:00.25Z |
| build-1.example.com | 7002 | 2026-12-01T10:07:00.25Z | claude | run | unknown-tag | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | tag agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef is in no trusted registry or store the reconciler read |
| build-1.example.com | 11002 | 2026-12-01T10:11:00.25Z | claude | run | expired | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000004` | Platform team | the tag expired at 2026-11-15T00:00:00Z, before the launched process started at 2026-12-01T10:11:00.25Z |
| build-1.example.com | 13002 | 2026-12-01T10:13:00.25Z | claude | run | bad-signature | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | the signature of tag agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001 does not verify with key 56475aa75463 |
| build-1.example.com | 14002 | 2026-12-01T10:14:00.25Z | claude | run | unknown-tag | `agt2_519cae93e93ad011d785355894405ed8_0000000000000014` |  | tag agt2_519cae93e93ad011d785355894405ed8_0000000000000014 is signed by key 519cae93e93a, which the reconciler does not trust |
| build-1.example.com | 16002 | 2026-12-01T10:16:00.25Z | claude | run | launcher-not-genuine | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-2.example.com | 5002 | 2026-12-01T10:05:00.25Z | claude | run | binding-mismatch:host | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launch ran on build-2.example.com; the tag allows build-1.example.com |

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 8002 | 2026-12-01T10:08:00.25Z | node | Claude Code | builder / 1001 | Claude Code (by interpreter command line) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |
| build-1.example.com | 10002 | 2026-12-01T10:10:00.25Z | codex | run | other-owner | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | etl-bot | nightly ETL fixes |
| build-1.example.com | 12002 | 2026-12-01T10:12:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000005` | Platform team | docs-bot |  |
| build-1.example.com | 15002 | 2026-12-01T10:15:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |

## Linked identities

The tag's owner linked these verified agents to ids in other identity systems. Only the shape of an id is checked; nothing asked SPIRE or Microsoft Entra.

| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de |
| build-1.example.com | 15002 | 2026-12-01T10:15:00.25Z | claude | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de |

## Notes

- build-1.example.com pid 12002: the tag was revoked at 2026-12-01T12:00:00Z, after this launch
- build-1.example.com pid 13002: the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it
- build-1.example.com pid 14002: the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it
- build-1.example.com pid 15002: the command line names a tag file; the tag id comes from the launch log
