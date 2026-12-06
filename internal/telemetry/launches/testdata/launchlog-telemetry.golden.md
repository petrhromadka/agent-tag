# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| launches.jsonl | launchlog | 17 |
| observed.ndjson | events | 27 |

44 events, 28 processes on 2 devices. **9 agents**: 1 verified (1 mine), 1 other owner, 6 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 2002 | 2026-12-01T10:02:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launcher /usr/local/bin/agent-tag (sha256 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) is not a known agent-tag build |
| build-1.example.com | 3002 | 2026-12-01T10:03:00.25Z | claude | run | binding-mismatch:exe | AML.T0010.001 AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs /tmp/.x/claude (sha256:e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1; signature not recorded); the tag allows sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1 |
| build-1.example.com | 4002 | 2026-12-01T10:04:00.25Z | claude | run | binding-mismatch:user | AML.T0012 AML.T0091 AML.M0027 ASI03 NHI9:2025 NHI10:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs as intruder / 1002; the tag allows sid:S-1-5-21-1000-1000-1000-1001; uid:1001; user:EXAMPLE\builder |
| build-1.example.com | 6002 | 2026-12-01T10:06:00.25Z | claude | run | revoked | AML.T0012 AML.M0026 ASI03 NHI1:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | the tag was revoked at 2026-11-20T00:00:00Z, before the launched process started at 2026-12-01T10:06:00.25Z |
| build-1.example.com | 7002 | 2026-12-01T10:07:00.25Z | claude | run | unknown-tag | AML.T0073 AML.T0074 AML.M0026 ASI03 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | tag agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef is in no trusted registry or store the reconciler read |
| build-2.example.com | 5002 | 2026-12-01T10:05:00.25Z | claude | run | binding-mismatch:host | AML.T0012 AML.T0091 AML.M0026 AML.M0027 ASI03 NHI8:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launch ran on build-2.example.com; the tag allows build-1.example.com |

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 8002 | 2026-12-01T10:08:00.25Z | node | Claude Code | builder / 1001 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by interpreter command line) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |
| build-1.example.com | 10002 | 2026-12-01T10:10:00.25Z | codex | run | other-owner | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | etl-bot | nightly ETL fixes |

## Linked identities

The tag's owner linked these verified agents to ids in other identity systems. A link is claimed until the launch log says the launcher verified an identity token against it offline (verified; the launcher's own word, not something the reconciler checked) or found that the token says something else (mismatch). Nothing asked SPIRE or Microsoft Entra.

| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de [claimed] |

## Launchers without a recorded agent process

| Device | PID | Started | Process | Verdict | Tag | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 20001 | 2026-12-01T10:20:00Z |  | claim-invalid: launcher-not-genuine | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | no telemetry records the launcher process; only the launch log claims it |

## Notes

- build-1.example.com pid 1002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 2002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 3002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 4002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 6002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 7002: the command line names a tag file; the tag id comes from the launch log
- build-1.example.com pid 10002: the command line names a tag file; the tag id comes from the launch log
- build-2.example.com pid 5002: the command line names a tag file; the tag id comes from the launch log
