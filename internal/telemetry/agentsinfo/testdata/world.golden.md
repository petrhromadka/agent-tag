# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| export.csv | defender | 61 |
| AgentsInfo.csv | agentsinfo | 8 |

61 events, 32 processes on 2 devices. **9 agents**: 1 verified (1 mine), 1 other owner, 6 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 2002 | 2026-12-01T10:02:00.25Z | claude.exe | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launcher C:\Users\builder\AppData\Local\Temp\agent-tag.exe (sha256 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) is not a known agent-tag build |
| build-1.example.com | 3002 | 2026-12-01T10:03:00.25Z | claude.exe | run | binding-mismatch:exe | AML.T0010.001 AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs C:\Users\builder\AppData\Local\Temp\claude.exe (sha256:e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1; signature not recorded); the tag allows sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1 |
| build-1.example.com | 4002 | 2026-12-01T10:04:00.25Z | claude.exe | run | binding-mismatch:user | AML.T0012 AML.T0091 AML.M0027 ASI03 NHI9:2025 NHI10:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launched process runs as EXAMPLE\intruder / S-1-5-21-1000-1000-1000-1002 / intruder@example.com; the tag allows sid:S-1-5-21-1000-1000-1000-1001; uid:1001; user:EXAMPLE\builder |
| build-1.example.com | 6002 | 2026-12-01T10:06:00.25Z | claude.exe | run | revoked | AML.T0012 AML.M0026 ASI03 NHI1:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | the tag was revoked at 2026-11-20T00:00:00Z, before the launched process started at 2026-12-01T10:06:00.25Z |
| build-1.example.com | 7002 | 2026-12-01T10:07:00.25Z | claude.exe | run | unknown-tag | AML.T0073 AML.T0074 AML.M0026 ASI03 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | tag agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef is in no trusted registry or store the reconciler read |
| build-2.example.com | 5002 | 2026-12-01T10:05:00.25Z | claude.exe | run | binding-mismatch:host | AML.T0012 AML.T0091 AML.M0026 AML.M0027 ASI03 NHI8:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launch ran on build-2.example.com; the tag allows build-1.example.com |

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 8001 | 2026-12-01T10:08:00Z | cmd.exe | Claude Code | EXAMPLE\builder / S-1-5-21-1000-1000-1000-1001 / builder@example.com | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by shim script) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude.exe | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |
| build-1.example.com | 10002 | 2026-12-01T10:10:00.25Z | codex.exe | run | other-owner | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | etl-bot | nightly ETL fixes |

## Linked identities

The tag's owner linked these verified agents to ids in other identity systems. A link is claimed until the launch log says the launcher verified an identity token against it offline (verified; the launcher's own word, not something the reconciler checked) or found that the token says something else (mismatch). Nothing asked SPIRE or Microsoft Entra.

| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude.exe | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de [claimed] |

## Defender inventory

6 local agent profiles (8 records, 1 removed): 0 verified, 1 other owner, 3 claim invalid, 0 untagged, 2 with no process in the telemetry, 0 the catalog cannot join. 1 with auto-approve. **6 findings.**

| Finding | Device | Account | Agent | Reason | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| inventoried-untagged | build-1.example.com | EXAMPLE\builder | Claude Code | untagged |  |  | Defender lists the agent, and 1 of its 6 agent processes ran without an agent-tag launcher and 4 claim a tag that does not hold |
| inventoried-untagged | build-1.example.com | EXAMPLE\intruder | Claude Code | claim-invalid |  |  | Defender lists the agent, and no valid tag stands behind it: each of its 1 agent processes claims a tag that does not hold |
| inventoried-untagged | build-1.example.com | EXAMPLE\builder | Cursor | no-process |  |  | Defender lists the agent, and the telemetry has no process of it for this device and account, so no tag can be shown (an agent that has not run in the window, or telemetry that does not cover the device) |
| inventoried-untagged | build-1.example.com | EXAMPLE\builder | Gemini CLI | no-process |  |  | Defender lists the agent, and the telemetry has no process of it for this device and account, so no tag can be shown (an agent that has not run in the window, or telemetry that does not cover the device) |
| inventoried-untagged | build-2.example.com | EXAMPLE\builder | Claude Code | claim-invalid |  |  | Defender lists the agent, and no valid tag stands behind it: each of its 1 agent processes claims a tag that does not hold |
| auto-approve | build-1 | EXAMPLE\builder | Codex CLI | tag-does-not-allow | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | Defender records auto-approve for this agent, and the tag of one of its processes does not allow it (a tag that declares no modes allows interactive runs only) |

| Device | Account | Agent | Version | Verdict | Processes | Auto-approve | MCP servers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1 | EXAMPLE\builder | Codex CLI | 0.9.0 | other-owner | 1 | yes |  |
| build-1.example.com | EXAMPLE\builder | Claude Code | 2.1.0 | claim-invalid | 6 | no |  |
| build-1.example.com | EXAMPLE\builder | Cursor | 1.5.0 | no-process | 0 | no |  |
| build-1.example.com | EXAMPLE\builder | Gemini CLI | 0.4.0 | no-process | 0 | no |  |
| build-1.example.com | EXAMPLE\intruder | Claude Code | 2.1.0 | claim-invalid | 1 | no |  |
| build-2.example.com | EXAMPLE\builder | Claude Code | 2.1.0 | claim-invalid | 1 | no |  |
