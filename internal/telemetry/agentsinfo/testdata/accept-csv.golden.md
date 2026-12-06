# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| accept.events.ndjson | events | 6 |
| accept.csv | agentsinfo | 2 |

6 events, 6 processes on 2 devices. **2 agents**: 1 verified (1 mine), 0 other owner, 0 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-2.example.com | 9001 | 2026-12-01T10:21:00Z | gemini.exe | Gemini CLI | EXAMPLE\builder / S-1-5-21-1000-1000-1000-1001 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Gemini CLI (by process name) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude.exe | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | release-bot | release automation |

## Linked identities

The tag's owner linked these verified agents to ids in other identity systems. A link is claimed until the launch log says the launcher verified an identity token against it offline (verified; the launcher's own word, not something the reconciler checked) or found that the token says something else (mismatch). Nothing asked SPIRE or Microsoft Entra.

| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |
| --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1002 | 2026-12-01T10:01:00.25Z | claude.exe | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` |  | 00000000-0000-0000-0000-00000000c0de [claimed] |

## Defender inventory

2 local agent profiles (2 records, 0 removed): 1 verified, 0 other owner, 0 claim invalid, 1 untagged, 0 with no process in the telemetry, 0 the catalog cannot join. 0 with auto-approve. **1 finding.**

| Finding | Device | Account | Agent | Reason | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| inventoried-untagged | build-2.example.com | EXAMPLE\builder | Gemini CLI | untagged |  |  | Defender lists the agent, and 1 of its 1 agent processes ran without an agent-tag launcher |

| Device | Account | Agent | Version | Verdict | Processes | Auto-approve | MCP servers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | EXAMPLE\builder | Claude Code | 2.1.0 | verified | 1 | no | filesystem, github |
| build-2.example.com | EXAMPLE\builder | Gemini CLI | 0.4.0 | untagged | 1 | no |  |
