# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| array.json | defender | 14 |

14 events, 9 processes on 1 devices. **2 agents**: 0 verified (0 mine), 1 other owner, 0 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 8001 | 2026-12-01T10:08:00Z | cmd.exe | Claude Code | EXAMPLE\builder / S-1-5-21-1000-1000-1000-1001 / builder@example.com | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by shim script) with no agent-tag launcher among its recorded ancestors |

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 10002 | 2026-12-01T10:10:00.25Z | codex.exe | run | other-owner | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | etl-bot | nightly ETL fixes |
