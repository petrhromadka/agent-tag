# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| mde-api.json | defender | 18 |

18 events, 12 processes on 2 devices. **3 agents**: 0 verified (0 mine), 0 other owner, 3 claim invalid, 0 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 6002 | 2026-12-01T10:06:00.25Z | claude.exe | run | revoked | AML.T0012 AML.M0026 ASI03 NHI1:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | the tag was revoked at 2026-11-20T00:00:00Z, before the launched process started at 2026-12-01T10:06:00.25Z |
| build-1.example.com | 7002 | 2026-12-01T10:07:00.25Z | claude.exe | run | unknown-tag | AML.T0073 AML.T0074 AML.M0026 ASI03 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | tag agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef is in no trusted registry or store the reconciler read |
| build-2.example.com | 5002 | 2026-12-01T10:05:00.25Z | claude.exe | run | binding-mismatch:host | AML.T0012 AML.T0091 AML.M0026 AML.M0027 ASI03 NHI8:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | the launch ran on build-2.example.com; the tag allows build-1.example.com |
