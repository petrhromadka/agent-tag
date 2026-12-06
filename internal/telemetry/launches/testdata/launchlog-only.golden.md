# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| launches.jsonl | launchlog | 17 |

17 events, 17 processes on 2 devices. **8 agents**: 0 verified (0 mine), 0 other owner, 8 claim invalid, 0 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Claims that do not hold

| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1 | 1002 | 2026-12-01T10:01:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 2002 | 2026-12-01T10:02:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 3002 | 2026-12-01T10:03:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 4002 | 2026-12-01T10:04:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 6002 | 2026-12-01T10:06:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | Platform team | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 7002 | 2026-12-01T10:07:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |  | no telemetry records the launcher process; only the launch log claims it |
| build-1 | 10002 | 2026-12-01T10:10:00.25Z | codex | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003` | Data team | no telemetry records the launcher process; only the launch log claims it |
| build-2 | 5002 | 2026-12-01T10:05:00.25Z | claude | run | launcher-not-genuine | AML.T0074 AML.M0013 AML.M0014 ASI03 ASI04 LLM03:2025 NHI4:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001` | Platform team | no telemetry records the launcher process; only the launch log claims it |

## Launchers without a recorded agent process

| Device | PID | Started | Process | Verdict | Tag | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| build-1 | 20001 | 2026-12-01T10:20:00Z |  | claim-invalid: launcher-not-genuine | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002` | no telemetry records the launcher process; only the launch log claims it |
