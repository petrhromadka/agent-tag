# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| egress.events.ndjson | events | 10 |
| network-events.ndjson | network | 8 |

10 events, 10 processes on 2 devices. **2 agents**: 2 verified (2 mine), 0 other owner, 0 claim invalid, 0 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Verified agents

| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 21002 | 2026-12-01T10:21:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000e1` | Platform team | docs-writer | writes documentation |
| build-1.example.com | 22002 | 2026-12-01T10:22:00.25Z | claude | run | verified (mine) | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000e1` | Platform team | docs-writer | writes documentation |

## AI egress

8 network events, 8 of them to an AI endpoint of the catalog (2 to shared hosts, which make no finding, and 0 of browsers and editors, which are left alone). 2 events had an accepted verdict behind them and stayed inside the tag's scope. **1 egress-unattributed, 1 egress-outside-scope, 0 relay-candidate.**

An AI endpoint is a host of `catalog/endpoints.json`, matched by the name the telemetry gives, by the DNS answers the same client got in the minutes before, or by a documented address range. `egress-unattributed`: no verdict that is valid (verified or of another trusted owner) stands behind the process, or, for a log that names no process, the device or account. `egress-outside-scope`: a process with a valid verdict reached a host the hosts scope of its tag does not allow. `relay-candidate`: an agent is pointed at a host that is in no catalog.

| Host | Provider | Category | Confidence | Events | Attributed | Unattributed | Outside scope |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| api.openai.com | OpenAI | model-provider | high | 4 | 0 | 2 | 2 |
| api.anthropic.com | Anthropic | model-provider | high | 2 | 2 | 0 | 0 |
| openrouter.ai (shared) | OpenRouter (also its website) | aggregator | high | 2 | 0 | 0 | 0 |

| Finding | Device | PID | Started | Process | Verdict | Host | Via | Events | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |
| egress-outside-scope | build-1.example.com | 22002 | 2026-12-01T10:22:00.25Z | claude | verified | api.openai.com | process | 2 | AML.M0028 AML.M0037 ASI03 NHI5:2025 | claude (pid 22002) of tag agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000e1 reached api.openai.com (OpenAI), which the hosts scope of its tag does not allow: its hosts allow list is api.anthropic.com, *.anthropic.com |
| egress-unattributed | build-3.example.com | 23002 | 2026-12-01T10:23:00.25Z | python3 |  | api.openai.com | process | 2 | AML.T0103 AML.M0024 AML.M0026 ASI10 NHI4:2025 | python3 (pid 23002) on build-3.example.com, which belongs to no agent the catalog knows, talked to api.openai.com (OpenAI, high confidence) and no accepted verdict stands behind it |
