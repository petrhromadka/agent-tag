# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| s1ngularity.ndjson | events | 20 |

20 events, 20 processes on 1 devices. **6 agents**: 0 verified (0 mine), 0 other owner, 0 claim invalid, 6 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev-laptop.example.com | 104 | 2026-12-02T09:00:21Z | claude | Claude Code | dev / 1000 | AML.T0010.001 AML.T0011.001 AML.T0053 AML.T0103 AML.M0014 AML.M0024 AML.M0026 AML.M0029 AML.M0037 ASI02 ASI03 ASI04 ASI05 ASI10 LLM03:2025 LLM06:2025 NHI3:2025 NHI4:2025 NHI5:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |
| dev-laptop.example.com | 105 | 2026-12-02T09:00:22Z | gemini | Gemini CLI | dev / 1000 | AML.T0010.001 AML.T0011.001 AML.T0053 AML.T0103 AML.M0014 AML.M0024 AML.M0026 AML.M0029 AML.M0037 ASI02 ASI03 ASI04 ASI05 ASI10 LLM03:2025 LLM06:2025 NHI3:2025 NHI4:2025 NHI5:2025 | Gemini CLI (by process name) with no agent-tag launcher among its recorded ancestors |
| dev-laptop.example.com | 201 | 2026-12-02T10:00:05Z | node | Claude Code | dev / 1000 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by interpreter command line) with no agent-tag launcher among its recorded ancestors |
| dev-laptop.example.com | 301 | 2026-12-02T11:00:05Z | claude | Claude Code | dev / 1000 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |
| dev-laptop.example.com | 403 | 2026-12-02T12:00:06.1Z | claude | Claude Code | dev / 1000 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |
| dev-laptop.example.com | 503 | 2026-12-02T13:00:06.1Z | claude | Claude Code | dev / 1000 | AML.T0010.001 AML.T0011.001 AML.T0103 AML.M0014 AML.M0024 AML.M0026 ASI03 ASI04 ASI05 ASI10 LLM03:2025 NHI3:2025 NHI4:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |

## Findings

A finding says how an agent was started; it does not change its verdict. `unsafe-mode`: the command line asks for a mode that skips or lowers the agent's permission prompts (with a valid tag it is allowed by the tag's modes binding; one that is not allowed is a claim that does not hold, reason `binding-mismatch:mode`). `lifecycle-ancestor`: an untagged agent that a package manager's install script started.

| Device | PID | Started | Process | Verdict | Finding | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev-laptop.example.com | 104 | 2026-12-02T09:00:21Z | claude | untagged | unsafe-mode (bypass) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | claude was started in bypass mode (--dangerously-skip-permissions) and no valid tag allows it |
| dev-laptop.example.com | 104 | 2026-12-02T09:00:21Z | claude | untagged | lifecycle-ancestor | AML.T0010.001 AML.T0011.001 AML.M0014 ASI04 ASI05 LLM03:2025 NHI3:2025 | claude was started below npm install (pid 101), which runs the install scripts of packages -> dash -> node |
| dev-laptop.example.com | 105 | 2026-12-02T09:00:22Z | gemini | untagged | unsafe-mode (bypass) | AML.T0011.001 AML.T0053 AML.M0029 AML.M0037 ASI02 ASI05 LLM06:2025 NHI5:2025 | gemini was started in bypass mode (--yolo) and no valid tag allows it |
| dev-laptop.example.com | 105 | 2026-12-02T09:00:22Z | gemini | untagged | lifecycle-ancestor | AML.T0010.001 AML.T0011.001 AML.M0014 ASI04 ASI05 LLM03:2025 NHI3:2025 | gemini was started below npm install (pid 101), which runs the install scripts of packages -> dash -> node |
| dev-laptop.example.com | 503 | 2026-12-02T13:00:06.1Z | claude | untagged | lifecycle-ancestor | AML.T0010.001 AML.T0011.001 AML.M0014 ASI04 ASI05 LLM03:2025 NHI3:2025 | claude was started below pnpm install (pid 501), which runs the install scripts of packages -> dash |
