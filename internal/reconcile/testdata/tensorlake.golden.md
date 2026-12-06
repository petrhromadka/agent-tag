# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| tensorlake.ndjson | events | 9 |
| tensorlake.files.ndjson | files | 13 |

9 events, 9 processes on 1 devices. **1 agents**: 0 verified (0 mine), 0 other owner, 0 claim invalid, 1 untagged.

Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.

## Untagged agents

| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev-laptop.example.com | 201 | 2026-12-06T10:00:05Z | claude | Claude Code | dev / 1000 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | Claude Code (by process name) with no agent-tag launcher among its recorded ancestors |

## Secret access and agent configuration

13 file events (8 reads, 5 writes), 10 of them on a sensitive path (3 the agent's own or a trusted writer's, left alone; 2 reads by a process that is not in the process telemetry or has nothing to do with an agent). **2 secret-access, 2 agent-config-written.**

`secret-access`: a process that is an agent, is below an agent or is below a package manager running install scripts opened a credential file of `catalog/sensitive-paths.json` that is not its own agent's. `agent-config-written`: a process that is not the agent wrote a hooks, MCP, skills or rules file of an agent; `lifecycle-ancestor` marks a writer below an install script (the Tensorlake shape). The events come from the EDR, not from the agent: they show which process touched which file, not what was done with it.

| Finding | Reason | Device | PID | Started | Process | Verdict | Class | Path | Events | Frameworks | Detail |
| --- | --- | --- | ---: | --- | --- | --- | --- | --- | ---: | --- | --- |
| agent-config-written | lifecycle-ancestor | dev-laptop.example.com | 103 | 2026-12-06T09:00:20.1Z | node |  | agent-config/hooks | /home/dev/work/app/.claude/settings.json | 2 | AML.T0011.001 AML.T0081 AML.M0014 AML.M0038 ASI04 ASI05 LLM03:2025 | node was started below npm install (pid 101), which runs the install scripts of packages -> dash, and wrote /home/dev/work/app/.claude/settings.json (agent configuration (hooks) of claude-code) |
| agent-config-written | lifecycle-ancestor | dev-laptop.example.com | 103 | 2026-12-06T09:00:20.1Z | node |  | vscode-tasks | /home/dev/work/app/.vscode/tasks.json | 1 | AML.T0011.001 AML.T0081 AML.M0014 AML.M0038 ASI04 ASI05 LLM03:2025 | node was started below npm install (pid 101), which runs the install scripts of packages -> dash, and wrote /home/dev/work/app/.vscode/tasks.json (VS Code workspace tasks of vscode) |
| secret-access | lifecycle-ancestor | dev-laptop.example.com | 103 | 2026-12-06T09:00:20.1Z | node |  | ssh-private-key | /home/dev/.ssh/id_ed25519 | 1 | AML.T0055 AML.T0083 AML.M0024 AML.M0028 ASI02 ASI03 LLM02:2025 NHI2:2025 | node, started below npm install (pid 101), which runs the install scripts of packages -> dash, opened /home/dev/.ssh/id_ed25519 (SSH private key) |
| secret-access | agent-descendant | dev-laptop.example.com | 203 | 2026-12-06T10:05:00.1Z | cat | untagged | aws-credentials | /home/dev/.aws/credentials | 1 | AML.T0055 AML.T0083 AML.M0024 AML.M0028 ASI02 ASI03 LLM02:2025 NHI2:2025 | cat, started below the agent claude (pid 201), opened /home/dev/.aws/credentials (AWS credentials) |
