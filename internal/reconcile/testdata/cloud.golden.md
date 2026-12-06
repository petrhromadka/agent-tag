# agent-tag reconcile

| Input | Format | Events |
| --- | --- | --- |
| testdata/cloud.audit.json | github-audit | 9 |


## Cloud agents

**6 sessions** in 3 repositories: 2 verified (2 mine), 1 other owner, 2 claim invalid, 1 untagged.

Cloud agents run on a vendor's servers, so no endpoint process records them: their verdicts come from the platform's audit log and from commits, and a tag binds them by the identities it names (`github-app:`, `github-bot:`, `github-actor-agent:`), the repositories it allows and the people who may ask them. See docs/cloud-agents.md.

### Sessions

| Session | Actor | Verdict | Reason | Evidence | Repositories | Requested by | Events | Frameworks | Tag | Owner | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0a1b2c3d-0000-4000-8000-000000000006 | Copilot | claim-invalid | binding-mismatch:requester | audit-log | acme/web | github-user:mallory | 1 | AML.T0012 AML.T0091 AML.M0027 ASI03 NHI9:2025 NHI10:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000c1` | Platform team | the agent was asked by github-user:mallory; the tag allows github-user:alice; github-user:bob |
| 0a1b2c3d-0000-4000-8000-000000000003 | Copilot | claim-invalid | binding-mismatch:repo | audit-log | other-org/site | github-user:alice | 1 | AML.T0012 AML.T0091 AML.M0026 AML.M0027 ASI03 NHI5:2025 NHI9:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000c1` | Platform team | the session worked in other-org/site; the tag allows acme/* |
| 0a1b2c3d-0000-4000-8000-000000000004 | devin-ai-integration[bot] | untagged |  | audit-log | acme/web | github-user:carol | 1 | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 |  |  | no tag you trust names devin-ai-integration[bot] |
| 0a1b2c3d-0000-4000-8000-000000000005 | triage-agent[bot] | other-owner |  | audit-log | acme/web | github-user:alice | 1 | AML.M0026 ASI03 | `agt2_03396219237f75a64f12aeb7f39723ab_00000000000000c3` | Data team |  |
| 0a1b2c3d-0000-4000-8000-000000000002 | release-bot[bot] | verified (mine) |  | audit-log | acme/api | github-user:bob | 1 | AML.M0028 AML.M0037 ASI03 NHI5:2025 | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000c2` | Platform team |  |
| 0a1b2c3d-0000-4000-8000-000000000001 | Copilot | verified (mine) |  | audit-log | acme/web | github-user:alice | 2 |  | `agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000c1` | Platform team |  |

### Repositories

| Repository | Sessions | Commits | Verified | Other owner | Claim invalid | Untagged | Agents |
| --- | --- | --- | --- | --- | --- | --- | --- |
| acme/web | 4 | 0 | 1 | 1 | 1 | 1 | Copilot, devin-ai-integration[bot], triage-agent[bot] |
| other-org/site | 1 | 0 | 0 | 0 | 1 | 0 | Copilot |
| acme/api | 1 | 0 | 1 | 0 | 0 | 0 | release-bot[bot] |

### Cloud agent findings

| Finding | Session | Commit | Actor | Repository | Frameworks | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| cloud-agent-untagged | 0a1b2c3d-0000-4000-8000-000000000004 |  | devin-ai-integration[bot] | acme/web | AML.T0103 AML.M0024 AML.M0026 ASI03 ASI10 NHI4:2025 | no tag you trust names devin-ai-integration[bot] |
| cloud-agent-workflow-write | 0a1b2c3d-0000-4000-8000-000000000002 |  | release-bot[bot] | acme/api | AML.M0028 AML.M0037 ASI03 NHI5:2025 | the token scopes of the session's events show workflow write (repo,workflow): the agent can change the CI that is supposed to check its work |

No identity documented by their vendors, so their work cannot be told from their user's: Devin, Jules, Codex cloud.

An audit log event's actor and its agent flags are written by the platform, so the verdict of a session rests on the platform and on the export you gave: only as complete and as unaltered as the export is.
