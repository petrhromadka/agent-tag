# Threat framework mapping and coverage

Auditors and SOC tickets ask which MITRE ATLAS technique or OWASP risk a finding belongs to. Every
verdict, verdict reason, finding and detection rule of agent-tag carries those ids, from one data
file, [`rules/frameworks.json`](../rules/frameworks.json). This page says where the ids appear, how to
read them, and, per item of the three OWASP lists, how much of it agent-tag covers and how much it
does not.

A mapping is **not** a coverage claim. `revoked` maps to *AML.T0012 Valid Accounts* and *NHI1:2025
Improper Offboarding* because a revoked tag in use is evidence of that technique and of that risk,
not because agent-tag stops valid-account abuse. Read the coverage tables for that.

## The frameworks and their versions

| Framework | Release | Ids |
| --- | --- | --- |
| [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11) | v2026.11 (2026-11-27) | technique ids (`AML.T0074`, `AML.T0034.002`) and mitigation ids (`AML.M0013`) |
| [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/) | 2026 | `ASI01` to `ASI10` |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | 2025 | `LLM01:2025` to `LLM10:2025` |
| [OWASP Non-Human Identities Top 10](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/) | 2025 | `NHI1:2025` to `NHI10:2025` |

The ATLAS ids are checked against a pinned copy of the release's ids,
[`rules/testdata/atlas-v2026.11.tsv`](../rules/testdata/README.md): `go test ./rules
./internal/framework` fails for an id that is not in it, for a changed name or tactic, and for an id
that no entry uses. The three OWASP lists are pinned the same way (`rules/testdata/owasp-agentic-2026.tsv`,
`owasp-llm-2025.tsv`, `owasp-nhi-2025.tsv`, copied from the pages above): `go test ./rules -run
Frameworks` fails for an OWASP id or title that is not in them. Both fail as well for a reason code, a
finding or a rule file that has no entry, so the mapping cannot fall behind the code.

## Where the ids appear

| Where | What you see |
| --- | --- |
| `agent-tag reconcile --format json` and `reconcile.json` | A `frameworks` member on every agent row (the ids of its reason, or of its verdict, with those of its findings), on every finding of a row, of the inventory, of the gateway correlation and of the action correlation. Members: `atlas`, `atlas_mitigations`, `owasp_agentic`, `owasp_llm`, `owasp_nhi`. |
| `reconcile --format csv --frameworks` | An eleventh column `frameworks` with the ids, space separated. Without `--frameworks` the lookup table keeps its ten columns, so the EDR joins that name them are unaffected ([reconcile](reconcile.md#outputs)). |
| `agent-tag report` | HTML: a *Frameworks* line in the detail of each agent that has a verdict reason or a finding, and a *Frameworks* section with the ids of the whole report. Markdown: the same as a table. JSON: `frameworks` on agents and findings, `frameworks` in the totals. |
| `agent-tag dashboard` | The detail view of an agent (Agents page) shows the ids, ATLAS ids as links to atlas.mitre.org. |
| `agent-tag top` | The detail pane of an agent shows the ids, one line per framework. |
| `agent-tag report --otlp`, `reconcile --format otlp` | Log records carry `agent_tag.frameworks`, the ids space separated. |
| Sigma rules | `tags`: `atlas.aml.t0074`, `owasp.agentic2026.asi03`, `owasp.llm2025.llm06`, `owasp.nhi2025.nhi5`. `sigma check` passes with them. |
| Elastic rules | `threat` in the framework `MITRE ATLAS` (tactic and technique with reference URLs) and tags `OWASP Agentic: ASI03`, `OWASP LLM: LLM06:2025`, `OWASP NHI: NHI5:2025`, `MITRE ATLAS Mitigation: AML.M0029`. |
| KQL, CrowdStrike, Wazuh | Comment lines at the top of the file, written by `go run ./cmd/rulegen` between `GENERATED BEGIN frameworks` and `GENERATED END frameworks`. |
| osquery pack | The end of each query's `description`: `Framework ids: AML.T0103 AML.M0024 ...`, written by `go run ./cmd/rulegen` from the entry `osquery/agent-tag.conf#<query>`. |
| Sysmon configuration | Nothing in the file (an event configuration has no place for it); the table of rules below lists it. |

![The Needs attention cards of the report: each claim that fails with its ATLAS and OWASP ids](img/frameworks/report-card-1280-light.png)

![The detail view of an agent in the dashboard, with the Threat frameworks block](img/frameworks/dash-1280-dark.png)

`go run ./cmd/rulegen` writes the rule blocks and the tables of this page from
`rules/frameworks.json`; `go run ./cmd/rulegen -check` (and `go test ./rules`) fails when a file is
out of date.

## How much of each item agent-tag covers

The scale is **full** (agent-tag prevents or detects the item for the agents it manages, with nothing
important left to the reader), **partial** (it does part of it, the note says which part) and
**none** (it does not address the item). **No item is rated full**: agent-tag is identity,
provenance and visibility for agents on endpoints, and none of the ten items of any list is
something that identity alone settles. Every note says what is left out.

### OWASP Top 10 for Agentic Applications 2026

<!-- GENERATED BEGIN md-fw-agentic: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Item | Coverage | What agent-tag does and does not do | Carried by |
| --- | --- | --- | --- |
| **ASI01** Agent Goal Hijack | none | agent-tag never sees prompts, tool results or model output, so it cannot tell a hijacked goal from a real one. It can only show, afterwards, which tool calls the hook recorded (agent-tag hook) and which approvals a human gave. | nothing |
| **ASI02** Tool Misuse and Exploitation | partial | The hook audit log, require_approval, the gateway policy rules and the receipt route scopes record or limit tool calls and routes. They apply to agents that run under agent-tag and to the tools the hook or the gateway sees; a tool the agent runs by other means is not seen. | `approval-required`, `authzen-denied`, `binding-mismatch:mode`, `deny-rule`, `no-allow-rule`, 11 more codes, 10 rules |
| **ASI03** Identity and Privilege Abuse | partial | The core of agent-tag: a signed owner tag with host, user, executable, launch and mode bindings, revocation and expiry, verified offline by reconcile and per request by the gateway. It does not scope what an agent may do inside its granted access, and it proves the launch, not the later behaviour. | `claim-invalid`, `other-owner`, `untagged`, `bad-signature`, `binding-mismatch:exe`, 45 more codes, 24 rules |
| **ASI04** Agentic Supply Chain Vulnerabilities | partial | Launcher hash checks, the agent BOM and its drift check, and the scan of MCP servers, skills and hooks catch a changed launcher or configuration. They do not vet the content of a package, a tool or a model. The launch gate (run, wrap, attach) checks the hooks, MCP servers, skills and rules files of the user and the project against signed allow-lists before the agent starts, and can refuse. | `binding-mismatch:exe`, `launcher-not-genuine`, `agent-config-written`, `config-unapproved-at-launch`, `lifecycle-ancestor`, 1 more codes, 10 rules |
| **ASI05** Unexpected Code Execution | partial | Reports the pre-conditions of unexpected code execution that show on a process: permission bypass flags and a package manager's install script as an ancestor of an agent. It does not see or stop the code an agent generates and runs. | `agent-config-written`, `lifecycle-ancestor`, `unsafe-mode`, 15 rules |
| **ASI06** Memory and Context Poisoning | partial | The configuration scan and the BOM drift check notice a changed rules file, skill, hook or MCP server definition. A poisoned memory or context in the model's own store is not visible. | nothing |
| **ASI07** Insecure Inter-Agent Communication | partial | Delegation receipts bind a sub-agent to its parent, narrow its scope and cap the depth of the chain, and the gateway checks them per request. Messages between agents that do not pass the gateway are not covered. | `receipt-bad-signature`, `receipt-chain-mismatch`, `receipt-depth-exceeded`, `receipt-expired`, `receipt-host`, 12 more codes |
| **ASI08** Cascading Failures | none | Receipt depth and scope limits bound how far a delegation reaches, but agent-tag has no view of false signals moving through an automated pipeline, and no circuit breaker. | `receipt-depth-exceeded` |
| **ASI09** Human-Agent Trust Exploitation | partial | Approval attestations make a human decision a signed, bound record that the hook and the gateway require. They cannot tell whether the person was misled by the agent's explanation. | `approval-required` |
| **ASI10** Rogue Agents | partial | Finds agents that run untagged or with a claim that fails, reports them, and can stop them (opt-in enforcement). A tagged agent that drifts from its purpose is not detected: agent-tag has no behaviour baseline. | `untagged`, `agent-not-listed`, `binding-mismatch:listen`, `device-not-in-inventory`, `no-process`, 11 more codes, 30 rules |
<!-- GENERATED END md-fw-agentic -->

### OWASP Top 10 for LLM Applications 2025

Agent-tag is not a prompt or model-output control, so most of this list is none. The two entries
that are partial are the ones where the agent's *software* and *autonomy* are the issue.

<!-- GENERATED BEGIN md-fw-llm: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Item | Coverage | What agent-tag does and does not do | Carried by |
| --- | --- | --- | --- |
| **LLM01:2025** Prompt Injection | none | No prompt or content inspection. | nothing |
| **LLM02:2025** Sensitive Information Disclosure | none | No data loss prevention. The reconcile output holds no command lines, so the report itself does not leak them; that is not a control against disclosure by an agent. | `secret-access` |
| **LLM03:2025** Supply Chain | partial | The launcher hash and signature checks, the agent BOM and the lifecycle-ancestor finding cover the agent's own software supply chain, not the models or datasets it uses. | `binding-mismatch:exe`, `launcher-not-genuine`, `agent-config-written`, `config-unapproved-at-launch`, `lifecycle-ancestor`, 1 more codes, 10 rules |
| **LLM04:2025** Data and Model Poisoning | none | Out of scope: agent-tag does not look at training data, fine-tuning or model weights. | nothing |
| **LLM05:2025** Improper Output Handling | none | No inspection of what an agent does with model output. | nothing |
| **LLM06:2025** Excessive Agency | partial | The modes binding, the unsafe-mode finding, require_approval and the gateway policy limit and expose the autonomy an agent was given. They do not decide how much autonomy is right. | `approval-required`, `authzen-denied`, `binding-mismatch:mode`, `deny-rule`, `no-allow-rule`, 8 more codes, 10 rules |
| **LLM07:2025** System Prompt Leakage | none | agent-tag does not see a system prompt or what a model reveals of it. | nothing |
| **LLM08:2025** Vector and Embedding Weaknesses | none | Out of scope: no vector store or retrieval pipeline is inspected. | nothing |
| **LLM09:2025** Misinformation | none | Out of scope: agent-tag does not judge the truth or quality of what a model says. | nothing |
| **LLM10:2025** Unbounded Consumption | partial | The gateway enforces per-tag quotas and a request size limit. It sees only the traffic routed through it. | `body-too-large`, `nonce-cache-full`, `quota-exceeded` |
<!-- GENERATED END md-fw-llm -->

### OWASP Non-Human Identities Top 10 2025

An agent is a non-human identity, and this list is the closest fit: most items are partial.

<!-- GENERATED BEGIN md-fw-nhi: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Item | Coverage | What agent-tag does and does not do | Carried by |
| --- | --- | --- | --- |
| **NHI1:2025** Improper Offboarding | partial | Tags expire, can be revoked with a signed list or a status list, and reconcile reports a launch that ran after revocation. It does not discover agent credentials of other systems that nobody offboarded. | `delegation-expired`, `delegation-revoked`, `expired`, `receipt-revoked`, `receipt-status-unusable`, 2 more codes, 9 rules |
| **NHI2:2025** Secret Leakage | partial | A tag is bound to a host, user and executable, so a copied tag does not verify elsewhere, and the report holds no secrets. It does not scan source code, logs or chats for leaked secrets, and the owner's signing key is protected only as the file permissions of the host protect it. | `secret-access` |
| **NHI3:2025** Vulnerable Third-Party NHI | partial | The configuration scan lists MCP servers, skills, hooks and extensions an agent uses and the BOM records them. It does not assess whether a third party is vulnerable. | `lifecycle-ancestor` |
| **NHI4:2025** Insecure Authentication | partial | Signed tags (Ed25519), RFC 9421 launch proofs, replay protection and a verified launcher. Authentication to systems other than the gateway is not covered. | `claim-invalid`, `untagged`, `bad-signature`, `delegation-invalid`, `digest-mismatch`, 25 more codes, 15 rules |
| **NHI5:2025** Overprivileged NHI | partial | Tag bindings, the modes binding and delegation receipts narrow what a tag may do and where. They do not measure the privileges of the account the agent runs as. | `approval-required`, `authzen-denied`, `binding-mismatch:listen`, `binding-mismatch:mode`, `binding-mismatch:repo`, 17 more codes, 13 rules |
| **NHI6:2025** Insecure Cloud Deployment Configurations | none | CI/CD and cloud deployment configuration are out of scope. | nothing |
| **NHI7:2025** Long-Lived Secrets | partial | Tags are short lived by default and carry an expiry the verifier enforces. An agent's other credentials (API keys, tokens) are not rotated or scanned. | `delegation-expired`, `expired`, `launch-cert-expired`, `receipt-expired`, `receipt-outlives-parent` |
| **NHI8:2025** Environment Isolation | partial | The host binding keeps a tag from verifying on another machine. Environment separation of the agent's other credentials is not checked. | `binding-mismatch:host`, `identity-token-missing`, `undelegated-device`, `host-mismatch` |
| **NHI9:2025** NHI Reuse | partial | Host, user, executable and launch bindings make a reused tag fail verification. Reuse of another system's credential by an agent is not seen. | `binding-mismatch:exe`, `binding-mismatch:host`, `binding-mismatch:launch`, `binding-mismatch:repo`, `binding-mismatch:requester`, 7 more codes, 6 rules |
| **NHI10:2025** Human Use of NHI | partial | The user binding and the launch record show which account started an agent and whether it was launched, attached or neither. A person who runs an agent's credential by hand is not told apart from the agent. | `binding-mismatch:requester`, `binding-mismatch:user` |
<!-- GENERATED END md-fw-nhi -->

## What agent-tag does not cover

Plainly, so nobody reads a mapped id as a promise:

- **What an agent does after it started.** A verified launch says who started the agent, on what
  host, as which account and with which binary. It does not say that the agent's goal is still the
  owner's goal (ASI01), that it did not read a poisoned file (ASI06, LLM01) or that what it runs is
  safe (ASI05). The action log, the approvals and the gateway record and limit part of the *effects*;
  nothing inspects the model's input or output.
- **Anything outside the endpoint's process table, the launch log, the gateway and the hook.** An
  agent that never passes the gateway has no gateway record; a tool the hook does not wrap has no
  action record; an agent started on a machine without the telemetry has no verdict. The
  [limits](limits.md) say which of these a missing record can mean.
- **Models, data and prompts.** Training data, fine-tuning, embeddings, retrieval stores, system
  prompts and hallucination are outside agent-tag (LLM04, LLM07, LLM08, LLM09, and the poisoning half
  of ASI06).
- **The cloud and the pipeline.** NHI6 (insecure cloud deployment configuration) and the secrets of
  systems other than agent-tag's own are not scanned or rotated.
- **The truth of a mapping.** Each mapping is a judgement of this project, with a one-line reason in
  the data file. Two reviewers may map differently; the ids are a way to find the evidence, not a
  finding of an authority. They are not endorsed by MITRE or OWASP.
- **Live tenants.** The Sigma tags pass `sigma check` and convert with the pySigma backends. The
  Elastic `threat` member in the framework `MITRE ATLAS` follows the shape Elastic documents for
  its own rules, and was **not** imported into a live Kibana; whether a given Kibana release accepts
  that framework name in a custom rule is untested.

## Mapping of every code

Verdicts, reasons (the reconcile reasons, the gateway reasons and denials, the inventory reasons) and
findings. A code the table lists as *none* has no id on purpose and says why.

<!-- GENERATED BEGIN md-fw-codes: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Code | Kind | Why | ATLAS | ATLAS mitigations | Agentic | LLM | NHI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `claim-invalid` | verdict | A claim to a tag that fails; the reason says which check. The ids are those every reason shares. | AML.T0073 AML.T0074 | AML.M0013 AML.M0026 | ASI03 |  | NHI4:2025 |
| `other-owner` | verdict | A valid claim to a tag of a trusted key outside your set: a real agent, owned by someone else. |  | AML.M0026 | ASI03 |  |  |
| `untagged` | verdict | A catalog agent runs with no agent-tag launcher among its ancestors: nobody vouches for it. | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `agent-not-listed` | reason | A verified agent runs on a device whose inventory does not list it: the inventory and the tags disagree. |  | AML.M0024 | ASI10 |  |  |
| `approval-required` | reason | A request that needs a human approval came without one. | AML.T0053 | AML.M0029 | ASI02 ASI09 | LLM06:2025 | NHI5:2025 |
| `authzen-denied` | reason | The AuthZEN policy decision point that the gateway asks denied the request. | AML.T0053 | AML.M0026 AML.M0028 | ASI02 | LLM06:2025 | NHI5:2025 |
| `bad-signature` | reason | The tag's signature does not verify with a trusted key: a forged or altered tag. | AML.T0073 AML.T0074 | AML.M0013 AML.M0014 | ASI03 |  | NHI4:2025 |
| `binding-mismatch:exe` | reason | A real tag used to launch a program it is not bound to: another binary behind a trusted identity. | AML.T0010.001 AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI9:2025 |
| `binding-mismatch:host` | reason | A real tag used on a host it is not bound to: a copied tag. | AML.T0012 AML.T0091 | AML.M0026 AML.M0027 | ASI03 |  | NHI8:2025 NHI9:2025 |
| `binding-mismatch:launch` | reason | A real tag used in a way it is not bound to (run, wrap or attach): the launch is not the one the owner approved. | AML.T0012 | AML.M0026 | ASI03 |  | NHI9:2025 |
| `binding-mismatch:listen` | reason | A tagged runner or daemon listens on an address its tag does not allow (the tag says loopback only): an AI service exposed to the network. | AML.T0132 | AML.M0024 | ASI10 |  | NHI5:2025 |
| `binding-mismatch:mode` | reason | The agent runs in a permission mode its tag does not allow: autonomy beyond what the owner granted. | AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI03 | LLM06:2025 | NHI5:2025 |
| `binding-mismatch:repo` | reason | A real tag of a cloud agent used in a repository it is not bound to: an agent identity working outside the places its owner allowed. | AML.T0012 AML.T0091 | AML.M0026 AML.M0027 | ASI03 |  | NHI5:2025 NHI9:2025 |
| `binding-mismatch:requester` | reason | A real tag of a cloud agent that a person the tag does not allow asked to act: the agent's authority used on behalf of someone else. | AML.T0012 AML.T0091 | AML.M0027 | ASI03 |  | NHI9:2025 NHI10:2025 |
| `binding-mismatch:user` | reason | A real tag used by an account it is not bound to. | AML.T0012 AML.T0091 | AML.M0027 | ASI03 |  | NHI9:2025 NHI10:2025 |
| `body-too-large` | reason | The request body is larger than the gateway reads: an oversized request. | AML.T0029 | AML.M0004 AML.M0036 |  | LLM10:2025 |  |
| `delegation-expired` | reason | The device delegation has expired. | AML.T0012 | AML.M0027 | ASI03 |  | NHI1:2025 NHI7:2025 |
| `delegation-invalid` | reason | The device delegation does not verify: a device that the owner never authorised. | AML.T0073 | AML.M0027 | ASI03 |  | NHI4:2025 |
| `delegation-revoked` | reason | The owner revoked the device delegation: a withdrawn device still sends requests. | AML.T0012 | AML.M0027 | ASI03 |  | NHI1:2025 |
| `deny-rule` | reason | A deny rule of the gateway policy matched. | AML.T0053 | AML.M0028 | ASI02 | LLM06:2025 | NHI5:2025 |
| `device-not-in-inventory` | reason | A verified agent runs on a device the EDR inventory has no profile of. |  | AML.M0024 | ASI10 |  |  |
| `digest-mismatch` | reason | The body of the request differs from the digest the proof signed: a request altered after signing. | AML.T0073 | AML.M0033 | ASI03 |  | NHI4:2025 |
| `expired` | reason | The tag had expired when the agent started: a retired identity still in use. | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 NHI7:2025 |
| `identity-link-mismatch` | reason | The identity token names another identity than the SPIFFE ID or Entra agent id the tag links: a valid credential of a different workload presented with this agent's tag. | AML.T0073 | AML.M0013 | ASI03 |  | NHI4:2025 NHI9:2025 |
| `identity-token-invalid` | reason | The identity token does not verify against the gateway's key file (a wrong signature, audience or issuer, an expired or unsigned token): a forged or stale workload credential. | AML.T0073 | AML.M0013 | ASI03 |  | NHI4:2025 |
| `identity-token-missing` | reason | A request with a valid launch proof and no identity token, at a gateway that requires one: a copied proof used by a client that does not hold the agent's workload identity. | AML.T0091 | AML.M0027 | ASI03 |  | NHI8:2025 NHI9:2025 |
| `launch-cert-expired` | reason | The launch certificate has expired: a long-running agent without a fresh proof, or a captured one. | AML.T0012 | AML.M0026 | ASI03 |  | NHI7:2025 |
| `launch-cert-invalid` | reason | The launch certificate does not verify: a made-up or altered launch. | AML.T0074 | AML.M0013 | ASI03 |  | NHI4:2025 |
| `launcher-not-genuine` | reason | The process that claims the tag is not a published agent-tag build: a forged launcher. | AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI4:2025 |
| `malformed` | reason | The gateway could not parse the launch proof: a forged or broken proof. | AML.T0073 | AML.M0033 | ASI03 |  | NHI4:2025 |
| `no-allow-rule` | reason | No allow rule of the gateway policy matched the request. | AML.T0053 | AML.M0028 | ASI02 | LLM06:2025 | NHI5:2025 |
| `no-process` | reason | The EDR inventory lists an agent whose process is in no telemetry: the agent cannot be verified. |  | AML.M0024 | ASI10 |  |  |
| `nonce-cache-full` | reason | The gateway's replay protection is full and refuses: a flood of proofs, or a gateway that is too small. | AML.T0029 | AML.M0004 |  | LLM10:2025 | NHI4:2025 |
| `not-yet-valid` | reason | The tag was issued after the agent started: a tag made up or back-dated for a process that already ran. | AML.T0074 | AML.M0013 | ASI03 |  | NHI4:2025 |
| `policy-denied` | reason | A gateway policy rule denied the request, or no allow rule matched. | AML.T0053 | AML.M0026 AML.M0028 | ASI02 | LLM06:2025 | NHI5:2025 |
| `quota-exceeded` | reason | A tag used more than its quota: a runaway or abused agent. | AML.T0034.002 | AML.M0004 AML.M0036 | ASI02 | LLM10:2025 | NHI5:2025 |
| `receipt-bad-signature` | reason | A delegation receipt's signature does not verify: a forged delegation. | AML.T0073 | AML.M0013 | ASI03 ASI07 |  | NHI4:2025 |
| `receipt-chain-mismatch` | reason | The chain hash the launch certificate carries differs from the chain presented: a swapped chain. | AML.T0073 | AML.M0037 | ASI07 |  | NHI4:2025 |
| `receipt-depth-exceeded` | reason | The chain of receipts is deeper than the policy allows: a delegation that spreads further than intended. |  | AML.M0037 AML.M0038 | ASI07 ASI08 |  | NHI5:2025 |
| `receipt-expired` | reason | A delegation receipt of the chain has expired. | AML.T0012 | AML.M0037 | ASI07 |  | NHI7:2025 |
| `receipt-host` | reason | A delegation receipt is presented on a host it is not bound to: a copied receipt. | AML.T0091 | AML.M0037 | ASI07 |  | NHI9:2025 |
| `receipt-malformed` | reason | A delegation receipt cannot be parsed. | AML.T0118.001 | AML.M0033 | ASI07 |  | NHI4:2025 |
| `receipt-missing` | reason | A sub-agent that must run under a delegation receipt presented none. | AML.T0118.001 | AML.M0037 | ASI03 ASI07 |  | NHI5:2025 |
| `receipt-not-yet-valid` | reason | A delegation receipt of the chain is issued for a later time: a back-dated or forged receipt. | AML.T0074 | AML.M0013 | ASI07 |  | NHI4:2025 |
| `receipt-outlives-parent` | reason | A sub-agent's receipt expires after its parent's: authority that outlives its grantor. |  | AML.M0037 | ASI03 ASI07 |  | NHI7:2025 |
| `receipt-parent-mismatch` | reason | A receipt does not name the receipt before it in the chain: a spliced chain. | AML.T0073 | AML.M0037 | ASI07 |  | NHI4:2025 |
| `receipt-principal-changed` | reason | The principal changes down the chain of receipts: a sub-agent that acts for someone else. | AML.T0073 | AML.M0037 | ASI03 ASI07 |  | NHI5:2025 |
| `receipt-revoked` | reason | The owner revoked a delegation receipt of the chain: a withdrawn sub-agent still runs. | AML.T0012 | AML.M0037 | ASI03 ASI07 |  | NHI1:2025 |
| `receipt-route` | reason | The route is outside the scope that the delegation receipts allow. | AML.T0053 | AML.M0028 AML.M0037 | ASI02 ASI07 | LLM06:2025 | NHI5:2025 |
| `receipt-scope-widened` | reason | A sub-agent's receipt allows more tools, paths, hosts or MCP servers than its parent's tool scope: an attempt to widen what the agent may do down the chain. | AML.T0053 | AML.M0028 AML.M0037 | ASI02 ASI03 ASI07 | LLM06:2025 | NHI5:2025 |
| `receipt-status-unusable` | reason | The status list of a delegation receipt is missing or too old, so the verifier cannot rule out revocation and refuses. | AML.T0012 | AML.M0037 | ASI07 |  | NHI1:2025 |
| `receipt-untrusted-key` | reason | A delegation receipt is signed by a key the verifier does not trust. | AML.T0073 | AML.M0013 | ASI03 ASI07 |  | NHI4:2025 |
| `receipt-widened` | reason | A sub-agent's receipt grants more than its parent's: an attempt to widen authority down the chain. | AML.T0053 | AML.M0037 | ASI03 ASI07 | LLM06:2025 | NHI5:2025 |
| `replay` | reason | The proof was already used: a captured proof, replayed. | AML.T0091 | AML.M0026 | ASI03 |  | NHI4:2025 |
| `revocations-stale` | reason | The gateway's revocation list is older than it allows, so it cannot rule out a revoked tag and refuses. | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `revoked` | reason | The owner had revoked the tag before the agent started: a withdrawn identity still in use. | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `signature-invalid` | reason | The HTTP message signature does not verify with the launch certificate's key: a proof made without the agent's key. | AML.T0073 | AML.M0013 | ASI03 |  | NHI4:2025 |
| `stale` | reason | The proof was signed too long ago: a captured proof, replayed. | AML.T0091 | AML.M0026 | ASI03 |  | NHI4:2025 |
| `tag-does-not-allow` | reason | The inventory says the agent auto-approves its actions and its valid tag does not allow that. | AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI03 | LLM06:2025 | NHI5:2025 |
| `tool-scope` | reason | The host or MCP server of the route is outside the tool scope that the tag, or the delegation receipt of the sub-agent, signs. | AML.T0053 | AML.M0026 AML.M0028 | ASI02 | LLM06:2025 | NHI5:2025 |
| `trailer-only` | reason | A commit names a tagged cloud agent in a trailer under a person's authorship: anyone can write a trailer, so this is a claim to the agent's identity that nothing verifies. | AML.T0073 AML.T0074 | AML.M0026 | ASI03 |  | NHI4:2025 |
| `undelegated-device` | reason | A valid tag used from a device the owner did not delegate it to: a copied tag. | AML.T0091 | AML.M0027 | ASI03 |  | NHI8:2025 NHI9:2025 |
| `unknown-tag` | reason | The tag id is in no trusted registry: a made-up identity. | AML.T0073 AML.T0074 | AML.M0026 | ASI03 |  | NHI4:2025 |
| `untagged` | reason | A request or an agent that presents no proof at all, where the policy needs one. | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `agent-config-written` | finding | A process that is not the agent wrote the agent's hooks, MCP servers, skills or rules files: the planted-configuration shape of the Tensorlake worm, which writes .claude/settings.json from an npm install script, so that the next session runs its commands. | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `auto-approve` | finding | The inventory says the agent auto-approves its actions and its valid tag does not allow that. | AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI03 | LLM06:2025 | NHI5:2025 |
| `cloud-agent-untagged` | finding | An agent that runs on a vendor's servers worked in a repository and no tag you trust names its identity: nobody vouches for it. | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `cloud-agent-workflow-write` | finding | A cloud agent's token can write workflow files, so it can change the CI that is supposed to check its own work (the Devin and Copilot cloud agent pattern). |  | AML.M0028 AML.M0037 | ASI03 |  | NHI5:2025 |
| `config-unapproved-at-launch` | finding | When the agent was launched or tagged, a hook, MCP server, skill or rules file of its configuration was on no trusted allow-list: the planted-configuration shape (a repository or a package that writes the agent's settings). | AML.T0081 | AML.M0014 AML.M0038 | ASI04 | LLM03:2025 |  |
| `detached-agent` | finding | A documented agent daemon runs below the service manager and no launch accounts for it: an agent that outlived whatever started it (the Codex app-server daemon). | AML.T0103 | AML.M0024 | ASI10 |  | NHI4:2025 |
| `egress-outside-scope` | finding | A verified agent reached an AI host that the hosts scope signed into its tag does not allow. |  | AML.M0028 AML.M0037 | ASI03 |  | NHI5:2025 |
| `egress-unattributed` | finding | A process, device or account reached a model API or another AI service and no valid tag stands behind it: an agent nobody vouches for. | AML.T0103 | AML.M0024 AML.M0026 | ASI10 |  | NHI4:2025 |
| `exposed-listener` | finding | An AI agent, local model runner or daemon listens on a non-loopback address, so other machines can reach it (Ollama and llama.cpp servers exposed to the Internet). | AML.T0132 | AML.M0024 | ASI10 |  | NHI5:2025 |
| `host-mismatch` | finding | The gateway or the action log sees a launch from another host than the telemetry recorded it on: a copied launch identity. | AML.T0091 | AML.M0027 | ASI03 |  | NHI8:2025 NHI9:2025 |
| `inventoried-untagged` | finding | The EDR inventory lists an agent and no valid tag stands behind it. | AML.T0103 | AML.M0024 AML.M0026 | ASI10 |  | NHI4:2025 |
| `lifecycle-ancestor` | finding | An untagged agent started below a package manager that was running the install scripts of packages. | AML.T0010.001 AML.T0011.001 | AML.M0014 | ASI04 ASI05 | LLM03:2025 | NHI3:2025 |
| `no-gateway-traffic` | finding | A launch said it pointed its agent at the gateway and the gateway saw nothing: the agent goes around the control point. |  | AML.M0019 AML.M0024 | ASI02 ASI10 |  |  |
| `relay-candidate` | finding | An agent is pointed at an API host that is in no catalog (a base-URL variable, or a request on a model API path): a relay or a gateway between the agent and its model provider. | AML.T0096 |  | ASI04 | LLM03:2025 |  |
| `runner-untagged` | finding | A local model runner runs with no agent-tag launch behind it: an AI service nobody declared. | AML.T0103 | AML.M0024 AML.M0026 | ASI10 |  | NHI4:2025 |
| `secret-access` | finding | A tool call of an agent, or a process that is an agent, is below an agent or is below a package manager's install script, touched a credential file: an SSH key, cloud credentials, a registry token, a browser's saved logins or the login of an AI tool. | AML.T0055 AML.T0083 | AML.M0024 AML.M0028 | ASI02 ASI03 | LLM02:2025 | NHI2:2025 |
| `tag-mismatch` | finding | Action records name another tag than the one the launch claimed or verified. | AML.T0073 | AML.M0024 | ASI03 |  | NHI9:2025 |
| `tagged-not-inventoried` | finding | A verified agent that the EDR inventory does not know. |  | AML.M0024 | ASI10 |  |  |
| `unaudited-session` | finding | A verified agent ran and no action record or OpenTelemetry stream names its launch: a session nobody can review. |  | AML.M0024 | ASI02 ASI10 |  |  |
| `unknown-launch` | finding | The gateway or the action log names a launch id that no launch record or telemetry knows: a made-up or replayed launch. | AML.T0074 | AML.M0024 | ASI03 ASI10 |  | NHI4:2025 |
| `unsafe-mode` | finding | An agent started with a flag that skips or lowers its permission prompts (the s1ngularity pattern). | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `account-has-no-accepted-agent` | none | Says how an egress-unattributed finding was reached (a proxy log with accounts only: the account runs no agent with a valid verdict); the finding carries the ids. | | | | | |
| `authzen-error` | none | Operational: the AuthZEN policy decision point could not be asked, or its answer was not a decision, and the policy says on_error deny. It is an outage of that service, not a finding about the agent. | | | | | |
| `bad-path` | none | Operational: the request path is malformed. | | | | | |
| `base-url-variable` | none | Says how a relay-candidate finding was reached (a base-URL variable on a command line); the finding carries the ids. | | | | | |
| `body-unreadable` | none | Operational: the request body could not be read (a dropped connection). | | | | | |
| `client-not-in-telemetry` | none | Says how an egress-unattributed finding was reached (a client address that no telemetry names); the finding carries the ids. | | | | | |
| `clock-jump` | none | Operator control: the enforcer held back every stop because most of the verified agents turned expired in one pass, which is what a clock that jumped ahead looks like. It is a safety stop of agent-tag's own enforcement, not a finding about an agent, so it maps to none. | | | | | |
| `device-has-no-accepted-agent` | none | Says how an egress-unattributed finding was reached (a network log without processes: no agent with a valid verdict ran on the device); the finding carries the ids. | | | | | |
| `halted` | none | Operator control: a person ordered every agent (or one owner's agents) stopped with 'agent-tag halt'. It is the response to a threat, not a finding about the agent, so it maps to none. | | | | | |
| `max-stops` | none | Operator control: the enforcer stopped as many agents in one pass as --max-stops allows and held the rest for the next pass. It limits agent-tag's own enforcement, it is not a finding about an agent, so it maps to none. | | | | | |
| `model-api-path` | none | Says how a relay-candidate finding was reached (a request on a model API path); the finding carries the ids. | | | | | |
| `no-route` | none | Operational: the gateway has no upstream for the path. It says nothing about an adversary. | | | | | |
| `no-verdict` | none | Says how an egress-unattributed finding was reached (the process is known and no agent verdict covers it); the finding carries the ids. | | | | | |
| `process-not-in-telemetry` | none | Says how an egress-unattributed finding was reached (the network telemetry names a process the process telemetry does not have); the finding carries the ids. | | | | | |
| `ssf-revoked` | none | Operator control: a Shared Signals event (CAEP or RISC) that this machine received revokes the agent's tag or session. It is the response to a threat that another system saw, not a finding about the agent, so it maps to none. | | | | | |
| `ssf:credential-change` | none | Operator control: a received CAEP credential-change event (change_type revoke) stopped (or flagged) the agent. A response, not a finding, so it maps to none. | | | | | |
| `ssf:credential-compromise` | none | Operator control: a received RISC credential-compromise event stopped (or flagged) the agent. A response, not a finding, so it maps to none. | | | | | |
| `ssf:credential-revoked` | none | Operator control: a received WISE (draft) credential-revoked event stopped (or flagged) the agent. A response, not a finding, so it maps to none. | | | | | |
| `ssf:session-revoked` | none | Operator control: a received CAEP session-revoked event stopped (or, in report mode, flagged) the agent. A response, not a finding, so it maps to none. | | | | | |
| `ssf:workload-disabled` | none | Operator control: a received WISE (draft) workload-disabled event stopped (or flagged) the agent. A response, not a finding, so it maps to none. | | | | | |
| `upstream-error` | none | Operational: the upstream model API failed or was unreachable. | | | | | |
| `verified` | none | A valid claim is the control working, not a threat signal. | | | | | |
| `verifier-unavailable` | none | Operational: the gateway could not load its trust material and refuses everything. That is an outage, not an attack. | | | | | |
<!-- GENERATED END md-fw-codes -->

## Mapping of every rule

<!-- GENERATED BEGIN md-fw-rules: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Rule | ATLAS | ATLAS mitigations | Agentic | LLM | NHI |
| --- | --- | --- | --- | --- | --- |
| `crowdstrike/foreign-tag.txt` | AML.T0073 | AML.M0026 | ASI03 |  | NHI9:2025 |
| `crowdstrike/inventory.txt` |  | AML.M0024 | ASI10 |  |  |
| `crowdstrike/llm-egress.txt` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `crowdstrike/revoked-tag-ioa.txt` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `crowdstrike/revoked-tag.txt` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `crowdstrike/untagged-agent.txt` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `elastic/agent-config-written.ndjson#agent-tag-agent-config-written` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `elastic/llm-egress.ndjson#agent-tag-llm-egress` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `elastic/llm-egress.ndjson#agent-tag-llm-egress-verdicts` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `elastic/revoked-tag.ndjson#agent-tag-revoked-tag-launch` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `elastic/unsafe-permission-bypass.ndjson#agent-tag-unsafe-permission-bypass` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `elastic/unsafe-permission-bypass.ndjson#agent-tag-unsafe-permission-bypass-verdicts` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `kql/agent-config-written.kql` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `kql/ai-runner-listening.kql` | AML.T0132 | AML.M0024 | ASI10 |  | NHI5:2025 |
| `kql/foreign-tag.kql` | AML.T0073 | AML.M0026 | ASI03 |  | NHI9:2025 |
| `kql/inventory.kql` |  | AML.M0024 | ASI10 |  |  |
| `kql/launcher-hash-not-published.kql` | AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI4:2025 |
| `kql/launcher-unsigned.kql` | AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI4:2025 |
| `kql/revoked-id.kql` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `kql/unsafe-permission-bypass.kql` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `kql/untagged-agent.kql` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `kql/verdicts/agent-not-verified.externaldata.kql` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `kql/verdicts/agent-not-verified.watchlist.kql` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `kql/verdicts/agentsinfo-owners.externaldata.kql` |  | AML.M0024 | ASI10 |  |  |
| `kql/verdicts/agentsinfo-owners.watchlist.kql` |  | AML.M0024 | ASI10 |  |  |
| `kql/verdicts/claim-invalid.externaldata.kql` | AML.T0012 AML.T0073 AML.T0074 AML.T0091 | AML.M0013 AML.M0026 | ASI03 |  | NHI1:2025 NHI4:2025 NHI9:2025 |
| `kql/verdicts/claim-invalid.watchlist.kql` | AML.T0012 AML.T0073 AML.T0074 AML.T0091 | AML.M0013 AML.M0026 | ASI03 |  | NHI1:2025 NHI4:2025 NHI9:2025 |
| `kql/verdicts/inventory-owners.externaldata.kql` |  | AML.M0024 | ASI10 |  |  |
| `kql/verdicts/inventory-owners.watchlist.kql` |  | AML.M0024 | ASI10 |  |  |
| `kql/verdicts/llm-egress.externaldata.kql` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `kql/verdicts/llm-egress.watchlist.kql` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `kql/verdicts/unsafe-mode.externaldata.kql` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `kql/verdicts/unsafe-mode.watchlist.kql` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `osquery/agent-tag.conf#agent_tag_agents` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `osquery/agent-tag.conf#agent_tag_config_written` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `osquery/agent-tag.conf#agent_tag_enforced` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `osquery/agent-tag.conf#agent_tag_environment` |  | AML.M0024 | ASI10 |  |  |
| `osquery/agent-tag.conf#agent_tag_launchers` | AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI4:2025 |
| `osquery/agent-tag.conf#agent_tag_markers_darwin` |  | AML.M0024 | ASI10 |  |  |
| `osquery/agent-tag.conf#agent_tag_markers_linux` |  | AML.M0024 | ASI10 |  |  |
| `osquery/agent-tag.conf#agent_tag_markers_windows` |  | AML.M0024 | ASI10 |  |  |
| `osquery/agent-tag.conf#agent_tag_runner_listeners` | AML.T0132 | AML.M0024 | ASI10 |  | NHI5:2025 |
| `osquery/agent-tag.conf#agent_tag_unsafe_mode` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `sigma/agent-config-written-linux.yml` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `sigma/agent-config-written-macos.yml` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `sigma/agent-config-written-windows.yml` | AML.T0011.001 AML.T0081 | AML.M0014 AML.M0038 | ASI04 ASI05 | LLM03:2025 |  |
| `sigma/agent-tag-inventory.yml` |  | AML.M0024 | ASI10 |  |  |
| `sigma/agent-tag-launcher-hash-not-published.yml` | AML.T0074 | AML.M0013 AML.M0014 | ASI03 ASI04 | LLM03:2025 | NHI4:2025 |
| `sigma/agent-tag-marker.yml` |  | AML.M0024 | ASI10 |  |  |
| `sigma/agent-tag-revoked-tag-id.yml` | AML.T0012 | AML.M0026 | ASI03 |  | NHI1:2025 |
| `sigma/ai-runner-exposed-bind.yml` | AML.T0132 | AML.M0024 | ASI10 |  | NHI5:2025 |
| `sigma/foreign-agent-tag.yml` | AML.T0073 | AML.M0026 | ASI03 |  | NHI9:2025 |
| `sigma/llm-egress-unknown-process.yml` | AML.T0096 AML.T0103 | AML.M0019 AML.M0024 | ASI10 |  |  |
| `sigma/unsafe-permission-bypass-linux.yml` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `sigma/unsafe-permission-bypass-macos.yml` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `sigma/unsafe-permission-bypass-windows.yml` | AML.T0011.001 AML.T0053 | AML.M0029 AML.M0037 | ASI02 ASI05 | LLM06:2025 | NHI5:2025 |
| `sigma/untagged-ai-agent-linux.yml` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `sigma/untagged-ai-agent-macos.yml` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `sigma/untagged-ai-agent-windows.yml` | AML.T0103 | AML.M0024 AML.M0026 | ASI03 ASI10 |  | NHI4:2025 |
| `wazuh/agent-tag_rules.xml` | AML.T0012 AML.T0053 AML.T0073 AML.T0074 AML.T0091 AML.T0103 | AML.M0024 AML.M0026 AML.M0029 | ASI02 ASI03 ASI10 | LLM06:2025 | NHI1:2025 NHI4:2025 NHI5:2025 NHI9:2025 |
<!-- GENERATED END md-fw-rules -->

## The ATLAS ids in use

<!-- GENERATED BEGIN md-fw-atlas: written from rules/frameworks.json (go run ./cmd/rulegen) -->
| Technique | Name | Tactics | Entries |
| --- | --- | --- | --- |
| [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001) | Software | Initial Access | 2 |
| [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001) | Malicious Package | Execution | 18 |
| [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012) | Valid Accounts | Initial Access, Privilege Escalation, Lateral Movement | 23 |
| [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029) | Denial of AI Service | Impact | 2 |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) | Agentic Resource Consumption | Impact | 1 |
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Execution, Privilege Escalation, Lateral Movement | 23 |
| [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) | Unsecured Credentials | Credential Access | 1 |
| [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) | Impersonation | Defense Evasion | 22 |
| [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) | Masquerading | Defense Evasion | 17 |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | Persistence, Defense Evasion | 8 |
| [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) | Credentials from AI Agent Configuration | Credential Access | 1 |
| [AML.T0091](https://atlas.mitre.org/techniques/AML.T0091) | Use Alternate Authentication Material | Lateral Movement | 13 |
| [AML.T0096](https://atlas.mitre.org/techniques/AML.T0096) | AI Service API | Command and Control | 7 |
| [AML.T0103](https://atlas.mitre.org/techniques/AML.T0103) | Deploy AI Agent | Execution | 22 |
| [AML.T0118.001](https://atlas.mitre.org/techniques/AML.T0118.001) | Direct Agent Communication | AI Attack Adaptation | 2 |
| [AML.T0132](https://atlas.mitre.org/techniques/AML.T0132) | Misconfigured or Publicly Exposed AI Services | Initial Access | 5 |

| Mitigation | Name | Entries |
| --- | --- | --- |
| [AML.M0004](https://atlas.mitre.org/mitigations/AML.M0004) | Limit AI Service Query Volume and Rate | 3 |
| [AML.M0013](https://atlas.mitre.org/mitigations/AML.M0013) | Code Signing | 18 |
| [AML.M0014](https://atlas.mitre.org/mitigations/AML.M0014) | Verify AI Artifacts | 16 |
| [AML.M0019](https://atlas.mitre.org/mitigations/AML.M0019) | Control Access to AI Models and Data in Production | 7 |
| [AML.M0024](https://atlas.mitre.org/mitigations/AML.M0024) | AI Telemetry Logging and Monitoring | 48 |
| [AML.M0026](https://atlas.mitre.org/mitigations/AML.M0026) | Manage AI Agent Service Access | 42 |
| [AML.M0027](https://atlas.mitre.org/mitigations/AML.M0027) | Manage User-Delegated AI Agent Access | 10 |
| [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028) | Enforce Access Controls for AI Agent Tools | 10 |
| [AML.M0029](https://atlas.mitre.org/mitigations/AML.M0029) | Human In-the-Loop for AI Agent Actions | 15 |
| [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033) | Input and Output Validation for AI Agent Components | 3 |
| [AML.M0036](https://atlas.mitre.org/mitigations/AML.M0036) | Limit AI Workload Resource Consumption | 2 |
| [AML.M0037](https://atlas.mitre.org/mitigations/AML.M0037) | AI Agent Authority Expansion Controls | 28 |
| [AML.M0038](https://atlas.mitre.org/mitigations/AML.M0038) | AI Agent Scope Drift Detection | 9 |
<!-- GENERATED END md-fw-atlas -->

## Changing the mapping

1. Edit `rules/frameworks.json`: an entry has `why` and the id lists. ATLAS techniques and mitigations
   must appear in `items.atlas` with the name (and for a technique the tactics) of the pinned release.
2. Run `go run ./cmd/rulegen` to rewrite the rule files and this page.
3. Run `go test ./rules ./internal/framework ./internal/reconcile ./internal/report`.

To move to a newer ATLAS release, replace `rules/testdata/atlas-v2026.11.tsv` and `sources.atlas` and
let the tests show what changed ([rules/testdata/README.md](../rules/testdata/README.md)).
