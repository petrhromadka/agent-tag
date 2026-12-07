# agent-tag documentation

The [README](../README.md) is the short version: what agent-tag is, a two-minute quick start and the
honest limits. This index is the long one. Every page below stands on its own; read them in the
order you need them.

## How the docs are organized

| Section | You are here when you want to... |
| --- | --- |
| [Start](#start-here) | install agent-tag, tag your first agent and understand what is recorded |
| [Tag agents](#tag-agents) | cover agents that `run` does not start, and share tags between machines |
| [Verify and detect](#verify-and-detect) | turn what an EDR recorded into verdicts, with or without an EDR |
| [Network side](#network-side) | tie model API requests to a launch |
| [Reference](#reference) | look up a command, a binding, a policy setting or a file format |
| [Project](#project) | know what is tested, what is not, and what is planned |

New material goes to the page it belongs to and is linked here. `go run ./scripts/linkcheck` fails
on a link or anchor that does not resolve ([Development](development.md#documentation)).

## Start here

| Page | What it covers |
| --- | --- |
| [Five-minute quickstart](quickstart.md) | Install, `init`, run an agent under a tag, `top`, `scan`, a report and a revocation, with the output of every command (run by CI). |
| [Getting started](getting-started.md) | Install, create a key, issue a tag, launch an agent under it, list, verify and revoke. |
| [Install, verify and rebuild](install.md) | Verified installers for Linux, macOS and Windows, Linux packages (`.deb`, `.rpm`) and archives, reproducible builds, Homebrew and Scoop templates and the gateway image. |
| [Onboarding: init, completion, man pages](onboarding.md) | `agent-tag init` for a first run in one command, also for scripts and CI; shell completion for bash, zsh, fish and PowerShell; help text and man pages. |
| [What EDR sees](edr-traces.md) | The traces a launch leaves (command line, parent, marker file, launch log, environment) and which EDR records which. |
| [Examples](../examples/README.md) | Seven scenarios that run from a checkout in a minute each: tag a Claude Code or Codex session, verify and scan, reconcile sample EDR telemetry, the gateway with a fake model API, a revocation that ends a running agent, a human approval of a held tool call, drift of an agent's configuration. |
| [Demo lab](demo-lab.md) | The gateway, a fake model API and a sample agent in containers, started with one `docker compose` command; and the EDR lab: Elasticsearch, a sample endpoint and `reconcile` with a tagged agent, an impostor and an untagged agent. What each shows and how CI checks it. |
| [Limits and test status](limits.md) | What a tag proves and what it does not, plus what has and has not been tested. |
| [`agent-tag doctor`](doctor.md) | Check keys and their permissions, trust, registry and revocation freshness, attach hooks, the launch log and the clock, with a fix for every problem. |

## Tag agents

| Page | What it covers |
| --- | --- |
| [Bindings](reference/bindings.md) | Narrow a tag to accounts, executables, hosts and launch modes. |
| [Attach, wrap and integrate](attach.md) | Tag agents that an IDE extension, a desktop app or a shell starts, through the agent's own hook. Per-agent hook configuration and a manual validation checklist. |
| [Registry: publish and pull](registry.md) | Share your tags and revocations as static signed files; org trust bundles. |
| [Machine policy](reference/policy.md) | Let an administrator decide whose tags a machine accepts and how fresh revocations must be. |

## Verify and detect

| Page | What it covers |
| --- | --- |
| [Reconcile](reconcile.md) | Verify the launches in exported EDR telemetry, offline: the verdicts, the input formats and the outputs. |
| [Connectors](connectors.md) | Pull telemetry from EDR and SIEM APIs, push verdicts back, on a schedule. Per product: [Microsoft](connectors/microsoft.md), [Elastic](connectors/elastic.md), [CrowdStrike Falcon](connectors/falcon.md), [Wazuh](connectors/wazuh.md), [Splunk](connectors/splunk.md). Event targets (`agent-tag forward`): Splunk HEC, Sentinel Logs Ingestion, syslog, OTLP/HTTP. |
| [Action audit](audit.md) | `agent-tag hook`: the tool calls an agent made, from its own hooks, in an action log joined to the tag and launch; `integrate --audit` for 17 agents; the record format and `reconcile --action-log`. |
| [OpenTelemetry in and out](opentelemetry.md) | Read the tool events that Claude Code and Codex export (OTLP JSON files) as an audit source next to the hooks, the `unaudited-session` finding, and write verdicts as OTLP log records (`reconcile --format otlp`, `report --otlp`). |
| [SIEM event formats](siem-formats.md) | Verdicts, findings, enforcement records, tool calls, approvals and gateway decisions as OCSF 1.10 JSON lines, CEF and LEEF 2.0: the mapping of every field, the schema pin, the escaping and what is not tested. |
| [Human approvals](approvals.md) | `require_approval` rules for the hook and the gateway, a separate approver key, `agent-tag approve`, and the Approvals views in `top` and the dashboard. |
| [AuthZEN](authzen.md) | Ask an AuthZEN 1.0 policy decision point from the hook, the gateway and `run`, or be one with `agent-tag pdp serve`. |
| [Shared Signals](shared-signals.md) | `agent-tag ssf`: CAEP and RISC events out (`revoke`, enforcement stops) and in (a received `session-revoked` stops a running agent), as Security Event Tokens over push, poll or files. |
| [Emergency halt](halt.md) | `agent-tag halt`: one signed order that the hook, `run`, the gateway and `watch --enforce=stop` obey until it is cleared. |
| [Scan and watch](scan.md) | The same verdicts on one machine without an EDR, plus the osquery pack and the Wazuh rules. |
| [Wazuh](connectors/wazuh.md) | A 15-minute guide: rules with MITRE ATT&CK ids, shared agent configuration, manager install script, dashboard, an active response that is off by default, and the connectors. |
| [Delegation receipts](receipts.md) | `agent-tag receipt issue`: a sub-agent gets a narrower part of its parent's authority; `verify --chain`, `run --receipt`, the gateway's route check, reconcile and the Agent Passport export. |
| [Top](top.md) | `agent-tag top`: the same scan as a live terminal view, with the launch log, the gateway and color themes. |
| [Fleet view](fleet.md) | `agent-tag snapshot` and `agent-tag dashboard --fleet <dir>`: hosts drop reports into one directory; one page for the fleet, one per host, verdicts per day and what changed between two moments. |
| [Dashboard](dashboard.md) | `agent-tag dashboard`: a read-only local web page of the same verdicts, the tags and revocations, the launch log, a reconcile report and a gateway log, with its guard and screenshots. |
| [Fleet report](report.md) | One self-contained HTML page and a Markdown file from scan, reconcile and gateway output: totals, untagged and foreign agents first, owners, hosts, timeline and what to do. |
| [Threat framework mapping](threat-model.md) | The MITRE ATLAS and OWASP ids on every verdict, reason, finding and rule, where they appear, and an honest table of what agent-tag covers and does not cover, per item of the Agentic, LLM and NHI Top 10 lists. |
| [Detection content](detection.md) | The rules for Defender, Sigma and Sysmon, Falcon, Elastic, osquery and Wazuh: what each one finds and how to deploy it. The rule files, their cadence and how CI validates them are listed in [rules/README.md](../rules/README.md). |
| [Inventory](inventory.md) | `agent-tag inventory` and `allow`: the MCP servers, skills, hooks and rules files of the agents on a machine, with hashes of the artifacts, drift against a baseline, a signed allow-list that travels in the registry, and the findings `scan --inventory` and `report` raise. |
| [Cloud and background agents](cloud-agents.md) | Agents that run on a vendor's servers: the tag claims `identities`, `repos` and `requesters`, `reconcile --input github-audit:` and `--input git:` for sessions and commits, what each vendor documents, and what the evidence is worth. |
| [AI egress attribution](reconcile.md#ai-egress-attribution) | `reconcile --input sysmon-net:`, `defender-net:`, `elastic-net:`, `zeek:` and `proxy:`: network telemetry joined with the verdicts and the endpoint catalog (`catalog/endpoints.json`), the findings `egress-unattributed`, `egress-outside-scope` and `relay-candidate`, and what the join cannot tell. |
| [Secret access and agent configuration writes](reconcile.md#secret-access-and-agent-configuration-writes) | `reconcile --input sysmon-file:`, `defender-file:`, `osquery-file:`, `eslogger:` and `files:`: file telemetry joined with the process tree and `catalog/sensitive-paths.json`, the findings `agent-config-written` and `secret-access`, the generated rules, and what they cannot tell. |
| [Runners, listeners and daemons](runners.md) | Local model runners (Ollama, LM Studio, llama-server, vLLM, Jan, GPT4All) and agent daemons: the listening sockets `scan` reads, the findings `exposed-listener`, `runner-untagged` and `detached-agent`, the `listen` binding, the join of a detached daemon to its launch, model directories in the inventory, and the generated rules. |
| [Managed settings](managed.md) | `agent-tag managed generate` and `managed verify`: the vendors' administrator-owned files for Claude Code and Codex (hooks, no bypass mode, no user hooks), the signed digest, and what `doctor`, `scan --inventory` and `watch` say about them. |
| [Agent BOM](bom.md) | `agent-tag bom` and `bom verify`: a signed CycloneDX bill of materials of a tagged agent (harness, model, MCP servers, skills, hooks, rules files) in an in-toto Statement and a DSSE envelope, its digest in a passport, and the fleet report section for agents that drifted from it. |
| [Agent catalog](catalog.md) | List and search the 20 AI agents (and VS Code's agent mode) agent-tag knows, with install paths, model hosts and what can be enforced; the catalog file format and how to add an agent are in [catalog/README.md](../catalog/README.md). |

## Network side

| Page | What it covers |
| --- | --- |
| [Gateway](gateway.md) | `run --proxy` and `agent-tag gateway`: signed launch proofs for model API requests (RFC 9421), personal and delegated device mode, the log, and the join with reconcile. |
| [Gateway operations](gateway.md#operations) and [policy](gateway.md#policy) | Probes, Prometheus metrics, reload, graceful shutdown, log rotation, an example dashboard, and per-owner and per-purpose rules for `require` mode. |
| [Envoy and LiteLLM integrations](integrations/) | An Envoy `ext_authz` configuration and a LiteLLM custom auth hook that use the gateway as an authorization service. |

## Reference

| Page | What it covers |
| --- | --- |
| [CLI reference](reference/cli.md) | Every command with its main flags, and the state directory. |
| [Output, `--json`, errors, exit codes](reference/output.md) | Tables and colour (only on a terminal), `--json` on every command that prints data, errors that name a fix, and the exit codes. |
| [Bindings](reference/bindings.md) | The tag flags that restrict who may run what, where. |
| [Machine policy](reference/policy.md) | `policy.json` and the administrator-owned directory per operating system. |
| [Standards interop](standards.md) | Link a tag to SPIFFE and Microsoft Entra Agent ID, export and verify an Agent Passport, the Token Status List revocation, OpenTelemetry attributes, the Web Bot Auth style key directory `publish` writes, A2A Agent Card signatures and the Signature Agent Card. |
| [Specification](spec.md) | The open, versioned format of tags, revocation lists, registries, launch records and launch proofs. |
| [JSON schemas](schema/) | [`reconcile.schema.json`](schema/reconcile.schema.json) for the reconcile report, [`process-event.schema.json`](schema/process-event.schema.json) for normalized process events and [`action-record.schema.json`](schema/action-record.schema.json) for a line of the action log. |
| [Deployment recipes](../deploy/connectors.example.json) | An example connector configuration, a scheduled GitHub Actions workflow, an [Azure Function](../deploy/azure-function/README.md) and a systemd timer for `reconcile --from`. |

## Project

| Page | What it covers |
| --- | --- |
| [Limits and test status](limits.md) | The numbered limits, stated plainly, and what has been tested where. |
| [How agent-tag relates to Defender and Entra Agent ID](comparison.md) | What it adds next to Microsoft's agent inventory and agent identities. |
| [Recordings and screenshots](recordings.md) | How the terminal recordings and dashboard screenshots of the README are made in a sandbox, and how to redo them. |
| [Roadmap](roadmap.md) | The steps taken so far (v2 onward), why, and what is planned. |
| [Development](development.md) | Design constraints, how to run the checks, a map of the code, how CI validates the rules, and how these docs are kept consistent. |
| [Contributing](../CONTRIBUTING.md), [Support](../SUPPORT.md), [Governance](../GOVERNANCE.md) | How to set up and send a change, where to ask for help, and who decides. [Security policy](../SECURITY.md) and [Code of Conduct](../CODE_OF_CONDUCT.md). |
| [Changelog](../CHANGELOG.md) | What changed in each step, v1 onward, linked to its pull request. |
| [Releasing](releasing.md) | The version scheme (which roadmap step is which version), the release workflow and its dry run, the exact maintainer steps, and how to verify a release: checksums, Sigstore signatures, build provenance, SBOM. |
| [Code quality and supply-chain checks](quality.md) | golangci-lint, govulncheck, CodeQL, fuzzing, coverage, pinned actions, Dependabot and the OpenSSF Scorecard: what each finds and how to run it. |
| [OpenSSF Best Practices evidence](openssf-best-practices.md) | The 67 criteria of the passing level, each with the file, workflow or page that answers it, the code scanning findings and what was done, and what only the owner can do. |
