# How agent-tag relates to Defender and Entra Agent ID

- **Microsoft Defender** discovers local AI agents on onboarded devices (generally available since
  2026-10-29 for Windows and macOS, Defender for Endpoint Plan 2,
  [announcement](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216)).
  Its inventory (`AgentsInfo` in advanced hunting) records which agent, its version, MCP servers,
  the device and the account it runs under. On a managed device with one user per account,
  Defender therefore already tells you whose account runs the agent. agent-tag adds what the
  account does not: which of your agents it is and what it is for (release-bot versus
  triage-bot under the same account), owners on shared and service accounts, build servers and
  contractor machines, agents Defender's list does not know, and EDRs other than Defender or no
  EDR at all. It does not feed or change Defender's inventory; the hunting query
  [`agentsinfo-owners`](../rules/kql/verdicts/) joins reconcile's verified owners onto it by device,
  account and agent. The other direction is first class too: `reconcile --input agentsinfo:<file>`
  (or the `defender-agentsinfo` connector) reads the inventory and reports agents Defender lists that
  no valid tag stands behind (`inventoried-untagged`), verified agents Defender's list does not
  know (`tagged-not-inventoried`) and agents Defender records with auto-approve under a tag that
  does not allow it. Defender has no id that ties a local agent's profile to its processes, so the
  join is by device, account and agent name
  ([details](reconcile.md#defenders-inventory-of-local-agents-agentsinfo)).
- **Microsoft Entra Agent ID** (generally available since 2026-06-02) gives agents identities in
  your tenant. It is the right tool when agents authenticate to Microsoft resources. It is
  Microsoft specific, needs a tenant, and does not label a process you start from a terminal on
  a laptop.
- **agent-tag** sits next to both: a signed label you attach at launch, independent of the agent
  product and of the EDR vendor, with rules for Defender, Sigma, Falcon and Elastic that query
  raw telemetry you already have, and `reconcile` to verify exports of it.

Check Microsoft's current documentation for the exact supported agents and platforms; these
change.
