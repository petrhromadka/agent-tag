# AuthZEN: ask a policy decision point, or be one

agent-tag speaks the OpenID **AuthZEN Authorization API 1.0** in both directions:

- **As a policy enforcement point (PEP)** the hook, the gateway and `run` can ask any AuthZEN policy decision point (PDP) whether an
  agent may do something, and obey the answer. A PDP that decides with Cedar, CEL, OPA or a policy engine of your own then
  governs your agents without agent-tag linking any of them.
- **As a PDP** `agent-tag pdp serve` answers the same API from agent-tag's own policies, so that LiteLLM, Envoy, an MCP gateway or
  another agent-tag can ask what agent-tag knows about a tag: whether it verifies, what its signed scope allows, whether a halt is in
  force.

Everything here is opt-in and reports before it enforces: nothing is asked until a policy names a PDP, and a denial refuses a call
only where the policy is in enforce mode ([Enforce mode](#enforce-and-report)).

The wire format is the specification's HTTPS JSON binding, read in
[`api/authorization-api-1_0.md`](https://github.com/openid/authzen/blob/main/api/authorization-api-1_0.md) of `openid/authzen`
(last changed 2026-09-10; the research report that ordered this work dates AuthZEN 1.0 Final to 2026-01-11, which this page did not
check against the OpenID Foundation's announcement). Only the evaluation endpoints and the metadata document are implemented
([Not covered](#not-covered)).

## Ask a PDP (the PEP side)

Name the PDP in the `authzen` member of the [hook policy](approvals.md#the-hook-policy) (`hook-policy.json`) and in the
[gateway policy](gateway.md#policy) file:

```json
{
  "v": 1,
  "scope_mode": "enforce",
  "authzen": {
    "url": "https://pdp.example.com",
    "timeout": "2s",
    "on_error": "deny",
    "cache_ttl": "30s",
    "token_env": "PDP_BEARER",
    "launch": true
  }
}
```

| Member | Meaning |
| --- | --- |
| `url` | The PDP's base URL (its `policy_decision_point` identifier). `/access/v1/evaluation` is added to it. It must be `https`; `http` is accepted for a PDP on the loopback interface only. No credentials, query or fragment. |
| `timeout` | One request, `2s` by default, at most `30s`. |
| `on_error` | `deny` (default, fail closed) or `allow`: what happens when the PDP is unreachable, late, answers with an HTTP error or with something that is not a decision. The record says `error` either way. |
| `cache_ttl` | Keep a decision this long, `0` (no cache) by default, at most `1h`. The key is the whole request (every member of subject, action, resource and context) and the PDP's URL; a failure is never cached. The gateway keeps the cache in memory; the hook, which runs once per tool call, keeps it in files (`authzen-cache/` next to the action log, mode 0600). |
| `token_env` | The name of the environment variable that holds the bearer token the PDP expects. The token is never written to a policy file. |
| `launch` | Hook policy only: `run` and `wrap` ask before they start an agent. |

The machine policy and the user's file are merged as for the rest of the hook policy; **one** PDP is allowed, so a user's file
that sets `authzen` beside the machine's is an error (the machine's policy alone then applies) and cannot replace it.

### What is asked

One `POST /access/v1/evaluation` per tool call (the hook, on the PreToolUse event only), per request with a valid proof (the
gateway, after its tool-scope and policy rules, before approvals and quotas), and per launch (`run`). Requests without a valid proof
are not asked about. The mapping onto the information model:

| | Hook (`tool.call`) | Gateway (`http.request`) | `run` (`agent.launch`) |
| --- | --- | --- | --- |
| `subject` | `{"type": "agent", "id": "<tag id>", "properties": {owner, owner_key, agent, kind, purpose, receipt, receipt_depth, sub_agent}}` | the same, from the verified proof | the same, from the verified tag |
| `action` | `{"name": "tool.call"}` | `{"name": "http.request", "properties": {"method": "POST"}}` | `{"name": "agent.launch"}` |
| `resource` | `{"type": "tool", "id": "Bash", "properties": {class, summary}}`; an MCP call is `{"type": "mcp_tool", "id": "<server>/<tool>", "properties": {mcp_server, mcp_tool, tool, class}}` | `{"type": "route", "id": "<request path>", "properties": {host, mcp_server}}` | `{"type": "program", "id": "<executable>", "properties": {"mode": "run"}}` |
| `context` | `source`, `verdict`, `scope`, `scope_matcher`, `launch_id`, `host`, `frameworks` | the same | `source`, `verdict`, `host` |

- `owner` is the owner name of the verified tag and `owner_key` its short key id; a hook that cannot verify the tag sends the bare
  tag id (or `untagged`) and the verdict `claim-invalid` or `untagged`, and a PDP can decide on that.
- `summary` is what the action log holds: the command's first word, the file path, the web host. **The arguments never go to the
  PDP**, and nothing else in the request is a secret; it still leaves the machine, so name only a PDP you run or trust.
- `scope` is the result of the [tool scope](approvals.md#scope-and-deny-rules) check that came first: `allow`, `would-deny`,
  `cannot-tell`, or absent when the tag carries no scope. `verdict` is `verified` for a request the gateway accepted. `frameworks`
  are the MITRE ATLAS and OWASP ids of the verdict when it is not `verified`.
- `launch_id` is the launch the call or request belongs to, when the hook or the gateway knows it.

### What the answer does

The hook asks after the halt, the deny rules and the scope, and before `require_approval`: a call that a deny rule or the scope
refuses never reaches the PDP, and one the PDP refuses never asks a person for an approval.

- **`decision: true`:** the call goes on; the record says `authzen: allow`.
- **`decision: false`:** in enforce mode the hook exits 2 with the PDP's reason on stderr, and the record says `decision:
  denied:authzen`, `authzen: deny` and `authzen_reason`. The gateway answers `403` with the reason `authzen-denied` (code
  `agent_tag_authzen_denied`) and the same reason in the message. `run` refuses with exit 125 and logs a refusal in the launch log.
- **No answer:** `on_error: deny` refuses as above, with `authzen: error` (hook), the reason `authzen-error` and status `503`
  (gateway) or exit 125 (`run`); `on_error: allow` lets the call go on and records the error.

The reason is `context.reason` of the answer (a string, or an object of strings of which the smallest key is read), else
`reason_admin`, `reason_user` or `context.error.message`, cleaned of control characters and cut at 256 bytes. Every PDP decision of a
hook call is a record of the [chained action log](audit.md#tamper-evident-logs); the gateway's is a member of its chained log.
`audit verify` checks both as before.

### Enforce and report

The hook and `run` enforce a PDP denial only when the policy's `scope_mode` is `enforce` (the same switch as the scope and the deny
rules); otherwise the call runs and the record says `authzen: would-deny` (`error` for a failure). The gateway refuses in `require`
mode and only logs in `observe` mode, as for its policy rules. `top` and the dashboard timeline show the PDP's reason beside the
call.

## Be a PDP (`agent-tag pdp serve`)

```sh
agent-tag pdp serve --listen 127.0.0.1:8181
curl -s localhost:8181/.well-known/authzen-configuration
```

| Endpoint | |
| --- | --- |
| `POST /access/v1/evaluation` | One evaluation: `{"decision": true|false, "context": {...}}`. |
| `POST /access/v1/evaluations` | Boxcarred evaluations with the top-level defaults and the three `evaluations_semantic` values (`execute_all`, `deny_on_first_deny`, `permit_on_first_permit`). An empty `evaluations` array behaves as one evaluation. At most 100 evaluations and 1 MiB. |
| `GET /.well-known/authzen-configuration` | `policy_decision_point`, `access_evaluation_endpoint`, `access_evaluations_endpoint`. Set `--public-url` to the URL clients reach it by; without it the identifier is derived from the request. |

A request without a required member is a `400` with a message string, a missing or wrong bearer token a `401` with
`WWW-Authenticate`; unknown members are ignored and `X-Request-ID` is echoed, as the specification says. A listener that is not
loopback needs `--token-env <variable>` (the bearer token a PEP must send) and should have `--tls-cert` and `--tls-key`.

What it decides, for a subject of type `agent` whose id is a tag id (any other subject is a denial, not an error):

1. **The tag.** It is read from this machine's store, or from `subject.properties.token` (a full tag token, which must be the tag
   of the subject id), and verified: signature against the trusted owner keys and registries, expiry, revocation lists and status
   lists. The host binding is not checked (the PDP is not the agent's machine). An unknown, expired, revoked or forged tag is a
   denial with the reason. The trust is read again every `--reload` (10 s by default; `0` for every evaluation), so a revocation
   reaches the PDP within that time.
2. **A halt.** An order in force ([Emergency halt](halt.md)) denies every action.
3. **The action.**
   - `tool.call`: the deny rules of the hook policy (machine and user files, read again for every evaluation), then the tool
     scope of the tag and, when `subject.properties.receipt` names a receipt of this tag that verifies, of the receipt. The
     matchers read the tool, class, MCP server and tool, and, from `resource.properties.arguments` (an object) or the `summary` of
     the hook (the command word, the path, the host), what a shell, file or web call names.
   - `http.request`: the `hosts` and `mcp_servers` of the scope against `properties.host` and `properties.mcp_server`, the routes
     of the receipt, and, with `--gateway-policy <file>`, the deny and allow rules of a [gateway policy](gateway.md#policy)
     file (owners, agents, kinds, purposes and routes; read again on SIGHUP).
   - `agent.launch`: the tag and the halt.
   - Any other action is a denial: the PDP fails closed.

A denial carries `context.reason`, `context.rule` (the deny rule, the scope owner `tag` or `receipt agr_...`, the gateway rule or the
halt) and `context.matcher` (`hosts.allow`, `tools.deny`, ...), and always `context.source: "agent-tag"`. The PDP decides; whether
the answer is enforced is the PEP's mode. `--log <file>` appends one JSON line per evaluation.

`require_approval` rules, quotas and the gateway's identity checks are not evaluated by the PDP: they need the approvals directory,
the gateway's counters and the request's proof.

### Ask another agent-tag

A hook, gateway or `run` whose `authzen.url` is an `agent-tag pdp serve` is a complete loop: the PDP on the machine that holds the
tags and the revocation lists, the PEPs wherever the agents run. The agent's machine need not hold the owner's key at all for the
revocation of a tag to stop its calls.

## Not covered

- The search endpoints (`/access/v1/search/subject|resource|action`) and signed metadata; the PEP does not read the metadata
  document either (`url` is the base URL).
- The **Access Request and Approval Profile** (Draft 1, 2026-10-29). It is the natural next mapping: a denial that carries an
  access request would become a request of [`agent-tag approve`](approvals.md#agent-tag-approve), and an approval the PDP's answer. It is
  not built, and this page does not claim the profile's wire format.
- Arguments of tool calls, and the output of a tool, are not sent. A PDP that must judge a shell command's paths gets the command
  word only; use the [deny rules](approvals.md#scope-and-deny-rules), which read the whole command locally.
- `agent-tag pdp serve` keeps no chained log of its own, a per-evaluation `--log` is plain JSON lines.
- Nothing was run against a live Cedar, OPA, Topaz or other PDP product, only against the specification's examples and against
  `agent-tag pdp serve` itself; see [Limits](limits.md#authzen).
