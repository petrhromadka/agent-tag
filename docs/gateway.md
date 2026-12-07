# Gateway: tie model API traffic to a tagged launch

The tag on an agent's command line tells your EDR who launched the agent. The model API traffic
the agent then sends is a different matter: the network side sees requests, not processes. This
page describes how `agent-tag run --proxy` and `agent-tag gateway` carry the launch to the network,
so that a request to a model API can be attributed to one tag, one owner and one launch, and
joined with the EDR's view of the same launch.

## Why a header is not enough

The older way to tag traffic is the `X-Agent-Tag` header (`--export-token`, `--header-env`). The
header carries the signed tag, so it proves that the tag exists and is valid. It does not prove
who sends it: anyone who reads the token (it sits in an environment variable, a log, a proxy
capture) can attach it to any request, from any machine, until the tag expires. It is a replayable
credential.

A launch proof is not replayable:

- every request is signed (RFC 9421 HTTP Message Signatures, Ed25519) over its method, its target
  URI and the SHA-256 of its body, with a timestamp and a random nonce;
- the signing key is generated for one launch and lives only in the memory of the sidecar that
  `run --proxy` starts. The agent never holds it, and nothing is written to disk;
- a certificate chain ties that key to the tag, the launch and the host;
- the gateway accepts a request once, within a few minutes of its signature time.

A captured request cannot be replayed (nonce), cannot be changed (body digest, target URI), and the
key that signed it cannot be extracted from the agent's environment.

## The chain

```
 owner key (offline or on the owner's workstation)
   |  signs
   v
 tag  agt2_<owner fingerprint>_...        who owns the agent, expiry, host/launch bindings
   |
   |   personal mode: the owner key signs the launch certificate itself
   |   org mode:      owner key --signs--> device delegation (device key, hosts, tags, expiry)
   |                                          |
   v                                          v
 launch certificate  (signed by the device key, or the owner key in personal mode)
   tag id, launch id, host, run|wrap, expiry (1 hour by default), per-launch public key
   |
   v
 per-launch key  (in sidecar memory only)  --signs-->  every request
```

The sidecar sends the chain in three request fields: `Agent-Tag-Token` (the signed tag),
`Agent-Tag-Delegation` (org mode only) and `Agent-Tag-Launch` (the launch certificate), and for a
sub-agent `Agent-Tag-Receipts` ([delegation receipts](#delegation-receipts)), next to the
`Signature-Input`, `Signature` and `Content-Digest` fields of the request signature. The gateway
checks the whole chain, in a fixed order, and removes every one of these fields before it forwards
the request. The model provider never sees them. The formats are in [spec.md](spec.md) section 14.

## Personal mode: quick start

You own the key that issued the tag and it is on the machine where the agent runs.

```
agent-tag run --tag <id> --proxy https://gw.example.com -- claude
```

`run --proxy` verifies the tag as usual, signs a launch certificate with your owner key, starts a
loopback sidecar, points the agent at it (see below) and stops it when the agent exits. On the
gateway machine:

```
agent-tag trust <owner.pub>               # the public keys whose tags the gateway accepts
agent-tag gateway --listen :8443 --tls-cert gw.pem --tls-key gw.key --log /var/log/agent-tag/gateway.jsonl
```

For a first try on one machine, `agent-tag gateway` alone listens on `127.0.0.1:8443`, and
`--proxy http://127.0.0.1:8443` works because plain http is allowed to loopback addresses only.

## Org mode: devices and delegations

In org mode the owner key stays with the owner. Each developer machine has a device key, and the
owner delegates to it. Nothing on the machine can sign a launch certificate for a tag the owner did
not delegate.

1. On the device: `agent-tag device init`. It creates `device/device.key` (mode 0600) and
   `device/device.pub` in the agent-tag home, and prints the public key file, the key fingerprint
   and this host name. A new device key invalidates its delegations; to replace one, delete the file.
2. The owner signs the delegation:
   `agent-tag delegate --device device.pub --host dev-laptop-17 --tag <tag id> --ttl 30d --out dev-laptop-17.jws`.
   Without `--tag` it delegates every tag of the key and says so. `--host` is repeatable and
   accepts `*.example.com`.
3. On the device: `agent-tag device install dev-laptop-17.jws`, then `agent-tag device` to see
   the delegation and its status.
4. `agent-tag run --tag <id> --proxy https://gw.example.com -- claude`. The sidecar uses the
   installed delegation that covers the tag and this host (the one that expires last). With none,
   and the owner key not on the machine, it refuses with exit code 125.
5. Revoke a delegation with `agent-tag revoke agd_...`; gateways see it after the owner publishes
   the list and `agent-tag pull` runs on the gateway (see Deploying).

The gateway needs the owner's public key (or a trust bundle that lists it), not the device key: it
learns the device key from the delegation, which the owner signed.

## Pointing agents at the sidecar

`run --proxy` and `wrap --proxy` set these variables in the agent's environment, replacing any
inherited value. `<base>` is `http://127.0.0.1:<port>/<random secret>`; the secret keeps other local
accounts from using the sidecar.

| Variable | Value | Used by |
| --- | --- | --- |
| `AGENT_TAG_PROXY` | `<base>` | anything else: read it and use it as the API base |
| `ANTHROPIC_BASE_URL` | `<base>/anthropic` | Claude Code, Anthropic SDK agents |
| `OPENAI_BASE_URL` | `<base>/openai/v1` | OpenAI SDK based agents |
| `GOOGLE_GEMINI_BASE_URL` | `<base>/gemini` | Gemini CLI |

**Codex does not read `OPENAI_BASE_URL`** (checked in the openai/codex source at release
rust-v0.174.0; older releases may differ). Give it the base on its command line. The launcher
replaces the literal text `{agent-tag-proxy}` in the agent's arguments with `<base>`:

```
agent-tag run --tag <id> --proxy https://gw.example.com -- codex -c 'openai_base_url={agent-tag-proxy}/openai/v1'
```

The caveat: the base, with its secret, is then on the agent's command line, where other processes of
the machine (and your EDR) can read it for as long as the agent runs. The secret only protects
against other accounts, and it is valid for that launch only. Where you can, prefer a tool that
reads a variable.

For any other agent, set its API base URL to `$AGENT_TAG_PROXY/<route>`, where the route is one of
the gateway's route prefixes (`anthropic`, `openai`, `gemini` by default). The upstream API path
follows unchanged: `$AGENT_TAG_PROXY/anthropic/v1/messages` reaches `https://api.anthropic.com/v1/messages`.
Credentials (`x-api-key`, `Authorization`) stay the agent's own and pass through untouched.

## Deploying the gateway

```
agent-tag gateway [--listen 127.0.0.1:8443] [--mode observe|require] [--route /prefix/=URL]...
                  [--log FILE] [--tls-cert F --tls-key F] [--public-url URL] [--max-age 5m]
                  [--max-body 64MiB] [--max-nonces N] [--session-header H]... [--me KID]...
                  [--pub F]... [--revocations F]... [--reload 1m] [--authz] [--authz-prefix P]
                  [--trust-forwarded] [--home DIR]
                  [--policy FILE] [--approvals DIR] [--ops-listen ADDR] [--reload-file FILE]
                  [--log-max-size SIZE] [--log-keep N] [--checkpoint-every N] [--checkpoint-interval D] [--drain-delay D] [--shutdown-timeout D]
                  [--check]
```

The last two lines are the operations flags; see [Operations](#operations) and [Policy](#policy).

- **Routes.** `--route /prefix/=https://upstream` maps a path prefix (starts and ends with `/`) to an
  upstream. The longest prefix wins; the prefix is removed and the rest of the path is appended to
  the upstream URL's path. Without any `--route` the gateway serves `/anthropic/`
  (`https://api.anthropic.com`), `/openai/` (`https://api.openai.com`) and `/gemini/`
  (`https://generativelanguage.googleapis.com`). Upstreams must be https, or http to a loopback
  address. A request that matches no route gets 404.
- **TLS and public URL.** The signature covers the target URI the sidecar used, `https://gw.example.com/anthropic/v1/messages`
  in the examples. The gateway rebuilds it from the connection (https when it terminates TLS, the
  `Host` field, the request path and query as received). Behind a load balancer or another TLS
  terminator, set `--public-url https://gw.example.com` (scheme and host only) so the gateway uses
  the URL the clients signed. If `--proxy` has a path (`https://gw.example.com/llm`), the sidecar
  signs and sends `/llm/anthropic/...`, so the routes need that prefix too (`--route /llm/anthropic/=...`).
  Use `--tls-cert` and `--tls-key` for TLS 1.2 or newer directly; the gateway warns when it listens
  on a non-loopback address without TLS.
- **Trust.** The gateway verifies like `agent-tag verify`: the trusted owner keys of its store
  (`agent-tag trust`) or the machine policy, trust bundles and registries pulled by `agent-tag pull`,
  and revocation lists (`--revocations` adds files). A machine policy that sets `require_revocations`
  applies to the gateway too: requests fail with `revocations-stale` when the owner's list is older
  than the policy allows. `--pub` replaces the store's trusted keys (not allowed under a machine
  policy).
- **Reload.** The trust is rebuilt every `--reload` (default 1 minute), so run `agent-tag pull`
  from cron and the running gateway picks up new keys and revocations, delegation revocations
  included, without a restart. The gateway does not start when the first load fails. If a later
  reload fails, it refuses requests that carry a proof as `verifier-unavailable` until one
  succeeds (untagged requests stay `untagged`); in observe mode that is only logged.
- **Mine or other owner.** `--me` (repeatable, fingerprint or short key id) names your own keys;
  by default they are the owner keys in the gateway's store. A valid proof for a tag of any other
  trusted key gets the verdict `other-owner`; with no own keys at all, every trusted key counts as
  yours.
- **Limits.** `--max-body` (default 64 MiB; larger requests get 413), `--max-age` (oldest accepted
  signature, default 5 minutes; a signature up to 60 seconds in the future is accepted),
  `--max-nonces` (capacity of the replay cache, default 1,000,000; when it is full requests fail
  with 503 instead of being let through).
- **Observe first, then require.** Start with `--mode observe`: every request is forwarded and the
  verdict is logged. Watch the log for a week: which agents are untagged, which proofs fail and
  why. Then switch to `--mode require`:

  | Verdict | Status | Meaning |
  | --- | --- | --- |
  | `untagged` | 401, with `Accept-Signature` | no proof |
  | `claim-invalid` | 403 | a proof that fails; the reason is in the body and the log |
  | `claim-invalid` (`nonce-cache-full`, `verifier-unavailable`) | 503 | the gateway cannot decide |

  The body is JSON that Anthropic and OpenAI clients both display:
  `{"type":"error","error":{"type":"permission_error","code":"agent_tag_replay","message":"agent-tag gateway: claim-invalid (replay): ..."}}`.
- **Multiple instances.** Each instance has its own nonce cache. A request replayed to a different
  instance than the one that saw the original is not detected as a replay; it is still bounded by
  `--max-age`. Use sticky routing by client (source address, or the `Agent-Tag-Launch` field) so one
  launch always meets one instance, and keep `--max-age` short.
- **Streaming.** Responses (including server-sent events) are copied through unchanged and flushed
  immediately; the gateway does not decode or buffer them. The proxy never adds `Accept-Encoding`.
  It does not add or forward `X-Forwarded-For` and similar fields to the upstream.
- **Stopping.** SIGINT or SIGTERM makes `/readyz` answer 503, waits `--drain-delay` (default 0),
  stops the listener and waits up to `--shutdown-timeout` (default 10 seconds) for requests in
  flight; a second signal ends the process at once. See [Operations](#operations).

### What the gateway forwards

Whatever the verdict, the request that goes upstream has no `Signature`, `Signature-Input`,
`Content-Digest`, `Agent-Tag-*` or `X-Agent-Tag` field, no hop-by-hop fields and no `Forwarded`,
`X-Forwarded-*` fields; `Host` is the upstream's. Every other field (`Authorization`, `x-api-key`,
`anthropic-version`, `anthropic-beta`, session fields) and the body pass unchanged. Two things are
opt-in and happen only after a valid proof: `--upstream-identity` adds the verified owner and tag
(see [Upstream identity](#upstream-identity)), and a token quota asks the upstream for an
readable body (`Accept-Encoding` is removed from requests that a token budget applies to, see
[Quotas](#quotas)).

## The log

`--log FILE` appends one JSON object per request to the file (created with mode 0600); `-`, or no
`--log`, writes to standard output. Bodies, `Authorization`, API keys and the tag token are never
logged. Members that are empty are left out.

```json
{"v":1,"time":"2026-12-04T09:15:02.318204Z","gateway":"gw-1","mode":"require","decision":"forwarded","status":200,"verdict":"verified","mine":true,"method":"POST","path":"/anthropic/v1/messages","route":"/anthropic/","upstream":"https://api.anthropic.com","remote":"203.0.113.7:51522","tag_id":"agt2_9c3e87958b2c4fbdfbc7158d35cc0b27_83372954fd2537e3","kid":"9c3e87958b2c4fbdfbc7158d35cc0b27","owner":"petr@example.com","agent":"claude-code","launch_id":"6f1c0f0a3d6a4f4aa5b0a3c7a8c4d2e1","launch":"run","host":"dev-laptop-17","device":"f551186c91c8b1731524353d14218f54","delegation":"agd_9c3e87958b2c4fbdfbc7158d35cc0b27_e19964e8d4a2bfdf","launch_key":"929a644192063ab6f8f8fa20798ba6c2","session_id":"b3a1c0de-0b1c-4e1b-9d3d-5a77f6a1c0aa","request_bytes":1873,"response_bytes":20412,"duration_ms":2913}
```

| Member | Meaning |
| --- | --- |
| `v`, `time`, `gateway` | format version (1), when the request arrived (RFC 3339 UTC), the gateway's host name |
| `mode` | `observe`, `require`, or `authz-observe` / `authz-require` |
| `decision` | `forwarded`, `rejected` (refused by require), `allowed` / `denied` (authz), `error` (no route, body too large, upstream failure) |
| `status` | HTTP status returned to the client |
| `verdict`, `reason`, `detail`, `mine` | the verification result; `mine` is false for `other-owner` |
| `method`, `path`, `route`, `upstream`, `remote` | the request; `path` has no query |
| `policy`, `policy_rule`, `policy_reason` | with a [policy](#policy), for a request with a valid proof: `allow` or `deny`, the id of the rule that decided and the reason of a denial |
| `quota`, `quota_rule`, `quota_limit`, `retry_after` | with [quotas](#quotas), for a request with a valid proof that a quota rule matches: `ok` or `exceeded`; the rule that is used up and which of its limits (`requests` or `tokens`); the seconds a refused client is told to wait. In observe mode an `exceeded` is logged and the request forwarded |
| `quota_use` | a list with one entry for each quota rule that applied: `rule`, `requests_left` and `rpm` (the bucket after this request), `tokens_used` and `tokens_limit` (the UTC day, after this response) |
| `tokens_in`, `tokens_out`, `usage` | for a request a token quota applies to: the tokens read from the `usage` object of the response and `usage` = `read`, or `unknown` when the response had none that could be read |
| `approval`, `approval_rule`, `approval_request`, `approval_id`, `approved_by` | with [`require_approval`](#require-approval) rules, for a request a rule matched: `required` (no valid approval; in `require` mode the request was refused, in `observe` mode forwarded) or `granted`; the rule, the request id (`apr_...`), and for a granted request the approval id and the short key id of the approver |
| `deny_reason`, `deny_rule` | when the gateway answered the request itself with an error: the value of the `Agent-Tag-Deny-Reason` field (see [Refusals](#refusals)) and the policy or quota rule that decided |
| `upstream_identity` | `header`, `body` or `header,body` when the verified identity was passed on (see [Upstream identity](#upstream-identity)) |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose` | from the tag, when it parsed (also for failed proofs) |
| `launch_id`, `launch`, `host`, `device`, `delegation`, `launch_key` | from the launch certificate; `device` is the fingerprint of the key that signed it (the owner key in personal mode) |
| `session_id` | the first present of `--session-header` (default `x-claude-code-session-id`, `session-id`, `session_id`), at most 256 bytes, with a space, a control character, anything outside printable ASCII and `%` written as `%XX`. The gateway will not start with a session field whose name says it carries a credential (`Authorization`, `Cookie`, a name with `token`, `secret`, `password`, `api-key` or `signature` in it, `agent-tag-*`), because the log never holds one |
| `request_bytes`, `response_bytes`, `duration_ms` | sizes and duration |

For a SIEM: ship the file with your usual forwarder. The gateway can rotate the file by size itself
(`--log-max-size`), or you move it away and send SIGHUP (see [Log rotation](#log-rotation)). Useful
alerts and joins:

- `verdict` = `untagged` in observe mode: an agent or script talks to the model API without a
  launch (the list of such sources is what to fix before `require`);
- `verdict` = `claim-invalid`, grouped by `reason`: `replay`, `signature-invalid` and
  `undelegated-device` (a device that signs without a delegation for this tag and host, or with
  another device's) deserve attention; `expired` and `launch-cert-expired` are usually a long
  session on a stopped renewal;
- `verdict` = `other-owner`: a valid proof from a trusted key that is not yours;
- `policy` = `deny`, grouped by `owner`, `policy_rule` and `policy_reason`: who runs into the policy
  (in observe mode these requests were still forwarded: the list to fix before `require`);
- `quota` = `exceeded`, grouped by `quota_rule` and `owner`: who runs into a quota (in observe mode
  these requests were still forwarded); `deny_reason`, grouped by `deny_rule`, is every refusal in
  one query. The dashboard's Gateway page and the use view of `agent-tag top` show both;
- `launch_id` is the join key with the launch log and, through the launcher process, with EDR telemetry;
  `host` and `device` identify the machine and the key that certified the launch.

The log is attribution data. It says which tag and launch sent a request, not what it contained.

### The reconciler join

`agent-tag reconcile --gateway-log <file>` (repeatable; `-` reads standard input) reads these
records and joins them on `launch_id` with the launch log and the EDR process telemetry the
reconciler already verifies. The report gains, per launch, the requests, bytes, verdicts, sessions
and time span through the gateway, and it reports gateway launches that no launch log or telemetry
knows, launches whose gateway host differs from the telemetry's device, and launches that announced
a gateway but sent nothing through it. See [reconcile.md](reconcile.md).

## Envoy ext_authz

When Envoy (or a service mesh built on it) already fronts your model traffic, run the gateway as
its authorization service and let Envoy forward the requests:

```
agent-tag gateway --authz --mode require --listen 127.0.0.1:9001 \
    --authz-prefix /verify --public-url https://llm.example.com
```

[integrations/envoy-ext-authz.yaml](integrations/envoy-ext-authz.yaml) is a complete static
configuration. The parts that matter:

- `http_service` with `path_prefix: /verify`: Envoy sends the check request to
  `/verify` plus the original path and query, with the original method and `Host`. `--authz-prefix`
  removes it again before verifying.
- `allowed_headers`: an HTTP authorization service receives no client fields except the few Envoy
  always sends, so the proof fields (`signature`, `signature-input`, `content-digest`,
  `agent-tag-*`, `x-agent-tag`) and the session fields you want in the log must be listed.
- `with_request_body` with `max_request_bytes` and `allow_partial_message: false`: the digest needs
  the whole body; a body over the limit is refused by Envoy with 413 and never checked partially.
- The gateway answers 200 to allow, with `x-envoy-auth-headers-to-remove: signature, signature-input, content-digest, agent-tag-token, agent-tag-launch, agent-tag-delegation, x-agent-tag`,
  and Envoy removes those fields before the request goes upstream. Anything else is a denial: 401,
  403 or 503 with the JSON error body (`Accept-Signature` too, which `allowed_client_headers` lets
  through). In observe mode every request gets 200 and the verdict is logged.
- Quotas and refusals work as with the proxy, with one difference: the endpoint sees the request,
  not the response, so it enforces `requests_per_minute` and never charges a `tokens_per_day`
  budget. A refusal's `Retry-After` and `Agent-Tag-Deny-Reason` reach the client when
  `allowed_client_headers` lists them (the example does).
- With `--upstream-identity header` the 200 answer carries `Agent-Tag-Verified-Owner`,
  `Agent-Tag-Verified-Tag` and `Agent-Tag-Launch`; list them in `allowed_upstream_headers` for
  Envoy to put them on the forwarded request. Then the answer no longer lists `agent-tag-launch` in
  `x-envoy-auth-headers-to-remove` (Envoy applies removals after it sets fields, and the field now
  holds the launch id, not the launch certificate). Without `allowed_upstream_headers` the launch
  certificate of the client stays on the request.
- The scheme of the signed URL: set `--public-url`. Without it the gateway uses `http`, or the
  `X-Forwarded-Proto` field when `--trust-forwarded` is given and `x-forwarded-proto` is in
  `allowed_headers`; only trust that field when Envoy sets it itself.

**Not validated.** The file was written against the Envoy v1.40.2 API (proto and source) and has not
been run through `envoy --mode validate`: no container runtime was available where it was written.
Run it through `envoy --mode validate -c <file>` (for example with the `envoyproxy/envoy:v1.40.2`
image) before you rely on it.

## LiteLLM

LiteLLM re-issues requests to the providers itself and forwards neither `Signature*` nor
`Agent-Tag-*` fields (`forward_client_headers_to_llm_api` is off by default, and when on it
forwards only `x-*` fields and `anthropic-beta`), so verification belongs at LiteLLM's edge. Use a
custom auth hook, [integrations/litellm_agent_tag_auth.py](integrations/litellm_agent_tag_auth.py),
with the gateway in authz mode:

```
agent-tag gateway --authz --mode require --listen 127.0.0.1:8444 --public-url https://litellm.example.com
```

```yaml
general_settings:
  custom_auth: litellm_agent_tag_auth.user_api_key_auth
```

The hook (`async def user_api_key_auth(request: Request, api_key: str) -> UserAPIKeyAuth`, as in
LiteLLM's custom auth documentation) posts the method, the request-target as received, the headers
and the raw body to the endpoint (`AGENT_TAG_AUTHZ_URL`, default `http://127.0.0.1:8444`), and raises
`ProxyException` with the endpoint's status (401, 403, 503) and message when it does not answer 200.
It fails closed when the endpoint is unreachable. A custom auth hook replaces LiteLLM's own key
check: add yours to the hook if you need it.

**Spend by tag.** Start the endpoint with `--upstream-identity header` and its 200 answer carries
the verified `Agent-Tag-Verified-Owner`, `Agent-Tag-Verified-Tag` and `Agent-Tag-Launch`. The hook
returns them to LiteLLM as `UserAPIKeyAuth(end_user_id=<tag id>, metadata={"tags": ["agent-tag:<tag
id>", "agent-tag-owner:<owner>"]})`. LiteLLM then records the tag id as the customer (end user) of
each request and the two tags as request tags, so its spend reports group by the verified tag and
owner instead of by a field the client chose:

```
curl -s "$LITELLM/spend/report?group_by=customer&start_date=2026-12-01&end_date=2026-12-07" -H "Authorization: Bearer $KEY"
curl -s "$LITELLM/spend/tags" -H "Authorization: Bearer $KEY"
```

These are the endpoints and fields of LiteLLM's documentation and source (the main branch,
v1.113.0, read on 2026-12-06: `end_user_id` of the object a custom auth hook returns becomes
`LiteLLM_SpendLogs.end_user`, and the `tags` of its `metadata` become the request tags). The hook
was tested against stubs of the LiteLLM types, not against a running LiteLLM. A 429 from a quota
reaches the client with its message; tokens are still counted by LiteLLM, because the endpoint only
sees requests (see [Quotas](#quotas)). The sidecar signs `<gateway URL>/anthropic/v1/messages`
style paths, so LiteLLM must serve the routes the agents use under the same paths (its
`/anthropic` and `/openai` pass-through routes, for example). Only the base URL variables the
sidecar sets and the paths below them are signed; verify with an observe-mode run first.

## Delegation receipts

A sub-agent started with `agent-tag run --receipt <receipt> --proxy <gateway>` runs under a chain of
[delegation receipts](receipts.md). Its launch certificate carries the **chain hash** and the sidecar sends the
receipts in the `Agent-Tag-Receipts` field. After the certificate checks, the gateway (step 8a of
[spec 14.6](spec.md#146-gateway-verification)):

1. refuses a certificate with a chain and no receipts (`receipt-missing`);
2. verifies the chain under the tag with its own trust, revocation lists and status lists, and the
   certificate's host, giving the reason of the hop that fails (`receipt-widened`, `receipt-revoked`,
   `receipt-expired`, `receipt-parent-mismatch`, ... all in [spec 17.4](spec.md#174-verifying-a-chain));
3. refuses receipts that do not hash to the certificate's chain (`receipt-chain-mismatch`).

A request that passes is then checked against the **leaf's routes**: in `require` mode a path outside
them (or with a `.` or `..` segment) is a 403 with the reason `receipt-route` and the leaf receipt as the rule;
in `observe` mode it is forwarded and logged with `receipt_route: "deny"` (and counted as not enforced in
the summary). The check runs before the policy, so a refused request uses no quota. The log has
`receipt`, `chain`, `chain_depth`, `sub_agent` and `receipt_route`. The receipts only narrow: the policy
still sees the tag's owner, agent and purpose. A gateway older than v43 does not know the certificate's
`chain` member and enforces nothing of the chain.

## Tool scope on the route

A tag or a leaf receipt may sign a [tool scope](approvals.md#scope-and-deny-rules). The gateway cannot see tool
calls, but it holds each request against the two matchers it can: `hosts` judges the host of the route's upstream
and `mcp_servers` judges the server of a route with the prefix `/mcp/<server>/`. In `require` mode a request outside
the scope is a 403 with the reason `tool-scope` (code `agent_tag_tool_scope`) and the matcher as the rule
(`hosts.allow`, `hosts.deny`, `mcp_servers.deny`); in `observe` mode it is forwarded and logged with
`scope_route: "deny"` and counted as not enforced in the summary. The log has `scope_route`, `scope_matcher` and
`scope_by` (`tag` or `receipt <id>`). The check runs after the proof and the receipts and before the policy, so a
refused request uses no quota. A gateway older than v57 ignores the scope. The authorization endpoint (`--authz`)
knows no upstream: it judges only the MCP server of the path.

## Emergency halt

While an [emergency halt](halt.md) covers a request, the gateway answers **503** with the reason `halted`
(`Agent-Tag-Deny-Reason: halted`, code `agent_tag_halted`) and the halt id as the rule, in `observe` mode as in
`require` mode, before the route, the policy, the quotas and the upstream are touched. A halt for one owner covers
the requests whose tag names that owner's key; a halt for every agent covers every request, tagged or not. The log
record has `deny_reason: halted` and `halt`. The gateway reads the orders in its account's store and in the machine
policy directory at most once a second, so a halt and its clearing reach a running gateway within moments. It does
not look at `--pub` keys: the order is verified with the trust of the machine policy or of the account.

## Operations

This is what to run the gateway in production with: probes for the load balancer, metrics for the
dashboard, reload and shutdown that do not drop requests, and a log that does not fill the disk.
Everything below uses the standard library only, and none of it needs a flag to work in the
simple case: `agent-tag gateway` on a loopback address serves the probes and the metrics on its
own listener.

### Probes and metrics

| Endpoint | Answers |
| --- | --- |
| `GET /healthz` | `200 ok` while the process serves requests (liveness). |
| `GET /readyz` | `200 ready`; `503 not ready: trust not loaded` when the last trust load failed (the gateway refuses proofs as `verifier-unavailable`); `503 not ready: shutting down` while draining. A failed policy reload does not make the gateway unready: it keeps the previous policy. |
| `GET /metrics` | The Prometheus text format (version 0.0.4). |
| `POST /reload` | Reloads like SIGHUP. Only on the `--ops-listen` listener, only when that is a loopback address, and only for loopback clients. |

The bodies are plain text without detail from the trust or the policy; the details are in the
gateway's standard error.

**Where they are served.** By default on the gateway's own listener, next to the routes (a route
prefix never collides with them). That is fine on a loopback address. On a listener that clients
reach, `/metrics` is not served, because it names the owners; `/healthz` and `/readyz` are. For
metrics there, and always with `--authz` (where every path is a check request and the endpoints
cannot share the listener), give the gateway a listener of its own:

```
agent-tag gateway --listen :8443 --tls-cert gw.pem --tls-key gw.key --ops-listen 127.0.0.1:9464
```

The startup lines say where everything is. An ops listener that is not on a loopback address gets a
warning (its endpoints have no authentication: restrict it by network) and no `/reload`.

**Metrics.**

| Series | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `agent_tag_gateway_requests_total` | counter | `verdict`, `owner`, `route`, `decision` | Every request. `verdict` is `verified`, `other-owner`, `claim-invalid`, `untagged`, or `none` for a request refused before verification (no route, body too large). `owner` is set only for a valid proof, never from the claims of a failed one; after 256 distinct owners the rest count as `_other`. `route` is the route prefix, empty without a route. `decision` is as in the log. |
| `agent_tag_gateway_request_duration_seconds` | histogram | `route` | Arrival of the request to the end of its response, including a streamed answer. Buckets from 10 ms to 5 minutes. |
| `agent_tag_gateway_verification_failures_total` | counter | `reason` | Failed proofs by reason (`replay`, `expired`, `signature-invalid`, ...), also in observe mode. |
| `agent_tag_gateway_policy_denials_total` | counter | `rule`, `reason`, `enforced` | Requests the [policy](#policy) denies. `reason` is `deny-rule` or `no-allow-rule`; `enforced` is `false` in observe mode. |
| `agent_tag_gateway_denials_total` | counter | `reason` | Requests the gateway answered itself with a refusal or an error, by the `Agent-Tag-Deny-Reason` (see [Refusals](#refusals)). |
| `agent_tag_gateway_quota_denials_total` | counter | `rule`, `limit`, `enforced` | Requests that used up a [quota](#quotas): `limit` is `requests` or `tokens`; `enforced` is `false` in observe mode. |
| `agent_tag_gateway_tokens_total` | counter | `owner`, `direction` | Tokens read from the `usage` objects of responses to requests a token quota applies to; `direction` is `input` or `output`. |
| `agent_tag_gateway_usage_unknown_total` | counter | `route` | Successful responses to those requests whose usage could not be read (a stream without a usage event, a body in an encoding other than gzip or deflate, an oversized body). |
| `agent_tag_gateway_upstream_identity_total` | counter | `via` | Requests that carried the [verified identity](#upstream-identity) upstream. |
| `agent_tag_gateway_request_bytes_total`, `agent_tag_gateway_response_bytes_total` | counter | | Body bytes. |
| `agent_tag_gateway_requests_in_flight` | gauge | | Requests being served now (the probes and the scrape are not counted). |
| `agent_tag_gateway_reloads_total` | counter | `trigger`, `result` | `trigger` is `signal`, `file`, `http` or `timer`; `result` is `ok` or `error`. |
| `agent_tag_gateway_trust_loaded` | gauge | | 1 when the last trust load succeeded, 0 when proofs are refused. |
| `agent_tag_gateway_trust_last_success_timestamp_seconds` | gauge | | Time of the last successful trust load. |
| `agent_tag_gateway_policy_rules`, `agent_tag_gateway_quota_rules`, `agent_tag_gateway_policy_last_success_timestamp_seconds` | gauge | | Allow and deny rules and quota rules of the loaded policy, and when it loaded; 0 without one. |
| `agent_tag_gateway_log_write_errors_total`, `agent_tag_gateway_log_rotations_total` | counter | | Failed log writes and size rotations. |
| `agent_tag_gateway_info`, `agent_tag_gateway_start_time_seconds` | gauge | `version`, `mode` | Build and start. |

The counters start at zero when the process starts, so use `rate()` and `increase()`.

### Reload

`agent-tag gateway --check ...` loads the trust and the policy, prints what it found and exits
without listening: run it before you reload. The running gateway reloads when

- it gets **SIGHUP** (`kill -HUP`, systemd `ExecReload`),
- the **flag file** named by `--reload-file` appears (Windows has no SIGHUP, and the file works
  everywhere: the gateway deletes it and reloads; `New-Item gateway.reload` is enough), or
- something sends **`POST /reload`** to a loopback `--ops-listen` address
  (`curl -X POST http://127.0.0.1:9464/reload`; Windows: `Invoke-WebRequest -Method Post`).

A reload rebuilds the trust (keys, registries, revocation lists), reads the `--policy` file again
and reopens the `--log` file. In addition the trust is rebuilt every `--reload` (default 1 minute)
by a timer, without the policy and the log: a policy changes only when you say so. Each reload
prints one line to standard error:

```
agent-tag gateway: reload (signal): trust ok, policy ok (1 deny, 3 allow rules), log reopened
```

If the trust cannot be loaded the gateway refuses proofs as `verifier-unavailable` and `/readyz`
turns 503, so a load balancer moves away from it, until a later reload succeeds. If the policy
file is invalid the previous policy stays in force and the line says `policy FAILED (the previous
policy stays)`; a typo must not open the gateway or take a whole fleet out of rotation.
`agent_tag_gateway_reloads_total{result="error"}` counts both.

### Shutdown

SIGINT and SIGTERM do not cut requests off. The gateway first reports `503 not ready: shutting
down`, so a load balancer stops sending new requests; with `--drain-delay 5s` it keeps accepting
for that long, to give the balancer time to notice (set it to a little more than the health-check
interval). Then it stops the listeners and waits up to `--shutdown-timeout` (default 10 seconds)
for requests in flight, long streamed answers included, and prints how many it had. What is
still open after that is cut off, and the line says how many. A second signal ends the process at
once.

### Log rotation

`--log-max-size 100MiB --log-keep 7` rotates the file itself: when the next record would pass the
size, `gateway.jsonl` becomes `gateway.jsonl.1`, `.1` becomes `.2` and so on, the oldest of
`--log-keep` files is deleted, and a new file (mode 0600) is started. A record is never split or
dropped. If a rotation fails (on Windows, a log forwarder that holds the file open without allowing
renames), the record goes to the current file, the error is printed once, and the next record
tries again. Rotation needs `--log FILE`, not standard output.

The log is a hash chain with signed checkpoints ([Tamper-evident logs](audit.md#tamper-evident-logs)):
every record has `seq` and `prev`, the chain continues in the new file, and after every
`--checkpoint-every` records (default 100), `--checkpoint-interval` (default 5 minutes) and the first
record of a new file the gateway appends a checkpoint, signed with the device key or the only owner key
of its state directory, to the log and to `checkpoints/<log file>` next to it. `agent-tag audit verify
gateway.jsonl` checks the log and its rotated files. Only the gateway may write the log, and
`copytruncate` forks the chain; a gateway with no key writes the chain without checkpoints.

To rotate with another tool (logrotate without `copytruncate`), move the file away and send
SIGHUP (or the flag file): the gateway opens a new file at the old path.

```
/var/log/agent-tag/gateway.jsonl {
    daily
    rotate 14
    compress
    postrotate
        systemctl reload agent-tag-gateway
    endscript
}
```

### Running it

[deploy/systemd/agent-tag-gateway.service](../deploy/systemd/agent-tag-gateway.service) is a
hardened systemd unit with `ExecReload` and the shutdown settings. In Kubernetes:

```yaml
livenessProbe:  {httpGet: {path: /healthz, port: 8443, scheme: HTTPS}}
readinessProbe: {httpGet: {path: /readyz,  port: 8443, scheme: HTTPS}}
lifecycle:      {preStop: {exec: {command: ["sleep", "5"]}}}   # or --drain-delay 5s
terminationGracePeriodSeconds: 60                             # more than --shutdown-timeout
```

and a scrape of the ops listener (`--ops-listen 0.0.0.0:9464` with a NetworkPolicy, since the
listener has no authentication).

### An example dashboard

Prometheus queries for the panels, and the alerts that matter:

```promql
# Requests per second by verdict: the share of untagged is what stands between observe and require
sum by (verdict) (rate(agent_tag_gateway_requests_total[5m]))

# Which owners and routes the traffic comes from
topk(10, sum by (owner, route) (rate(agent_tag_gateway_requests_total{verdict=~"verified|other-owner"}[1h])))

# 95th percentile latency per route (model calls: seconds, not milliseconds)
histogram_quantile(0.95, sum by (le, route) (rate(agent_tag_gateway_request_duration_seconds_bucket[5m])))

# Failed proofs by reason, last hour (a jump of replay or signature-invalid deserves a look)
sort_desc(sum by (reason) (increase(agent_tag_gateway_verification_failures_total[1h])))

# Policy denials by rule; enforced="false" are the ones observe mode let through
sum by (rule, reason, enforced) (increase(agent_tag_gateway_policy_denials_total[1h]))

# Alerts
agent_tag_gateway_trust_loaded == 0                                        # refusing proofs
time() - agent_tag_gateway_trust_last_success_timestamp_seconds > 900      # trust not reloaded for 15 minutes
increase(agent_tag_gateway_log_write_errors_total[10m]) > 0                # the attribution log has gaps
sum(rate(agent_tag_gateway_requests_total{verdict="untagged"}[15m])) > 0   # in require mode, someone is trying without a proof
```

The same questions from the log, for a SIEM or `jq` (the log has what the metrics leave out: the
launch, the host and the device behind each denial):

```
# who was denied, by what, in the last day (jq 1.6 or newer)
jq -r 'select(.policy == "deny" and .time > (now - 86400 | todate)) |
       [.owner, .agent, .purpose, .policy_rule, .policy_reason, .host] | @tsv' gateway.jsonl | sort | uniq -c | sort -rn
```

```
// Microsoft Sentinel, with the log in a custom table AgentTagGateway_CL (string columns get the suffix _s)
AgentTagGateway_CL
| where policy_s == "deny" and TimeGenerated > ago(1d)
| summarize denials = count() by owner_s, policy_rule_s, policy_reason_s, bin(TimeGenerated, 1h)
| render timechart
```

## Policy

In `require` mode a valid proof says who sent the request. A policy says what they may do with
it: which owners, agents and purposes may use which routes. `--policy FILE` reads it (reloaded on
SIGHUP and the other triggers above):

```json
{
  "version": 1,
  "deny": [
    {"id": "partners-not-openai", "owners": ["Partner *"], "routes": ["/openai/"],
     "reason": "partners use the Anthropic route only"}
  ],
  "allow": [
    {"id": "platform", "owners": ["Platform team"], "purposes": ["ci", "review-*"],
     "routes": ["/anthropic/", "/openai/"]},
    {"id": "partners", "owners": ["Partner *"], "routes": ["/anthropic/"]},
    {"id": "gemini-pro", "owner_keys": ["56475aa75463"],
     "routes": ["/gemini/v1beta/models/gemini-2.5-pro"]}
  ]
}
```

- **Evaluation.** Deny rules come first, in file order: the first match denies. Then, if the policy
  has allow rules, one of them must match, or the request is denied; without allow rules,
  everything no deny rule matches is allowed. Requests without a valid proof are not evaluated:
  require mode has already refused them.
- **A rule** matches when each member it sets matches; a member it leaves out matches everything. A
  list matches when one entry does. The members are `owners`, `owner_keys`, `agents`, `kinds`,
  `purposes` (all from the tag the proof verified) and `routes`. A rule needs at least one of
  them, an `id` that is unique in the file, and, for a deny rule, optionally a `reason` (shown to
  the client; default `denied by policy`) and a `message` for the operator's note (see
  [Refusals](#refusals)).
- **Names.** `owners`, `agents`, `kinds` and `purposes` compare exactly, with `*` standing for any
  run of characters (`Partner *`). Two trusted owners can use the same display name, so name a
  key with `owner_keys` (the 32-hex fingerprint or the 12-hex short key id of the owner key,
  `agent-tag keygen` prints both) when it matters. A tag without a purpose matches only rules that
  set no `purposes`.
- **Routes** are prefixes of the request path, so `/anthropic/` is a whole route and
  `/gemini/v1beta/models/gemini-2.5-pro` is one model of it. Paths with `.` or `..` segments never
  match (the proxy answers 400; with `--authz`, a policy denies them).
- **Refusals.** A denied request gets 403 with the error code `agent_tag_policy_denied`, the
  reason in the message and the structured body of [Refusals](#refusals), is not forwarded, and is logged with `decision` `rejected` (`denied` with
  `--authz`), `verdict` `verified` (the proof was fine) and `policy` `deny` with the rule and the
  reason. A request that matches no allow rule has no `policy_rule` and the reason `no allow rule
  matches this owner, agent, purpose and route`.
- **Observe mode** evaluates the policy and logs the outcome, but forwards the request: run it for a
  week to see what the policy would refuse, with the `policy = deny` query above, before you
  switch to `require`.
- **Validation.** Unknown members, a wrong `version`, a rule without an id or without any matcher
  and a repeated id are errors, at startup (the gateway does not start), under `--check`, and on a
  reload (the previous policy stays). Policy files are limited to 1 MiB.

The policy narrows what a verified agent may do; it does not make the proof stronger. It covers
only traffic that reaches the gateway, and the owner name it matches is the display name the
owner signed into the tag.

### AuthZEN policy decision point

A policy can name an [AuthZEN 1.0](authzen.md) policy decision point that the gateway asks about every request with a valid proof,
after the tool scope and the deny and allow rules, before approvals and quotas:

```json
{"version": 1, "authzen": {"url": "https://pdp.example.com", "timeout": "2s", "on_error": "deny", "cache_ttl": "30s"}}
```

The subject is the verified agent (`agent`, the tag id, with owner, kind, purpose and the receipt depth), the action `http.request`
and the resource the `route` (the request path, with the upstream `host` and the MCP server of an `/mcp/<server>/` route); the
context has the verdict, the scope result, the launch id and the framework ids. In `require` mode a denial is a 403 with the
reason `authzen-denied` and the PDP's reason in the message, and a PDP that cannot answer while `on_error` is `deny` a 503 with
`authzen-error`; in `observe` mode both are logged (`authzen`, `authzen_reason`, `authzen_cached`) and the request is forwarded.
`launch` is not a setting of the gateway. The decision cache lives in memory and is dropped with a reload.

### Require approval

A route can wait for a person. A `require_approval` rule in the same policy file matches like a deny
or allow rule (`owners`, `owner_keys`, `agents`, `kinds`, `purposes`, `routes`; it may carry a
`message`, not a `reason`) and holds the requests it matches that the deny and allow rules let
through, until they come with a valid human approval ([Human approvals](approvals.md)):

```json
{
  "version": 1,
  "require_approval": [
    {"id": "large-model", "agents": ["release-bot"], "routes": ["/anthropic/v1/messages"],
     "message": "The release bot may call this route only with a person's yes. Ask in #platform."}
  ]
}
```

- **The approval is for a tag and a rule.** Its digest is the tag id and the rule id, and the
  request id is `apr_` and 16 hex digits of that digest. An approval for the route of another rule,
  another tag, or signed by a key that is not a trusted approver is refused. It is valid for
  at most 24 hours (`--ttl`, default 10 minutes) and can be limited to one request (`--once`).
- **Where it comes from.** The `Agent-Tag-Approval` request header, which
  `agent-tag approve --out` and the command's output print, else the gateway's approvals directory
  (`--approvals DIR`, default `$AGENT_TAG_APPROVALS` or `approvals/` next to the action log), where
  `agent-tag approve` writes when it runs as the gateway's account and where `approve --install`
  puts an approval signed elsewhere. The header is a proof field: the gateway removes it before
  it forwards the request, and never logs it.
- **The refusal** is `403` with the reason `approval-required`, the request id and the command to
  approve it in the message, and a pending request in the approvals directory, which `top` and the
  dashboard list. After the approval, the client's retry passes.
- **Observe mode** logs `approval` `required` and forwards the request; no request is written.
- The approver keys are the ones of `agent-tag trust --approver`, a trust bundle or the machine
  policy directory, loaded when a request needs them and cached for 30 seconds.

A client that never sends the header and a gateway that cannot share its directory with the
approver: sign on the approver's machine with `--out` and send the token in the header.

### Quotas

Quotas limit what a verified agent may use. They are rules in the same policy file, under
`quotas`, and they apply in `require` mode to requests with a valid proof that the deny and allow
rules let through:

```json
{
  "version": 1,
  "quotas": [
    {"id": "per-tag-rate", "requests_per_minute": 60, "burst": 20},
    {"id": "daily-tokens", "per": "tag", "tokens_per_day": 2000000,
     "message": "Ask #ai-platform for a larger budget: https://wiki.example.com/ai-quota"},
    {"id": "partners", "owners": ["Partner *"], "per": "owner",
     "requests_per_minute": 30, "tokens_per_day": 500000},
    {"id": "ci-purpose", "purposes": ["ci"], "per": "purpose", "tokens_per_day": 10000000}
  ]
}
```

- **Which requests.** A quota rule matches like a policy rule (`owners`, `owner_keys`, `agents`,
  `kinds`, `purposes`, `routes`) plus `tags`, which match the tag id. A rule that sets none
  applies to every verified request. A request counts against every rule that matches it and is
  refused when any of them is used up; a refused request counts nowhere.
- **Whose usage.** `per` says what shares a bucket: `tag` (the default; each tag has its own),
  `owner` (everything signed by one owner key), `purpose`, or `all` (one bucket for all the rule
  matches).
- **`requests_per_minute`** is a token bucket. It holds `burst` requests (default: the rate),
  refills at the rate, and every admitted request takes one. With a rate of 60 and a burst of 20
  an agent can send 20 requests at once, then one a second.
- **`tokens_per_day`** is a budget of model tokens, input plus output, for the UTC day (it resets
  at 00:00 UTC). The gateway reads the tokens from the `usage` object of each successful response:
  `prompt_tokens`/`completion_tokens` (OpenAI chat completions), `input_tokens`/`output_tokens`
  (OpenAI Responses, Anthropic; Anthropic's cache reads and writes count as input) and
  `usageMetadata` (Gemini; thinking tokens count as output). For a stream it reads the usage
  events: the final chunk of an OpenAI stream that asked for `stream_options.include_usage`, the
  `message_start` and `message_delta` events of an Anthropic stream, `response.completed` of an
  OpenAI Responses stream. A response without a usage object it can read (a stream with no usage
  event, a body over 8 MiB, an error body) adds nothing and is logged with `usage` = `unknown` and
  counted in `agent_tag_gateway_usage_unknown_total`. The tokens are added as soon as they are read,
  before the last bytes reach the client.
- **A soft budget.** The tokens of a response are known only when it ends, so the request that
  crosses the budget completes and the next one is refused. Set the budget with that overshoot in
  mind: one long request, not an unbounded amount.
- **Refusal.** A quota that is used up answers `429` with the error code
  `agent_tag_quota_exceeded`, a `Retry-After` in whole seconds (until the bucket has a request
  again; until 00:00 UTC for tokens) and the rule in the body (see [Refusals](#refusals)). The
  optional `message` of the rule is added to the error message and is the `fix` of the body.
- **Observe mode** counts and logs but never refuses: `quota` is `exceeded` in the log and
  `agent_tag_gateway_quota_denials_total` has `enforced="false"`. Run it first to size the limits.
- **State.** Buckets are in memory, per gateway process: a restart empties them, and several
  gateways each have their own (a quota of 60 a minute behind three gateways allows up to 180).
  A reload keeps them, and a changed limit applies to the buckets that exist. At most 50,000
  buckets are kept; idle ones are dropped first.
- **Token counting needs a readable body.** For a request a token budget applies to, the gateway
  removes `Accept-Encoding` before it forwards, so the upstream answers uncompressed. An upstream
  that compresses anyway (a gzip or deflate `Content-Encoding`, alone) is read on the way: the
  gateway decodes a copy to find the usage, as it does for a plain body, and passes the compressed
  bytes on untouched. A JSON body that decompresses to more than 8 MiB (as for a plain one), a stream that decompresses to more than
  64 MiB, another encoding (`br`, `zstd`, a list) or a damaged stream is passed on and counted `unknown`.
- **With `--authz`** the endpoint sees only the request. It enforces `requests_per_minute`;
  a `tokens_per_day` budget is never charged (tell your front proxy's own accounting, or LiteLLM's
  budgets, to count tokens).

The log has `quota`, `quota_rule`, `quota_limit`, `quota_use` and `retry_after` for such requests,
and `tokens_in`, `tokens_out` and `usage` for the responses that were read. The dashboard's Gateway
page and the use view of `agent-tag top` show the newest use of every rule and tag and the
refusals by rule (see [dashboard.md](dashboard.md#pages) and [top.md](top.md#quota-use-and-refusals)).

### Refusals

Every answer the gateway gives itself (a refusal in `require` mode, a policy or a quota, and the
errors: no route, a body too large, an upstream it cannot reach) has the same shape: an
`Agent-Tag-Deny-Reason` field with a short word and a JSON body that Anthropic and OpenAI clients
already know how to print (`error.message`), with four more members:

```
HTTP/1.1 429 Too Many Requests
Agent-Tag-Deny-Reason: quota-exceeded
Retry-After: 37
Content-Type: application/json

{"type":"error",
 "error":{"type":"rate_limit_error","code":"agent_tag_quota_exceeded",
          "message":"agent-tag gateway: quota per-tag-rate exceeded: the limit of 60 requests a minute is used up. Retry in 37 seconds"},
 "verdict":"verified","reason":"quota-exceeded","rule":"per-tag-rate",
 "fix":"Wait for the time in Retry-After, or ask the gateway operator for a larger quota."}
```

| Member | Meaning |
| --- | --- |
| `error` | `type`, `code` (`agent_tag_` and the reason with `_` for `-` and `:`) and `message`, as before |
| `verdict` | the verification verdict: `verified`, `other-owner`, `claim-invalid`, `untagged`, or `none` when the request failed before a proof was checked |
| `reason` | the same word as the `Agent-Tag-Deny-Reason` field |
| `rule` | the policy or quota rule that decided; absent when none did |
| `fix` | what to change, in a sentence; the `message` of the rule when the operator wrote one |

| `reason` | Status | Meaning |
| --- | --- | --- |
| `untagged` | 401 | no proof (also asks for one with `Accept-Signature`) |
| a verification reason (`digest-mismatch`, `stale`, `unknown-tag`, `replay`, ...) | 403, or 503 for `nonce-cache-full` and `verifier-unavailable` | the proof fails; [the list](#the-chain) |
| `policy-denied` | 403 | a deny rule matched, or no allow rule did; `rule` names the deny rule |
| `approval-required` | 403 | a `require_approval` rule holds the route and no valid approval came; `rule` names the rule, the message the request id and the command to approve it |
| `authzen-denied` | 403 | the [AuthZEN policy decision point](#authzen-policy-decision-point) denied the request; the message carries its reason |
| `authzen-error` | 503 | the PDP could not be asked, or did not answer with a decision, and `on_error` is `deny` |
| `quota-exceeded` | 429 | a quota is used up; `Retry-After` says when to try again |
| `no-route` | 404 | the path is not one of the routes |
| `body-too-large` | 413 | the body is over `--max-body` |
| `body-unreadable` | 400 | the body could not be read |
| `bad-path` | 400 | a `.` or `..` segment, or a path that cannot be forwarded |
| `upstream-error` | 502 | the gateway could not reach the model provider |

**Operator messages.** A deny rule and a quota rule can carry a `message`, and the policy a
`no_allow_message` for a request that no allow rule matches. The message is added to
`error.message` (the part an SDK prints) and replaces the standard `fix`. Use it to say who to ask
and where the form is. Messages are up to 1 KiB and are shown to every client the rule refuses:
do not put anything in them that is not for the agent's user.

The members `rule` and `fix` go to the client. The log has the same `deny_reason` and `deny_rule`,
and `agent_tag_gateway_denials_total{reason}` counts them.

### Upstream identity

By default the gateway forwards a request as it is, minus the proof. With `--upstream-identity`
it tells the upstream who the verified agent is, so that a layer behind it (LiteLLM, an API
management product, a vendor's usage reports) can attribute spend and usage to a tag:

| Value | What is added to the forwarded request |
| --- | --- |
| `header` | `Agent-Tag-Verified-Owner` (the owner name, with `%XX` for anything but printable ASCII), `Agent-Tag-Verified-Tag` (the tag id) and `Agent-Tag-Launch` (the launch id, not the certificate that field carries in a proof) |
| `body` | the end-user field of the JSON body, set to the tag id: `user` and `safety_identifier` of an OpenAI chat completions, completions or responses request (paths ending in `/chat/completions`, `/completions`, `/responses`), `metadata.user_id` of an Anthropic messages request (a path ending in `/messages`) |
| `header,body` | both |

- **Only after a valid proof.** A request in observe mode with an untagged or failed proof is
  forwarded without any of this. Fields with these names that the client sent never pass: the
  gateway removes every `Agent-Tag-*` field first, so a client cannot claim an identity.
- **The signed digest is not affected.** The proof covers the body the client sent, which the
  gateway has verified and read; the body that goes upstream is a different message and its
  `Content-Digest` was removed with the rest of the proof.
- **The body mode replaces** a `user`, `safety_identifier` or `metadata.user_id` the client set, as
  the verified id must win. Other members and their text are kept; the key order of the object
  changes. A body that is not a JSON object, is compressed, or is on another path is not touched.
  Use the header mode where the upstream reads it: some clients set `metadata.user_id` for their
  own use (it carries a session or account id in some tools) and lose it here.
- **`--authz`** supports `header` only (the front proxy forwards the body). The 200 answer carries
  the three fields for the proxy to copy; see the Envoy section above.
- The log has `upstream_identity` for these requests.

The OpenAI fields follow the API reference of the `user` parameter, which OpenAI says is being
replaced by `safety_identifier` (read on 2026-12-06); setting both covers older and newer
upstreams and OpenAI-compatible servers that read `user`. A strict compatible server that rejects
`safety_identifier` needs `header` instead.

### Identity token

`--require-identity-token --identity-keys <jwks or SPIFFE bundle file>` makes the gateway also require an
identity token that another system issued for the agent (a JWT-SVID, an Entra agent token; see
[standards](standards.md#verify-a-foreign-identity-token)) beside the signed launch proof. After the proof
verifies, the request must carry a compact JWS in `Authorization: Bearer <token>` or in
`Agent-Tag-Identity-Token`, it must verify against the key file, and it must name the identity the tag's
`spiffe_id` or `entra_agent_id` link names. The flags `--identity-aud`, `--identity-iss` and
`--identity-profile` (default `jwt-svid`) narrow it. The key file is read again when it changes, and never
fetched.

| Reason | When |
| --- | --- |
| `identity-token-missing` | no token: `Authorization` holds an API key or nothing, and there is no `Agent-Tag-Identity-Token` |
| `identity-token-invalid` | the token does not verify, or its audience, issuer or lifetime is wrong |
| `identity-link-mismatch` | the token verifies and names another identity than the tag's link |

They are `claim-invalid` verdicts like any other failed proof (403 in `require` mode, logged in `observe`
mode), with `agent_tag_identity_token_missing` and the like as the error code. The log record of a
verified request has `identity_token: "verified"`, `identity_id` and `identity_profile`, and never the
token. `Agent-Tag-Identity-Token` is removed before forwarding; `Authorization` is not touched, so an
identity token carried there reaches the upstream.

## Limits

State these to the people who rely on the gateway.

- **Attribution, not access control.** In observe mode the gateway records who sent what and
  forwards everything. Only `--mode require` refuses requests, and then only the ones that reach
  the gateway. A process that sends its API calls elsewhere (directly to the vendor, through another
  proxy, from another machine) is not seen. Pair `require` with egress rules that allow the model
  APIs from the gateway only.
- **Same-user processes can use the sidecar.** The sidecar signs whatever reaches it on the secret
  path. A process of the same account that can read the agent's environment or command line (the
  secret is in the environment, and on the command line with the Codex form) can send requests
  through it, and they will be attributed to the launch. The secret protects against other
  accounts, not against the user's own processes.
- **The device key is a file.** `device/device.key` is a user file with mode 0600. Whoever can read
  it can sign launch certificates for whatever the delegation covers, until the delegation expires
  or is revoked. Keep delegations narrow (hosts, tags) and short, and revoke them when a device is
  lost.
- **The gateway sees only routed traffic.** It cannot say anything about requests that do not pass
  through it, and its log is only as complete as the routes it serves.
- **The nonce cache is per instance and in memory.** A restart empties it: a request captured
  before a restart can be replayed within `--max-age`. Several instances do not share it (see
  Deploying). A full cache fails closed.
- **A policy is not authentication.** It restricts verified owners and purposes to routes; the
  agent still chooses which tag it launches with, so a purpose is a declaration by the owner who
  issued the tag, not something the gateway checks about the process.
- **The operations endpoints have no authentication.** `/healthz`, `/readyz`, `/metrics` and
  `POST /reload` trust the network: keep them on a loopback or network-restricted listener
  (`--ops-listen`). `/metrics` names the owners, which is why it is not served on a client-facing
  listener by default; `/reload` answers loopback clients only.
- **Revocation takes a reload.** A revoked tag or delegation is refused after the gateway reloaded
  its trust (`--reload`, default 1 minute) with the owner's new list. Launch certificates expire
  after 1 hour by default, and a certificate of a revoked delegation is refused as soon as the list
  reaches the gateway.
- **Quotas are per gateway process and in memory.** A restart empties the buckets and the day's
  token counts, and several gateways do not share them. The token budget is soft (the request
  that crosses it completes) and counts only what the `usage` object of a response says: a stream
  that ends without a usage event, a body in an encoding other than gzip or deflate, an oversized body and an error add nothing (they
  are counted as `unknown`). The day is the UTC day. Tokens are not a measure of money: prices
  differ by model, and the gateway does not know them.
- **A quota limits an identity, not a person.** An agent that can launch with another tag of its
  owner gets that tag's quota; use `per: owner` for a limit the tags of one owner share.
- **Refusal text is shown to the client.** The `rule` and `fix` of a refusal, and an operator
  `message`, are visible to the agent and its user. A rule id is a name, not a secret.
- **The identity upstream is the gateway's word.** `Agent-Tag-Verified-*` fields are trustworthy
  only if the upstream accepts them from the gateway alone (a network path or mutual TLS that no
  other client can use); the body mode only fills a field the upstream may also take from other
  clients.
- **Not tested against live vendor APIs.** The gateway was tested only against local fake
  upstreams, including streamed responses. Each vendor's API, its clients and its failure
  modes can differ; run observe mode first.
