# Delegation receipts for sub-agents

An agent that starts a sub-agent hands it work, and with the work some authority. Without a record
of that, a sub-agent runs under the same tag as its parent, with everything the tag allows, and
nothing says that the reviewer a planner started should only reach one model API. A **delegation
receipt** is that record: the owner signs a statement that names the sub-agent and gives it a part
of what its parent has. Receipts chain, one below the other, from the tag to the sub-agent that
runs, and every hop can only narrow.

The format and the rules are in [spec section 17](spec.md#17-delegation-receipts); how it maps onto
the two Internet-Drafts that define the same idea is in [Standards interop](standards.md#delegate-to-a-sub-agent).

## A chain of three

You need a tag (`agent-tag issue`). The receipts name the tag or the receipt above as `--parent`:

```sh
TAG=agt2_...                       # a tag you issued, with a purpose
agent-tag receipt issue --parent $TAG --agent planner \
  --route /anthropic/ --route /openai/ --ttl 12h
agent-tag receipt issue --parent agr_..._planner --agent reviewer --route /anthropic/v1/ --ttl 2h
agent-tag receipt issue --parent agr_..._reviewer --agent scribe --route /anthropic/v1/messages --ttl 30m
```

What you leave out you inherit: without `--route`, `--purpose` or `--host` the receipt keeps the
parent's, and without `--ttl` it lives as long as the parent, at most 24 hours. Anything the parent
does not cover is refused when you sign it, with the reason:

```text
$ agent-tag receipt issue --parent agr_..._reviewer --agent scribe --route /openai/v1/chat/completions
agent-tag: refusing to sign: receipt widens its parent: route "/openai/v1/chat/completions" (the parent allows /anthropic/v1/)
  fix: a receipt can only narrow its parent: ask for a purpose, route or host the parent covers, a lifetime inside the parent's and a depth limit no higher than the parent's
```

A tag allows every route, and the first receipt's `--max-depth` (default 3, at most 8) says how
many receipts a chain below it may have.

`agent-tag receipt list` shows what you issued and what each chain is worth now (valid, expired,
revoked). `agent-tag verify --chain <receipt>` checks one chain, hop by hop:

```text
$ agent-tag verify --chain agr_..._reviewer
valid  chain of 2 receipts
  principal: Example Team (key 94b86049bec8)
  agent:     reviewer
  purposes:  cut releases
  routes:    /anthropic/v1/
  hosts:     unrestricted
  expires:   2026-12-06T08:54:30Z
  chain:     c14fbf14b022727d9fed3c26f0955342ff02b27789fe4c6600becf8084a5cc4f

HOP  AGENT        ID                                                      ROUTES                 STATE  EXPIRES
tag  release-bot  agt2_94b86049bec8824f3c6fb5f616d19ec3_7cde668c426c1340  any route              valid  2026-12-07T06:54:30Z
1    planner      agr_94b86049bec8824f3c6fb5f616d19ec3_91ddd5182e75a066   /anthropic/, /openai/  valid  2026-12-06T18:54:30Z
2    reviewer     agr_94b86049bec8824f3c6fb5f616d19ec3_1269c165abf29c31   /anthropic/v1/         valid  2026-12-06T08:54:30Z
```

Each rule has its own reason and names the hop that broke it:

| Reason | What it means |
| --- | --- |
| `widened` | a purpose, route or host the parent does not allow |
| `scope-widened` | a [tool scope](approvals.md#scope-and-deny-rules) that allows more than the parent's: an extra `allow` entry, a dropped `deny` entry, `outside_workspace` or `strict` given up |
| `outlives-parent` | the receipt ends after the one above it |
| `principal-changed` | another owner, key or tag than the chain's tag |
| `depth-exceeded` | more receipts than a receipt in the chain allows |
| `parent-mismatch` | the receipt is not the child of the one before it (missing, reordered, another parent) |
| `revoked` | the receipt, or one above it, is in the revocation list or the status list |
| `expired`, `not-yet-valid`, `host` | validity and host binding, as for a tag |
| `bad-signature`, `untrusted-key`, `status-unusable`, `malformed` | the token cannot be trusted or read |

## Narrow what a sub-agent may do

A tag may sign a [tool scope](approvals.md#scope-and-deny-rules): allow and deny lists over the tools,
commands, paths, MCP servers and hosts of the agent's calls. A receipt carries a scope of its own, and it can only
narrow the parent's:

```sh
agent-tag receipt issue --parent <tag id> --agent reader --scope reader-scope.json --ttl 1h
```

Every `allow` entry of the receipt has to lie inside an `allow` entry of the parent, and every `deny` entry of
the parent has to stay in the receipt, as an equal entry or a wider one (`tools: allow Read` under
`tools: allow Read, Grep` is narrower; a `paths` deny that is dropped is wider). Without `--scope` the receipt
copies the parent's scope. `receipt issue` refuses a scope that widens it, and `verify --chain` and the gateway fail
a chain with a receipt that does, with the reason `scope-widened` (the message names the matcher and the entry).
The hook enforces the scope of the tag and the scope of the receipt the launch runs under (`AGENT_TAG_RECEIPT`), so a
sub-agent is held to the narrower of the two.

## Run a sub-agent under a chain

```sh
agent-tag run --receipt agr_..._scribe --proxy https://gateway.example.com -- my-subagent
```

`--receipt` takes the receipt's id (when the chain is in your store), a chain file or the token; the
tag is the chain's root, so `--tag` is not needed. The launcher checks the whole chain for this host
and refuses to start (exit 125, a `refused` record in the launch log) when a hop fails. The marker,
the launch log (`receipt`, `chain`, `chain_depth`, `sub_agent`, `receipts`) and the environment
(`AGENT_TAG_RECEIPT`, `AGENT_TAG_CHAIN`, `AGENT_TAG_SUBAGENT`) carry the chain, and the marker
expires with the chain's earliest end.

With `--proxy` the launch certificate carries the **chain hash** (the SHA-256 of the leaf receipt), and
the sidecar sends the receipts in `Agent-Tag-Receipts` with every request. The
[gateway](gateway.md#delegation-receipts) checks the chain again with its own trust and revocation
lists, requires the receipts to hash to the certificate's `chain`, and **enforces the leaf's routes**: in
`require` mode a request to another route is a 403 `agent_tag_receipt_route`; in `observe` mode it is
forwarded and logged with `receipt_route: deny`.

A chain moves to another machine as a file (`receipt export <receipt> --out chain.txt`, then `receipt import
chain.txt` and the tag's public key trusted there); `run --receipt` and `verify --chain` also take the file.
Revoke a receipt with `agent-tag revoke agr_...`; it also revokes every receipt below it.

## Reconcile and passports

`reconcile` adds the columns `receipt`, `chain`, `chain_depth` and `sub_agent` to a launch that the launch log
says runs under receipts, and checks each receipt id of the chain against the revocation lists: one revoked
before the launch makes the claim invalid, one revoked after it is a `revoked` lapse (see [reconcile](reconcile.md)).
They are the launch log's words, like the launch id: reconcile cannot see the receipts in the telemetry.

`agent-tag export passport --receipt <leaf> --grant-host api.anthropic.com --receipts-out receipts.txt ...` makes
the Agent Passport of the sub-agent (its configuration digest is the chain's own: the narrowed purposes, routes
and hosts; the lifetime is cut at the chain's end) and writes the chain as Delegation Receipts in the
form of draft-le-agent-passport-03. `agent-tag export verify --receipts receipts.txt passport.jwt` checks them:
the draft's section 5.8 rules, then that they are the exported form of the native chain, which in turn is verified
on this machine (signatures, narrowing, revocation, status). See [Standards interop](standards.md#delegate-to-a-sub-agent).

## What it does not do

See [Limits](limits.md#limits), number 26: the owner key signs every hop, receipts narrow and never
authorize, a gateway that predates receipts enforces nothing of a chain, and nothing here stops a
sub-agent from using its parent's sidecar.
