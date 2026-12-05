# Standards interop

A tag answers one question: who is accountable for this agent. Other efforts answer parts of it in
their own vocabulary. agent-tag does not compete with them; it maps onto them, so that what you
already know about an agent in one system can be found from the tag, and the other way round.

| You want | Use | Standard |
| --- | --- | --- |
| The tag to name the agent in SPIFFE and in Microsoft Entra | [`issue --spiffe-id --entra-agent-id`](#link-the-agent-to-spiffe-and-entra) | SPIFFE ID, Microsoft Entra Agent ID |
| The agent's own telemetry to carry the tag | [`run` and `wrap`](#opentelemetry-attributes) set resource attributes | OpenTelemetry GenAI semantic conventions |
| A passport that a relying party in the Agent Passport format can read | [`export passport`](#export-an-agent-passport) | draft-le-agent-passport-03 |
| To check such a passport against what this machine trusts | [`export verify`](#check-a-passport) | the same, section 4.6 |
| A gateway or a Web Bot Auth verifier to find the keys that certify launches | [`publish`](#publish-a-key-directory) writes a key directory | Web Bot Auth key directory (draft-ietf-webbotauth-httpsig-protocol-01) |

The formats, the claim mapping and the test vectors are in [the specification](spec.md#15-standards-interop).
The drafts are individual or working-group drafts that change; the versions named here were read
on 2026-12-05. No relying party that consumes them exists in this repository, and nothing here ran
against a live Entra tenant, a SPIRE server or a Web Bot Auth verifier ([what is validated](#what-is-validated-and-what-is-not)).

## Link the agent to SPIFFE and Entra

A tag can carry the ids of the same agent in other identity systems. `issue` writes the two common
ones and refuses a value of the wrong shape:

```sh
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
  --purpose "release automation" \
  --spiffe-id spiffe://example.org/agent/release-bot \
  --entra-agent-id 6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10
```

`--entra-agent-id` is the object id of the agent's Microsoft Entra *agent identity* (a service
principal subtype that authenticates through its blueprint). Other links stay available through
`--link name=value`; `entra_blueprint_id` and `entra_tenant_id` are checked as GUIDs too. They
appear wherever people read the tag:

```text
$ agent-tag verify agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245
valid
  id:       agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245
  owner:    Platform team
  agent:    release-bot (claude-code)
  ...
  spiffe:   spiffe://example.org/agent/release-bot
  entra:    6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10
```

- `verify --json` lists them under `tag.identity`, with the trust domain and path of a SPIFFE ID.
- `scan` prints `spiffe` and `entra` lines under each **verified** agent, and `reconcile --format md`
  has a "Linked identities" table. Agents whose claim does not hold show no links: those are the
  claimer's words, not the agent's identity.
- A value of the wrong shape that an older version let through shows as `(not valid: ...)`.

The check is of shape only. The tag's owner signed the link; nobody asked SPIRE or Entra whether
the id exists or is this agent's. Treat a link as a pointer to look up, not as proof.

## OpenTelemetry attributes

`run` and `wrap` merge these into `OTEL_RESOURCE_ATTRIBUTES` (and `integrate` into the managed
settings of the agents that have them), unless you pass `--no-otel`:

| Attribute | Value |
| --- | --- |
| `gen_ai.agent.id` | the tag id: a stable identifier the owner assigned to the agent |
| `gen_ai.agent.name` | the tag's agent name |
| `agent_tag.id`, `agent_tag.kid`, `agent_tag.launch_id` | the tag id, its key's fingerprint, this launch |

The names follow the registry of the OpenTelemetry GenAI semantic conventions
([`semantic-conventions-genai`](https://github.com/open-telemetry/semantic-conventions-genai),
stability "development", read 2026-12-05), where `gen_ai.agent.id` is "the unique and stable
identifier of the GenAI hosted agent resource". The conventions define the two for agent spans;
agent-tag sets them as resource attributes, so that every span, metric and log of the agent has
them, and attributes you already set win. v6 set only `gen_ai.agent.name`.

## Export an Agent Passport

An Agent Passport binds an agent's key to its accountable controller and to a digest of its build.
`agent-tag export passport` renders a tag, and one launch of it, as that claim set:

```sh
agent-tag export passport <tag id> \
  --issuer https://issuer.example.com --controller https://example.com \
  --model examplevendor/model-2026-09 \
  --launch <launch id from the launch log> --sign --out passport.jwt
```

```text
signed passport for agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245 (expires 2026-12-05T20:02:32Z)
  issuer:     https://issuer.example.com
  controller: https://example.com
  holder:     wLnUixAhZCkTkPv7xgx91GHtrBxQh6-X7449HjTuCaw
  alias:      agent-tag:agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245
  alias:      spiffe://example.org/agent/release-bot
  alias:      entra-agent-id:6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10
agent-tag: note: no status claim; agent-tag has no token status list to point to, and the draft recommends one
```

The token is on stdout (the summary goes to stderr); without `--sign` stdout is the claim set as
JSON. The tag must verify on this machine: no passport is made for an expired or revoked tag.

| Flag | Meaning |
| --- | --- |
| `--issuer`, `--controller` | HTTPS URL of the issuer and HTTPS origin of the accountable controller. Required: agent-tag cannot know them |
| `--model` | `vendor/model-id`. Required: agent-tag does not see which model an agent runs |
| `--launch <id>` | Record the launch: the executable's SHA-256 becomes `agent_build.code`, and host and launch mode go into the `agent_tag` claim. `--launch-log` names another log |
| `--holder <key.pub>` | The agent's holder key. Default: the owner key (personal mode, as in [the gateway](gateway.md)) |
| `--config <file>` | The agent framework's own configuration object (JSON, integers only), hashed in canonical form. Default: the digest of the tag's own policy |
| `--tool <id>[=sha256:<hex>\|<file>]` | A tool of the build, with the digest of its attestation. Repeatable |
| `--ttl` | Lifetime, default 1 hour, at most 24 hours (the draft's limit), cut at the tag's expiry |
| `--sign`, `--key` | Sign with the owner key (default: the key that signed the tag) |

What goes into each claim, and a worked example with a test vector, is in
[spec section 15.3](spec.md#153-agent-passport-claim-set). The passport lists the tag, the SPIFFE
ID and the Entra Agent ID as `agent_aliases`, which the draft defines as informational.

## Check a passport

`export verify` runs the draft's validation steps that need no network, then joins the passport to
this machine's trust. It takes a file, `-` for stdin, or the token:

```text
$ agent-tag export verify passport.jwt
passport valid (checked offline)
  agent:      release-bot, owner Platform team
  issuer:     https://issuer.example.com
  controller: https://example.com
  model:      examplevendor/model-2026-09
  holder:     wLnUixAhZCkTkPv7xgx91GHtrBxQh6-X7449HjTuCaw
  alias:      agent-tag:agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245
  alias:      spiffe://example.org/agent/release-bot
  alias:      entra-agent-id:6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10

Checks
  ok    header      typ agent-passport+jwt, alg EdDSA, kid c2e47220abbf23de...
  ok    signature   EdDSA, signed by trusted key c2e47220abbf
  ok    claims      iss, sub, cnf, agent_controller, agent_build, iat, exp and jti are present
  ok    lifetime    1h, expires 2026-12-05T20:02:32Z
  ok    holder-key  sub is the thumbprint of cnf.jwk (wLnUixAhZCkTkPv7...)
  ok    issuer      iss https://issuer.example.com, controller https://example.com
  ok    build       model examplevendor/model-2026-09, build digest sha-256:Dj3N5ObCl7sytxOG...
  skip  controller  needs https://example.com/.well-known/agent-controller (save it and pass --controller-doc)
  ok    tag         agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245 is valid and not revoked (owner "Platform team", agent release-bot)
  ok    config      the digest is that of the tag's own policy
  skip  status      no status claim; nothing to check for revocation of the passport itself
```

Exit 0 means no check failed; **a skipped check is not a pass**. The controller check needs the
controller's `/.well-known/agent-controller` document: save it and give it with `--controller-doc`
(the command makes no network request). A claim set without a signature fails `signature`; a
passport signed by a key this machine does not trust, a tampered one, one whose tag was revoked,
and one that outlives its tag fail too. `--json` prints the same checks for scripts. The list of
checks is in [spec section 15.4](spec.md#154-verifying-a-passport-back).

## Publish a key directory

`agent-tag publish` now also writes `.well-known/http-message-signatures-directory` into the
registry directory: a JWK Set of the keys that certify launches, in the form of a Web Bot Auth key
directory. A gateway that sees a launch certificate (see [Gateway](gateway.md)) can fetch the keys
that signed it from one URL, without a registry client:

```sh
agent-tag publish --to ./registry --authority agents.example.com
```

```text
published the registry of key c2e47220abbf to ./registry

  index:       seq 1, expires 2026-12-12T19:02:32Z, next update 2026-12-06T19:02:32Z
  tags:        1 (1 valid)
  revocations: none
  directory:   .well-known/http-message-signatures-directory (owner key and 1 device key)
  proof:       .well-known/http-message-signatures-directory.headers, signed for agents.example.com
```

- It lists your owner key and the device key of every delegation you signed with
  `agent-tag delegate` that has not expired or been revoked. Publish again after a revocation and
  the device key is gone. Each key has the RFC 7638 thumbprint as `kid`, as Web Bot Auth asks, and
  its agent-tag fingerprint and role as `agent_tag_kid` and `agent_tag_role`.
- Serve the file at `https://<host>/.well-known/http-message-signatures-directory` with the media
  type `application/http-message-signatures-directory+json`. Hosts that skip dot-directories
  (GitHub Pages) need a `.nojekyll` file. A registry served from a subdirectory serves it there;
  only the host's well-known URI binds a key to a domain.
- With `--authority`, the directory is also signed for that host, the way Web Bot Auth appendix B
  recommends for a key directory: the headers file holds the `Content-Digest`, `Signature-Input` and
  `Signature` lines to send with the file. The proof covers the owner key only and expires with
  the index, so publish regularly. Publishing without `--authority` removes the headers file.
- The directory is not part of the signed index (a path with a leading dot is not an index path):
  trust in it is trust in TLS to the host. `pull` and revocation are unchanged, and revocation stays
  the mechanism that is enforced; removing a key from a directory only takes effect when caches expire.

Format and a test vector: [spec section 15.5 and 15.6](spec.md#155-key-directory).

## What is validated, and what is not

- The claim set, the JCS digest, the thumbprints and the directory proof are checked by Go tests
  against test vectors in the specification. The configuration digest, the thumbprints and the
  `Content-Digest` of the vectors were recomputed with OpenSSL and Python.
- The directory proof signature has **not** been checked with an independent RFC 9421
  implementation, and no Web Bot Auth verifier has read the directory.
- No passport has been presented to an Agent Passport relying party (none is published), the
  SPIFFE and Entra ids have not been checked against SPIRE or Entra, and agent-tag has no Token
  Status List, so a passport has no `status` claim.
- A passport is not stronger than its tag. The model, the tools and the configuration are the
  statement of whoever runs `export`; agent-tag signs them but cannot see them.
