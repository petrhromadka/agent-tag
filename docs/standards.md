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
| A signed bill of materials of the agent (harness, model, MCP servers, skills, hooks, rules files), and its digest in a passport | [`bom`](bom.md), [`export passport --bom`](#export-an-agent-passport) | CycloneDX 1.6, in-toto Statement v1, DSSE 1.0, draft-le-agent-passport-03 |
| Your A2A Agent Card signed by the owner key, and checked on another machine without fetching anything | [`card sign` and `card verify`](#sign-an-a2a-agent-card) | A2A v1.0 section 8.4, reference library `a2acrypto` |
| A Signature Agent Card that is also an MCP Client ID Metadata Document | [`export sig-agent-card`](#publish-a-signature-agent-card) | draft-meunier-webbotauth-registry-04, draft-ietf-oauth-client-id-metadata-document-03 |
| A revocation that your identity provider or SIEM sees and agent-tag sees, in both directions | [`ssf`](shared-signals.md): `revoke` and `watch --enforce` send CAEP and RISC events, `ssf receive` takes them in | RFC 8417 SET, OpenID SSF 1.0, CAEP 1.0, RISC 1.0, RFC 8935 and 8936, WISE draft 04 |
| A gateway or a Web Bot Auth verifier to find the keys that certify launches | [`publish`](#publish-a-key-directory) writes a key directory | Web Bot Auth key directory (draft-ietf-webbotauth-httpsig-protocol-01) |

The formats, the claim mapping and the test vectors are in [the specification](spec.md#15-standards-interop).
The drafts are individual or working-group drafts that change; the versions named here were read
on 2026-12-05 (the A2A and Signature Agent Card drafts on 2026-12-06). No relying party that consumes them exists in this repository, and nothing here ran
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

## Verify a foreign identity token

A link names an identity. A token shows that the holder of a key said so. `agent-tag token verify`
checks, offline, a token that another system issued for the agent against a key file you provide:

```sh
agent-tag token verify svid.jwt --keys bundle.json --aud https://gateway.example
agent-tag token verify svid.jwt --keys bundle.json --tag agt2_... --json
```

| Profile | Token | Algorithms | What else is checked |
| --- | --- | --- | --- |
| `jwt-svid` | SPIFFE JWT-SVID | RS256/384/512, ES256/384, PS256 | `sub` is a SPIFFE ID; `aud` and `exp` are present |
| `entra-agent` | Microsoft Entra agent token | RS256 | the agent identity facet (`xms_act_fct`), the tenant of the issuer, the blueprint and parent claims |
| `aws-sts` | AWS outbound identity federation | ES384, RS256 | the claims under `https://sts.amazonaws.com/` |
| `id-jag` | Identity Assertion JWT Authorization Grant | RS256, ES256, PS256, EdDSA | `typ` `oauth-id-jag+jwt`, one audience |
| `txn-token` | Transaction Token | RS256, ES256, PS256, EdDSA | `typ` `txntoken+jwt`, `txn`, `sub`, `scope` (`purp` in older drafts) |

`--profile auto` reads the profile from the token's `typ` and claims, which are the token's own words
until the signature verifies; name the profile when a policy expects one kind. The signature is
verified before any claim is read. Each of these fails with its own reason: `none` (`alg-none`), HMAC
(`alg-hmac`, so a token signed with the public key as the secret fails), an algorithm the profile does
not allow, a `kid` that is not in the key set (or missing when the set has more than one key), a key
of the wrong type or an RSA key under 2048 bits, a wrong audience or issuer, an expired token, a token
that is not yet valid, a `crit` header and a malformed token. The lifetime is checked with a leeway of
one minute (`--leeway`). Keys are a JWKS, a single JWK, or a SPIFFE bundle (only its `jwt-svid` keys
are used). A URL is refused: nothing is fetched.

**In a launch.** `run`, `wrap` and `attach` take `--identity-token FILE --identity-keys FILE` (and
`--identity-aud`, `--identity-iss`, `--identity-profile`). The launcher verifies the token, compares
it with the tag's `spiffe_id` or `entra_agent_id` and writes the state to the launch log:

| State | Meaning |
| --- | --- |
| `claimed` | the tag names the identity and nothing checked it (the default, as before) |
| `verified` | a token verified and names this identity |
| `mismatch` | a token was given, and it names another identity or did not verify |

A tag with `--identity required` refuses a launch that does not reach `verified` (exit 125; see
[bindings](reference/bindings.md#identity-token)). `verify --identity-token` and `token verify --tag`
make the same comparison without a launch.

**Where it shows.** `verify`, `scan` and `reconcile` list each link with its state; `reconcile --json`
has `link`, `link_id` and `link_profile` on the row; the Agent Passport's `agent_tag` extension has
`identity_link` when a token verified or contradicted the link (absent means claimed); the dashboard
agent card and the detail pane of `top` show *linked identity: verified / claimed / mismatch*. The state
comes from the launcher's own record: it is "verified at launch", not something `reconcile` checked.

**At the gateway.** `agent-tag gateway --require-identity-token --identity-keys bundle.json
[--identity-aud A] [--identity-iss I] [--identity-profile P]` also needs, beside the signed launch
proof, a bearer JWS in `Authorization` or an `Agent-Tag-Identity-Token` field. It must verify and name
the identity the tag links. The refusals are `identity-token-missing`, `identity-token-invalid` and
`identity-link-mismatch` ([gateway](gateway.md#identity-token)); the log records `identity_token`,
`identity_id` and `identity_profile`, never the token.

What this is not: a token is a bearer credential, a copy is as good as the original, and nothing binds
it to the launch key. See [limits](limits.md#foreign-identity-tokens).

## Shared Signals

`agent-tag ssf` sends and receives Security Event Tokens (RFC 8417) with the CAEP `session-revoked` and
`credential-change` events and the RISC `credential-compromise` event, over push (RFC 8935), poll
(RFC 8936) or files, with the `opaque`, `uri`, `iss_sub` and `complex` subjects, signed with EdDSA or RS256.
`revoke` sends one event per receiver; a received `session-revoked` for a tag, an Entra agent id or a SPIFFE
ID of one of your agents makes `watch --enforce` and the gateway act on it within one interval. The page is
[Shared Signals](shared-signals.md); the specification is [section 18](spec.md#18-shared-signals); what is not
validated is in [limits](limits.md#shared-signals).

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
  status:     entry 98034 of urn:agent-tag:status-list:c2e47220abbf (revoking the tag revokes the passport)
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
| `--bom <file>` | The signed [agent BOM](bom.md) of this tag: its digest (SHA-256 over the RFC 8785 form of the CycloneDX document) is listed in `agent_build.tools` as `agent-tag:bom`. The draft's validators reject an `agent_build` member they do not know, and a tool with an attestation digest is where the draft has a place for the digest of a part of the build |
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
  ok    status      valid at entry 98034 of urn:agent-tag:status-list:c2e47220abbf (list seq 1, signed 2026-12-05T19:02:30Z)
```

Exit 0 means no check failed; **a skipped check is not a pass**. The controller check needs the
controller's `/.well-known/agent-controller` document: save it and give it with `--controller-doc`
(the command makes no network request). The status check reads the owner's status list from where
this machine already has it: the store, a pulled registry, the machine policy, or a file given with
`--status-list` (see [Token Status List](#token-status-list-revocation-rfc-to-be-10100)); it is
skipped, with the file to pass, when this machine holds no such list, and fails when the list says
the tag was revoked. A claim set without a signature fails `signature`; a
passport signed by a key this machine does not trust, a tampered one, one whose tag was revoked,
and one that outlives its tag fail too. `--json` prints the same checks for scripts. The list of
checks is in [spec section 15.4](spec.md#154-verifying-a-passport-back).

## Token Status List revocation (RFC-to-be 10100)

Revocation lists are agent-tag's own format. The IETF OAuth working group's Token Status List
([draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21),
RFC-to-be 10100, in the RFC editor queue since 2026-12-03) is the interoperable one: a signed
`statuslist+jwt` that holds one compressed bit per issued token, which any verifier of SD-JWT
credentials, Agent Passports or other JWTs can read. v44 writes both. The revocation list stays as
it was; the status list is an additional form of the same facts, and `revoke` writes the two in one
step so they cannot disagree.

```sh
agent-tag issue --owner "Platform team" --agent release-bot      # the tag gets a status claim
agent-tag revoke agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245
```

```text
revoked agt2_c2e47220abbf23de284bb24670d99de8_a56d1e6baeb6f245 (list c2e47220abbf, seq 1) and status list seq 2
```

- **The claim.** A new tag carries `"status":{"status_list":{"idx":98034,"uri":"urn:agent-tag:status-list:c2e47220abbf"}}`:
  its entry in the owner key's list. The index is drawn at random among the unused ones, so tags
  cannot be counted by their indexes, and the list starts at 131072 entries (under 100 bytes
  compressed) and doubles when half full. `--status-uri https://example.com/status/1` sets the
  list's URI, once per key, for an owner who serves the file at that URL; the default is a URN that
  does not claim to be served. `--no-status` leaves the claim out. Older agent-tag verifiers ignore
  the claim, as the format requires ("Verifiers MUST ignore unknown members"), and tags without it
  are revoked through the revocation list only.
- **The list.** `publish` writes it as `statuslists/<key id>.sl` next to the revocation list and
  lists it in the signed index; `pull` fetches and checks it (signature, rollback), and `revoke
  --status-out <file>` writes it anywhere else you distribute lists. `--revocations <file>`
  accepts a status list as well as a revocation list, on `verify`, `run`, `gateway` and
  `reconcile`.
- **Who consults it.** `verify`, `run`, `attach`, `wrap`, `reconcile` and the gateway read the
  list of every tag that has the claim, in addition to the revocation lists: a bit that is not
  `VALID` refuses the tag as revoked, a list that is expired or does not cover the index refuses
  it with a status list error, and no list at all changes nothing. Under a machine policy with
  `require_revocations.max_age` the list must also be that fresh, signed or vouched for by a
  registry index within `max_age`, and a tag whose list is not on the machine is refused.
  `verify` prints what the list answered (`status: valid at entry 98034 of urn:agent-tag:status-list:c2e47220abbf (list seq 1, ...)`).
- **The passport.** `export passport` copies the tag's claim into the passport, so a relying party
  that reads status lists sees the passport revoked when the tag is. `export verify` checks it
  offline against a list it holds instead of skipping it.

What is checked: the list encoding against the four test vectors of the draft's appendix C (2^20
entries, 1, 2, 4 and 8 bits) and its section 4.1 examples; a signed example in
[spec section 5.1](spec.md#51-status-list); flipping one bit turns `verify`, `run`, the gateway and
`export verify` to revoked in end-to-end tests. What is not: no other implementation of the draft
has read an agent-tag list, and nothing fetches the list over HTTP ([the limits](limits.md#limits),
number 23).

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

## Sign an A2A Agent Card

An A2A v1.0 Agent Card can carry a detached JWS signature (A2A section 8.4). `card sign` adds one
made with the owner key of a tag, so that a client that trusts the key can tell that the card is
the one the owner published, and was not changed on the way:

```sh
agent-tag card sign agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --card agent-card.json
```

```text
signed agent-card.json with the owner key of tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  kid:  1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y
  alg:  EdDSA
  card: name "release-bot", provider "Example Team"
```

- The card must say who the tag says: `name` is the tag's agent and `provider.organization` its
  owner. A tag that is expired or revoked signs nothing.
- The signature goes into the card's `signatures`; the rest of the file stays as you wrote it.
  Signing again after an edit replaces the signature of the same key. `--out <file>` leaves the
  original alone (`--out -` prints to standard output), `--jku <url>` names a key set in the header
  for readers that want it.
- The payload is the card without `signatures`, canonicalized as RFC 8785, and the signing input and
  header are those of the reference library, `a2acrypto` in `a2a-go`: the test suite signs the same
  card and gets the same bytes. Write the card without members that only hold an empty value (an
  empty `extensions: []`, say): A2A has a verifier drop those before it canonicalizes, and a card that
  still has them does not verify elsewhere. Both commands name such members.
- `kid` is the RFC 7638 thumbprint of the key, the `kid` the [key directory](#publish-a-key-directory)
  gives it, so a client that holds that directory finds the key.

Check a signed card on any machine that trusts the owner key (`agent-tag trust`, or `pull`):

```sh
agent-tag card verify agent-card.json
```

```text
agent card valid (checked offline)
  name:     release-bot
  provider: Example Team
  tag:      agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815

Checks
  ok    signature  signature 1: EdDSA, signed by trusted key 56475aa75463
  ok    tag        agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 is valid and not revoked, signed by the key that signed the card
  ok    name       "release-bot" is the tag's agent
  ok    provider   "Example Team" is the tag's owner
```

- It never fetches anything. A signature counts only when its `kid` names a key this machine
  already trusts; the `jku` in the header is shown (`skip  jku`) and ignored. A forger controls the
  `jku` of a card they made, so a key set found there would prove nothing; the A2A reference library
  says implementations MUST NOT do it.
- A changed field, a signature by another key, an `alg` other than `EdDSA` (`none` included), a
  tag that is revoked, expired or from another owner, and a card that names no tag of the signing
  key each fail, with the reason, and exit 1. `--tag <id>` names the tag the card must describe,
  `--pub <file>` replaces the trusted keys, `--json` prints the checks.

## Publish a Signature Agent Card

A Signature Agent Card (draft-meunier-webbotauth-registry-04) is what a signature agent publishes
at its `client_id` URL to say who it is and where its keys are. The draft builds it on OAuth client
metadata, so the same JSON is an OAuth Client ID Metadata Document, the client identity MCP
2026-07-28 prefers to dynamic client registration:

```sh
agent-tag export sig-agent-card agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 \
  --client-id https://agents.example.com/.well-known/signature-agent-card \
  --contact mailto:bots@example.com --trigger fetcher --out sig-agent-card.json
```

```text
{
  "client_id": "https://agents.example.com/.well-known/signature-agent-card",
  "client_name": "release-bot (Example Team)",
  "contacts": ["mailto:bots@example.com"],
  "jwks_uri": "https://agents.example.com/.well-known/http-message-signatures-directory",
  "token_endpoint_auth_method": "private_key_jwt",
  "web_bot_auth": {
    "trigger": "fetcher",
    "purpose": "cut releases"
  }
}
```

- `jwks_uri` is the [key directory](#publish-a-key-directory), by default on the host of the
  `client_id`; `--jwks-uri` names another. The card has no secret and no key of its own, and no
  `jwks` (the draft allows `jwks_uri` or `jwks`, not both). `redirect_uris` (`--redirect-uri`) is
  only for a client that also runs an MCP authorization flow.
- The `web_bot_auth` members (`--expected-user-agent`, `--product-token`, `--robots-compliance`,
  `--trigger`, `--purpose`, `--targeted-content`, `--rate-control`, `--rate-expectation`,
  `--known-url`, `--ips-uri`) are your claims; the purpose defaults to the tag's. Nobody checks them.
- The command refuses a card the drafts forbid: a `client_id` that is not `https` or has no path,
  `.` segments, a fragment or user information, or a trigger other than `fetcher` and `crawler`.

Put it beside the key directory when you publish:

```sh
agent-tag publish --to ./registry --authority agents.example.com --sig-agent-card sig-agent-card.json
```

```text
  directory:   .well-known/http-message-signatures-directory (owner key and 0 device keys)
  proof:       .well-known/http-message-signatures-directory.headers, signed for agents.example.com
  agent card:  .well-known/signature-agent-card (Signature Agent Card), directory headers in .well-known/http-message-signatures-directory.headers
```

- `publish` validates the card first and writes `.well-known/signature-agent-card` with a
  `.well-known/signature-agent-card.headers` file (`Content-Type: application/json`). Serve it at the
  `client_id`, with status 200 and no redirect: a reader compares the URL it fetched with `client_id`
  and refuses redirects.
- With a card, the directory always has its headers file. Without `--authority` it holds only
  `Content-Type: application/http-message-signatures-directory+json`, the media type the Web Bot Auth
  working group gives the directory, so a host that copies the headers serves it correctly; with
  `--authority` it also holds the possession proof, as before.
- `publish` notes a card whose `client_id` is on another host than `--authority`, and a `jwks_uri`
  that is not the directory it writes. It still publishes.

Format and a worked example: [spec section 15.8](spec.md#158-a2a-agent-card-and-signature-agent-card).

## Delegate to a sub-agent

A sub-agent gets a [delegation receipt](receipts.md): the owner key signs a statement that narrows a tag or
another receipt, and the chain is checked hop by hop ([spec section 17](spec.md#17-delegation-receipts)).
Two Internet-Drafts define the same idea, read on 2026-12-06 and not run against an implementation:
`draft-asor-wimse-agent-delegation-chain-03` (WIMSE) and section 5 (Delegation Receipts) of
`draft-le-agent-passport-03`. How agent-tag's fields and failures map:

| agent-tag | WIMSE draft | Agent Passport draft |
| --- | --- | --- |
| receipt, owner-key JWS, `typ` `agent-tag-receipt+jwt` | a receipt signed by the delegating agent | Delegation Receipt, `typ` `agent-delegation+jwt` |
| `parent` and `par_hash` (hash of the whole parent token) | digest of the parent (of its signing input) | `dlg_parent` (digest of the parent token) |
| `owner`, `kid`, `root` equal along the chain: `principal-changed` | the principal stays: `principal_altered` | `sub` of every receipt |
| `purposes`, `routes`, `hosts` narrow: `widened` | narrower authority: `not_narrower` | `dlg_grants` narrower (section 5.3) |
| `exp` no later than the parent's: `outlives-parent`, `expired` | `expired` | `exp` no later than the parent's |
| `depth`, `max_depth`, at most 8: `depth-exceeded` | `depth_invalid` | at most 8 receipts |
| `parent-mismatch` | `par_hash_mismatch` | `dlg_parent` does not match |
| revocation list or status list: `revoked`, `status-unusable` | `revoked`, `status_unknown` | `status` |
| `bad-signature`, `untrusted-key` | `signature_invalid` | signature with the holder key |

Where they differ, in the order it matters:

- **Who signs.** The drafts let each delegating agent sign the receipt it gives its delegate. agent-tag has
  no agent keys: the owner key signs every receipt, so a chain says the owner authorized each hop, not that the
  parent agent did. `iss` and `cnf` of the drafts have no counterpart in a native receipt.
- **Names and hash target.** The member names and `typ` are agent-tag's own. `par_hash` hashes the whole
  compact token, as the Passport draft does; WIMSE hashes the JWS signing input, so a WIMSE verifier cannot read it.
- **Authority.** The drafts name hosts, ports, methods and paths (Passport) or their own grants (WIMSE); a native
  receipt names the purposes of the tag, path prefixes at a gateway and hosts the sub-agent may run on. No budgets,
  approvals or audiences.
- **Verifiers.** A native chain is checked by agent-tag (`verify --chain`, `run`, the gateway) against its trust and
  revocation lists. The Passport form is checked by `export verify --receipts`.

`agent-tag export passport --receipt <leaf> --issuer URL --controller ORIGIN --model vendor/id --grant-host HOST
--receipts-out receipts.txt` writes the sub-agent's passport and the chain as Delegation Receipts: the first
receipt is issued by `--issuer`, each next one by the thumbprint URI of the holder before it, `dlg_grants` has one
grant for `--grant-host` with `--grant-method`s (default `POST`) and each route as the path pattern `<route>/*`,
`purp` joins the purposes, `jti` is the receipt id and `status` is kept. A member `agent_tag` joins each receipt to
the native chain (ids, depth, chain hash). Every receipt but the last delegates to the owner key; the last delegates to
`--holder`, the key of the passport. `export verify --receipts receipts.txt passport.jwt` then checks the receipts
the way section 5.8 of the draft says for a verifier that has no network: the shape, EdDSA signatures
with keys this machine trusts, `dlg_parent` digests, one principal, each `iss` as the delegator, the holder of the last receipt as
the passport's key, grants narrowing by the draft's section 5.3 rule, no receipt past its parent, validity and status. A
receipt with `dlg_budget`, `dlg_approval` or `dlg_principal`, which agent-tag does not evaluate, fails instead of being ignored.
It also verifies the native chain the passport names on this machine (revocation included) and requires the receipts to be its
exported form. A chain whose hops are signed by different holder keys cannot be produced here, and fails the key check
with a message that says so.

## What is validated, and what is not

- The claim set, the JCS digest, the thumbprints and the directory proof are checked by Go tests
  against test vectors in the specification. The configuration digest, the thumbprints and the
  `Content-Digest` of the vectors were recomputed with OpenSSL and Python.
- The directory proof signature has **not** been checked with an independent RFC 9421
  implementation, and no Web Bot Auth verifier has read the directory.
- The Agent Card signature is checked by Go tests against a vector made with the A2A reference
  library (`a2a-go` v2.9.0) and recorded in `internal/card/testdata`: agent-tag signs the same bytes
  and verifies what the library signed. No A2A client or server has read a card signed here.
- The Signature Agent Card is checked against the members and rules of the two drafts (the draft's
  own example is valid and rebuilds identically). No Web Bot Auth verifier and no MCP authorization
  server that resolves Client ID Metadata Documents has read one.
- The agent BOM (`bom`) is validated against the pinned CycloneDX 1.6 JSON schema by a validator in
  the tests, its DSSE signing against the protocol's pre-authentication example and a round trip. No
  CycloneDX, in-toto or DSSE tool has read one; see [limits](limits.md#agent-bom).
- No passport has been presented to an Agent Passport relying party (none is published), the
  SPIFFE and Entra ids have not been checked against SPIRE or Entra. The status lists have been
  checked against the draft's test vectors, not read by another implementation.
- The Delegation Receipts export is checked by Go tests against the rules of the draft's section 5.3 and
  5.8 as read from its text, and by end-to-end tests of the real binary (export, verify, a spliced chain, a
  changed receipt, a revoked middle receipt). No Agent Passport or WIMSE verifier has read a receipt, and the
  WIMSE draft's own field names were mapped from its text, not from a reference implementation.
- A passport is not stronger than its tag. The model, the tools and the configuration are the
  statement of whoever runs `export`; agent-tag signs them but cannot see them.
