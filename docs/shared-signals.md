# Shared Signals: CAEP and RISC events out and in

A revocation that only agent-tag knows about is half of one. Your identity provider, your SIEM and the
agent platforms already speak the OpenID Shared Signals Framework (SSF): one system tells another, in a
signed Security Event Token (SET), that a session was revoked or a credential was compromised. agent-tag
speaks it both ways:

- **Out.** `revoke` (and with it the flip of the tag's status-list entry), an expiry, a `watch --enforce` stop and a verdict that went from
  `verified` to `claim-invalid` send a SET to every receiver you configure.
- **In.** `agent-tag ssf receive` takes SETs in, verifies them against the keys of transmitters you trust,
  and turns a `session-revoked` or a credential revocation that names one of your agents into a revocation
  that `watch --enforce` and the gateway honour within one interval.

Nothing is sent and nothing is read until you create `ssf.json` in the state directory. There is no new
dependency: the verifier is [`internal/jose`](standards.md#verify-a-foreign-identity-token) (v58), and the
transports are the [connector framework](connectors.md) and the standard library.

| Standard | What agent-tag uses |
| --- | --- |
| [RFC 8417](https://www.rfc-editor.org/rfc/rfc8417) | The SET: a JWT with `typ: secevent+jwt`, one event under `events`, no `exp`. |
| [OpenID SSF 1.0](https://openid.net/specs/openid-sharing-signals-framework-1_0.html) | `sub_id`, the transmitter configuration metadata at `/.well-known/ssf-configuration`, the `complex` subject, the receiver rules. |
| [OpenID CAEP 1.0](https://openid.net/specs/openid-caep-1_0.html) | `session-revoked`, `credential-change`. |
| [OpenID RISC 1.0](https://openid.net/specs/openid-risc-1_0.html) | `credential-compromise`. |
| [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493) | Subject identifiers: `opaque`, `uri`, `iss_sub`. |
| [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935), [RFC 8936](https://www.rfc-editor.org/rfc/rfc8936) | Push and poll delivery. |
| WISE (draft 04) | `credential-revoked`, `workload-disabled`, behind `wise`. A draft profile that may change. |

## Configure

`ssf.json` lives in the state directory (`~/.config/agent-tag/ssf.json`, or `$AGENT_TAG_HOME`). It is read
strictly: an unknown member is an error, and a relative path is relative to the file.

```json
{
  "v": 1,
  "transmitter": {
    "issuer": "https://agents.example.com/",
    "subject_format": "opaque",
    "receivers": [
      { "name": "idp",   "audience": "https://idp.example.com/caep", "delivery": "push", "target": "idp-signals" },
      { "name": "siem",  "audience": "https://siem.example.com/",    "delivery": "poll", "bearer": "env:SSF_SIEM_TOKEN" },
      { "name": "files", "audience": "https://files.example.com/",   "delivery": "file", "dir": "/var/spool/ssf/out" }
    ]
  },
  "receiver": {
    "wise": false,
    "max_age": "168h",
    "transmitters": [
      { "name": "idp", "issuer": "https://idp.example.com/", "audience": "https://agents.example.com/ssf", "keys": "idp-jwks.json" }
    ]
  }
}
```

**Transmitter.** `issuer` is the `iss` of every SET. `alg` is `EdDSA` (the default; the owner key signs and
its fingerprint is the `kid`) or `RS256`, with an RSA key from `agent-tag keygen --ssf-rsa` (the CAEP
Interoperability Profile requires RS256 of a transmitter). `key` names the key when the store has more than
one. `subject_format` is `opaque` (the tag id) or `complex` (the tag and the launch). `jwks_uri` is the
public URL of your key set, for the metadata. A receiver has a `name`, the `audience` of its SETs, a `delivery`
and:

| `delivery` | What happens | Needs |
| --- | --- | --- |
| `push` | The SET is POSTed to the receiver ([RFC 8935](https://www.rfc-editor.org/rfc/rfc8935)) through an `ssf-push` target of `connectors.json`. A 5xx or a 429 is retried with the same `jti`; a SET that still fails stays in `<state>/ssf/out/<receiver>/` and `ssf flush` sends it again. | `target` |
| `poll` | The SET is queued; `agent-tag ssf serve` hands it out ([RFC 8936](https://www.rfc-editor.org/rfc/rfc8936)) and drops it once acknowledged. | `bearer` (`env:NAME` or `file:PATH`) |
| `file` | The SET is written, whole, into a directory: the transport for a receiver that reads a spool. | `dir` |

`profile: "wise"` (instead of the default `caep`) and `events` (a list of event names) choose the event
vocabulary of one receiver. The `ssf-push` target is configured like any connector target:

```json
"idp-signals": { "type": "ssf-push", "url": "https://idp.example.com/ssf/events", "token": "env:AGENT_TAG_SSF_PUSH_TOKEN" }
```

**Receiver.** Each trusted transmitter has an `issuer`, the `audience` you expect, a `keys` file (a JWKS; keys
are never fetched) and optionally `algs` (default: `EdDSA` and `RS256`; `none` and HMAC are never
accepted). `wise` turns the WISE events on. `max_age` is how old an `iat` may be (default seven days).

## What is sent

One event per SET, and one SET per receiver, for each occurrence:

| Occurrence | Event |
| --- | --- |
| `revoke` (the list entry of the tag flips to revoked with it), and `ssf emit --kind status-flip` for a flip made some other way | CAEP `credential-change` with `change_type: revoke` and `initiating_entity: admin`; RISC `credential-compromise` instead when the reason says the credential leaked, was stolen, exposed or compromised |
| a `watch --enforce` stop | CAEP `session-revoked`, `initiating_entity: policy` |
| an expiry that `watch --enforce` acted on | CAEP `session-revoked`, `initiating_entity: system` |
| a verdict that went from `verified` to `claim-invalid`, with no stop | CAEP `session-revoked`, `initiating_entity: system` |

The subject is `opaque` with the tag id, or `complex` with the tag (`application`) and the launch
(`session`). With `profile: wise` the credential events are `credential-revoked` and the others
`workload-disabled`, with a `uri` subject (the SPIFFE ID link, or `urn:agent-tag:tag:<id>`). `credential_type`
is the non-standard value `agent-tag`: no registry defines one for an agent tag. Report mode and a stop that
came from a received event are not sent on, so two machines that trust each other cannot echo a SET forever.

Every delivery is an `ssf-emit` record in the launch log (outcome `delivered`, `queued`, `written`, `failed`
or `acknowledged`, with the receiver and the `jti`). `revoke --no-ssf` sends nothing; `agent-tag ssf emit`
sends the events of an occurrence by hand, to test a receiver.

`agent-tag publish` writes `.well-known/ssf-configuration` (the metadata of SSF 1.0 section 7: issuer,
`jwks_uri`, the delivery methods) and `.well-known/ssf-jwks.json` into the registry directory, so a receiver
that reads them from your registry finds the keys. The stream management API is not implemented.

## What is accepted

```sh
agent-tag ssf receive --dir /var/spool/ssf/inbox --interval 5s        # a directory of SET files
agent-tag ssf receive --listen 127.0.0.1:8935                          # a push endpoint: POST /ssf/events
agent-tag ssf receive --poll https://idp.example.com/ssf/poll --bearer env:SSF_POLL_TOKEN
agent-tag ssf receive --dir inbox --once                               # one pass, for cron and tests
```

A SET is accepted only when all of this holds, and each refusal has a code that the push endpoint returns
as the RFC 8935 error (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`) and that the
launch log records:

| Code | Refused because |
| --- | --- |
| `malformed` | Not a JWS, too large (16 KiB), or the claims are not those of a SET. |
| `issuer` | `iss` is none of the transmitters you configured. |
| `signature` | No key of that transmitter's file verifies it: an untrusted key, a wrong `kid`, a tampered SET. |
| `alg` | An algorithm that is not allowed for the transmitter. |
| `audience` | `aud` does not include the audience you configured for it. |
| `claims` | `typ` is not `secevent+jwt`, there is an `exp` or a `sub`, there is no `sub_id`, or the subject is malformed. |
| `events` | Not exactly one event. |
| `stale`, `future` | `iat` older than `max_age`, or more than five minutes ahead. |
| `replay` | The `jti` of that issuer was seen before. |

A SET that passes and revokes is stored as the original signed JWS in `<state>/ssf/received/`, and **verified
again on every read**: a file somebody planted there, or a transmitter key that you removed from the
configuration, counts for nothing. A SET that passes and does not revoke (a `credential-change` that is not a
revocation, an event the profile does not know) is recorded as `ignored` and kept nowhere.

Which agents a SET covers depends on its subject:

| Subject | Matches |
| --- | --- |
| `opaque` | The tag id, the launch id or the Entra agent id of the tag (case-insensitive). |
| `uri` | The SPIFFE ID link of the tag, or `urn:agent-tag:tag:<id>`. |
| `iss_sub` | A `sub` that is the SPIFFE ID or the Entra agent id. |
| `complex` | Every member must be understood (`application`, `session`) and match, else nothing. |

A **credential** revocation (`credential-change` with `change_type` revoke or delete, `credential-compromise`,
WISE `credential-revoked`) covers the tag whenever the agent started. A **session** revocation
(`session-revoked`, WISE `workload-disabled`) covers the agents that started at or before the event time (one
second of slack), so the same tag can run again afterwards.

`watch --enforce` reads the received revocations on each pass (`--interval`, default 5 s) and gives the
agents they cover the enforced reason `ssf:<event>`, for example `ssf:session-revoked`, with the detail
`SSF: session-revoked from https://idp.example.com/: <reason>`. `top` and the dashboard show that text as the
reason. `enforce --stop` does the same once. The gateway asks at most once a second and answers 403 with the
reason `ssf-revoked` (in `observe` and `require` mode, like a halt) and the `jti` in its log. Both stop reading
a SET when you run `agent-tag ssf clear <jti>` (or `--all`); the `jti` stays remembered, so the same SET
cannot be received again.

`ssf status` shows the configuration, the queue per receiver and the revocations in force, and says which
received files do not verify. `ssf verify <file>` checks one SET against the configuration and keeps nothing.

## Try it without a provider

```sh
agent-tag keygen
agent-tag ssf jwks --out /tmp/agents-jwks.json                          # the keys of the transmitter
# on the machine that receives, with the issuer, audience and keys file in ssf.json:
agent-tag ssf verify set.jws
agent-tag ssf receive --dir inbox --once
agent-tag ssf status
```

The tests that run the real binary are in `e2e/ssf_test.go`: a `session-revoked` SET stops a running tagged
stub agent and its child within the interval plus the grace period; the receiver's refusals; subjects by
Entra id and SPIFFE ID; the gateway; and `revoke` sending exactly one SET to each of a push (with a 503
first), a poll and a file receiver. The RFC 8417 example SET is a test of `internal/ssf`.

## What it does not do

See [Shared Signals in limits](limits.md#shared-signals). In short: no stream management API, no long poll, one
event per SET, no keys fetched, WISE is a draft, `credential_type: agent-tag` is not a registered value, and
nothing was run against a live Entra, Okta, Google or SailPoint receiver or transmitter.
