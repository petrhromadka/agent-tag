# agent-tag specification, version 1

Status: draft, implemented by the `agent-tag` CLI in this repository.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and scope

An agent tag is a small signed statement: "this AI agent belongs to this owner, for this
purpose, until this date". A launcher checks the tag and then starts the agent in a way that
endpoint detection and response (EDR) tools record: on the command line, as a marker file,
and in the environment. Rules in EDR can then separate *my tagged agents* from *someone
else's* and from *untagged* ones.

The format is vendor neutral and independent of any EDR, agent product or identity system. The
owner is free text: a person, a team, a company, anything.

Non-goals:

- It is not authentication of the agent process. A tag says who claims the agent; it does not
  stop a hostile process from copying tag ids (see section 9).
- It does not need or define a server. Keys, tags and revocation lists are files.
- It does not define agent behaviour, permissions or network policy.

## 2. Terminology

| Term | Meaning |
| --- | --- |
| Owner | Whoever holds a private key and signs tags. A person, team or organisation. |
| Owner key | An Ed25519 key pair. |
| Key id (`kid`) | 12 hex characters, the first 6 bytes of SHA-256 over the 32 byte public key. A short fingerprint for lookup and attribution. |
| Tag | A signed payload (section 4). |
| Tag id | `agt_<kid>_<random>` (section 4.1). |
| Launcher | A program that verifies a tag and starts an agent, for example `agent-tag run`. |
| Verifier | Anything that checks a tag: the launcher, a proxy, a script. |
| Trusted key | A public key a verifier accepts tags from. |

## 3. Keys

Algorithm: Ed25519 (RFC 8032). Implementations MUST NOT accept other algorithms in version 1.

Key files are single-line text:

```
agent-tag-private-key-v1 <base64url of the 32 byte seed>
agent-tag-public-key-v1  <base64url of the 32 byte public key>
```

Base64url is RFC 4648 section 5 without padding. Private key files SHOULD have mode 0600.

The key id is `hex(sha256(public key)[0:6])`. It is not a security boundary: verification always
uses the full public key found in the verifier's trusted key set, selected by `kid`. If a trust
set would contain two different keys with the same key id, the verifier MUST refuse to load it.

## 4. Tag

### 4.1 Payload

The payload is a JSON object with these members:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | Format version, `1`. |
| `id` | string | yes | Tag id, `agt_<kid>_<12 hex>`. The `<kid>` MUST equal the `kid` member. |
| `kid` | string | yes | Key id of the signing key. |
| `owner` | string | yes | Free-form owner: a person, team or organisation. 1-200 characters. |
| `agent` | string | yes | Agent name chosen by the owner, for example `release-bot`. 1-100 characters. |
| `kind` | string | no | Agent kind, for example `claude-code`, `codex`, `custom`. Up to 64 characters. |
| `purpose` | string | no | What the agent is for. Up to 500 characters. |
| `iat` | integer | yes | Issued at, Unix seconds. |
| `exp` | integer | yes | Expires at, Unix seconds. MUST be greater than `iat`. |
| `hosts` | array of string | no | If present and non-empty, the tag is only valid on these host names (section 6). At most 32 entries. |

Text members MUST NOT contain control characters. The tag id matches
`^agt_[0-9a-f]{12}_[0-9a-f]{12}$`. Putting the key id into the tag id means that any system that
sees only a tag id, such as an EDR reading a command line or a file name, also sees which owner
key issued it.

Verifiers MUST ignore unknown members and MUST reject a payload whose `v` is not `1`.

### 4.2 Serialization

A tag is one line of ASCII:

```
agt1.<base64url(payload bytes)>.<base64url(signature)>
```

The signature covers exactly the payload bytes as transmitted, so no JSON canonicalization is
needed. Issuers SHOULD emit compact JSON with the member order of the table above. Verifiers
MUST verify the signature over the decoded bytes and MUST NOT re-serialize.

### 4.3 Signature

```
signature = Ed25519-Sign(private key, "agent-tag/v1/tag\0" || payload bytes)
```

`\0` is a single zero byte. The prefix separates tag signatures from revocation list
signatures (section 5), so one can never be replayed as the other.

### 4.4 Verification

A verifier MUST perform these checks and MUST refuse the tag if any fails:

1. The token has three dot-separated parts, the first being `agt1`, and the parts decode.
2. The payload is valid JSON that satisfies section 4.1.
3. `kid` is in the verifier's trusted key set.
4. The signature verifies with that key.
5. The current time is before `exp`. (At exactly `exp` the tag is expired.)
6. The current time plus 5 minutes is not before `iat` (allowed clock skew).
7. If `hosts` is non-empty, the verifier's host name matches an entry (section 6).
8. The tag id is not in a verified revocation list (section 5).

### 4.5 Worked example

Seed `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (hex) gives

```
agent-tag-public-key-v1 A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
kid = 56475aa75463
```

Payload:

```
{"v":1,"id":"agt_56475aa75463_0123456789ab","kid":"56475aa75463","owner":"Example Team","agent":"release-bot","kind":"claude-code","purpose":"cut releases","iat":1800000000,"exp":1807776000,"hosts":["build-1.example.com"]}
```

Tag:

```
agt1.eyJ2IjoxLCJpZCI6ImFndF81NjQ3NWFhNzU0NjNfMDEyMzQ1Njc4OWFiIiwia2lkIjoiNTY0NzVhYTc1NDYzIiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl19.5pvvybwTNVlgb4g3HyjWTGaEQ_hKQZASPQM6p6tZ9G7eSVYxpk7j-KzpS3zE3aV1DYyO_axQcP6LatF_4UeSCw
```

This vector is checked by the test `TestSpecVector` in `internal/tag`.

## 5. Revocation list

Each owner key has one revocation list: a signed list of tag ids that must no longer be accepted.

Payload:

| Member | Type | Meaning |
| --- | --- | --- |
| `v` | integer | `1`. |
| `kid` | string | Key id of the signing key. Every revoked id MUST carry this key id. |
| `seq` | integer | Increases by one on every re-issue of the list. |
| `updated` | integer | Unix seconds of the last change. |
| `revoked` | array | Objects `{"id": <tag id>, "at": <unix seconds>, "reason": <string, optional>}`. |

Serialization: `agtrl1.<base64url(payload bytes)>.<base64url(signature)>`, with signature
`Ed25519-Sign(private key, "agent-tag/v1/revocations\0" || payload bytes)`.

A verifier that is configured with a revocation list MUST verify it (trusted `kid`, valid
signature, every entry belongs to `kid`) and MUST refuse to continue if it does not verify
(fail closed). A missing list means nothing is revoked. Revocation lists are small files meant
to be copied to machines by whatever mechanism the owner already uses (configuration
management, a file share, an artifact store). Version 1 defines no transport.

Verifiers SHOULD keep the highest `seq` they have seen per `kid` and SHOULD ignore a list with a
lower `seq`, to resist rollback. The reference CLI does not implement rollback protection yet.

## 6. Host restriction

An entry in `hosts` is an exact host name, compared case-insensitively with any trailing dot
removed, or `*.suffix`, which matches any host that ends in `.suffix` (but not `suffix` itself).
A verifier that cannot determine its host name MUST refuse a tag that has a `hosts`
restriction. A tag without `hosts` is valid on any host.

## 7. Making the tag visible to EDR

A launcher that conforms to this specification MUST do the following, in this order, for every
launch, and MUST NOT start the agent when verification (section 4.4) fails.

### 7.1 Launcher command line

The launcher is a separate process and the agent is its child. When the tag was given as a tag
id (`agent-tag run --tag <tag id> -- <agent command>`) the id is on the launcher's own command
line, which EDR products record for process creation. Tags given as a file path or token do not
put the id on the command line (the token puts the whole payload there); the marker file covers
that case.

### 7.2 Marker file

Before starting the agent the launcher writes a marker file and removes it when the agent
exits. The directory is `$AGENT_TAG_MARKER_DIR` if set, otherwise:

| OS | Directory |
| --- | --- |
| Linux | `$XDG_STATE_HOME/agent-tag/active`, default `~/.local/state/agent-tag/active` |
| macOS | `~/Library/Application Support/agent-tag/active` |
| Windows | `%LOCALAPPDATA%\agent-tag\active` |

The last two path elements are always `agent-tag/active`; rules key on them. The file name is
`<tag id>.<launcher pid>.json`. The content is a JSON object:

| Member | Meaning |
| --- | --- |
| `v` | `1` |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose`, `hosts` | copied from the tag |
| `command` | base name of the launched executable (no arguments, which may hold secrets) |
| `host` | host name |
| `launcher_pid` | process id of the launcher |
| `started`, `expires` | RFC 3339 UTC |
| `token` | the full tag, so the marker can be verified off the machine |

A marker whose launcher process no longer exists is stale (the launcher was killed before it
could clean up). EDR records both the creation and the deletion of the file, which gives a start
and stop event for the agent, with the tag id in the file name.

### 7.3 Environment

The agent is started with these variables, replacing any inherited values:

| Variable | Value |
| --- | --- |
| `AGENT_TAG_ID` | tag id |
| `AGENT_TAG_KID` | owner key id |
| `AGENT_TAG_OWNER` | owner |
| `AGENT_TAG_AGENT` | agent name |
| `AGENT_TAG_EXPIRES` | expiry, RFC 3339 UTC |
| `AGENT_TAG_MARKER` | path of the marker file |
| `AGENT_TAG_TOKEN` | the full tag |
| `AGENT_TAG_HEADER` | `X-Agent-Tag: <full tag>` |

### 7.4 HTTP header for proxies

The header `X-Agent-Tag: <full tag>` lets a proxy or gateway that sees the agent's HTTP traffic
attribute it, and verify the signature itself. A launcher cannot add headers to traffic it does
not control. It provides the value in `AGENT_TAG_HEADER`, and the CLI can also place it in any
named variable (`--header-env NAME`) for tools that read custom headers from the environment.
Agents built on an SDK can add the header themselves.

## 8. Versioning

The tag version is `v`, the token prefix (`agt1`, `agtrl1`) and the signature domain strings all
carry `1`. A change that is not backward compatible changes all of them, so a version 1
verifier rejects a version 2 tag instead of misreading it. New optional payload members may be
added within version 1; verifiers ignore members they do not know.

## 9. Security considerations

- **EDR cannot verify the signature.** The launcher does, on the endpoint, before it starts the
  agent. What EDR sees is a claim: a launcher process, a file name, a command line. An attacker
  who can run arbitrary programs on the device can imitate those. Use agent-tag for attribution,
  inventory and detecting honest-but-untagged or foreign agents, not as a defence against an
  adversary who already has code execution. Where it matters, verify tokens in a place the
  attacker does not control (a proxy using `X-Agent-Tag`, or a later scan of the marker `token`).
- **Key id is a claim.** It is only 48 bits and is copied from the tag id by whoever writes the
  command line. It is good for allow-lists in EDR rules, not for trust decisions.
- **Key compromise.** Anyone holding the private key can sign tags. There is no key revocation in
  version 1: remove the public key from every trusted set and rotate. Keep private keys off
  machines that run untrusted agents.
- **Expiry and the clock.** Expiry is checked at launch, not while the agent runs. Keep lifetimes
  short for high-risk agents. Verification trusts the local clock.
- **Revocation freshness.** A revocation only takes effect on a machine once it has the new list,
  and only for launches after that. A running agent is not stopped.
- **Privacy.** Tags and markers contain the owner string and purpose. They are readable by
  every user and every EDR on the machine. Do not put secrets in them.
- **No network.** The reference CLI makes no network connection and sends no telemetry.
