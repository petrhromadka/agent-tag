# agent-tag specification, format version 2

Status: draft, implemented by the `agent-tag` CLI in this repository.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and scope

An agent tag is a small signed statement: "this AI agent belongs to this owner, for this
purpose, until this date, and may only run like this". A launcher checks the tag and then
starts the agent in a way that endpoint detection and response (EDR) tools record: on the
command line and as the agent's parent process, plus a marker file, a launch log and the
environment. Rules in EDR can then separate launches that *claim* my tags from those that claim
someone else's and from *untagged* ones; section 12 explains why these remain claims, and section
13 how a reconciler checks them afterwards against the telemetry.

The format is vendor neutral and independent of any EDR, agent product or identity system. The
owner is free text: a person, a team, a company, anything. Format version 2 adds bindings
(section 6): which accounts may run the agent, which executables it may start as and how it may
be launched. A machine policy (section 9) lets an administrator decide which owner keys a
machine trusts, instead of each user. A registry (section 10) lets an owner publish public keys,
tags and revocation lists as static files, and an org trust bundle (section 11) lets one
organisation key vouch for many owner keys. Agents that a launcher did not start can be tagged
from their own hooks or process wrapper settings (section 7.6). A launch proof (section 14) lets
a launcher sign each HTTP request of the agent through a local sidecar, so that an optional
gateway can check, per request, that it comes from one launch of one tag and cannot be replayed.

Non-goals:

- It is not authentication of the agent process. A tag says who claims the agent; it does not
  stop a hostile process from copying tag ids (see section 12).
- It does not need or define a server, except the optional gateway of section 14. Keys, tags,
  revocation lists, registries, trust bundles and the machine policy are files. Registries
  (section 10) are a static file layout that any static file server, file share or git
  repository can serve; there is no server software to run. Only a deployment that wants launch
  proofs checked on the network (section 14.6) runs a gateway; tags, launchers, reconcilers and
  every other part of this specification work without one.
- It does not define agent behaviour, permissions or network policy.

## 2. Terminology

| Term | Meaning |
| --- | --- |
| Owner | Whoever holds a private key and signs tags. A person, team or organisation. |
| Owner key | An Ed25519 key pair. |
| Fingerprint | 32 hex characters, the first 16 bytes of SHA-256 over the 32 byte public key. The key id (`kid`) of format 2. |
| Short key id | The first 12 hex characters of the fingerprint. The key id of format 1, and the name of key and revocation list files. |
| Tag | A signed payload (section 4). |
| Tag id | `agt2_<fingerprint>_<random>` (section 4.1); format 1 tags have `agt_<short key id>_<random>`. |
| Binding | A tag member that limits where and how the tag may be used: hosts, users, executables, launch modes, permission modes (section 6). |
| Launcher | A program that verifies a tag and starts an agent, for example `agent-tag run`. |
| Verifier | Anything that checks a tag: the launcher, a proxy, a script. |
| Trusted key | A public key a verifier accepts tags from. |
| Machine policy | An administrator-owned directory that, when present, decides trust for every user of a machine (section 9). |
| Registry | A directory of an owner's public material (public key, tags, revocation list) with a signed index, served as static files (section 10). |
| Registry index | The signed `index.jws` of a registry: a list of its files with their SHA-256, signed by the owner key (section 10.2). |
| Org key | An Ed25519 key pair whose owner signs trust bundles. Same key format as an owner key; the role differs. |
| Trust bundle | A signed list of owner public keys, and optionally registry sources, that a verifier trusts because it trusts the org key that signed it (section 11). |
| Source | Where a registry or bundle is fetched from: an `http://` or `https://` URL or a local path (section 10.3). |
| Device key | An Ed25519 key pair that identifies one machine to an owner. Same key format as an owner key; the role differs (section 14.2). |
| Device delegation | A signed statement by an owner key that a device key may certify launches of some tags on some hosts (section 14.2). |
| Launch certificate | A short-lived signed statement by a device key (or the owner key) that a per-launch key belongs to one launch of one tag (section 14.3). |
| Per-launch key | An Ed25519 key pair a launcher generates for one launch, kept in memory, that signs the launch's HTTP requests (section 14.4). |
| Sidecar | The loopback reverse proxy `agent-tag run --proxy` starts next to the agent; it signs the agent's requests (section 14.5). |
| Gateway | A reverse proxy or authorization endpoint that verifies launch proofs on requests (section 14.6). |

## 3. Keys

Algorithm: Ed25519 (RFC 8032). Implementations MUST NOT accept other algorithms.

Key files are single-line text:

```
agent-tag-private-key-v1 <base64url of the 32 byte seed>
agent-tag-public-key-v1  <base64url of the 32 byte public key>
```

Base64url is RFC 4648 section 5 without padding. Private key files SHOULD have mode 0600.

The fingerprint is `hex(sha256(public key)[0:16])` and the short key id its first 12
characters, `hex(sha256(public key)[0:6])`. Verification always uses the full public key found
in the verifier's trusted key set. A verifier looks a key up by short key id and, for a
fingerprint, MUST check that the whole fingerprint matches the key it found. If a trust set would
contain two different keys with the same short key id, the verifier MUST refuse to load it.

128 bits make it impractical to create a second key with a given fingerprint; the 48 bit short
key id of format 1 is within reach of a determined attacker, which is why format 2 signs and
looks up the full fingerprint.

## 4. Tag

### 4.1 Payload

The payload is a JSON object with these members:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | Format version, `2`. |
| `id` | string | yes | Tag id, `agt2_<fingerprint>_<16 hex>`. The fingerprint MUST equal the `kid` member. |
| `kid` | string | yes | Fingerprint of the signing key. |
| `owner` | string | yes | Free-form owner: a person, team or organisation. 1-200 characters. |
| `agent` | string | yes | Agent name chosen by the owner, for example `release-bot`. 1-100 characters. |
| `kind` | string | no | Agent kind, for example `claude-code`, `codex`, `custom`. Up to 64 characters. |
| `purpose` | string | no | What the agent is for. Up to 500 characters. |
| `iat` | integer | yes | Issued at, Unix seconds. |
| `exp` | integer | yes | Expires at, Unix seconds. MUST be greater than `iat`. |
| `hosts` | array of string | no | Host names the tag is valid on (section 6.1). At most 32 entries of 1-253 characters. |
| `users` | array of string | no | Accounts that may run the agent (section 6.2). At most 32 entries. |
| `exe` | array of string | no | Executables the agent may start as (section 6.3). At most 32 entries. |
| `launch` | array of string | no | Launch modes allowed (section 6.4). At most 16 entries. |
| `modes` | array of string | no | Permission modes the agent may run in (section 6.7). At most 3 entries. |
| `config` | string | no | `"approved"`: the launcher MUST refuse a launch while the agent's configuration has artifacts that no trusted allow-list approves (section 6.9). No other value is valid. |
| `identity` | string | no | `"required"`: a launch needs a verified identity token (section 6.9). |
| `links` | object | no | Ids of the same agent in other systems (section 6.5). At most 16 members. |
| `identities` | array of string | no | The cloud agents the tag vouches for (section 6.10). At most 32 entries of the form `<kind>:<value>`. |
| `repos` | array of string | no | The repositories a cloud agent may work in (section 6.10). At most 32 entries, `owner/name` or `owner/*`. Needs `identities`. |
| `requesters` | array of string | no | The people who may ask a cloud agent to act (section 6.10). At most 32 entries. Needs `identities`. |
| `listen` | string | no | `"loopback"` or `"any"`: where the agent may listen (section 6.11). Format version 2 only. |
| `scope` | object | no | What the agent may do: allow and deny lists over its tool calls (section 6.8). |
| `status` | object | no | Where the owner's Token Status List keeps this tag's revocation bit (section 5.1): `{"status_list":{"idx":<integer, 0 or more>,"uri":<URI>}}`. `uri` is an absolute URI of at most 500 characters without space, control character or fragment. A `status` object without a `status_list` member names a status mechanism this document does not define and is ignored. |

Text members, binding entries and link values MUST NOT contain control characters. Binding
entries are `<kind>:<value>` strings of at most 256 characters matching
`^[a-z][a-z0-9-]*:.+$`; launch entries match `^[a-z][a-z0-9-]*(:[a-z0-9][a-z0-9._-]{0,63})?$`.

The tag id matches `^agt2_[0-9a-f]{32}_[0-9a-f]{16}$`. Putting the fingerprint into the tag id
means that any system that sees only a tag id, such as an EDR reading a command line or a file
name, also sees which owner key the tag claims.

Verifiers MUST ignore unknown members.

### 4.2 Serialization

A tag is a JWS in compact serialization (RFC 7515), one line of ASCII:

```
<base64url(header)>.<base64url(payload bytes)>.<base64url(signature)>
```

The protected header is exactly

```
{"alg":"EdDSA","typ":"agent-tag+jwt","kid":"<fingerprint>"}
```

in this member order. `alg` is `EdDSA` with an Ed25519 key (RFC 8037). `typ` separates tags from
revocation lists (`agent-tag-rl+jwt`, section 5), registry indexes (`agent-tag-index+jwt`,
section 10) and trust bundles (`agent-tag-bundle+jwt`, section 11), so none can ever be accepted
as another.
Verifiers MUST reject a header whose `alg` or `typ` differ, whose `kid` is not 32 lowercase hex
characters or differs from the payload's `kid`, or that has a `crit` member. They MAY ignore
other header members.

The signature covers the header and payload bytes as transmitted, so no JSON canonicalization is
needed. Issuers SHOULD emit compact JSON with the member order of the table above. Verifiers
MUST verify the signature over the transmitted bytes and MUST NOT re-serialize. Any JWS library
that supports EdDSA can verify a tag; the agent-tag checks of section 4.4 come on top.

### 4.3 Signature

```
signature = Ed25519-Sign(private key, ASCII(base64url(header) || "." || base64url(payload)))
```

This is the JWS signing input of RFC 7515 section 5.1.

### 4.4 Verification

A verifier MUST perform these checks and MUST refuse the tag if any fails:

1. The token has three dot-separated parts that decode, and the header satisfies section 4.2.
2. The payload is valid JSON that satisfies section 4.1, with `v` equal to `2`.
3. `kid` names a key in the verifier's trusted key set (section 3; owners of trust bundles count,
   section 11).
4. The signature verifies with that key.
5. If the machine policy sets `min_version`, the format version is not lower (section 9).
6. The current time is before `exp`. (At exactly `exp` the tag is expired.)
7. The current time plus 5 minutes is not before `iat` (allowed clock skew).
8. If `hosts` is non-empty, the verifier's host name matches an entry (section 6.1).
9. The tag id is not in a verified revocation list (section 5).
10. If the tag has a `status` claim and the verifier holds the status list it names, the list
    verifies, is not expired, covers the index, and the entry is `VALID` (section 5.1). A verifier
    that holds no such list skips this step.
11. If the machine policy requires revocation lists, a fresh list of the tag's key is available
    and, for a tag with a `status` claim, a fresh status list as well (section 9).

A verifier also accepts format 1 tags (section 8.1), unless the machine policy forbids them. A
launcher then checks the bindings of section 6 against the launch.

### 4.5 Worked example

Seed `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (hex) gives

```
agent-tag-public-key-v1 A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
fingerprint   = 56475aa75463474c0285df5dbf2bcab7
short key id  = 56475aa75463
```

Header:

```
{"alg":"EdDSA","typ":"agent-tag+jwt","kid":"56475aa75463474c0285df5dbf2bcab7"}
```

Payload (`<64 x ab>` stands for the string `ab` repeated 32 times):

```
{"v":2,"id":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"release-bot","kind":"claude-code","purpose":"cut releases","iat":1800000000,"exp":1807776000,"hosts":["build-1.example.com"],"users":["uid:1000"],"exe":["signer:Anthropic, PBC","sha256:<64 x ab>"],"launch":["run"],"links":{"spiffe_id":"spiffe://example.com/agents/release-bot"}}
```

Tag:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZytqd3QiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyJ9.eyJ2IjoyLCJpZCI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3Iiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInVzZXJzIjpbInVpZDoxMDAwIl0sImV4ZSI6WyJzaWduZXI6QW50aHJvcGljLCBQQkMiLCJzaGEyNTY6YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYiJdLCJsYXVuY2giOlsicnVuIl0sImxpbmtzIjp7InNwaWZmZV9pZCI6InNwaWZmZTovL2V4YW1wbGUuY29tL2FnZW50cy9yZWxlYXNlLWJvdCJ9fQ.NqaXAijzaRQcgtlLag9wgV1bSp5l9LrLxFLrFQ-CP4698VtH64EFiz734BiOm6O68qx5vCM1UKAkTAUuiaGjBg
```

This vector is checked by the test `TestSpecVectorV2` in `internal/tag`.

## 5. Revocation list

Each owner key has one revocation list: a signed list of tag ids that must no longer be accepted.

Payload:

| Member | Type | Meaning |
| --- | --- | --- |
| `v` | integer | `2`. |
| `kid` | string | Fingerprint of the signing key. Every revoked id MUST carry this key's fingerprint or short key id. |
| `seq` | integer | Increases by one on every re-issue of the list. |
| `iat` | integer | Unix seconds when the list was signed. Required. |
| `updated` | integer | Unix seconds of the last change to `revoked`. |
| `revoked` | array | Objects `{"id": <tag id>, "at": <unix seconds>, "reason": <string, optional>}`, sorted by `id`. |

Serialization: a compact JWS as in section 4.2 with `typ` `agent-tag-rl+jwt`. Entries may be
format 1 or format 2 tag ids of the same key, so one list covers both.

A verifier that is configured with a revocation list MUST verify it (trusted `kid`, valid
signature, every entry belongs to `kid`) and MUST refuse to continue if it does not verify
(fail closed). A list signed by a key the verifier does not trust MAY be skipped: it can only
revoke tags of that key, which the verifier refuses anyway. A missing list means nothing is
revoked, unless the machine policy requires lists (section 9). Revocation lists are small files.
A registry (section 10) distributes them: `agent-tag pull` fetches the list inside a verified
registry. Lists can still be copied by any other means the owner already uses (configuration
management, a file share, an artifact store); a list obtained that way is verified exactly the
same. Only machines that fetch or receive the new list know about a revocation.

An owner can re-sign an unchanged list (new `seq` and `iat`, same entries; `agent-tag revoke
--refresh`) so that verifiers which require a recent list keep accepting the key's tags.

Verifiers SHOULD keep the highest `seq` they have seen per key, SHOULD use only the list with
the highest `seq` when several lists for one key are available, and SHOULD refuse to continue
(fail closed) when the newest available list for a key has a lower `seq` than one already seen,
or when no list is available for a trusted key whose list was seen before, to resist rollback:
otherwise an old list could be swapped in, or the list deleted, to un-revoke a tag. The
reference CLI does all of this and keeps the seen values per short key id in
`state/revocation-seq.json` in its state directory. That file belongs to the user, so a process
running as the user can reset it; a machine policy with `require_revocations` does not depend
on it.

Version 2 lists may also carry the optional member `delegations`: objects `{"id": <delegation id
of this key>, "at": <unix seconds>, "reason": <string, optional>}`, sorted by `id`, which revoke
device delegations (section 14.2). A delegation id carries the key's fingerprint like a tag id,
so the same rule applies: every id MUST belong to `kid`. Verifiers older than launch proofs
ignore the member.

Version 2 lists may also carry the optional member `receipts`: objects `{"id": <delegation
receipt id of this key>, "at": <unix seconds>, "reason": <string, optional>}`, sorted by `id`,
which revoke delegation receipts (section 17). A receipt id carries the key's fingerprint like a
tag id, so every id MUST belong to `kid`. Revoking a receipt revokes the chain that contains it
and every receipt below it (17.4). Verifiers older than receipts ignore the member.

Format 1 lists (section 8.1) are still accepted.

### 5.1 Status list

The revocation list above is agent-tag's own format. The same facts are also published as a Token
Status List, the format of draft-ietf-oauth-status-list (RFC-to-be 10100, in the RFC editor queue
since 2026-12-03; this section follows draft revision 21): a compressed bit array in which every
tag the key issued owns one bit. Verifiers that already know the draft, such as a gateway that
checks SD-JWT credentials, can check a tag or a passport without knowing agent-tag. The revocation
list stays: it records when and why, and every agent-tag verifier since format 2 reads it.
Revoking writes both, and they never disagree.

**The claim.** `issue` gives a new tag the `status` claim of section 4.1: the key's list and the
tag's index in it. The owner draws the index at random among those no tag uses (section 13.3 of
the draft: indexes in the order of issue would let anyone who holds two tags count the tags
between them) and keeps the list at most half used, doubling it when it fills. A key keeps one
list, so every tag of a key has the same `uri`. `issue --status-uri <URI>` chooses it with the
key's first tag, for an owner who serves the list at a URL; the default is the URN
`urn:agent-tag:status-list:<short key id>`, which names the list without claiming it is served.
Verifiers match a tag to a list by `uri`; the reference CLI never fetches it. `issue --no-status`
leaves the claim out. A tag without the claim, such as every tag issued before v44, is revoked
through the revocation list only.

**The list.** It is a compact JWS (section 4.2 rules apply) with `typ` `statuslist+jwt` and the
owner key's fingerprint as `kid`, whose payload is

| Member | Type | Meaning |
| --- | --- | --- |
| `sub` | string | The `uri` of the tags that point at this list. |
| `iat` | integer | Unix seconds when the list was signed. Required. |
| `exp` | integer | Unix seconds after which a verifier refuses the list. Optional; the reference CLI leaves it out, since a list is re-signed whenever it changes. |
| `ttl` | integer | Seconds a verifier may keep a copy. The reference CLI writes 86400. |
| `status_list` | object | `{"bits":1,"lst":"<string>"}` as in section 4.2 of the draft. |
| `agent_tag` | object | `{"seq":<integer>}`, agent-tag's own claim, which other verifiers ignore. `seq` increases by one every time the owner signs the list. |

`bits` is 1, 2, 4 or 8, the status of entry `i` is the `bits` bits starting at bit `i * bits`
counted from the least significant bit of the first byte, and `lst` is the byte array compressed
with DEFLATE in the ZLIB format (RFC 1950 and 1951) and encoded as base64url without padding. The
compressed form is not unique: another compressor gives another `lst` for the same array, and a
verifier MUST decode, never compare. A verifier MUST limit the decompressed size; the reference
CLI accepts 16 MiB (134 million entries at one bit). Status values are those of the draft: `0x00`
`VALID`, `0x01` `INVALID`, `0x02` `SUSPENDED`; the reference CLI writes `VALID` and `INVALID` with
`bits` 1 and widens the list to `bits` 2 before writing any other value. A new list has 131072
entries, which compresses to under 100 bytes; with a thousand revoked tags at random positions it
is about 2 KiB.

**Verification** follows section 8.3 of the draft, for a tag that has a `status` claim:

1. The list verifies: `typ` `statuslist+jwt`, `alg` EdDSA, no `crit`, `kid` a key the verifier
   trusts, a valid signature, `sub` a URI, `iat` present, `lst` decodes.
2. `kid` equals the tag's `kid` and `sub` equals the claim's `uri`. A list that does not match
   says nothing about the tag; the verifier then relies on the revocation lists.
3. A list with an `exp` in the past is refused; so is a list that does not cover `idx`. In both
   cases the tag is refused with a status list error, because the draft says no statement can be
   made.
4. The entry at `idx` is `VALID`. Any other value refuses the tag as revoked; the reason names
   the value (`revoked`, `suspended` or the number).

A verifier that holds no list for the claim verifies the tag as it would a tag without the claim,
unless the machine policy requires fresh revocation data (section 9). Per key the list with the
highest `seq` is used; a verifier SHOULD refuse a list with a lower `seq` than one it has seen,
as for revocation lists above. The reference CLI keeps the seen values in
`state/statuslist-seq.json`.

**Passport.** `export passport` copies the tag's `status` claim into the passport (section 15.3),
so revoking the tag revokes the passport too. `export verify` checks the claim against a list it
holds, offline (section 15.4).

**Order.** A verifier applies the tag's own checks (signature, validity, host) first and the
status last, as section 8.3 of the draft requires. For the reconciler (section 13) a status list
records no revocation time: a tag that a list marks not valid, and that no revocation list dates,
counts as revoked at the list's `iat`.

**Worked example.** The key of section 4.5 signs the draft's own 16 entry list, bytes `b9 a3`,
compressed as in the draft (`eNrbuRgAAhcBXQ`); entries 0, 3, 4, 5, 7, 8, 9, 13 and 15 are
`INVALID`. Payload:

```
{"sub":"https://agents.example.com/release/status/1","iat":1800000000,"ttl":86400,"status_list":{"bits":1,"lst":"eNrbuRgAAhcBXQ"},"agent_tag":{"seq":1}}
```

List:

```
eyJhbGciOiJFZERTQSIsInR5cCI6InN0YXR1c2xpc3Qrand0Iiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjcifQ.eyJzdWIiOiJodHRwczovL2FnZW50cy5leGFtcGxlLmNvbS9yZWxlYXNlL3N0YXR1cy8xIiwiaWF0IjoxODAwMDAwMDAwLCJ0dGwiOjg2NDAwLCJzdGF0dXNfbGlzdCI6eyJiaXRzIjoxLCJsc3QiOiJlTnJidVJnQUFoY0JYUSJ9LCJhZ2VudF90YWciOnsic2VxIjoxfX0.HSStWl1YYzO4Pl8NM9sxuy6oYRwmv4CmjPh0WX8idy0ZsGDpM40ahVpualLh0NWcxHLMoIObheM-OeQzrCRNAA
```

A tag of this key with `"status":{"status_list":{"idx":3,"uri":"https://agents.example.com/release/status/1"}}`
is revoked by it; one with `"idx":1` is not. The test `TestSpecVectorStatusList` in `internal/tag`
checks the vector, and `internal/statuslist` checks the encoding against the four test vectors of
appendix C of the draft (lists of 2^20 entries with 1, 2, 4 and 8 bits).

## 6. Bindings

A binding list is satisfied when at least one entry matches. A tag without a list (or with an
empty one) is not limited in that respect. Entries of a kind a verifier does not know never
match, so a newer kind can only make a tag stricter for an older verifier, never looser.

### 6.1 Hosts

An entry in `hosts` is an exact host name, compared case-insensitively with any trailing dot
removed, or `*.suffix`, which matches any host that ends in `.suffix` (but not `suffix` itself).
A verifier that cannot determine its host name MUST refuse a tag that has a `hosts`
restriction. Hosts are checked by every verifier (section 4.4).

### 6.2 Users

| Entry | Matches |
| --- | --- |
| `uid:<n>` | the numeric Unix user id |
| `sid:<S-1-...>` | the Windows security identifier, case-insensitively |
| `user:<name>` | the account name; on Windows `DOMAIN\name`, which also matches by `name` alone, case-insensitively |
| `upn:<name@domain>` | the user principal name of a Windows domain or Entra account, case-insensitively |

`uid:` and `sid:` name an account exactly; `user:` and `upn:` are names that an administrator can
reassign. `agent-tag issue --this-user` binds the issuing account by uid or SID.

### 6.3 Executables

| Entry | Matches |
| --- | --- |
| `sha256:<64 hex>` | the SHA-256 of the executable image, or of the script for a script launch |
| `signer:<publisher>` | a code signature of the image that the operating system verifies, by publisher, case-insensitively |
| `team:<team id>` | a macOS code signature that the operating system verifies, with this Apple team identifier |

The executable image is what the operating system runs and what EDR records as the process
image: for a Unix script that starts with `#!` it is the interpreter (for `#!/usr/bin/env name`,
`name` as found on `PATH`), for a Windows `.bat` or `.cmd` file the command processor `cmd.exe`
from the system directory. The script is recorded next to the image (section 7). Nested
interpreters are not followed.

The publisher is, on Windows, the subject common name of the certificate that signed the
file's embedded Authenticode signature. WinVerifyTrust must accept the signature, which means a
chain to a root certificate trusted on the machine or by the user; revocation is not checked, so
this works offline. Catalog-signed files, such as many Windows system binaries, carry no
embedded signature and never match. On macOS the signature must verify (`codesign --verify
--strict`) and satisfy the code requirement `anchor apple generic`, a chain to Apple's root, so
ad-hoc and self-signed signatures never match. The publisher is the name in the leaf signing
certificate as `codesign` reports it (`Authority=`), without a `Developer ID Application: `,
`Apple Development: ` or `Apple Distribution: ` prefix and without the ` (TEAMID)` suffix.
Apple's own binaries report `macOS Software Signing` on current macOS (`Software Signing` on
older releases); `agent-tag verify --json --exe <program> <tag>` shows the name a program
reports. Linux has no operating system code signatures:
`signer:` and `team:` never match there.

### 6.4 Launch modes

| Entry | Matches |
| --- | --- |
| `run` | started by a launcher as its child (`agent-tag run`) |
| `wrap` | started by a launcher that an agent product's process wrapper setting runs (`agent-tag wrap`, section 7.6) |
| `gateway` | presented to a network gateway (reserved; never matches) |
| `attach` | attached to an agent that was started without a launcher, any kind (`agent-tag attach`, section 7.6) |
| `attach:<kind>` | the same, for one agent kind, as the agent catalog names it (`claude-code`, `codex`, ...) |

The reference CLI implements `run`, `wrap` and `attach`; `gateway` is reserved and never
matches: a gateway does not check a tag as presented to it, it checks a launch proof (section
14), which carries the launch mode of a launch certificate, `run` or `wrap`, and compares the
tag's `launch` binding with that mode (section 14.6, step 5). An attach is checked as the mode `attach:<kind>`, where kind is
the agent the attach found (section 7.6); the entry `attach` matches every kind. A launcher of
version 5 or earlier knows only `run`.

### 6.5 Links

`links` maps a name to the id of the same agent in another system, for example
`entra_agent_id`, `spiffe_id`, `oidc_sub` or `otel_agent_id`. Names match
`^[a-z][a-z0-9_.-]{0,63}$`; values are 1-500 characters. Links are signed information for
correlation; verifiers do not check them against the other system. The reference CLI recognizes
`spiffe_id`, `entra_agent_id`, `entra_blueprint_id` and `entra_tenant_id` and checks the shape of
their values (section 15.2).

### 6.6 Enforcement

A launcher MUST check `users`, `exe`, `launch` and `modes` against the launch it is about to make and
MUST NOT start the agent when one is not satisfied, exactly as when verification fails. It
resolves the command the way the operating system will, determines the image (section 6.3),
hashes it (and the script), and reads the code signature when an entry needs it. The reference
CLI exits with 125 and records a `refused` launch (section 7.5).

A verifier that is not a launcher MAY check the same bindings against facts it has from another
source, such as an EDR's record of a process (`agent-tag verify --exe <program>` checks the
executable bindings against a program on the local machine).

### 6.7 Permission modes

`modes` limits how much the agent may do without asking its user. An entry is one of

| Entry | Matches |
| --- | --- |
| `interactive` | the agent asks as it does by default |
| `auto-approve` | the agent asks less: it accepts edits, lets a classifier decide, or approves a list of tools |
| `bypass` | the agent does not ask, or it leaves its sandbox (`--dangerously-skip-permissions`, `--yolo`) |

Entries are unique. The modes are ordered `interactive` < `auto-approve` < `bypass`, and a tag
allows its loosest listed mode and every mode below it. A tag without `modes` allows `interactive`
only. A launcher determines the mode of a launch from the agent's command line and environment:
the flags, values, variables and settings keys that the agent catalog lists for the agent
(`unsafe_modes`, `unsafe_settings`). The launch has the loosest mode any of them names. The
launcher MUST NOT start the agent when that mode is looser than the tag allows; the reference CLI
exits with 125 and records a `refused` launch (section 7.5), and reconcile gives a launch whose
process asks for such a mode the verdict `claim-invalid` with the reason `binding-mismatch:mode`.

This is a check of the command line, not of the agent: a flag that the catalog does not list,
a setting in a file the launcher does not read, and a mode that the agent switches to while it
runs are not seen. Verifiers older than this member ignore it (section 4.1, "Verifiers MUST ignore
unknown members"), so a tag with `modes` is only enforced by a launcher that implements it.

### 6.8 Tool scope

`scope` is the owner's signed statement of what the agent may do, next to who it is. It is an object
with these members, each optional:

| Member | Type | Judges |
| --- | --- | --- |
| `tools`, `classes` | `{"allow":[...],"deny":[...]}` | the tool's name (`*` matches any run of characters, case does not matter) and its class: `shell`, `file`, `mcp`, `web` or `other` |
| `commands` | same | a shell command by its start, word by word: `git push` matches `git push origin main` and `sudo git push`, not `git pushx`; every command of a line is judged, and the command of a `bash -c` too |
| `paths` | same | every absolute path a file tool names or a shell command touches (its arguments, redirections, the values of options such as `curl -o`); `*` matches any run of characters, `/` included, and an entry may start with `~/` |
| `mcp_servers`, `mcp_tools` | same | the server and the tool of an MCP call (`*` and case as for `tools`) |
| `hosts` | same | the host of a web tool's URL and of the URLs of a shell command (`*` and case as for `tools`) |
| `args` | `{"allow":[{"pointer":"/command","glob":"..."}],"deny":[...]}` | one member of the tool's input, named by an RFC 6901 JSON pointer, against a glob |
| `outside_workspace` | boolean | `false`: a path outside the workspace is out of scope; `true` or absent restricts nothing |
| `strict` | boolean | `true`: a shell command whose paths or hosts cannot be read is out of scope |

Each list has at most 64 entries of at most 256 characters, without control characters; a `classes`
entry is one of the five classes, a `paths` entry is absolute, or starts with `*` or `~/`, a `commands`
entry has a word, an `args` pointer starts with `/` and has only `~0` and `~1` as escapes. A scope that
restricts nothing is not issued.

A call is **out of scope** when an entry of a `deny` list matches a value of the call, or when a matcher
has an `allow` list, the call has a value for that matcher and no entry matches it. A matcher judges only
the calls that have a value for it: the allow list of `hosts` does not refuse a shell command that names no
URL, and that of `mcp_servers` judges MCP calls only; `tools` and `classes` judge every call. Of a shell
command that cannot be read (a command or process substitution, a parameter expansion with an operator such
as `${x:-$(cmd)}`, a variable other than `HOME` in a path, `eval`, `source`, a pipe into a shell) a verifier
judges what it could read and, when `strict` is set, refuses the call; without `strict` it lets the call
through and says that it could not tell. The path words of a shell command are matched as text: a script
file, a program that opens files by itself and a shell glob are not read.

A hook enforces the scope on every tool call before it runs (PreToolUse), a gateway maps `hosts` and
`mcp_servers` onto the route of a request (14.6), and a delegation receipt may narrow it (17.2). Enforcement
is opt-in: the reference hook reads `scope_mode` of its hook policy, `report` by default (the call runs and
the action record says `would-deny`) and `enforce` (the call is refused, decision `denied:scope`).
Verifiers older than this member ignore it (section 4.1), so a tag with a `scope` is enforced only by a hook or
a gateway that implements it. The scope is not an access control of the operating system: an agent that does
not run its hook, or that does something the hook does not see, is not held ([limits](limits.md)).

### 6.9 Configuration gate

`config` makes the pre-launch configuration gate mandatory for the tag. The only value is
`approved`; any other value makes the tag malformed, because a verifier that ignored a value it does
not know would loosen the tag, and a format 1 tag has no `config` member. A launcher that implements
the gate reads, before it starts or tags the agent, the inventory (section 16) of the agent's kind
for the launching account's files and the project directory, and compares it with the allow-lists
of the trusted owners (section 16). When any artifact is on none, the gate has one finding for it,
`config-unapproved-at-launch` (artifact kind, scope, source, hash). The launcher chooses what to do:

- **report**, the default: it starts the agent and appends a `config-findings` record (section 7.5);
- **refuse**: it MUST NOT start or tag the agent. The reference CLI exits with 125 for `run` and
  `wrap` and with 2 for `attach`, and appends a `refused` record whose `reason` starts with
  `config:`.

A launcher MUST refuse when the tag has `config: approved`, when the machine policy has
`config_gate: "refuse"` (section 9) or when it was asked to (`--config-gate refuse`), and it MUST
refuse when it was asked to refuse and cannot read the allow-lists or the configuration. Verifiers
older than this member ignore it (section 4.1), so a tag with `config` is only enforced by a launcher
that implements it. An `attach` cannot keep an agent from starting (the session goes on when a hook
fails): refusing leaves the session untagged.

### 6.9 Identity token

`identity` has one value, `"required"`, and needs a `spiffe_id` or `entra_agent_id` link (section 15.2).
A launcher MUST NOT start the agent unless it was given an identity token that it verified offline
(section 15.2) and whose subject is the identity of a named link; the reference CLI exits with 125 and
records a `refused` launch (section 7.5). The launcher records the state of the link in the launch
log (`link`: `claimed`, `verified` or `mismatch`). Verifiers older than this member ignore it, so a tag
with `identity` is only enforced by a launcher that implements it, and a v1 tag MUST NOT carry it.

### 6.10 Cloud identities

An agent that runs on a vendor's platform has no process to bind. `identities` names the actors the tag
vouches for, `repos` the repositories they may work in and `requesters` the people who may ask them.
They are judged by a reconciler from the records of the platform (section 13.6), never by a launcher.

An `identities` entry is `<kind>:<value>`. The kinds are `github-app` (a GitHub App slug,
`^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$`; the actor of its events is `<slug>[bot]`), `github-bot` (a bot
account login ending in `[bot]`), `github-actor-agent` (the `actor` of an audit log event whose
`actor_is_agent` is true, for example `Copilot`) and `git-email` (an address commits are authored under).
A `requesters` entry is `github-user:<login>`. A `repos` entry is `owner/name`, or `owner/*` for every
repository of a literal owner. Names compare without regard to case. An absent `repos` allows every
repository, an absent `requesters` every person.

A signer and a verifier MUST refuse an entry with `*` or `?` in `identities` and `requesters`, and in a
`repos` entry anywhere but as the whole name after the slash; MUST refuse `repos` or `requesters`
without `identities`; and MUST refuse a duplicate `identities` entry. A verifier MUST accept an entry of
a kind it does not know and MUST NOT match it, so that a newer tag only becomes stricter; a signer SHOULD
refuse to sign one. A v1 tag MUST NOT carry these members. Verifiers older than this section ignore them.

### 6.11 Listen

`listen` says where a long-lived agent, such as a local model runner or an agent daemon, may accept
connections. `loopback` allows only loopback addresses (`127.0.0.0/8`, `::1`); `any` allows every
address. A verifier that knows the listening sockets of the process that runs under the tag (a
reconciler with telemetry that records them, `agent-tag scan` and `watch`) MUST NOT give that process
a verdict of `verified` or `other-owner` when `listen` is `loopback` and it listens on another
address; the reason is `binding-mismatch:listen`. An address that cannot be parsed counts as not
loopback. A tag without `listen` makes no claim. A launcher cannot check it: the socket does not exist
when the agent starts. A v1 tag MUST NOT carry the member; verifiers older than this section ignore it.

## 7. Making the tag visible to EDR

A launcher that conforms to this specification MUST do the following, in this order, for every
launch, and MUST NOT start the agent when verification (section 4.4) or a binding (section 6.6)
fails. Sections 7.1 to 7.3 happen before the agent starts; the launch log (7.5) records the
start once the agent's process exists.

### 7.1 Launcher command line

The launcher is a separate process and the agent is its child. When the tag was given as a tag
id (`agent-tag run --tag <tag id> -- <agent command>`) the id is on the launcher's own command
line, which EDR products record for process creation. A tag given as a file path does not put
the id on the command line; the marker file and the launch log cover that case. A tag given as
the token puts the whole signed tag on the command line, where every local user and every EDR
can read and replay it; launchers SHOULD warn about it.

### 7.2 Marker file

Before starting the agent the launcher writes a marker file and removes it when the agent
exits. The directory is `$AGENT_TAG_MARKER_DIR` if set, otherwise:

| OS | Directory |
| --- | --- |
| Linux | `$XDG_STATE_HOME/agent-tag/active`, default `~/.local/state/agent-tag/active` |
| macOS | `~/Library/Application Support/agent-tag/active` |
| Windows | `%LOCALAPPDATA%\agent-tag\active` |

The last two path elements are always `agent-tag/active`; rules key on them. The file name is
`<tag id>.<launcher pid>.json`, and for an attach (section 7.6) `<tag id>.<agent pid>.json`. The
file SHOULD be readable only by the account that runs the launcher (mode `0600` on Unix; a new
directory is created with mode `0700`). The content is a JSON object, marker format 2:

| Member | Meaning |
| --- | --- |
| `v` | `2` |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose`, `hosts` | copied from the tag |
| `launch_id` | 32 lowercase hex characters, random per launch |
| `command` | base name of the launched command (no arguments, which may hold secrets) |
| `exe_path`, `exe_sha256` | absolute path and SHA-256 (lowercase hex) of the executable image (section 6.3) |
| `script_path`, `script_sha256` | for a script launch, the script file; omitted otherwise |
| `host` | host name |
| `user` | `{"id": <uid on Unix, SID on Windows>, "name": <account name, optional>, "upn": <user principal name, optional>}` |
| `launcher_pid` | process id of the launcher |
| `launcher_start` | creation time of the launcher process as the operating system reports it, RFC 3339 UTC with fractional seconds |
| `started`, `expires` | RFC 3339 UTC |
| `launch` | `run`, `wrap` or `attach:<kind>` (section 6.4); markers of version 5 and earlier launchers omit it and are `run` |
| `agent_pid`, `agent_start` | attach only: process id and creation time of the agent |
| `session_id` | attach only: the agent's own session id from the hook input, when it has one |

For an attach, the launcher members describe the attach process, which has exited by the time
anyone reads the marker, and `command`, `exe_path` and `exe_sha256` describe the agent
(`exe_sha256` only when a binding needed the hash).

The marker MUST NOT contain the signed tag. Marker format 1 carried it in a `token` member,
which made a world-readable file hold a credential that any local process could replay with a
launcher that trusts the owner's public key.

A marker is a claim: any process can write one. A reader decides whether a marker belongs to a
running launcher by checking that the process `launcher_pid` exists, that its creation time
matches `launcher_start` (the reference CLI allows 2 seconds, because Linux derives creation
times from the boot time), and that it runs a known launcher executable (the reference CLI
compares the SHA-256 of the process image with its own, with the machine policy's
`launcher_hashes` and, for a marker of a given key, with the `launcher_hashes` of that key's
verified registry index, section 10.7). `agent-tag list` reports such a marker as `running`, a
marker whose process is gone as `stale`, and any other marker as `unverified`.

An attach marker has no live launcher to check. A reader checks that the process `agent_pid`
exists, that its creation time matches `agent_start`, and, when the marker has `exe_sha256`, that
it runs that image. `agent-tag list` reports such a marker as `attached`, and as `stale` once the
agent is gone (or its process id was reused). Who wrote an attach marker is not checked: only a
reconciler can check, from telemetry, that a genuine attach process ran below the agent. Nothing
removes an attach marker when the agent exits; the reference CLI removes markers of exited agents
on the next attach and with `list --prune`.

EDR products that record file events see both the creation and the deletion of the file, which
gives a start and stop event for the agent, with the tag id in the file name. Coverage differs
by product; deletions in particular are not reliably recorded.

### 7.3 Environment

The agent is started with these variables, replacing any inherited values:

| Variable | Value |
| --- | --- |
| `AGENT_TAG_ID` | tag id |
| `AGENT_TAG_KID` | the tag's `kid`: the fingerprint, or the short key id for a format 1 tag |
| `AGENT_TAG_OWNER` | owner |
| `AGENT_TAG_AGENT` | agent name |
| `AGENT_TAG_EXPIRES` | expiry, RFC 3339 UTC |
| `AGENT_TAG_MARKER` | path of the marker file |
| `AGENT_TAG_LAUNCH_ID` | the marker's `launch_id` |

The signed tag is a replayable credential and every process the agent starts inherits its
environment, so a launcher MUST NOT pass it by default. Only on explicit request (`--export-token`
in the reference CLI) does it also set:

| Variable | Value |
| --- | --- |
| `AGENT_TAG_TOKEN` | the full tag |
| `AGENT_TAG_HEADER` | `X-Agent-Tag: <full tag>` |

Otherwise inherited values of these two variables are removed.

A launcher SHOULD also merge the tag into `OTEL_RESOURCE_ATTRIBUTES` (the reference CLI does unless
`--no-otel` is given), so that an agent that exports OpenTelemetry labels its own telemetry:

| Attribute | Value |
| --- | --- |
| `agent_tag.id` | tag id |
| `agent_tag.kid` | the tag's `kid` |
| `agent_tag.launch_id` | the marker's `launch_id` |
| `gen_ai.agent.id` | tag id: the stable identifier of the agent (OpenTelemetry GenAI semantic conventions) |
| `gen_ai.agent.name` | agent name (OpenTelemetry GenAI semantic conventions) |

Pairs already in the variable are kept, in their order, except `agent_tag.*` pairs, which belong
to an outer launch and are replaced. A `gen_ai.agent.id` or `gen_ai.agent.name` already present
wins. The GenAI conventions define these two keys for agent spans (stability "development",
registry of `open-telemetry/semantic-conventions-genai`, read 2026-12-05); the launcher sets them as
resource attributes so that every span, metric and log of the agent carries them. Keys and values
are percent-encoded except for the RFC 3986 unreserved characters (the OpenTelemetry resource SDK
specification requires it for `,` and `=`). Empty values are left out.

### 7.4 HTTP header for proxies

The header `X-Agent-Tag: <full tag>` lets a proxy or gateway that sees the agent's HTTP traffic
attribute it, and verify the signature itself. A launcher cannot add headers to traffic it does
not control. On request it provides the value in `AGENT_TAG_HEADER`, and the CLI can also place
it in any named variable (`--header-env NAME`, which implies `--export-token`) for tools that
read custom headers from the environment. Agents built on an SDK can add the header themselves.

The header carries a bearer credential: whoever receives it can replay it, and can read the
owner and purpose. Send it only to a gateway the owner controls, never directly to a model
provider. EDR products do not see headers of HTTPS traffic. The header stays a replayable
bearer; a gateway that needs proof that is not replayable uses the launch proof of section 14,
and does not trust the header: a request with `X-Agent-Tag` and no launch proof is `claim-invalid`
(`malformed`) there (14.6).

### 7.5 Launch log

After starting the agent the launcher appends a `start` record to a launch log, and a `stop`
record when the agent exits. An attach (section 7.6) appends an `attach` record and no stop
record. A launch or attach refused because verification or a binding failed is recorded as
`refused` when the tag id is known (the tag parsed, or the reference was a tag id).
The log is `$AGENT_TAG_LAUNCH_LOG` if set, otherwise `launches.jsonl` in the parent directory of
the marker directory (for the default directories `.../agent-tag/launches.jsonl`). It is created
with mode `0600` and rotated to `launches.jsonl.1` at 10 MiB. A launcher SHOULD NOT refuse to
start the agent only because the log cannot be written.

Each line is one JSON object:

| Member | Events | Meaning |
| --- | --- | --- |
| `v` | all | `1` |
| `event` | all | `start`, `stop`, `refused`, `attach` or `config-findings` (the gate found artifacts and the launch went ahead, written before the `start` or `attach` record of the same `launch_id`); `agent-start`, `agent-change`, `agent-stop` or `enforced` (written by a tracker, see below) |
| `time` | all | RFC 3339 UTC with fractional seconds |
| `launch_id` | start, stop, attach | as in the marker |
| `tag_id`, `kid` | all | the tag |
| `owner`, `agent`, `kind` | start, refused, attach | copied from the tag when known |
| `host`, `user`, `launcher_pid`, `launcher_start` | all (`user` not on stop) | as in the marker; for an attach, the attach process |
| `launch` | all | `run`, `wrap` or `attach:<kind>`; records of version 5 and earlier launchers omit it and are `run` |
| `child_pid`, `child_start` | start, stop | process id and creation time of the agent |
| `agent_pid`, `agent_start`, `session_id` | attach, refused attach | the agent an attach names, and its session id |
| `command`, `exe_path`, `exe_sha256`, `script_path`, `script_sha256` | start, attach | as in the marker |
| `exe_signer` | start, attach | publisher of the image's verified code signature, when it was read |
| `gateway` | start | the gateway URL without its query, when the launch has a sidecar (`--proxy`, section 14.5); self-reported |
| `receipt`, `chain`, `chain_depth`, `sub_agent`, `receipts` | start, stop, refused | for a launch under delegation receipts (section 17): the id of the last receipt, the chain hash (17.5), the number of receipts, the sub-agent's name, and the receipt ids root to leaf; self-reported. A reconciler checks the ids against the revocation lists (13.3) |
| `gate`, `config`, `config_total` | config-findings, refused | for the configuration gate (section 6.9): `report` or `refuse`; the artifacts that no trusted allow-list approved (`kind`, `agent`, `scope`, `name`, `source`, `hash`; at most 32) and how many there were; self-reported. A refused record of the gate has a `reason` that starts with `config:` |
| `receiver`, `issuer`, `jti` | ssf-emit, ssf-receive | for a Shared Signals event (section 18): the receiver a SET was sent to (`ssf-emit`), the issuer of a SET that was received (`ssf-receive`), and the `jti` of the SET. `event` is `ssf-emit` or `ssf-receive`; `reason` is the event name (`credential-change`) or, for a refusal, the code (`replay`); `outcome` is `delivered`, `queued`, `written`, `failed` or `acknowledged` for `ssf-emit`, `accepted`, `ignored` or `rejected` for `ssf-receive` |
| `findings` | config-findings, refused | `["config-unapproved-at-launch"]` |
| `exit_code` | stop | exit code the launcher returns |
| `reason` | refused, config-findings | why verification, a binding or the configuration gate failed |
| `seq`, `prev` | all | the record's number in the log's hash chain and the SHA-256 of the previous line (section 7.7); records written before version 42 have neither |

Members without a value are omitted. The process ids and creation times are the facts an EDR
records for the same processes, so the log can be joined with EDR process telemetry. Readers
ignore members they do not know; the record version stays `1`.

A **tracker** (`agent-tag watch`) verifies the running agents from the process table (section
13.5) and appends a record when an agent appears (`agent-start`), when its verdict changes while
it runs (`agent-change`), and when it is gone (`agent-stop`, with the last verdict). These
records describe an agent process, not a launch, and claim no tag; a reconciler ignores them.
Their members:

| Member | Meaning |
| --- | --- |
| `host`, `time` | the host, and when the tracker saw the change |
| `agent_pid`, `agent_start` | the agent process |
| `exe_path`, `exe_sha256`, `user` | its image and account, as the tracker read them |
| `catalog_agent` | the agent product the catalog recognizes in it, if any |
| `verdict`, `reason`, `detail`, `mine` | the verdict of section 13.3, its reason and explanation, and whether the tag is signed by one of the tracker's own keys |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose`, `launch`, `launch_id`, `launcher_pid`, `launcher_start` | the launch the verdict is about, when the agent claims a tag: the launcher, or the attach process of an attach |

A tracker started with `--enforce` also appends an **`enforced`** record when a running agent's tag
no longer holds (revoked, expired, not yet valid, a binding that does not match, or untagged
under a machine policy with `untagged: stop`), with the members above and:

| Member | Meaning |
| --- | --- |
| `reason` | why: `revoked`, `expired`, `not-yet-valid`, `binding-mismatch:<kind>` or `untagged` |
| `action` | what the tracker was set to do: `report` or `stop` |
| `outcome` | `reported` (nothing signalled), `terminated` (the process tree exited after SIGTERM), `killed` (part of it was killed after the grace period; always on Windows), `denied` (another account's agent, no privileges, nothing ended), `failed`, `gone` or `skipped` |
| `pids` | the process ids of the agent and the processes below it, the agent first |

The tracker records an agent once for each reason and outcome. The machine policy keys `enforce`
(`report`, `stop`) and `untagged` (`ignore`, `stop`) set the least it does (section 11).

Only one tracker at a time appends to a log; it holds an exclusive lock on the file
`<log>.watch-lock` while it runs. A restarted tracker reads its earlier records back, so that it
does not repeat an `agent-start` for an agent that still runs, and records the `agent-stop` of an
agent that exited while it was not running.

### 7.6 Wrap and attach

Two other ways of applying a tag cover agents that a launcher does not start itself. Both verify
the tag and its bindings exactly as a launcher does (sections 4.4 and 6.6) and write the marker
and the launch log.

**Wrap.** Some agent products start their agent through a configurable process wrapper (for
example the `claudeCode.claudeProcessWrapper` setting of the Claude Code extension for VS Code,
which calls the wrapper with the agent binary's path and its arguments). `agent-tag wrap [--tag
<ref>] [--] <binary> [args...]` is a launcher for that position: it starts the binary with the
arguments unchanged as its child, with launch mode `wrap`. Everything in sections 7.1 to 7.5
applies.

**Attach.** An agent's own hook (a session-start hook, a plugin event) runs `agent-tag attach
[--tag <id>] [--agent <kind>]`, which therefore runs *below* the agent. EDR records it as a
descendant of the agent with the tag id on its command line. An attach:

1. reads the hook input on stdin and keeps the agent's session id from it (`session_id`, or
   `sessionId`);
2. finds the agent: walking up from its parent, at most 16 processes, stopping at a parent that
   started after its child, the nearest process the agent catalog recognizes as the kind given
   with `--agent` (or as any kind without it), or, for a kind the catalog does not know, the
   nearest process that is not a shell, script host or command runner such as `timeout` or `sudo`
   (the agent kind is then the catalog kind of that process when it has one, otherwise the given
   kind);
3. takes the tag from `--tag`, or from the machine policy's `default_tags` (section 9);
4. verifies it, and checks the bindings against the agent process: the account, the agent's
   executable image, and the launch mode `attach:<kind>`;
5. writes the marker of section 7.2 for the agent and an `attach` record, unless a marker of the
   same tag for the same agent process and session already exists;
6. writes nothing on stdout (agents read hook output as context or as JSON) and exits with status
   0, also on failure, which it reports on stderr. With `--fail-closed`, or `attach_fail_closed`
   in the machine policy, a failure exits with status 2, which agents treat as blocking the
   hooked event where that event can be blocked.

An attach cannot change the environment of the running agent; resource attributes for attached
agents come from the agent's own configuration. `agent-tag integrate <agent>` prints the hook
configuration per agent product, and which agents can enforce it; see
[attach.md](attach.md).

### 7.7 Tamper-evident logs

The launch log (7.5), the action log and the gateway log (14.7) are hash chains with signed
checkpoints. A reader that does not know the chain ignores its members, as it ignores every member
it does not know; the record versions stay `1`.

**Chain.** A writer gives each record two members: `seq`, an integer, 1 for the first record of the
chain and the previous record's `seq` plus 1 for every other; and `prev`, the lower case hex
SHA-256 of the previous line of the log, that is the bytes of the line without its terminating
`\n` (and without a `\r` before it). The first record of a log that has no line before it has no
`prev`. A record that is not chained is any line without `seq`; a log whose lines are all such is
*unchained*, which is what logs written before version 42 are. A writer that appends to a log whose
last line is not chained starts the chain at `seq` 1 with `prev` naming that line. A rotated file
continues the chain: the first record of the new file has the next `seq` and the hash of the last
line of the old file, so a chain is the lines of `<log>.N`, ..., `<log>.1`, `<log>`, in that order.
Writers that run as separate processes serialize on an exclusive lock on `<log>.lock` and read the
chain's end from the last line of the file; a writer that owns its output (the gateway) keeps the end
in memory and reads the file once, when it starts.

**Checkpoint.** A checkpoint is a record of the chain (it has `seq` and `prev`) with `event`
`checkpoint`, written after every N records (default 100), when T (default 5 minutes) has passed
since the last one and a record is written, and after the first record of a new file:

| Member | Meaning |
| --- | --- |
| `v`, `event`, `time` | `1`, `checkpoint`, RFC 3339 UTC with fractional seconds |
| `log` | the name of the log: `launches`, `actions` or `gateway` |
| `host` | the machine, when known |
| `covers`, `head` | the `seq` of the last record the checkpoint covers (the one before the checkpoint) and the hash of its line |
| `role`, `key`, `pub` | who signed: `device` or `owner`, the key's fingerprint (section 3), and the public key, base64url without padding |
| `seq`, `prev` | the checkpoint's own place in the chain; `prev` equals `head` |
| `sig` | base64url, without padding, of the Ed25519 signature over the bytes `agent-tag chain checkpoint v1` + `\n` + the checkpoint as compact JSON in the member order of this table without `sig` and with its closing brace removed |

The writer signs with the device key, else with the only owner key, and writes no checkpoint on a
machine with neither. Each checkpoint is also appended to `checkpoints/<file name of the log>` in
the log's directory. A verifier MUST reject a checkpoint with a member this table does not list or
that is not in the canonical form that was signed, and MUST NOT accept a `pub` whose fingerprint is
not `key`.

**Verification** reads the files of a chain in order and reports, with the line and the `seq`:

1. a record whose `seq` is not the previous one plus 1 (`missing` when it is larger, unless the next
   record is the missing one: `reordered`; `duplicate` when equal; `reordered` when smaller);
2. a record whose `prev` is not the hash of the line before it (`broken-link`, reported at the
   record before: that is the one that was changed);
3. a chained record after an unchained one is fine; an unchained or unreadable line after a chained
   one is not (`unchained-record`, `unparseable`);
4. for each checkpoint, from the log and from the checkpoints file: a signature that verifies under
   `pub`, a key the verifier trusts (an owner key, a trusted key, the device key, or a fingerprint
   it was given), and that the record `covers` has the hash `head` (`checkpoint-mismatch`); a
   checkpoint that covers a record after the end of the log is `truncated`.

The chain says nothing before its first record: a log whose oldest file was deleted starts at a
`seq` above 1, which is a note. Records after the last checkpoint are *unattested*.

**Evidence bundle.** `agent-tag evidence export` writes a directory with `manifest.json` and the
files it lists. The manifest is JSON with the members `v` (1), `kind` (`agent-tag-evidence`),
`created`, `host`, `tool`, `since`, `until`, `signer` (`role`, `key`, `pub`), `logs` (for each: `name`,
`file`, `checkpoints`, `records`, `chained`, `first_seq`, `last_seq`, `head`, `anchor` with the
`seq` and hash the run continues from, `first_time`, `last_time`, `status`), `tags`, `tags_missing`,
`notes`, `files` (`path`, `sha256`, `bytes` for every file except the manifest, sorted by path) and
`sig`, the signature over `agent-tag evidence manifest v1` + `\n` + the manifest as compact JSON
without `sig`, with the same closing rule as a checkpoint. A verifier MUST reject a manifest with a
member that is not listed, a path that leaves the directory, a file that is not a regular file, a
file that is not listed or missing, and a digest that differs.

## 8. Versioning

Format version 2 changed the serialization to a JWS, the key id to the 128 bit fingerprint, the
tag id to `agt2_...`, and added bindings. Version 1 tokens start with `agt1.` and version 2
tokens with `eyJ` (a base64url JSON header), so a verifier can tell them apart before parsing,
and a version 1 verifier rejects a version 2 tag instead of misreading it. New optional payload
members may be added within a version; verifiers ignore members they do not know, and new
binding kinds never match on older verifiers (section 6).

Issuers emit format 2. Verifiers SHOULD keep accepting format 1 tags and lists until the owner
has re-issued its tags; a machine policy can refuse format 1 with `min_version: 2`.

### 8.1 Format 1 (legacy)

Format 1 tags use the short key id as `kid`, the tag id `agt_<short key id>_<12 hex>`
(`^agt_[0-9a-f]{12}_[0-9a-f]{12}$`) and the payload members `v` (`1`), `id`, `kid`, `owner`,
`agent`, `kind`, `purpose`, `iat`, `exp` and `hosts` with the meaning and limits of section 4.1.
A format 1 tag has no bindings: binding members in a format 1 payload are ignored like any
unknown member. Serialization and signature:

```
agt1.<base64url(payload bytes)>.<base64url(signature)>
signature = Ed25519-Sign(private key, "agent-tag/v1/tag\0" || payload bytes)
```

`\0` is a single zero byte. Format 1 revocation lists have the payload members `v` (`1`), `kid`
(short key id), `seq`, `updated` and `revoked`, and are serialized as
`agtrl1.<base64url(payload bytes)>.<base64url(signature)>` with the signature domain
`"agent-tag/v1/revocations\0"`. Their signing time is taken to be `updated`.

Verification is as in section 4.4 with step 1 checking the `agt1` prefix instead of a header.

Worked example, with the key of section 4.5:

```
{"v":1,"id":"agt_56475aa75463_0123456789ab","kid":"56475aa75463","owner":"Example Team","agent":"release-bot","kind":"claude-code","purpose":"cut releases","iat":1800000000,"exp":1807776000,"hosts":["build-1.example.com"]}
```

```
agt1.eyJ2IjoxLCJpZCI6ImFndF81NjQ3NWFhNzU0NjNfMDEyMzQ1Njc4OWFiIiwia2lkIjoiNTY0NzVhYTc1NDYzIiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl19.5pvvybwTNVlgb4g3HyjWTGaEQ_hKQZASPQM6p6tZ9G7eSVYxpk7j-KzpS3zE3aV1DYyO_axQcP6LatF_4UeSCw
```

This vector is checked by the test `TestSpecVector` in `internal/tag`.

## 9. Machine policy

A machine policy is a directory that an administrator owns:

| OS | Directory |
| --- | --- |
| Linux | `/etc/agent-tag` |
| macOS | `/Library/Application Support/agent-tag` |
| Windows | `agent-tag` in the ProgramData known folder (usually `C:\ProgramData\agent-tag`) |

The location MUST NOT be configurable by the environment or a user setting: a user who could
point the verifier at another directory could trust their own key. On Windows the reference CLI
asks the shell for the ProgramData known folder instead of reading the `%ProgramData%` variable.

The machine has a policy when `policy.json` exists in the directory. Then the directory, every
file the verifier reads from it, and the `trusted`, `revocations`, `statuslists`, `org` and
`registries` subdirectories MUST be owned by an administrator and writable by nobody else:

- Unix: owned by root, not writable by group or others, not a symbolic link.
- Windows: owned by SYSTEM, Administrators or TrustedInstaller; no allow entry in the DACL grants
  any other account a right to write, delete, or change permissions or ownership; not a reparse
  point. A directory created under ProgramData inherits an ACL that lets Users create files, so
  the administrator has to tighten it.

When these checks fail, or `policy.json` is invalid, verification MUST fail (fail closed): a
tampered policy is never silently ignored.

Contents:

| Path | Meaning |
| --- | --- |
| `policy.json` | the rules below |
| `trusted/*.pub` | public key files (section 3): the machine's trusted owner keys |
| `revocations/*.rl` | revocation lists (section 5) distributed by the administrator |
| `statuslists/*.sl` | status lists (section 5.1) distributed by the administrator |
| `org/*.pub` | public key files (section 3): org keys whose trust bundles (section 11) this machine accepts |
| `registries/` | the machine cache written by `agent-tag pull --machine` (section 10.5) |

`policy.json` is a JSON object; unknown members are an error, so a rule a verifier does not
understand is never ignored:

| Member | Type | Meaning |
| --- | --- | --- |
| `v` | integer | `1` |
| `min_version` | integer | refuse tags of an older format version, for example `2` to refuse format 1 |
| `require_revocations` | object | `{"max_age": "<duration>"}`: refuse a tag unless a verified revocation list of its key, signed at most `max_age` ago, is available; for a tag with a `status` claim also the status list it names (section 5.1), signed at most `max_age` ago. Durations are Go durations or days, for example `"36h"` or `"7d"`. A fresh, unexpired registry index can make a list current, see below |
| `launcher_hashes` | array of string | SHA-256 hashes of launcher executables that `agent-tag list` accepts besides its own (for example several installed versions) |
| `registries` | array of string | sources (section 10.3) that `agent-tag pull` without arguments fetches |
| `default_tags` | array of object | the tag `attach` and `wrap` use when given none (section 7.6): `{"kind": <agent kind or "*">, "users": [<users entries, section 6.2>, optional], "tag": <tag id>}`. The first entry whose kind is the agent's kind or `*` and whose `users` match the account (or are absent) wins. At most 256 |
| `attach_fail_closed` | boolean | a failed attach exits with status 2 instead of 0 (section 7.6) |
| `enforce` | string | `"report"` or `"stop"`: the least `agent-tag watch` and `agent-tag enforce` do about a running agent whose tag was revoked, expired or fails a binding (section 7.5). A command line cannot lower it; without the member the command line decides, and its default is to report only |
| `untagged` | string | `"ignore"` (the default) or `"stop"`: with `"stop"`, agents that run without a tag are in the scope of `enforce` |
| `config_gate` | string | `"report"` or `"refuse"`: the least the configuration gate (section 6.9) does on this machine. With `"refuse"` `run`, `wrap` and `attach` refuse a launch whose configuration has artifacts no trusted allow-list approves; a command line cannot lower it |

With a machine policy in force:

- the trusted owner keys are exactly those in `trusted/` plus the owners of unexpired trust
  bundles signed by a key in `org/` (section 11); the user's trusted keys and the user's `org/`
  are ignored and `--pub` is refused;
- registry data from the machine cache and from the user's cache both apply, after the same
  verification (section 10.5); neither can make a key trusted that is not in `trusted/` or listed
  by a bundle that a key in `org/` signed;
- revocation lists from `revocations/`, from the user's store and given with `--revocations`
  all apply (each list only revokes tags of its own key, so more lists can only refuse more);
  status lists from `statuslists/`, the store, the registries and `--revocations` (which takes a
  status list as well as a revocation list) apply the same way;
- `min_version` and `require_revocations` apply to every verification, including `run`, `wrap`
  and `attach`.

Freshness with registries. Without registries, `require_revocations` is satisfied by the newest
list of the tag's key, as of that list's `iat`. A verifier that reads registries MUST extend this:
a key's newest list counts as current as of the later of its own `iat` and the `iat` of any
unexpired, verified registry index of that key that carries a list with the same `seq`. When no
list of the key exists anywhere, an unexpired verified index of the key that carries no list makes
"no revocations" current as of its `iat`. If that time is older than `max_age`, `verify` and
`run` MUST refuse. An owner who re-publishes therefore keeps machines current without `revoke
--refresh`. This is one freshness rule (`require_revocations.max_age`) for both mechanisms, not a
separate registry setting.

The same rule applies to the status list of a tag with a `status` claim: the list counts as
current as of the later of its own `iat` and the `iat` of an unexpired, verified registry index of
the key that carries a status list with the same `agent_tag.seq`. A tag whose claim names a list
that the verifier does not hold is refused, as a missing revocation list is: a machine that
requires fresh revocation data must not accept a tag whose revocation channel it cannot read. An
owner who publishes from an agent-tag older than v44 carries no status list, so such a machine
refuses its tags that have a `status` claim; tags issued without one are not affected.

The policy cannot stop an administrator, or anything running as one, from changing it.

## 10. Registry

A registry is the public material of one owner key, published as static files. Anyone can serve
the directory: a static HTTPS server, a file share, or a git repository (checked out, or served as
raw files). The format defines files and their verification, not a protocol or a server.

### 10.1 Layout

```
index.jws
keys/<short key id>.pub
jwks.json
revocations/<short key id>.rl      only when the key has a revocation list
statuslists/<short key id>.sl      only when the key has a status list (section 5.1)
allowlists/<short key id>.al       only when the key has an allow-list (section 16)
tags/<tag id>.tag                  every tag of the key the publisher has, expired and revoked ones too
```

`index.jws` is the signed index (section 10.2). The other files are named by it. A publisher MUST
write every other file before `index.jws`, so that a reader never sees an index that lists files
that are not there yet, and SHOULD leave anything else in the directory alone, so that the
directory can be a git checkout. Only public material is written: the public key, tags,
the revocation list and the status list. A tag file holds the signed tag and a newline; its name MUST be the tag
id plus `.tag`. `jwks.json` is `{"keys":[<JWK of the owner key>]}` (section 11.2), exactly that
one key.

A new publication MUST NOT lose what the registry already carries. The reference CLI reads the
registry already in the directory, keeps its tags, and when its revocation list has a higher
`seq` than the publisher's own, publishes that list and stores it as the publisher's list; the
status list is carried over the same way, by its `agent_tag.seq`. Otherwise an owner publishing
from a second machine, or from a fresh store, would drop the list and un-revoke tags on every
machine that has not seen it. The allow-list (section 16) is carried over the same way.

### 10.2 Index

The index is a compact JWS (section 4.2), signed by the owner key, with the protected header

```
{"alg":"EdDSA","typ":"agent-tag-index+jwt","kid":"<fingerprint>"}
```

The header rules of section 4.2 apply. Payload:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1`. |
| `kid` | string | yes | Fingerprint of the owner key. MUST equal the header `kid`. |
| `seq` | integer | yes | 1 or more. Increases with every publication. |
| `iat` | integer | yes | Unix seconds when the index was signed. |
| `exp` | integer | yes | Unix seconds. MUST be greater than `iat`. A reader MUST refuse an expired index. |
| `next_update` | integer | yes | Unix seconds when the next index is expected. `iat` <= `next_update` <= `exp`. |
| `files` | array | yes | Objects `{"path": <string>, "size": <integer>, "sha256": <64 lowercase hex>}`, at most 10000. Paths MUST be unique; issuers sort the entries by `path`. |
| `launcher_hashes` | array of string | no | SHA-256 (64 lowercase hex) of agent-tag launcher builds the owner vouches for. At most 256. |

Verifiers MUST ignore unknown members. A path consists of segments matching
`^[A-Za-z0-9][A-Za-z0-9._-]*$` joined by `/`, at most 255 characters in all: no `..`, no leading
dot and no backslash. A file MUST NOT be larger than 1 MiB (a status list: 8 MiB), a tag file not larger than 64 KiB
(a tag with every member at its maximum is about 50 KiB), and the files with known paths not
larger than 64 MiB together. The known paths are:

| Path | Content |
| --- | --- |
| `keys/<short key id>.pub` | the owner public key, key file format (section 3) |
| `jwks.json` | the owner public key as a JWK set (section 11.2) |
| `revocations/<short key id>.rl` | the owner's revocation list (section 5); at most one |
| `statuslists/<short key id>.sl` | the owner's status list (section 5.1); at most one, at most 8 MiB. Older readers ignore the path, as they do every unknown one |
| `allowlists/<short key id>.al` | the owner's allow-list (section 16); at most one. Added in version 39: a reader that predates it does not know the path and, by the rule below, ignores and does not fetch it |
| `tags/<tag id>.tag` | a tag signed by this key |

Readers MUST ignore, and MUST NOT fetch, any other path.

### 10.3 Sources

A source is an `http://` or `https://` URL, or a local path. A source that ends in `.jws` names the
document itself; any other source names a registry directory, and the document is `index.jws`
inside it. The files of an index are resolved relative to the location of the index.

The `registries` entries of a bundle (section 11.1) are resolved against the location of the
bundle. For a bundle fetched over HTTP an entry MUST be an `http://` or `https://` URL or a
reference relative to the bundle's URL (RFC 3986; an entry that starts with `/` is relative to the
server's root); anything else, such as a local or Windows path, is refused, so a remote bundle can
never make a machine read its local files. For a bundle read from a local path an entry may be a
URL, an absolute path or a path relative to the bundle's directory. An entry MUST name a registry
index: a trust bundle listed by a bundle is refused, so one pull fetches a bounded number of
documents.

Over HTTP a reader sends GET requests only. The status MUST be 200. The reference CLI uses a
60 second timeout and the proxy settings of the environment, and caps bodies: 4 MiB for an index
or a bundle, the listed `size` for any other file. A reader SHOULD tell the user when it fetches
over plain `http://`: anyone on the path can read the tags, although integrity still comes from
the signatures. A git registry is a clone of the repository (pull the directory) or the raw HTTPS
URL of its files; the reference CLI contains no git client.

### 10.4 Verification and pull

`agent-tag pull` fetches and verifies a document before it stores anything. Documents are pulled
in this order: bundles first, because they add trusted owners; then indexes, including those named
by the `registries` of a bundle pulled in the same run. A reader MUST reject a source, and cache
nothing for it, when:

- the document is malformed, has the wrong `typ` or a bad signature;
- its signer is not trusted: for an index an owner key (including owners of trusted bundles),
  for a bundle an org key (section 11.3);
- it is expired (`exp` is not in the future), or its `iat` is more than 5 minutes in the future;
- its `seq` is lower than the highest `seq` seen for that key and document type in this cache, or
  equals the cached one while the content differs;
- the files with known paths exceed the size limits of section 10.2;
- a listed file is missing, is larger than its `size` or has another SHA-256;
- `keys/<short key id>.pub` or `jwks.json` holds anything other than the key that signed the
  index;
- a tag does not verify with the index key (section 4.4 checks 1 to 4), or its id differs from
  its file name;
- a revocation list does not verify with the index key, or has a `seq` lower than one already
  seen on this machine (section 5, `state/revocation-seq.json`).

A failing source does not stop the others. The reference CLI prints one line per source and exits
0 only when every source succeeded.

### 10.5 Cache

The reference CLI stores pulled registries in the user cache `$AGENT_TAG_HOME/registries/`. With a
machine policy, `agent-tag pull --machine` writes the machine cache `registries/` in the policy
directory (this needs administrator rights). A verifier reads the machine cache only under a
machine policy and, like every other part of the policy directory, refuses to work when a file in
it is not administrator-owned (section 9). For each document the cache holds
`index-<fingerprint>.json` or `bundle-<fingerprint>.json`:

```
{"v":1,"source":<string>,"pulled":<RFC 3339>,"document":<JWS>,"files":{<path>:<base64 bytes>}}
```

and `seq.json`, the highest `seq` seen per `index:<fingerprint>` and `bundle:<fingerprint>`.
Writers take an exclusive lock on the file `.lock` in the cache directory for the whole pull, so a
scheduled pull and a manual one cannot interleave; readers need no lock because every file is
replaced atomically (written to a temporary file, then renamed). The cache is untrusted storage. A
reader MUST verify the signature and every file hash again on each use. An entry that fails,
including one that cannot be read at all, is an error for `verify` and `run` (fail closed; the
message tells the user to pull again or delete the file), except an entry whose signer is not, or
no longer, trusted, which is skipped. `pull` itself reports such entries and goes on, so it can
replace them. A cached
document with a `seq` lower than the one in `seq.json` is a rollback error. When the caches a
verifier reads hold several documents of one kind signed by the same key, only the one with the
highest `seq` is used, so a newer bundle or index in either cache replaces an older one in the
other.

When `pull` is run without sources it fetches the policy's `registries`, the sources of everything
already cached and the `registries` of trusted cached bundles.

### 10.6 Resolving tags and revocations

`agent-tag verify <tag id>` and `agent-tag run --tag <tag id>` look for the tag in the local store
first and otherwise in the verified cached registry of the key named in the id, so the signed tag
need not be copied to the machine. The registry the tag came from is reported (`verify --json`
member `registry`; `list --tags` column `SOURCE`). A verifier SHOULD print a note when the key's
cached index is past `next_update` or expired.

Revocation lists from verified cached indexes join the lists of the local store, the machine
policy and `--revocations`. Per key the list with the highest `seq` is used and the rollback rules
of section 5 apply unchanged. Status lists (section 5.1) join the same way. Freshness under a
machine policy is in section 9.

### 10.7 Launcher hashes

`launcher_hashes` in an index lists launcher builds that the owner vouches for. A verifier uses
them only for markers and launches of that same key: `agent-tag list` counts a marker as
`running` when the hash of the launcher image is in the verified index of the marker's own key
(section 7.2), and a reconciler counts a launcher as genuine when its observed image hash is in
the verified index of the claimed tag's key (section 13.3). An owner cannot vouch for a launcher
on behalf of a tag of another key. An expired index vouches for
nothing, so an owner who stops publishing stops vouching. The list is not carried over between
publications: each index states the full set.

### 10.8 Worked example

The index below is signed with the key of section 4.5. It lists three files, each ending in one
newline: the key file of section 4.5 (`keys/56475aa75463.pub`), its JWK set (`jwks.json`,
`{"keys":[<the JWK of section 11.2>]}`) and the tag of section 4.5 (`tags/<its id>.tag`), plus
one made-up launcher hash. Its payload is shown first, then the JWS. The vector is checked by the
test `TestSpecVectorRegistry` in `internal/tag`.

Payload:

```
{"v":1,"kid":"56475aa75463474c0285df5dbf2bcab7","seq":1,"iat":1800000000,"exp":1800604800,"next_update":1800086400,"files":[{"path":"jwks.json","size":158,"sha256":"afe9ec5c509cd289d0666718114a063964fe9f98b08035ca8bbad096ea698312"},{"path":"keys/56475aa75463.pub","size":68,"sha256":"215ad816f0752cee0784f27556741325f765b0754481a0883726b605fcd06dd1"},{"path":"tags/agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef.tag","size":827,"sha256":"21dc5e273aa1502eb2b77bdf21a5d7fb30b7bb5943112e4d01f7d686c23a71a4"}],"launcher_hashes":["cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"]}
```

Index:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1pbmRleCtqd3QiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyJ9.eyJ2IjoxLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyIsInNlcSI6MSwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDA2MDQ4MDAsIm5leHRfdXBkYXRlIjoxODAwMDg2NDAwLCJmaWxlcyI6W3sicGF0aCI6Imp3a3MuanNvbiIsInNpemUiOjE1OCwic2hhMjU2IjoiYWZlOWVjNWM1MDljZDI4OWQwNjY2NzE4MTE0YTA2Mzk2NGZlOWY5OGIwODAzNWNhOGJiYWQwOTZlYTY5ODMxMiJ9LHsicGF0aCI6ImtleXMvNTY0NzVhYTc1NDYzLnB1YiIsInNpemUiOjY4LCJzaGEyNTYiOiIyMTVhZDgxNmYwNzUyY2VlMDc4NGYyNzU1Njc0MTMyNWY3NjViMDc1NDQ4MWEwODgzNzI2YjYwNWZjZDA2ZGQxIn0seyJwYXRoIjoidGFncy9hZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYudGFnIiwic2l6ZSI6ODI3LCJzaGEyNTYiOiIyMWRjNWUyNzNhYTE1MDJlYjJiNzdiZGYyMWE1ZDdmYjMwYjdiYjU5NDMxMTJlNGQwMWY3ZDY4NmMyM2E3MWE0In1dLCJsYXVuY2hlcl9oYXNoZXMiOlsiY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZCJdfQ.Bctnseb6hB7A6AT37nkY-yiWsNW3u5GtpuEF8Vu1bdrDe2fn_ABQN8Uikn_9eYXCecOpsl3Ropgg_wN952w5Ag
```

## 11. Org trust bundle

An org trust bundle lets a machine trust one org key instead of copying every owner's public key.
The org key signs a list of owner public keys and, optionally, the registries to pull.

### 11.1 Payload

The bundle is a compact JWS (section 4.2), signed by the org key, with the protected header

```
{"alg":"EdDSA","typ":"agent-tag-bundle+jwt","kid":"<fingerprint of the org key>"}
```

The header rules of section 4.2 apply. Payload:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1`. |
| `kid` | string | yes | Fingerprint of the org key. MUST equal the header `kid`. |
| `seq` | integer | yes | 1 or more. Increases with every issue. |
| `iat`, `exp`, `next_update` | integer | yes | As in the index (section 10.2). |
| `name` | string | no | Organisation name, 1-200 characters, no control characters. |
| `owners` | array of JWK | yes | The owner public keys the bundle makes trusted, 0 to 1000. |
| `registries` | array of string | no | Sources to pull (section 10.3), 0 to 256 entries of 1-2048 characters, no control characters. Relative entries resolve against the location of the bundle. |

Verifiers MUST ignore unknown members of the payload.

### 11.2 Public keys as JWK

A public key in `owners` and in `jwks.json` is a JWK (RFC 7517, RFC 8037), in this member order:

```
{"kty":"OKP","crv":"Ed25519","x":"<base64url of the 32 byte public key>","kid":"<fingerprint>","alg":"EdDSA","use":"sig"}
```

A reader MUST require `kty` `OKP`, `crv` `Ed25519` and a 32 byte `x`, MUST require `kid`, when
present, to equal the fingerprint of `x`, and MUST reject a JWK that has a `d` member (a private
key). The same rule about two different keys with one short key id (section 3) applies to the
resulting trust set.

### 11.3 Trust

Without a machine policy, the trusted owner keys are the keys in `trusted/` plus the owners of the
trusted, unexpired bundles; the org keys that make a bundle trusted are those in
`$AGENT_TAG_HOME/org/` (added with `agent-tag trust --org`). `--pub` replaces all of it; bundles
are not used then.

With a machine policy, the trusted owner keys are those in the policy's `trusted/` plus the owners
of unexpired bundles signed by a key in the policy's `org/`. The user's `org/` is ignored.
Bundles from the machine cache and from the user's cache both count, because each carries the
signature of the org key.

A trusted bundle adds owner keys for verification of tags, revocation lists and indexes. It does
not make the org key itself an owner key.

### 11.4 Expiry

A reader MUST refuse to pull an expired bundle and MUST ignore an expired bundle it already has.
An expired bundle contributes nothing. Only the newest bundle of an org key counts (section 10.5),
so an owner removed from a bundle stops being trusted on a machine as soon as it pulls the new
bundle, and on a machine that stops pulling at the latest when the last bundle that listed the
owner expires. `next_update` says when the org expects to issue the next bundle; the `seq` and
rollback rules of section 10.4 apply.

### 11.5 Worked example

The bundle below is signed by an org key with seed bytes `0x20` through `0x3f` (the 32 bytes
`202122...3e3f`) and lists the owner key of section 4.5. The vector is checked by the test
`TestSpecVectorRegistry` in `internal/tag`.

Payload:

```
{"v":1,"kid":"24f6ed6acbfe1009c030d7ca567c33ca","seq":1,"iat":1800000000,"exp":1802592000,"next_update":1800604800,"name":"Example Org","owners":[{"kty":"OKP","crv":"Ed25519","x":"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg","kid":"56475aa75463474c0285df5dbf2bcab7","alg":"EdDSA","use":"sig"}],"registries":["https://agents.example.com/release/"]}
```

Bundle:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1idW5kbGUrand0Iiwia2lkIjoiMjRmNmVkNmFjYmZlMTAwOWMwMzBkN2NhNTY3YzMzY2EifQ.eyJ2IjoxLCJraWQiOiIyNGY2ZWQ2YWNiZmUxMDA5YzAzMGQ3Y2E1NjdjMzNjYSIsInNlcSI6MSwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDI1OTIwMDAsIm5leHRfdXBkYXRlIjoxODAwNjA0ODAwLCJuYW1lIjoiRXhhbXBsZSBPcmciLCJvd25lcnMiOlt7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiQTZFSHZfUE9FTDRkY04wWTUwdkFtV2ZrMWpDYnBRMWZIZHlHWkJKVk1iZyIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3IiwiYWxnIjoiRWREU0EiLCJ1c2UiOiJzaWcifV0sInJlZ2lzdHJpZXMiOlsiaHR0cHM6Ly9hZ2VudHMuZXhhbXBsZS5jb20vcmVsZWFzZS8iXX0.klxQiHzCkDup064AUnoxeesrDdUmwiL8jD4a492SNOLMWvY5b0wS1O7PhGCz1-0dpWT8fxjXN00-nd0GP3l2Ag
```

## 12. Security considerations

- **EDR cannot verify the signature.** The launcher does, on the endpoint, before it starts the
  agent. What EDR sees is a claim: a launcher process, a file name, a command line. A tag id is
  not signed, so any process can put any tag id, with any key id, on its command line or in a
  marker file name without holding a secret. An attacker who can run arbitrary programs on the
  device can imitate all of it. Use agent-tag for attribution, inventory and detecting
  honest-but-untagged or foreign agents, not as a defence against an adversary who already has
  code execution. Where it matters, check claims against facts the process cannot forge (its
  executable, creation time and parent, as `agent-tag list` does for markers) or verify in a
  place the attacker does not control, as a reconciler does with EDR telemetry (section 13).
- **The signed tag is a bearer credential.** Anyone holding it can start the genuine launcher
  under it after trusting the owner's public key, which is public. Keep it out of places other
  processes can read: it is not in the marker or, by default, the agent's environment, and the
  reference CLI stores tags with mode `0600`. Bindings narrow what a stolen tag is good for: a
  tag bound to an account, an executable and the `run` mode only launches that executable as
  that account. They do not help against a process that already runs as that account, which can
  launch the bound executable itself.
- **Bindings are checked at launch.** The launcher hashes the executable and then starts it by
  path. Someone who can write the file can replace it between the check and the start; keep agent
  executables where only administrators can write. A signature binding trusts the operating
  system's verification and compares the publisher name only. On Windows it does not check
  certificate revocation, and it accepts any root certificate the user trusts, so a process
  that can add a root certificate for the user can sign a binary with any publisher name.
- **Key ids in EDR rules are claims.** The fingerprint is long enough for trust decisions inside
  a verifier, but on a command line it is copied by whoever writes the command line. The
  detection rules filter on the short key id, which is good for allow-lists, not for trust.
- **Machine policy.** Without one, each user decides which keys to trust, so a user (or malware
  running as that user) can trust any key. A machine policy moves that decision to the
  administrator, but processes of the same user can still start the launcher with any tag the
  policy trusts that they can read.
- **Key compromise.** Anyone holding the private key can sign tags. There is no key revocation:
  remove the public key from every trusted set and rotate. Keep private keys off machines that
  run untrusted agents.
- **Expiry and the clock.** Expiry is checked at launch, and while the agent runs only where
  `watch --enforce` runs (limit 7 of [Limits](limits.md)). Keep lifetimes
  short for high-risk agents. Verification trusts the local clock.
- **Revocation freshness.** A revocation only takes effect on a machine once it has the new list,
  and only for launches after that. A running agent is not stopped by the revocation itself;
  `watch --enforce=stop` ends it where that runs (polling, report-only by default; see limit 7 of
  [Limits](limits.md)). A machine without the list
  treats the tag as not revoked, unless its policy requires a recent list. Registries make the
  list reachable (section 10) but a machine that never runs `pull` keeps its old data.
- **Published tags are public material.** Whoever can read a registry can run the genuine
  launcher under any tag in it, on every machine that trusts the key, unless the tag is bound.
  Bindings (account, executable, host) are what limit a published tag. `agent-tag publish` warns
  about every valid tag that has neither a `users` nor an `exe` binding.
- **Freshness and freezing.** A registry or a network attacker can serve an old, still valid index
  and hide a newer revocation. The index `exp` bounds how long that works; `next_update` tells a
  reader when a newer index is due; a machine policy with `require_revocations.max_age` makes
  `verify` and `run` refuse when no sufficiently recent list or index is available (section 9).
  Without that policy a machine that stops pulling silently keeps its last state.
- **The user cache belongs to the user.** A process running as the user can replace the user
  cache and `seq.json` and so roll registry data back to an older document that is still within
  its validity (bounded by `exp` and `max_age`). The machine cache is administrator-owned and is
  not affected.
- **Privacy of registries.** Everyone who can read a registry sees the owner, agent, purpose and
  bindings of every published tag, including expired and revoked ones. Over plain `http://` the
  network path sees them too. Do not publish what you would not show them.
- **Network use.** `agent-tag pull` and `agent-tag reconcile --registry` send HTTP GET requests
  for registry and bundle files and nothing else. `agent-tag run --proxy` and `agent-tag wrap
  --proxy` forward the agent's requests to the gateway the user names (section 14.5), and
  `agent-tag gateway` receives requests and forwards them to the configured upstreams (section
  14.6). There is no telemetry. Every other command works offline.
- **What a launch proof shows.** A valid proof shows that the request was signed by the holder of
  a per-launch key that a trusted owner key vouched for (through a delegation or directly), for
  one launch of one tag on one host, within the last minutes, once. It does not show which
  program sent it, that the launch is still running, or that the agent is behaving: the
  per-launch key is in the memory of the sidecar, which any process that knows its base URL (the
  path secret) can use by sending requests to its loopback port. The proof is not a defence against a process of the same
  account (next bullets), and a proof that is not checked (`observe` mode, a route that skips the
  gateway) proves nothing. A gateway in `observe` mode only reports; only `require` turns an
  unverifiable request into a refusal, and then only for requests that go through the gateway:
  keep model provider credentials where the agent cannot use them to reach a provider directly.
- **Same-user limit of launch proofs.** The device key file (`device/device.key`) is readable by
  the user it belongs to, so a process running as that user can read it and certify launches of
  every tag the device is delegated for, on that host. A delegation limits this to the hosts and
  tags it names and to its lifetime; it does not stop an account compromise. The per-launch key
  is not on disk, but a process of the same user can read the memory of the sidecar where the
  system allows it. Use short delegations, narrow `hosts` and `tags`, and revoke a delegation
  (14.2) when a device is lost.
- **The sidecar secret and the placeholder.** The path secret in the sidecar's base URL keeps
  other accounts of the machine from signing requests through the sidecar. It is in the
  agent's environment, readable by the user's own processes and by administrators. With the
  placeholder `{agent-tag-proxy}` (section 14.5) it is also on the agent's command line, where
  every account can read it on most systems: prefer the environment variables.
- **Nonce cache and freshness.** A gateway rejects a repeated (per-launch key, nonce) pair within
  `max-age` plus 60 seconds, but its cache is in memory and per gateway instance: a restart
  forgets it, and several instances behind a load balancer do not share it, so a replay to another
  instance within the freshness window is accepted. Use a short `max-age`, or route one launch's
  requests to one instance.
- **Reconciliation is as good as the telemetry** (section 13). It checks claims against facts the
  operating system recorded, so it catches forged launchers and stolen tags used with the wrong
  binary, account or host. It cannot tell the owner from other code that runs as the bound
  account on the bound device and starts the bound executable through the genuine launcher. It
  cannot verify a launch the telemetry did not record, or recorded without an image hash or
  signer. It reports after the fact and blocks nothing.
- **Attach is as strong as the agent's hook configuration.** An attach runs only if the agent
  runs its hook. Where the agent cannot stop users from removing or disabling hooks, an attached
  agent shows that the hook ran, nothing more; where it can (administrator-owned managed hooks),
  users can still run another copy of the agent with another configuration, which then is
  untagged. Code running as the user can run the genuine `agent-tag attach` below the bound
  agent itself. No agent lets a session-start hook stop a session, so fail-closed can block only
  later events, such as prompts.
- **Attach markers are not tied to a live launcher.** The attach process exits at once, so a
  reader can only check that the agent the marker names is alive (section 7.2).

## 13. Reconciliation

A reconciler verifies launch claims away from the endpoint, against process telemetry that an EDR
or another sensor recorded from the operating system. `agent-tag reconcile` implements this
section. Its user guide, with the export steps per product, is [reconcile.md](reconcile.md).

### 13.1 Process events

Every input is converted to normalized process events, described by the JSON schema
[schema/process-event.schema.json](schema/process-event.schema.json). The `events` input format
reads that form directly, one object per line. An event describes one process. It has:

- the device;
- the process id and start time, or the telemetry's own unique process id (`entity_id`);
- the parent, by process id and start time, or by `parent_entity_id`;
- the image path, name and original file name, its SHA-256 and SHA-1, and its code signature;
- the command line and the account.

A fact the telemetry does not record is omitted, never guessed. An omitted signature means "not
recorded", not "unsigned".

Events of the same process are merged. They have the same device and `entity_id`, or the same
device and process id with start times at most 2 seconds apart. A device recorded by a short name
is merged with the one fully qualified name in the input that begins with that name and a dot.
When the input has several such names, the short name stays apart. A parent is found by
`parent_entity_id`, then by process id and start time. When the parent's start time is not
recorded, the parent is the latest process with that id on the device that started before the
child.

Facts come in two kinds:

- **Observed** facts were recorded by the operating system or the EDR.
- **Self-reported** facts (`self_reported: true`) were written by the launcher itself. The launch
  log of section 7.5 is self-reported. Two members exist only as self-reported facts: `launch`,
  the launch mode a launcher reports, and `attach_id`, the launch id of an attach record that
  names the process as its agent.

Anything that runs as the user can write self-reported facts, so they MUST NOT make a launcher
genuine and MUST NOT satisfy a binding. When both kinds describe the same process, observed facts
win.

### 13.2 Launches and agents

A **launcher** is a process whose command line has an argument `run`, `wrap` or `attach` that is
not the first argument (the first such argument counts), followed among the launcher's flags by
`--tag <ref>`, `-tag <ref>`, `--tag=<ref>` or `-tag=<ref>`. The launcher's flags end at `--` or
at the first argument that is neither a flag nor the value of one (`--tag`, `--agent`, `--pub`,
`--revocations`, `--header-env`, `--home`, `--proxy`, `--proxy-ca`, `--proxy-cert-ttl`,
`--proxy-listen` and `--proxy-max-body` take values): a `--tag` after that belongs to the
agent's own command line. The image name does not matter, with one exception: a `wrap` or
`attach` command line without a tag (a default tag of the machine policy) claims only when the
image is named `agent-tag` or `agent-tag.exe`, because other programs have such commands too. A process that a launch log record names as the launcher is a launcher
too. The process a `run` or `wrap` launcher starts is the launch's **agent**. A genuine launcher
starts one; when the telemetry shows several, each is an agent of the launch and is verified on
its own.

An `attach` launcher claims the tag for an agent **above** it. Its agent is found walking up its
recorded parents, as the attach itself finds it (section 7.6): the process that the launch log's
`attach` record of the same launch id names, or the nearest process the catalog recognizes as the
kind of the attach's `--agent` (any kind without one), or, for a kind the catalog does not know,
the nearest process that is not a shell, script host or command runner. The walk covers at most
16 recorded parents. An attach process that no telemetry records has no recorded parents; its
agent is then the process the launch log names, and the claim fails as not genuine. The attach's
agent and every process below it that belongs to no other launch get the attach's verdict, with
these exceptions:

- the agent of a `run` or `wrap` launch keeps that launch's verdict; the attach is judged on its
  own row, and an attach that does not hold or claims another tag is noted on the agent;
- when several attaches name one agent, the first one, in order of start time, that holds
  (`verified` or `other-owner`) decides, otherwise the first one; the others are noted on the
  agent. An earlier attach of another trusted owner's tag therefore wins over a later one of
  yours.

An **untagged agent** is a process, outside any launch, that the agent catalog
([catalog/README.md](../catalog/README.md)) recognizes. It is recognized:

- by its image name, or by the original file name in its version resource;
- as an interpreter whose command line names an agent's package (`node .../@openai/codex/...`);
- as a script host that runs an agent's shim (`cmd.exe /c claude.cmd`).

Every other process belongs to the nearest launcher or untagged agent above it and inherits its
verdict. The nearest launcher wins, so a launch inside another launch is judged on its own.

The claimed tag is the `<ref>` of the command line. When `<ref>` is a signed tag, its id is the
tag's. When `<ref>` names a tag file, or an attach names no tag, the id comes from the launch log
record of the same launcher process.

### 13.3 Verification

A launch is checked in this order. The first check that fails gives the verdict `claim-invalid`
with the reason in brackets.

1. **The launcher is genuine** (`launcher-not-genuine`). The observed image hash of the launcher
   is one of:
   - a hash in the machine policy's `launcher_hashes` (section 9);
   - a hash in the `launcher_hashes` of the verified, unexpired index of the claimed tag's own key
     (section 10.7);
   - a build the reconciler was given.

   Or the launcher has an observed valid code signature of a publisher the reconciler was given.
   A launcher known only from self-reported facts is not genuine.
2. **The tag is known** (`unknown-tag`). The tag id resolves as in section 10.6, to a tag signed by
   a trusted key.
3. **The signature verifies** (`bad-signature`), as in section 4.4.
4. **The tag was valid when the agent started** (`expired`, `not-yet-valid`). The checks of section
   4.4 apply as of the agent's start time, or the launcher's when the agent is not recorded. For
   an attach they apply as of the attach process's start: the agent may have started long
   before. They apply with 5 minutes of clock skew for the issue time.
5. **The tag was not revoked before the agent started** (`revoked`), or before the attach. The
   newest revocation list per key is used, with the rules of section 5. A revocation whose time is
   at or before the start time, in whole seconds, fails the launch. A later revocation, or a tag
   that has expired since, gives a note and not a failure.
6. **The bindings hold against observed facts** (`binding-mismatch:host`, `:user`, `:exe`,
   `:launch`), as in section 6:
   - Hosts are compared with the device. When either name is unqualified, its first label is
     compared with the first label of the other.
   - Users are compared with the account of the agent, or of the launcher when the agent has none.
   - Executables are compared with the agent's image: SHA-256, SHA-1 through a known SHA-1 to
     SHA-256 mapping, signer and team id.
   - The launch modes must allow the claim's mode (section 6.4): `run`, `wrap`, or for an attach
     `attach:<kind>`, with the kind the catalog gives the recorded agent, otherwise the kind the
     attach names.

   A binding kind whose fact is not observed does not match; for an attach whose agent the
   telemetry does not record, an executable binding therefore fails. One exception applies to
   scripts:
   the self-reported script SHA-256 of a launch log record counts for an executable binding when
   the observed image SHA-256 of the agent equals the image SHA-256 of that same record.

A launch that passes every check is `verified` when the tag's key is one of the reconciler's own
keys, or when it has none. Otherwise it is `other-owner`. An untagged agent is `untagged`.

### 13.4 Output

The JSON output, schema version 1, is described by
[schema/reconcile.schema.json](schema/reconcile.schema.json). It has:

- one entry per process of a launch or an untagged agent, with its role (`launcher`, `agent`,
  `descendant`; an attach process is a `launcher`), verdict, reason, launch mode (`run`, `wrap`
  or `attach:<kind>`) and the tag's owner, agent, purpose and links;
- the counts;
- the input records that could not be used.

It holds no command lines. The lookup CSV has the header
`device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine`, one row per process, for
joins with EDR process events on device, process id and start time. All outputs are
deterministic: the same inputs and configuration give the same bytes.

### 13.4.1 Cloud sessions

A reconciler MAY judge the sessions of cloud agents from a GitHub audit log export and from the commits
of a repository (`docs/cloud-agents.md`). A session is the events of one `agent_session_id`. The tags that
name the actor (section 6.10) decide it: none is `untagged`; a tag that was not valid at the time of the
session (expired, not yet valid, revoked) or whose `repos` or `requesters` do not hold makes it
`claim-invalid` with the reason `expired`, `not-yet-valid`, `revoked`, `binding-mismatch:repo` or
`binding-mismatch:requester`; otherwise it is `verified` (a key of the reconciler's own) or `other-owner`.
A commit that names an agent in a trailer under another author is evidence of a claim only: a reconciler
MUST NOT give it the verdict `verified` (reason `trailer-only`), because git authenticates neither an
author nor a trailer.

### 13.5 Local scan

`agent-tag scan` and `agent-tag watch` reconcile on the endpoint, with the operating system's
process table as the telemetry (user guide: [scan.md](scan.md)). A snapshot gives one observed
process event per process (source `scan`) with:

- the process id, parent process id, start time, image path, command line and account, read from
  `/proc` on Linux, `sysctl` `KERN_PROC_ALL` and `KERN_PROCARGS2` on macOS, and a Toolhelp32
  snapshot with `GetProcessTimes`, `QueryFullProcessImageName`, the process environment block and
  the token's SID on Windows; a process whose start time cannot be read is left out, and so are
  Linux kernel threads;
- the image's SHA-256, for the processes a verdict can depend on: processes whose command line
  claims a tag (13.2), the processes a `run` or `wrap` claim started, up to 16 processes above an
  `attach` claim, catalog agents, and processes the launch log names. On Linux the image is read
  through `/proc/<pid>/exe`;
- the code signature as section 6 reads it, on macOS and Windows, for the same processes.

A command line is the process's arguments joined by spaces, each argument that is empty or holds
whitespace, a quote or a backslash in double quotes, with `"` written `\"`, so that its argument
boundaries survive (section 13.2 splits it the same way). Windows records the command line as
one string, which is used as it is.

The launch log records (7.5) of processes in the snapshot are added as self-reported events, as
for the `launchlog` input. The reconciler's configuration is the scanning account's: its trusted
keys or the machine policy, its cached registries and revocation lists, and its own keys as "mine".
The SHA-256 of the scanning agent-tag binary counts as a genuine launcher, like the machine
policy's `launcher_hashes` and the hashes of `--launcher`.

An attach process exits within moments, so no snapshot has it, and an attach the launch log
claims fails as `launcher-not-genuine` (13.3). A `run` or `wrap` launcher stays the agent's
parent while the agent runs.

### 13.6 Gateway logs

`agent-tag reconcile --gateway-log <file>` (repeatable, `-` reads stdin) reads the log of an agent-tag gateway: one JSON object per line with the members `v` (1), `time` (RFC 3339), `gateway` (the gateway's host name), `decision` (`forwarded`, `rejected`, `allowed`, `denied` or `error`), `verdict` (the verdicts of 13.3 as the gateway decided them), `reason`, `tag_id`, `owner`, `agent`, `launch_id` (32 lowercase hex digits), `host` (the host of the launch certificate), `session_id`, `request_bytes` and `response_bytes`. Other members are ignored. A line that is not such a record is listed as an input problem and skipped.

Records with a `launch_id` are grouped by it and joined with the launch log's `start` or `attach` record of that launch, and through it with the launcher and agent processes of 13.2. Per launch the report gives the process verdict and tag, the hosts the gateway recorded, the requests (total, forwarded, rejected, errors), the gateway's verdict and reason counts, the first and last request time, the bytes, and up to 16 distinct session ids. Records without a launch id are counted per gateway and verdict.

Three findings are reported. `unknown-launch`: a launch id that no launch log record or telemetry knows. `host-mismatch`: a host the gateway recorded differs from the telemetry device, compared as in 13.3 (a name without a dot is compared with the first label of the other). `no-gateway-traffic`: the `start` record of a launch has a `gateway` member (self-reported) and no gateway record names the launch; reported only when gateway logs were given. The JSON output gains the optional member `llm` (schema version 1), the Markdown output a section "LLM usage through the gateway"; the lookup CSV is unchanged.

## 14. Launch proof

A signed tag (section 4) is a bearer credential: whoever holds it can present it (section 7.4,
section 12). A **launch proof** is a chain of signatures that a network gateway checks on every
request, so that a request shows it was sent by one launch of one tag, recently, and cannot be
replayed from a capture. Everything in this section is optional: tags, launchers and
reconcilers work without it, and older verifiers ignore the one new member it adds (section 5).

### 14.1 Overview

```
owner key --signs--> device delegation --names--> device key
device key --signs--> launch certificate --names--> per-launch key
per-launch key --signs--> every HTTP request (RFC 9421)
```

| Link | Signed by | Document | Lives |
| --- | --- | --- | --- |
| Tag | owner key | the tag (section 4) | with the launch, as today |
| Device delegation | owner key | `agent-tag-delegation+jwt` (14.2) | on the device, in `delegations/` |
| Launch certificate | device key | `agent-tag-launch+jwt` (14.3) | in the sidecar's memory, one per launch, renewed while the launch runs |
| Request signature | per-launch key | `Signature` and `Signature-Input` fields (14.4) | on each request |

The owner key never has to be on the device: the owner delegates once per device, and the
device key certifies each launch. The per-launch key is generated by the launcher for one launch,
kept in memory, and never written to disk.

**Personal mode.** When the owner key itself is on the machine (for example a developer's own
laptop), the owner key signs the launch certificate and no delegation exists. The certificate
then has no `delegation` member and its `kid` is the tag's own key. A gateway accepts both
forms.

The proof is produced by the **sidecar**, a loopback reverse proxy that a launcher starts next to
the agent (`agent-tag run --proxy`, `agent-tag wrap --proxy`; 14.5), and checked by a
**gateway** (14.6), a reverse proxy in front of the model providers, or an authorization hook of
a gateway that already exists. The sidecar and the gateway are the only parts of agent-tag that
carry network traffic of the agent.

### 14.2 Device keys and delegations

A **device key** is an Ed25519 key pair that identifies a machine to its owner. The reference CLI
creates it with `agent-tag device init` as `device/device.key` (the private key file of section
3, mode `0600`) and `device/device.pub` in the store. There is no way to replace it in place: a
new device key makes every delegation of the old one useless, so the user removes the file first.
A device key is not an owner key: a delegation whose device key is the key that signs it is
invalid (personal mode needs no delegation).

A **device delegation** is a compact JWS (section 4.2) signed by the owner key. Its header is
exactly `{"alg":"EdDSA","typ":"agent-tag-delegation+jwt","kid":"<owner fingerprint>"}`; a
verifier MUST NOT accept it as a tag or a launch certificate, nor those as a delegation. Payload
members, in this order:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1` |
| `id` | string | yes | `agd_<owner fingerprint>_<16 hex>` |
| `kid` | string | yes | the owner key's fingerprint, equal to the header `kid` and to the fingerprint in `id` |
| `hosts` | array | yes | 1 to 32 host names the device may certify launches on; same syntax and matching as the `hosts` of a tag (section 6.1) |
| `tags` | array | no | format 2 tag ids of this owner key the device may certify, at most 256; absent means every tag of the key |
| `iat`, `exp` | integer | yes | Unix seconds, `exp` greater than `iat` |
| `cnf` | object | yes | `{"jwk": <public key JWK of the device key>}` (RFC 7800); the JWK `kid` is the device key's fingerprint |

The JWK is the format of section 11.2. A verifier checks a delegation like a tag: structure,
trusted `kid`, signature, time as in section 4.4 (the issue time with 5 minutes of clock skew,
expiry), and then that it is not revoked. Delegations are public material in the same way as tags
(section 12): they carry no secret, but name the hosts and tags of the owner.

**Revocation.** The delegation id is revoked like a tag id: the `delegations` member of the
owner's revocation list (section 5) lists it, and `agent-tag revoke agd_...` adds it. A launcher
skips a revoked delegation when it chooses the signer (14.5), and a gateway that has the list refuses every
request whose launch certificate names the delegation (`delegation-revoked`, 14.6), also for
certificates already issued. The sidecar does not look at revocations again while a launch runs:
a gateway that does not have the list accepts such a certificate until its own expiry, at most
24 hours (14.3).

### 14.3 Launch certificates

A **launch certificate** is a compact JWS with the `typ` `agent-tag-launch+jwt`, signed by the
device key (in personal mode, by the owner key). The header is `{"alg":"EdDSA","typ":"agent-tag-launch+jwt","kid":"<signer fingerprint>"}`. Payload
members, in this order:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1` |
| `kid` | string | yes | fingerprint of the signing key, equal to the header `kid` |
| `tag` | string | yes | the format 2 tag id |
| `launch_id` | string | yes | 32 lowercase hex characters: the launch id of the marker and the launch log (section 7.2, 7.5) |
| `host` | string | yes | host name of the launch |
| `launch` | string | yes | `run` or `wrap`: the launch mode |
| `delegation` | string | no | the delegation id; absent means personal mode, where a valid certificate's `kid` is the tag's own key (a gateway refuses an absent `delegation` with another `kid` as `undelegated-device`) |
| `iat`, `exp` | integer | yes | Unix seconds; `exp` minus `iat` is at most 24 hours |
| `cnf` | object | yes | `{"jwk": <public key JWK of the per-launch key>}` |
| `chain` | string | no | for a launch under delegation receipts (section 17): the chain hash (17.5), 64 lowercase hex characters |

A launcher MUST NOT issue a certificate that outlives the tag, the delegation or, with `chain`,
the last receipt of the chain. The reference
sidecar issues certificates of 1 hour by default (`--proxy-cert-ttl`, 1 minute to 24 hours),
and renews them while the launch runs, with the same per-launch key and the same launch id (14.5).
Because the certificate is short-lived, a lost certificate and a revoked delegation both end
within hours without any revocation list reaching the gateway; the tag's own revocation and the
delegation's (section 5) are checked on every request.

### 14.4 Request signature profile

A launch proof signs requests with HTTP Message Signatures (RFC 9421), Ed25519 only, under these
rules.

| Rule | Value |
| --- | --- |
| Label | `agent-tag` |
| Covered components | exactly `("@method" "@target-uri" "content-digest")`, in this order |
| Parameters, in this order | `created` (integer, Unix seconds), `nonce` (32 lowercase hex characters, 128 random bits), `keyid` (the per-launch key's fingerprint), `alg="ed25519"`, `tag="agent-tag"` |
| `expires` | not sent; a verifier that receives it checks it |
| Content-Digest | `sha-256=:<base64 of the SHA-256 of the body>:` (RFC 9530), always, also for an empty body |
| `@target-uri` | the absolute URI of the request as the gateway receives it: the scheme and host (with the port, if any) of the gateway, then the request target in origin form exactly as sent, escaped path and query |
| Signature | the 64 byte Ed25519 signature as a byte sequence |

The signature base is built as in RFC 9421 section 2.5: one line per covered component
`"<component>": <value>`, then the line `"@signature-params": <the serialized component list with
its parameters>`, joined by a line feed, no line feed at the end. `@method` is the method as sent.
A verifier builds the `@signature-params` line from the received `Signature-Input` member with
every parameter in the order received, including parameters it does not know, and the
canonical serialization of RFC 8941 section 4.1. Structured field values are parsed as in RFC 8941
section 4.2; several lines of one field are combined with `, `. Multiple signatures in the
fields are allowed; a verifier looks only at the member labelled `agent-tag`.

Example field values (the values of 14.8):

```
Signature-Input: agent-tag=("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"
Signature: agent-tag=:YFTt9ls1qRiSXjCy4laHgQURhI9q81c9bfG2nIgPjZEcN53K7ao7TKoT45yweKOhuDUZ0GX/eNpOp76HeBtECg==:
Content-Digest: sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:
```

The chain travels in three more request header fields:

| Field | Value |
| --- | --- |
| `Agent-Tag-Token` | the signed tag, the compact JWS (format 2 only) |
| `Agent-Tag-Delegation` | the device delegation; absent in personal mode |
| `Agent-Tag-Launch` | the launch certificate |

A gateway that wants the proof asks for it with `Accept-Signature` (RFC 9421 section 5.1) in its
401 answer: `agent-tag=("@method" "@target-uri" "content-digest");created;nonce;keyid;alg="ed25519";tag="agent-tag"`.

### 14.5 Sidecar behaviour

`agent-tag run --proxy <gateway URL>` and `agent-tag wrap --proxy <gateway URL>` start the
sidecar before the agent, after the tag and its bindings were checked. The gateway URL MUST be
`https`, or `http` for a loopback host. The tag MUST be a format 2 tag; a format 1 tag is
refused. The `--proxy-*` flags without `--proxy` are a usage error (exit code 2). Further flags: `--proxy-ca` (extra CA certificates for the
gateway, added to the system roots), `--proxy-cert-ttl`, `--proxy-listen` (a loopback address,
default `127.0.0.1:0`) and `--proxy-max-body` (default 64 MiB, in bytes or with a KiB, MiB or GiB suffix; larger bodies
get a 413). Installed delegations are the files `delegations/<id>.jws` of the store.

**Signer.** The sidecar uses, in this order: (1) a delegation installed on the device that
verifies with the machine's trust, is unexpired and not revoked, whose `kid` is the tag's key,
that covers the tag id and allows the host, and whose device key is this device's key (of several,
the latest `exp`); (2) otherwise personal mode, with the owner private key of the tag's key, and
a note on standard error; (3) otherwise the launch is refused (exit code 125) with a message that
names the tag and the host, and a `refused` launch log record. The per-launch key and the signer
key stay in memory.

**Address and path secret.** The sidecar listens on a loopback address. Its base URL is
`http://127.0.0.1:<port>/<secret>` with a random 128-bit `<secret>` (32 hex characters), which
the sidecar compares in constant time; a request whose path does not start with `/<secret>/` gets
404. The secret keeps other accounts of the machine from using the signature; it is in the
agent's environment, and on its command line where the user uses the placeholder below.

**Variables.** With `--proxy`, the agent's environment gets (replacing inherited values; without
`--proxy` the launcher leaves these variables alone):

| Variable | Value |
| --- | --- |
| `AGENT_TAG_PROXY` | the base URL |
| `ANTHROPIC_BASE_URL` | `<base>/anthropic` |
| `OPENAI_BASE_URL` | `<base>/openai/v1` |
| `GOOGLE_GEMINI_BASE_URL` | `<base>/gemini` |

Agents that do not read a variable can take the base from the command line: the launcher replaces
the literal text `{agent-tag-proxy}` in the agent's arguments with the base URL. For Codex,
`agent-tag run --proxy URL --tag T -- codex -c 'openai_base_url={agent-tag-proxy}/openai/v1'`.
The base URL, secret included, is then in the process list.

**Forwarding.** The sidecar removes the `/<secret>` prefix, appends the rest of the request target
(escaped path and query, unchanged) to the gateway URL (whose own path is kept as a prefix), reads
the whole body (up to the cap), computes the Content-Digest and signs the request (14.4). It sets
`Signature-Input`, `Signature`, `Content-Digest`, `Agent-Tag-Token`, `Agent-Tag-Launch` and, outside personal
mode, `Agent-Tag-Delegation`, and for a launch under delegation receipts `Agent-Tag-Receipts`: the
receipts, root to leaf, joined by commas (17.6). It first removes any `Signature`, `Signature-Input`, `Content-Digest`,
`Agent-Tag-*` and `X-Agent-Tag` fields the agent sent, the hop-by-hop fields, and `Forwarded` and
`X-Forwarded-*` (it adds none). All other fields (`Authorization`, `x-api-key`, session fields)
pass unchanged, and `Host` is the gateway's host.
The sidecar never adds `Accept-Encoding` and never decodes; the response, event streams
included, is passed through byte for byte and without buffering.

**Renewal.** The sidecar renews the launch certificate lazily, when less than a third of its
lifetime is left, with the same per-launch key and launch id and never past the expiry of the tag
or the delegation. When it cannot renew (the delegation or tag has expired),
it keeps using the current certificate while that is valid, and after its expiry it answers every
request with a 502 and a JSON error `agent-tag sidecar: ...` that names the reason. A body above the cap gets
a 413, and a path without the secret a 404. **It never forwards a request unsigned.** The sidecar
stops when the agent exits.

The `start` launch log record of a sidecar launch has the member `gateway`: the gateway URL
without its query (section 7.5). It is self-reported.

### 14.6 Gateway verification

A **gateway** is a reverse proxy that verifies the proof of each request, then forwards it to a
model provider (`agent-tag gateway`, and the public Go package `gateway` for programs that embed
the checks), or an authorization endpoint that an existing proxy calls for each request
(`agent-tag gateway --authz`, for Envoy `ext_authz` and similar hooks). The checks run in this
order; the first one that fails gives the verdict `claim-invalid` with the reason in brackets.

| Step | Check | Reason |
| --- | --- | --- |
| 1 | No `agent-tag` member in `Signature-Input` (also when the field is malformed: other systems' signatures are not claims) and none of the fields `Agent-Tag-Token`, `Agent-Tag-Launch`, `Agent-Tag-Delegation`, `X-Agent-Tag`: the verdict is `untagged`. This is decided before the trust is loaded | |
| 2 | The signature fields and the chain fields parse (a request with only `X-Agent-Tag` fails here: a bare header is a claim, not a proof); the covered components include `@method`, `@target-uri` and `content-digest`; `created`, `nonce` and `keyid` are present; `alg` is `ed25519` when present; `tag` is `agent-tag` | `malformed` |
| 3 | Content-Digest matches the body | `digest-mismatch` |
| 4 | `created` is within the last `max-age` (default 5 minutes) and not more than 60 seconds ahead; `expires`, when present, is in the future | `stale` |
| 5 | The tag (`Agent-Tag-Token`, format 2 only) verifies as in section 4.4 with the gateway's trust, revocations and the machine policy's freshness rule, with the certificate's `host` as the host; its `launch` binding, when present, allows the certificate's `launch` mode (a `launch` list with `run` allows a `run` certificate) | `unknown-tag`, `bad-signature`, `expired`, `not-yet-valid`, `revoked`, `binding-mismatch:host`, `binding-mismatch:launch`, `revocations-stale` (a tag that does not parse, or has format 1, is `malformed`; when the launch certificate does not parse, a host binding failure is not reported, so that step 6 reports `launch-cert-invalid`) |
| 6 | The launch certificate parses, and its `tag` is the tag's id | `launch-cert-invalid` |
| 7 | Signer of the certificate. Personal mode (no `delegation`): `kid` is the tag's key (otherwise `undelegated-device`) and the signature verifies with that trusted key (otherwise `launch-cert-invalid`); an `Agent-Tag-Delegation` field is ignored. Otherwise the delegation is present, parses with the trust, has the certificate's `delegation` as its id and the tag's key as its `kid`, is valid at the time, is not revoked, covers the tag id and allows the host, and its device key is the certificate's `kid` and verifies the certificate signature | `undelegated-device` (no delegation and a key that is not the tag's; or the delegation field absent, or for the wrong key, tag, host or device), `delegation-invalid`, `delegation-expired`, `delegation-revoked`, `launch-cert-invalid` (bad signature) |
| 8 | The certificate is valid now | `launch-cert-expired`, `launch-cert-invalid` (not yet valid) |
| 8a | Only when the certificate has `chain` (17.6): the `Agent-Tag-Receipts` field is present, its receipts hash to `chain`, and they verify as a chain under the tag (17.4) with the gateway's trust, revocations and status lists, with the certificate's `host` as the host. The leaf's routes are then enforced after verification (17.6) | `receipt-missing`, `receipt-chain-mismatch`, `receipt-malformed`, `receipt-untrusted-key`, `receipt-bad-signature`, `receipt-expired`, `receipt-not-yet-valid`, `receipt-revoked`, `receipt-host`, `receipt-status-unusable`, `receipt-widened`, `receipt-outlives-parent`, `receipt-principal-changed`, `receipt-depth-exceeded`, `receipt-parent-mismatch` |
| 9 | `keyid` is the fingerprint of the certificate's per-launch key, and the request signature verifies with it over the reconstructed message | `signature-invalid` |
| 10 | The pair (per-launch key, nonce) was not seen within `max-age` plus 60 seconds; it is recorded only after step 9 succeeded | `replay`, `nonce-cache-full` |

A request that passes has the verdict `verified` when the tag's key is one of the gateway's own
keys (`--me`, by default the owner keys of its store) or when it has none, as in section 13.3, and
`other-owner` otherwise; `mine` in the log (logged only for these two verdicts) tells which. The
reference CLI refuses to start when the trust cannot be loaded; when a later reload fails, every
request that carries a proof is `claim-invalid` (`verifier-unavailable`) until a reload succeeds
(an untagged request stays `untagged`).
The nonce cache is in memory, pruned by time and bounded (`--max-nonces`, default 1,000,000);
when it is full, requests fail closed.

The gateway computes `@target-uri` from its public URL when given (`--public-url`), otherwise
from the scheme of the connection (`https` for TLS), the `Host` field and the request target as
received.

**Modes.**

| Mode | Behaviour |
| --- | --- |
| `observe` | every request is forwarded; the verdict is logged |
| `require` | `untagged` gets 401 with `Accept-Signature` (14.4); `claim-invalid` gets 403; `nonce-cache-full` and `verifier-unavailable` get 503 |

Other status codes, in both modes: 404 for a path that matches no route (verification runs first,
so the verdict is logged), 400 for a path with a `.` or `..` segment, 413 for a body above
`--max-body` (default 64 MiB; read before verifying, so no verdict is logged), 502 when the
upstream cannot be reached. Their codes are `agent_tag_no_route`, `agent_tag_bad_path`,
`agent_tag_body_too_large` and `agent_tag_upstream_error`. A refusal has a JSON body that
Anthropic and OpenAI style clients both show:

```
{"type":"error","error":{"type":"permission_error","code":"agent_tag_<reason>","message":"agent-tag gateway: <verdict> (<reason>): <detail>"}}
```

where the `code` has the characters `-` and `:` of the reason replaced by `_` (the verdict name
stands in for the reason when there is none, so an untagged refusal has the code
`agent_tag_untagged`).

**Tool scope on the route.** For a request with a valid proof the gateway holds the route against the tool scope
(6.8) of the tag, and of the leaf receipt of a launch under receipts, by the two matchers it can see: `hosts`
judges the host of the route's upstream, and `mcp_servers` judges the server of a route whose prefix is
`/mcp/<server>/`. The other matchers judge tool calls, which a gateway does not see. A request outside the scope
is refused in `require` mode with 403 and the reason `tool-scope` (the rule is the matcher, for example
`hosts.allow`); in `observe` mode it is forwarded, and logged with `scope_route` `deny` (14.7). The
authorization endpoint knows no upstream and judges only the MCP server of the path.

**Stripping.** In both modes and for every verdict, the request that goes upstream carries no
`Signature`, `Signature-Input`, `Content-Digest`, `Agent-Tag-*` or `X-Agent-Tag` field and no
hop-by-hop field, and no `Forwarded` or `X-Forwarded-*` field (the gateway adds none); `Host` is the
upstream's. Every other field passes unchanged, and so does the
response, which is flushed as it arrives. In authorization mode the endpoint answers 200 and
lists the fields in `x-envoy-auth-headers-to-remove` for the proxy to remove.

**Routes.** `--route <prefix>=<upstream URL>`, repeatable. A prefix starts and ends with `/`; the
longest match wins; the prefix is removed and the rest is appended to the upstream path. The
upstream is `https`, or `http` for a loopback host. Without a route the gateway uses
`/anthropic/` (`https://api.anthropic.com`), `/openai/` (`https://api.openai.com`) and `/gemini/`
(`https://generativelanguage.googleapis.com`), which match the sidecar's variables (14.5).

### 14.7 Gateway log

A gateway writes one JSON object per request to its log (`--log`, standard output by default;
files with mode `0600`). Members without a value are omitted; readers ignore members they do not
know.

| Member | Meaning |
| --- | --- |
| `v` | `1` |
| `time` | RFC 3339 UTC with fractional seconds, when the request arrived |
| `gateway` | the gateway's host name |
| `mode` | `observe`, `require`, `authz-observe` or `authz-require` |
| `decision` | `forwarded`, `rejected`, `allowed`, `denied` or `error` |
| `status` | the HTTP status returned to the client |
| `verdict`, `reason`, `detail`, `mine` | as in 14.6; `reason` is empty for `untagged`, `mine` is present only for `verified` and `other-owner`; absent when no verification ran (413, unreadable body) |
| `method`, `path` | the method and the path, without the query |
| `route`, `upstream` | the route prefix and the upstream base URL |
| `remote` | the client address |
| `policy`, `policy_rule`, `policy_reason` | with a gateway policy (14.10), for a request with a valid proof: `allow` or `deny`; the id of the rule that decided (empty when no deny rule matched and the policy has no allow rules, or when no allow rule matched); the reason of a denial. A `deny` of an `observe` gateway is logged and not enforced |
| `quota`, `quota_rule`, `quota_limit`, `quota_use`, `retry_after` | with gateway quotas (14.11), for a request with a valid proof that a quota rule matches: `ok` or `exceeded`; the rule that is used up and which limit (`requests` or `tokens`); a list with, for each rule that applied, `rule`, `requests_left`, `rpm`, `tokens_used` and `tokens_limit`; the seconds a refused client was told to wait. An `exceeded` of an `observe` gateway is logged and not enforced |
| `tokens_in`, `tokens_out`, `usage` | for a request a token quota applies to: the tokens read from the usage object of the response, and `usage` `read` or `unknown` |
| `deny_reason`, `deny_rule` | the reason (14.11) of a request the gateway answered itself with an error, and the policy or quota rule that decided |
| `upstream_identity` | `header`, `body` or `header,body`: how the verified identity was passed upstream (14.11) |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose` | from the tag, when it parsed (also for `claim-invalid`) |
| `launch_id`, `launch`, `host`, `device`, `delegation`, `launch_key` | from the launch certificate, when it parsed; `device` is the fingerprint of the key that signed it (the owner key in personal mode) |
| `scope_route`, `scope_matcher`, `scope_by` | `allow` or `deny` when the tool scope of the tag or of the leaf receipt (6.8) restricts `hosts` or `mcp_servers` and the route of the request was judged against it, the matcher that refused it (`hosts.allow`, `mcp_servers.deny`) and whose scope it is (`tag`, `receipt <id>`). A `deny` of an `observe` gateway is logged and not enforced |
| `receipt`, `chain`, `chain_depth`, `sub_agent`, `receipt_route` | for a launch under delegation receipts (17.6): the id of the leaf receipt, the chain hash, the number of receipts, the sub-agent's name, and `allow` or `deny` for the request path against the leaf's routes (absent when the leaf has none). A `deny` of an `observe` gateway is logged and not enforced |
| `session_id` | the first present field of `--session-header` (by default `x-claude-code-session-id`, `session-id`, `session_id`) |
| `request_bytes`, `response_bytes`, `duration_ms` | sizes and duration |
| `seq`, `prev` | the record's number in the log's hash chain and the SHA-256 of the previous line (section 7.7); set when the gateway writes a chain, which `agent-tag gateway` does |

A gateway MUST NOT log bodies, `Authorization`, API keys or the tag token.

### 14.8 Worked example

Keys, from seeds of 32 consecutive bytes: the owner key is the key of section 4.5 (seed
`00` to `1f`, fingerprint `56475aa75463474c0285df5dbf2bcab7`); the device key has the seed `40`
to `5f`; the per-launch key has the seed `60` to `7f`. The tag is the section 4.5 tag, id
`agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef`.

```
device key       agent-tag-public-key-v1 JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0
fingerprint      03396219237f75a64f12aeb7f39723ab
per-launch key   agent-tag-public-key-v1 F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U
fingerprint      68894d58f18f2c34d49eb2f4b110e042
```

Delegation `agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210`, signed by the owner key.
Header:

```
{"alg":"EdDSA","typ":"agent-tag-delegation+jwt","kid":"56475aa75463474c0285df5dbf2bcab7"}
```

Payload:

```
{"v":1,"id":"agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210","kid":"56475aa75463474c0285df5dbf2bcab7","hosts":["build-1.example.com"],"tags":["agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"],"iat":1800000000,"exp":1802592000,"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0","kid":"03396219237f75a64f12aeb7f39723ab","alg":"EdDSA","use":"sig"}}}
```

Delegation JWS:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1kZWxlZ2F0aW9uK2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFnZF81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN19mZWRjYmE5ODc2NTQzMjEwIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInRhZ3MiOlsiYWd0Ml81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18wMTIzNDU2Nzg5YWJjZGVmIl0sImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODAyNTkyMDAwLCJjbmYiOnsiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiSlVPNUxfRUpWUkZIYXR5RGFkdHQzSk0yWmFFWmVOMmhRRTdoQm15cFZaMCIsImtpZCI6IjAzMzk2MjE5MjM3Zjc1YTY0ZjEyYWViN2YzOTcyM2FiIiwiYWxnIjoiRWREU0EiLCJ1c2UiOiJzaWcifX19.U5rDRBhTcOi1IEZoa2zG7JyqSRtRv-gaz-ulz8X0g3Gdu55TJXGth2ZUZtkmR819w5PqVYbW9DJke5DTED_YCw
```

Launch certificate, signed by the device key (launch id `00112233445566778899aabbccddeeff`, mode
`run`). Header:

```
{"alg":"EdDSA","typ":"agent-tag-launch+jwt","kid":"03396219237f75a64f12aeb7f39723ab"}
```

Payload:

```
{"v":1,"kid":"03396219237f75a64f12aeb7f39723ab","tag":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","launch_id":"00112233445566778899aabbccddeeff","host":"build-1.example.com","launch":"run","delegation":"agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210","iat":1800000100,"exp":1800003700,"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U","kid":"68894d58f18f2c34d49eb2f4b110e042","alg":"EdDSA","use":"sig"}}}
```

Launch certificate JWS:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1sYXVuY2grand0Iiwia2lkIjoiMDMzOTYyMTkyMzdmNzVhNjRmMTJhZWI3ZjM5NzIzYWIifQ.eyJ2IjoxLCJraWQiOiIwMzM5NjIxOTIzN2Y3NWE2NGYxMmFlYjdmMzk3MjNhYiIsInRhZyI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsImxhdW5jaF9pZCI6IjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZmIiwiaG9zdCI6ImJ1aWxkLTEuZXhhbXBsZS5jb20iLCJsYXVuY2giOiJydW4iLCJkZWxlZ2F0aW9uIjoiYWdkXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3X2ZlZGNiYTk4NzY1NDMyMTAiLCJpYXQiOjE4MDAwMDAxMDAsImV4cCI6MTgwMDAwMzcwMCwiY25mIjp7Imp3ayI6eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkYwVlR0RmJkMzhhUWpzcXh3UUgtYXJJZUs2b0dGM2xiZlVPbU5JS1pQOVUiLCJraWQiOiI2ODg5NGQ1OGYxOGYyYzM0ZDQ5ZWIyZjRiMTEwZTA0MiIsImFsZyI6IkVkRFNBIiwidXNlIjoic2lnIn19fQ.pRUVEBRDsQa7zsMevVpoJMpp1ijaLBZTeqZYMSF8PhaYVBgtEPgPJtx5uCk0Tg-YZzvGWUjrcwfvjUBMfZkYDw
```

Request (the body is the 88 bytes below, with no line feed at the end), created `1800000200`,
nonce `000102030405060708090a0b0c0d0e0f`, `keyid` the per-launch fingerprint:

```
POST https://gateway.example.com/anthropic/v1/messages?beta=true
{"model":"example-model","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}
```

Content-Digest:

```
sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:
```

Signature base:

```
"@method": POST
"@target-uri": https://gateway.example.com/anthropic/v1/messages?beta=true
"content-digest": sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:
"@signature-params": ("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"
```

Signature-Input:

```
agent-tag=("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"
```

Signature:

```
agent-tag=:YFTt9ls1qRiSXjCy4laHgQURhI9q81c9bfG2nIgPjZEcN53K7ao7TKoT45yweKOhuDUZ0GX/eNpOp76HeBtECg==:
```

This vector is checked by the test `TestSpecVectorLaunchProof` in `internal/httpsig`. The
implementation of 14.4 also reproduces the Ed25519 test case of RFC 9421 Appendix B.2.6.

### 14.9 Relation to other standards

- **HTTP Message Signatures (RFC 9421), Content-Digest (RFC 9530).** The request signature is a
  plain RFC 9421 signature, so any conforming library can verify it with the per-launch key from
  the certificate. The profile of 14.4 stays inside what such libraries accept: the parameters
  `created`, `nonce`, `keyid`, `alg` and `tag` and the components `@method`, `@target-uri` and
  `content-digest`.
- **Web Bot Auth** (draft-ietf-webbotauth-httpsig-protocol). It also signs with `keyid` and `alg`
  and covers `@target-uri` (or `@authority`) with `created`, and asks for a Content-Digest when a
  body is covered. agent-tag differs in `tag` (`agent-tag`, where Web Bot Auth requires
  `web-bot-auth`), in sending no `expires`, in requiring a `nonce`, and in how the key is found:
  Web Bot Auth publishes a key directory that the `Signature-Agent` field points to, while
  agent-tag carries the key in the signed launch certificate. An agent-tag proof is therefore
  not a Web Bot Auth signature. What an owner publishes in Web Bot Auth's form is the keys that
  certify launch keys: the key directory of section 15.5.
- **WIMSE workload-to-workload HTTP signatures** (draft-ietf-wimse-http-signature). That profile
  must not use `keyid` or `alg` (the key and algorithm come from the workload identity token),
  does not use `@target-uri`, requires `expires` and the `wimse-aud` parameter, and has its own
  `tag`. An agent-tag proof keeps `keyid`, `alg` and `@target-uri`, and sends no `wimse-aud`,
  so it is not a profile of WIMSE and a WIMSE verifier rejects it. It maps onto it:
  the launch certificate plays the role of the workload identity token (a short-lived JWS signed
  by a trusted issuer that carries the workload's public key in `cnf.jwk`), and the per-launch
  key is the workload key.
- **Agent Passport** (draft-le-agent-passport-03) binds an agent's public key to its accountable
  controller and to a digest of its build, with EdDSA JWTs and RFC 9421 signed requests. It is the
  closest match in meaning: the tag and the launch certificate play the roles of the controller
  statement and of the key binding, with the same signature algorithm and `typ`-separated JWS.
  Section 15.3 maps a tag and a launch onto its claim set, and `agent-tag export` renders and
  checks it. The request profile of the draft (`Agent-Passport` header, `"@authority"` covered,
  `expires`, `tag` `agent-passport`) is not what the sidecar sends; section 14.4 stays the launch proof.

The drafts named here may change. Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01) and Agent
Passport (-03) were read on 2026-12-05, WIMSE (-09) in November 2026.

### 14.10 Gateway operations

These are the operational interfaces of the reference gateway. A gateway is conformant without them,
but a deployment that scrapes or probes it can rely on them.

**Probes.** `GET /healthz` answers `200 ok` while the process serves requests. `GET /readyz`
answers `200 ready`, or `503 not ready: ...` while the gateway drains for shutdown and while the
trust cannot be loaded (a gateway in that state refuses proofs as `verifier-unavailable`). The
bodies are plain text with no detail. They are served on the gateway's listener, or on the
`--ops-listen` listener when one is given (then only there; with `--authz` only there).

**Metrics.** `GET /metrics` serves the Prometheus text format 0.0.4: `agent_tag_gateway_requests_total`
by `verdict`, `owner`, `route` and `decision`; the histogram
`agent_tag_gateway_request_duration_seconds` by `route`;
`agent_tag_gateway_verification_failures_total` by `reason`;
`agent_tag_gateway_policy_denials_total` by `rule`, `reason` and `enforced`; gauges for requests in
flight, the trust and the policy; reload and log counters. The `owner` label is set only for a
valid proof (never from the claims of a failed one) and is bounded to 256 distinct values, the
rest being `_other`. Because the owner names are in it, the endpoint is not served on a
non-loopback gateway listener unless `--ops-listen` is given.

**Reload.** `SIGHUP`, a flag file (`--reload-file`) or `POST /reload` on a loopback ops listener
reload the trust, the policy and the log file. A failed trust load makes the gateway not ready; a
failed policy load keeps the previous policy.

**Policy.** A JSON file (`{"version":1,"deny":[...],"allow":[...]}`) decides, for a request with a
valid proof in `require` mode, whether the owner, agent, kind and purpose of the tag may use the
path: deny rules first, then, if there are allow rules, one must match. A refusal is `403` with the
error code `agent_tag_policy_denied`. The file format and matching rules are in
[gateway.md](gateway.md#policy).

### 14.11 Quotas, structured refusals and upstream identity

These are optional features of the reference gateway; a gateway is conformant without them.

**Quotas.** The policy file (14.10) may have a member `quotas`: a list of rules with an `id` and the
matchers of a policy rule, plus `tags` (tag ids). A rule sets `per` (`tag`, `owner`, `purpose` or
`all`: whose usage a bucket counts) and at least one of `requests_per_minute` (with an optional
`burst`, default the rate) and `tokens_per_day`. A request with a valid proof counts against every
rule that matches it. The request limit is a token bucket: capacity `burst`, refill
`requests_per_minute` per minute, one taken per admitted request. The token limit is the sum of the
tokens of the responses to the requests of the subject on a UTC day, where a response's tokens are
`prompt_tokens + completion_tokens`, `input_tokens` (with Anthropic's cache creation and read
tokens) `+ output_tokens`, or Gemini's `promptTokenCount + toolUsePromptTokenCount` and
`candidatesTokenCount + thoughtsTokenCount` (the larger of that and `totalTokenCount` minus the
input), taken from the `usage` object of a non-streamed response, or from the latest usage
event of a stream. A request is refused when a bucket is empty or the day's tokens have reached
the limit; the request whose response crosses the limit is not interrupted. A `require` gateway
answers a refused request with `429`, the reason `quota-exceeded` and a `Retry-After` of whole
seconds; an `observe` gateway forwards it and logs `quota` `exceeded`. A refused request is not
counted in any bucket.

**Structured refusals.** Every answer a gateway gives itself carries the field
`Agent-Tag-Deny-Reason` and a JSON body

```
{"type":"error","error":{"type":T,"code":"agent_tag_R","message":M},"verdict":V,"reason":R,"rule":RULE,"fix":F}
```

where `R` is the reason (a verification reason of 14.6, or `untagged`, `policy-denied`,
`quota-exceeded`, `no-route`, `body-too-large`, `body-unreadable`, `bad-path`, `upstream-error`),
`error.code` is `agent_tag_` followed by `R` with `-` and `:` replaced by `_`, `V` is the
verification verdict or `none`, `RULE` is the id of the policy or quota rule that decided (omitted
when none did) and `F` is advice, or the operator's `message` of the rule. `error` is the object
that Anthropic- and OpenAI-shaped clients print.

**Upstream identity.** A gateway started with an upstream identity option adds, to the request it
forwards for a request with a valid proof, and only then, the fields `Agent-Tag-Verified-Owner`
(the owner, with `%XX` for bytes other than printable ASCII and `%`), `Agent-Tag-Verified-Tag` (the
tag id) and `Agent-Tag-Launch` (the launch id), and/or sets the end-user member of the JSON body to
the tag id: `user` and `safety_identifier` of OpenAI chat completions, completions and responses
requests, `metadata.user_id` of Anthropic messages requests. A gateway MUST remove every `Agent-Tag-*`
field of the client first. The signature covers the request as the client sent it; the rewritten
request is a different message and carries no proof.

## 15. Standards interop

This section maps agent-tag onto four standards efforts that name the same problem: who is
accountable for this agent. It adds no new format to the tag. Everything here is derived from a tag
or from the public keys of its owner, and none of it has run against a relying party: the drafts
have no deployed verifiers yet. The reference CLI is checked against the test vectors below and,
for the digest and thumbprint arithmetic, against independent computations (OpenSSL and Python).

### 15.1 Status of what is mapped

| Standard | Read | Used for |
| --- | --- | --- |
| Agent Passport, draft-le-agent-passport-03 (individual submission, expires 2027-06-08) | 2026-12-05 | claim set, section 15.3 |
| Web Bot Auth key directory, draft-ietf-webbotauth-httpsig-protocol-01, section 5.5 and appendix B | 2026-12-05 | key directory, sections 15.5 and 15.6 |
| A2A Agent Card signatures, A2A v1.0 section 8.4 and the reference library `github.com/a2aproject/a2a-go/v2` v2.9.0, `a2acrypto` | 2026-12-06 | Agent Card signing, section 15.8 |
| Signature Agent Card, draft-meunier-webbotauth-registry-04 (individual submission, October 2026); OAuth Client ID Metadata Document, draft-ietf-oauth-client-id-metadata-document-03 (November 2026) | 2026-12-06 | Signature Agent Card, section 15.8 |
| SPIFFE ID specification; Microsoft Entra Agent ID (agent identity: a service principal subtype, with a blueprint) | 2026-12-05 | links, section 15.2 |
| OpenTelemetry GenAI semantic conventions, `open-telemetry/semantic-conventions-genai` (stability "development") | 2026-12-05 | resource attributes, section 7.3 |
| Token Status List, draft-ietf-oauth-status-list-21 (RFC-to-be 10100, AUTH48 since 2026-12-03) | 2026-12-06 | status list, section 5.1; the `status` claim of section 15.3 |
| JSON Canonicalization Scheme, RFC 8785; JWK thumbprint, RFC 7638 and RFC 8037; Content-Digest, RFC 9530 | | digests and key ids |

### 15.2 Identity links

The tag's `links` member (section 6.5) carries the agent's ids in other identity systems. These
names are recognized:

| Link | Value | Checked |
| --- | --- | --- |
| `spiffe_id` | a workload SPIFFE ID, `spiffe://<trust domain>/<path>` | trust domain of lowercase letters, digits, `.`, `-` and `_`; no port, user info, query or fragment; at least one path segment; segments non-empty, not `.` or `..`, of letters, digits, `.`, `-` and `_`; at most 2048 bytes |
| `entra_agent_id` | the object id of the agent's Microsoft Entra agent identity | a GUID in 8-4-4-4-12 form |
| `entra_blueprint_id` | the object id of the agent identity blueprint it was created from | a GUID |
| `entra_tenant_id` | the id of the Entra tenant | a GUID |

The check is of shape only. The owner signed the link; nobody asked SPIRE or Entra whether the id
exists or belongs to this agent, and a verifier MUST NOT treat a link as proof of the other
system's identity. `agent-tag issue --spiffe-id` and `--entra-agent-id` write the two main links
and refuse a value of the wrong shape. `verify`, `scan` and `reconcile` show them (the first
two as `spiffe:` and `entra:` lines, `reconcile --format md` as the section "Linked identities")
and mark a value of the wrong shape "not valid". They are shown for verified agents only: the
links of a claim that does not hold are the claimer's words.

A link has a state: `claimed`, `verified` or `mismatch`. A launcher that is given an identity token
verifies it offline (a compact JWS, [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), against a JWKS
or SPIFFE bundle file that is never fetched; EdDSA, ES256, ES384, RS256, RS384, RS512 and PS256 only;
`none` and the HMAC algorithms are refused, and the signature is checked before any claim is read) and
compares its subject with the link: `verified` when the token names the link's value, `mismatch` when
it names another value or does not verify, `claimed` when no token was given. A verifier MUST NOT show
`verified` for a link that it did not check against a token itself; `reconcile` shows what the launch
log says as "verified at launch". The member `identity` (section 6.9) makes a launcher that reads it
refuse a launch without a `verified` link. The Agent Passport extension `agent_tag.identity_link` is
`verified` or `mismatch` only when a token decided it.

### 15.3 Agent Passport claim set

`agent-tag export passport` renders a tag, and optionally one launch of it, as the claim set of an
Agent Passport, and `--sign` signs it with the owner key as the draft's JWT: header
`{"alg":"EdDSA","typ":"agent-passport+jwt","kid":"<fingerprint of the owner key>"}`. The mapping:

| Claim | Value |
| --- | --- |
| `iss` | `--issuer`: the HTTPS URL of the issuer, without query or fragment |
| `sub` | the JWK thumbprint URI (RFC 9278) of the holder key: `urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>` |
| `cnf` | `{"jwk": {"kty":"OKP","crv":"Ed25519","x":...}}` of the holder key: `--holder`, by default the owner key (personal mode of section 14.2). The per-launch key is not used: it lives in the sidecar's memory only |
| `agent_controller` | `--controller`: an HTTPS origin, no path |
| `agent_build.model` | `--model`: `vendor/model-id`. agent-tag does not know the model, so it is required |
| `agent_build.config` | digest of the configuration object (below) |
| `agent_build.tools` | `--tool <id>[=sha256:<hex> or a file]`: the id and, optionally, the digest of the tool attestation |
| `agent_build.code` | with `--launch <launch id>`: the SHA-256 of the executable recorded in the launch log, as a Digest Object |
| `agent_aliases` | `agent-tag:<tag id>`, then the `spiffe_id` link as it is, then `entra-agent-id:<guid>` in lowercase. Links of the wrong shape are left out. The draft defines no alias syntax, and aliases are informational |
| `iat`, `exp`, `jti` | now; now plus `--ttl` (default 1 hour, at most 24 hours, the draft's limit) but not after the tag's `exp`; a random 128-bit value |
| `status` | the tag's `status` claim (section 5.1), as it is, when the tag has one: `{"status_list":{"idx":..,"uri":..}}`. It points at the tag's entry in the owner's Token Status List, so revoking the tag also turns the passport's status to `INVALID`; a relying party that checks status lists needs no agent-tag. Left out for a tag issued without a status claim |
| `agent_tag` | agent-tag's own claim, which a relying party ignores: `tag_id`, `kid`, `owner`, `agent`, `kind` and, with `--launch`, `launch_id`, `host` and `launch` (the launch mode). It joins a passport to the tag, the launch log and EDR telemetry |

A Digest Object is `{"alg":"sha-256","val":"<base64url without padding>"}`.

The configuration object is the policy of the tag: its `agent`, `owner`, `kind`, `purpose`,
`hosts`, `users`, `exe` and `launch` members, without those that are empty and without `id`, `iat`,
`exp`, `kid` and `links`, which differ between two issues of the same policy. `agent_build.config`
is the SHA-256 of its JCS form (RFC 8785). With `--config <file>` the digest is that of the
agent framework's own configuration object instead; the draft says it SHOULD include the system
instructions, the tool allow-list and the agent's own policy, which agent-tag cannot see. A
canonicalizer MUST refuse numbers that are not integers up to 2^53-1 instead of guessing the
ECMAScript number format; the reference one does. (The A2A Agent Card of section 15.8 is
canonicalized by another function that does implement that format.)

The build digest of the draft (section 4.3 there) is the SHA-256 of the JCS form of `agent_build`.

#### Worked example

The tag of section 4.5, the owner key of section 4.5, a holder key with seed `404142...5f` (the
bytes 0x40 through 0x5f), issuer `https://issuer.example.com`, controller `https://example.com`,
model `examplevendor/model-2026-09`, one tool `io.github.example/ledger-mcp`, a launch
`0123456789abcdef0123456789abcdef` on `build-1.example.com` in launch mode `run` of an executable
with SHA-256 `ab` x 32, now `1800000100`, one hour, and the `jti` `vector-jti-0001`.

Holder key thumbprint (RFC 7638 over `{"crv":"Ed25519","kty":"OKP","x":"JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"}`):

```
WeVHjIQTOLKu-P74oC-WL-MNn_sLM5CvrzuMjDFC3-s
```

JCS form of the tag's configuration object, and its SHA-256 as base64url:

```
{"agent":"release-bot","exe":["signer:Anthropic, PBC","sha256:abababababababababababababababababababababababababababababababab"],"hosts":["build-1.example.com"],"kind":"claude-code","launch":["run"],"owner":"Example Team","purpose":"cut releases","users":["uid:1000"]}
EbEuMtyPApD_CjcWDLKpzSJIdIp7gxJZcxo0V3FECuQ
```

Build digest (SHA-256 of the JCS form of `agent_build`, base64url):

```
4C8vzjwO3ZJaLJOLIAgB7amfQsXtBULO5HNRJYmXs1Q
```

Claim set, in the member order the reference CLI writes:

```
{"iss":"https://issuer.example.com","sub":"urn:ietf:params:oauth:jwk-thumbprint:sha-256:WeVHjIQTOLKu-P74oC-WL-MNn_sLM5CvrzuMjDFC3-s","cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"}},"agent_controller":"https://example.com","agent_build":{"model":"examplevendor/model-2026-09","config":{"alg":"sha-256","val":"EbEuMtyPApD_CjcWDLKpzSJIdIp7gxJZcxo0V3FECuQ"},"tools":[{"id":"io.github.example/ledger-mcp"}],"code":{"alg":"sha-256","val":"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"}},"agent_aliases":["agent-tag:agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","spiffe://example.com/agents/release-bot"],"iat":1800000100,"exp":1800003700,"jti":"vector-jti-0001","agent_tag":{"tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"release-bot","kind":"claude-code","launch_id":"0123456789abcdef0123456789abcdef","host":"build-1.example.com","launch":"run"}}
```

Passport, signed with the owner key:

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXBhc3Nwb3J0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVybjppZXRmOnBhcmFtczpvYXV0aDpqd2stdGh1bWJwcmludDpzaGEtMjU2OldlVkhqSVFUT0xLdS1QNzRvQy1XTC1NTm5fc0xNNUN2cnp1TWpERkMzLXMiLCJjbmYiOnsiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiSlVPNUxfRUpWUkZIYXR5RGFkdHQzSk0yWmFFWmVOMmhRRTdoQm15cFZaMCJ9fSwiYWdlbnRfY29udHJvbGxlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20iLCJhZ2VudF9idWlsZCI6eyJtb2RlbCI6ImV4YW1wbGV2ZW5kb3IvbW9kZWwtMjAyNi0wOSIsImNvbmZpZyI6eyJhbGciOiJzaGEtMjU2IiwidmFsIjoiRWJFdU10eVBBcERfQ2pjV0RMS3B6U0pJZElwN2d4SlpjeG8wVjNGRUN1USJ9LCJ0b29scyI6W3siaWQiOiJpby5naXRodWIuZXhhbXBsZS9sZWRnZXItbWNwIn1dLCJjb2RlIjp7ImFsZyI6InNoYS0yNTYiLCJ2YWwiOiJxNnVycTZ1cnE2dXJxNnVycTZ1cnE2dXJxNnVycTZ1cnE2dXJxNnVycTZzIn19LCJhZ2VudF9hbGlhc2VzIjpbImFnZW50LXRhZzphZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJzcGlmZmU6Ly9leGFtcGxlLmNvbS9hZ2VudHMvcmVsZWFzZS1ib3QiXSwiaWF0IjoxODAwMDAwMTAwLCJleHAiOjE4MDAwMDM3MDAsImp0aSI6InZlY3Rvci1qdGktMDAwMSIsImFnZW50X3RhZyI6eyJ0YWdfaWQiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyIsIm93bmVyIjoiRXhhbXBsZSBUZWFtIiwiYWdlbnQiOiJyZWxlYXNlLWJvdCIsImtpbmQiOiJjbGF1ZGUtY29kZSIsImxhdW5jaF9pZCI6IjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiaG9zdCI6ImJ1aWxkLTEuZXhhbXBsZS5jb20iLCJsYXVuY2giOiJydW4ifX0.-06_iWeTS7A69GwlYKLmqr3OTBUvNWVvGtKPFDcexBAMWjN9avodSacj2DiCK1QQf88b1NK1t602vlSsP899DQ
```

This vector is checked by `TestSpecVector` in `internal/passport`.

### 15.4 Verifying a passport back

`agent-tag export verify <passport>` takes a passport or an unsigned claim set (a file, `-` or the
token) and runs the draft's validation steps (section 4.6 there) that need no network, then joins
the passport to this machine's trust. Each check is `ok`, `fail` or `skip`; the command exits 1
when one fails, and a skipped check is not a pass.

| Check | What it does |
| --- | --- |
| `header` | `typ` is `agent-passport+jwt`, `alg` is `EdDSA`, a `kid` is present, no `crit` |
| `signature` | the `kid` is a key this machine trusts (keys, machine policy, pulled registries) and verifies the signature; an unsigned claim set fails |
| `claims` | `iss`, `sub`, `cnf`, `agent_controller`, `agent_build`, `iat`, `exp` and `jti` are present |
| `lifetime` | `exp` after `iat`, at most 24 hours apart, not expired, `iat` at most 60 seconds ahead |
| `holder-key` | `cnf.jwk` is an Ed25519 key, and its thumbprint equals `sub` |
| `issuer` | `iss` is an HTTPS URL, `agent_controller` an HTTPS origin |
| `build` | no `agent_build` member other than `model`, `config`, `tools` and `code` (the draft requires rejecting others), `model` is `vendor/model-id`, digests are well formed |
| `controller` | with `--controller-doc <file>` (the controller's `/.well-known/agent-controller` document, saved): `iss` equals `agent_controller` or is in its `issuers`. Without it the check is skipped: it needs the network |
| `tag` | when an `agent-tag:` alias names a tag: it verifies on this machine and is not revoked; the passport is signed by the tag's key; it does not outlive the tag; every `spiffe_id` and `entra_agent_id` link of the tag is an alias |
| `config` | the digest equals the digest of the tag's own policy; otherwise skipped, since it covers a configuration agent-tag cannot see |
| `status` | with a `status` claim and a status list of the claim's `uri` and the signing key that this machine holds (a pulled registry, the store, the machine policy's `statuslists/`, or `--status-list <file>`): the list covers `idx` and the entry is `VALID`; `INVALID` or `SUSPENDED` fails. Under a machine policy with `require_revocations` the list must also be fresh. Without such a list, or without a claim, the check is skipped: it never passes without having read a list |

The issuer metadata of the draft (`/.well-known/agent-passport-issuer`) is not fetched; trust is the
machine's, not the web's. The `kid` is the owner key's fingerprint, the same as in its registry's
`jwks.json`.

### 15.5 Key directory

`agent-tag publish` writes, next to the registry files, a key directory in the form of Web Bot
Auth's: `.well-known/http-message-signatures-directory` in the directory it publishes to. Served
at `https://<host>/.well-known/http-message-signatures-directory` with the media type
`application/http-message-signatures-directory+json`, it is the document a Web Bot Auth verifier
fetches from a `Signature-Agent` URL, and a gateway can fetch it to learn which keys certify launch
keys (section 14.3) without a registry client. It is a JWK Set (RFC 7517) of Ed25519 keys, written
as one line of JSON and a newline. Each key has:

| Member | Value |
| --- | --- |
| `kty`, `crv`, `x` | `OKP`, `Ed25519`, the key |
| `kid` | the RFC 7638 thumbprint of the key. Web Bot Auth requires it of a directory at the well-known URI, so that a verifier selects by `keyid` and can check the labelling |
| `use`, `alg` | `sig`, `EdDSA` |
| `nbf`, `exp` | for a device key: the delegation's `iat` and `exp` (Unix seconds). The owner key has none |
| `agent_tag_kid` | the key's fingerprint (section 3), the `kid` of launch certificates, delegations and tags |
| `agent_tag_role` | `owner`: signs tags, delegations and, in personal mode, launch certificates. `device`: signs launch certificates under a delegation |
| `agent_tag_delegation` | for a device key: the delegation id |

The first entry is the owner key; device keys follow, ordered by delegation id. A device key is
listed for every delegation the owner signed (`agent-tag delegate` keeps a copy in the owner's
store) that is not expired and not revoked by the owner's revocation list; publishing again
removes the key of a revoked or expired delegation. The directory is public material: it names no
host and no tag. Unknown members are ignored by verifiers, and a verifier MUST drop an entry
whose `nbf` is in the future or whose `exp` has passed, MUST refuse an entry whose `kid` is not
its thumbprint, and MUST refuse a key set with a private member (`d`).

The directory is deliberately not listed in the signed index (section 10.2): a path with a leading
dot is not an index path, and the index is what `pull` verifies. A gateway that discovers keys from
the directory trusts TLS to the host it fetched it from, as Web Bot Auth does;
one that needs the owner's signature on the keys uses the registry. Removing a key from the
directory deactivates it only when verifiers' cached copies expire (Web Bot Auth 5.5.2), so
revocation (section 5) stays the mechanism that is checked at launch; the directory is discovery.
A static host that serves the registry from a subdirectory serves the directory there, not at the
host's well-known URI; the `Signature-Agent` URL may name that path, but only the well-known URI
binds a key to a domain (Web Bot Auth section 4.5). Jekyll-based hosts (GitHub Pages) skip
dot-directories unless the site has a `.nojekyll` file.

### 15.6 Possession proof

Web Bot Auth recommends that a directory response carry an HTTP Message Signature per key that
proves possession and covers the authority, so that a copy served from another host is
recognizable (its appendix B). A static registry cannot sign per response, so
`agent-tag publish --authority <host[:port]>` signs the directory once, for the one host it will
be served from, and writes `.well-known/http-message-signatures-directory.headers`: the four header
lines a server sends with the file (`Content-Type`, `Content-Digest`, `Signature-Input`,
`Signature`), in the `Name: value` form, to copy into a web server's configuration or a hosting
service's headers file. Per appendix B:

- covered components `"@authority";req` and `"content-digest"` (RFC 9530, SHA-256 of the body);
- parameters `created` (the index's `iat`), `expires` (the index's `exp`), `keyid` (the thumbprint
  of the signing key), `alg` `ed25519` and `tag` `http-message-signatures-directory`;
- one signature, label `sig1`, by the owner key. Device keys are not the publisher's to sign
  with, so they have no proof ("SHOULD" in the draft, one signature per key).

The proof expires with the index; publishing again refreshes it, and publishing without
`--authority` deletes the headers file, because its digest would no longer match. The headers
file must be published together with the directory or not at all.

A verifier recomputes the signature base from the authority it connected to, the `Content-Digest`
it checked against the body and the `@signature-params`, and verifies with the key the `keyid`
names. It MUST refuse a `created` in the future or an `expires` that has passed.

#### Worked example

The owner key of section 4.5, a device key with seed `606162...7f`, the delegation
`agd_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef` valid from 1800000000 to 1802592000, and a
proof created at 1800000000 for seven days for `agents.example.com`. Thumbprints (RFC 7638):
owner `1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y`, device `HlHgCcjrhbeyw80VMef51yPwhyRqjiwLdwSLRqo7hSI`.

Directory (one line):

```
{"keys":[{"kty":"OKP","crv":"Ed25519","x":"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg","kid":"1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y","use":"sig","alg":"EdDSA","agent_tag_kid":"56475aa75463474c0285df5dbf2bcab7","agent_tag_role":"owner"},{"kty":"OKP","crv":"Ed25519","x":"F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U","kid":"HlHgCcjrhbeyw80VMef51yPwhyRqjiwLdwSLRqo7hSI","use":"sig","alg":"EdDSA","nbf":1800000000,"exp":1802592000,"agent_tag_kid":"68894d58f18f2c34d49eb2f4b110e042","agent_tag_role":"device","agent_tag_delegation":"agd_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"}]}
```

Signature base (the lines end without a trailing newline):

```
"@authority";req: agents.example.com
"content-digest": sha-256=:VvfwZzaFRhqF7ByLEGV6K6AqZegN4bobaFUY9ICvEro=:
"@signature-params": ("@authority";req "content-digest");created=1800000000;expires=1800604800;keyid="1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y";alg="ed25519";tag="http-message-signatures-directory"
```

Headers:

```
Content-Type: application/http-message-signatures-directory+json
Content-Digest: sha-256=:VvfwZzaFRhqF7ByLEGV6K6AqZegN4bobaFUY9ICvEro=:
Signature-Input: sig1=("@authority";req "content-digest");created=1800000000;expires=1800604800;keyid="1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y";alg="ed25519";tag="http-message-signatures-directory"
Signature: sig1=:ZsSbetMU6ztIaUIn/4juMpWpEnbwcovFgYxsx5FhvW55qTqbi8oRd8y9Fe+i6XzIBIuLUJOfHTLMx1TnMN/KAg==:
```

This vector is checked by `TestDirectorySpecVector` in `internal/registry`. The signature has not
been checked with an independent RFC 9421 library (the response form with `;req` needs a request
context that the Python library used for section 14.8 does not take).

### 15.7 What this does not do

- No passport is accepted by anything: there is no relying party in this repository that consumes
  the draft's `Agent-Passport` header, and the sidecar does not send it (section 14.9).
- A passport is not stronger than the tag. Its `agent_build` claims, the model and the tool
  digests, are the exporting person's statement; agent-tag cannot see what model an agent runs.
  What agent-tag adds is the owner's signature over it and the joins of `agent_tag`.
- Links are not verified against SPIRE or Entra. A SPIRE workload-attestor bridge (the report's
  "Beyond v10") would be the mechanism that checks the SPIFFE ID.
- The directory is discovery over TLS, not a trust anchor, and the possession proof covers the
  owner key only.
- An Agent Card signature proves that a key this machine trusts signed the card, and that a tag of
  that key says the same agent and owner. It does not prove that the endpoint the card names
  (`supportedInterfaces`) is operated by that agent, and agent-tag does not call it.
- `card verify` reads no card from the network and no key set from a `jku` or a `jwks_uri`; a
  verifier that wants to fetch keys applies its own allowlist (the reference library's
  `JWKSKeyResolver` is one).
- No relying party is known to read the Signature Agent Card yet: the registry draft is an
  individual submission, and the `web_bot_auth` members are claims.

### 15.8 A2A Agent Card and Signature Agent Card

Two JSON documents that other parties already read name an agent and its keys. agent-tag signs
the first with the owner key and writes the second from a tag. Neither is part of the tag, and
neither makes a verifier trust anything it did not already trust.

#### Signing an A2A Agent Card

An A2A v1.0 Agent Card (a2a-protocol.org, section 8.4) carries detached JWS signatures (RFC 7515)
in its top-level `signatures` array, each `{"protected": ..., "signature": ...}`.
`agent-tag card sign <tag> --card <file>` adds one, as the specification and its reference
library (`a2acrypto`) define it:

- **Payload.** The card without its top-level `signatures`, in the RFC 8785 canonical form
  Numbers are written the way ECMAScript's Number-to-string does (RFC 8785 section 3.2.2.3): the
  shortest digits that read back to the same IEEE 754 double, plain form from 1e-6 up to 1e21 and an
  exponent form outside it (`1e+21`, `1.5e-7`), `-0` as `0`; `2.50` and `250e-2` are `2.5` in the payload.
  An integer above 2^53-1 is rounded to the double a JSON consumer reads, and a number outside the double
  range is refused. The vectors of RFC 8785 Appendix B are in the tests.
  Like the reference library, agent-tag signs the card as written: A2A asks the author to leave
  out members with default values (empty strings, arrays and objects) before canonicalizing, and
  only the author knows which `optional` members were set on purpose. `card sign` and `card verify`
  name the members that hold an empty value.
- **Protected header.** `{"alg":"EdDSA","kid":"<kid>","typ":"JOSE"}` with members in this order,
  and `"jku"` between `alg` and `kid` when `--jku` is given. `kid` is the RFC 7638 thumbprint of
  the owner key, the `kid` of its entry in the key directory (section 15.5). `jku` is information
  for readers; agent-tag writes it only when asked.
- **Signing input and signature.** `BASE64URL(protected) "." BASE64URL(payload)`, signed with
  Ed25519 (RFC 8032), the signature base64url without padding. Ed25519 is deterministic, so the
  same card, key and header give the same signature, and the same one the reference library gives.
- **Placement.** The signature goes into `signatures`, and the rest of the file is left as it
  was written. A signature with the same `kid` is replaced; others stay (A2A allows several, for
  key rotation).

`card sign` signs only for a tag that is valid and not revoked on this machine, with the key that
signed the tag, and only a card that says what the tag says: its `name` is the tag's `agent` and
its `provider.organization` the tag's `owner`, compared as strings.

#### Verifying an Agent Card

`agent-tag card verify <file>` checks every signature offline:

1. The protected header decodes to a JSON object with `alg` `EdDSA` and a non-empty `kid`, and no
   `crit`. Any other `alg`, `none` included, fails the signature.
2. `kid` names a key this machine trusts: the thumbprint of a trusted owner key, or its key id or
   fingerprint. **`jku` is never fetched.** The reference library says the same: "`jku` is passed
   for information only: implementations MUST NOT fetch a key from it to establish trust", because
   whoever forges a card also controls what its `jku` serves. A card whose `jku` points elsewhere
   verifies exactly when its `kid` names a key already trusted here.
3. The Ed25519 signature verifies over the payload of the card as it is now.
4. A valid, unrevoked tag of the signing key has the card's `name` as its agent and the card's
   `provider.organization` as its owner (or the tag named with `--tag` does, and was signed by the
   key that signed the card). The tag is looked up in this machine's tag store, or, for `--tag`,
   also in a pulled registry.

The command exits 1 when any check fails; a card with no signature fails. A card that repeats a
member name, at any depth, is refused before anything is checked: two parsers could read two
different cards from one signature.

#### Signature Agent Card

`agent-tag export sig-agent-card <tag> --client-id <url>` writes the JSON of a Signature Agent Card
(draft-meunier-webbotauth-registry-04, section 3). The draft builds it on OAuth client metadata, so
the same file is an OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03),
which is the client identity MCP 2026-07-28 prefers over dynamic client registration. Members, in
this order, those without a value left out:

| Member | Value |
| --- | --- |
| `client_id` | the URL the card is served from. HTTPS, no user information, a path other than `/`, no `.` or `..` segments, no fragment (CIMD section 3). A reader compares it to the URL it fetched, as a simple string |
| `client_name` | `--client-name`, default `<agent> (<owner>)` |
| `client_uri`, `logo_uri`, `contacts`, `redirect_uris` | from `--client-uri`, `--logo-uri`, `--contact`, `--redirect-uri` |
| `jwks_uri` | the key directory (section 15.5): `--jwks-uri`, default `/.well-known/http-message-signatures-directory` on the origin of `client_id`. The draft says a response at this well-known URI is a directory and carries its media type |
| `token_endpoint_auth_method` | `private_key_jwt`, written when `jwks_uri` is: the card holds no secret, and CIMD allows no shared-secret method |
| `web_bot_auth` | the object of draft section 3.2: `expected-user-agent`, `rfc9309-product-token`, `rfc9309-compliance`, `trigger` (`fetcher` or `crawler`), `purpose` (default: the tag's purpose), `targeted-content`, `rate-control`, `rate-expectation`, `known-urls`, `ips_uri` |

The card has `jwks_uri` and never `jwks` (the draft forbids both), holds no private key and no
`client_secret`. Every `web_bot_auth` member is the owner's claim; the draft says so, and nothing
here checks it. `export` refuses a card the two drafts would refuse, and `publish` validates one it
is given in the same way (`internal/card`, `CheckSigAgent`).

`agent-tag publish --sig-agent-card <file>` places the card in the registry directory beside the
key directory, as `.well-known/signature-agent-card`, with `.well-known/signature-agent-card.headers`
(`Content-Type: application/json`). It also makes sure the key directory has its headers file: when
the directory is signed for an authority (section 15.6) the file holds the proof; otherwise it holds
only `Content-Type: application/http-message-signatures-directory+json`, so that a static host that
copies the file serves the directory with the Web Bot Auth working group's media type and a reader
that selects by media type (registry draft section 4) treats it as a key set. Publishing without a
card and without `--authority` removes that file again, as before. The card is not listed in the
signed index. A card published at `/.well-known/signature-agent-card` of the host it names in
`client_id` is a complete `Signature-Agent` target with `type=cimd`.

#### Worked example

The tag of section 4.5 (owner `Example Team`, agent `release-bot`), its owner key, and this Agent
Card (`internal/card/testdata/spec-card.json`):

```
{
  "name": "release-bot",
  "description": "Cuts releases for Example Team.",
  "provider": {
    "organization": "Example Team",
    "url": "https://example.com"
  },
  "supportedInterfaces": [
    {
      "url": "https://agents.example.com/a2a/v1",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "version": "1.0.0",
  "capabilities": {
    "streaming": false
  },
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain"],
  "skills": [
    {
      "id": "release",
      "name": "Release",
      "description": "Cuts a release.",
      "tags": ["release"]
    }
  ]
}
```

Owner key thumbprint, the `kid` (section 15.6 lists it as the owner key's directory entry):

```
1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y
```

Payload, the RFC 8785 form of the card:

```
{"capabilities":{"streaming":false},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"description":"Cuts releases for Example Team.","name":"release-bot","provider":{"organization":"Example Team","url":"https://example.com"},"skills":[{"description":"Cuts a release.","id":"release","name":"Release","tags":["release"]}],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"https://agents.example.com/a2a/v1"}],"version":"1.0.0"}
```

Protected header and its base64url form:

```
{"alg":"EdDSA","kid":"1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y","typ":"JOSE"}
eyJhbGciOiJFZERTQSIsImtpZCI6IjFJRzJ0TUg3SjJ3Ykpabk9mOExKelFpdEtmN0xNdm9BRWxzdURNVk01NFkiLCJ0eXAiOiJKT1NFIn0
```

The card after `card sign`, with the signature the owner key makes (the end of the file; the rest
is as above):

```
  ],
  "signatures": [
    {
      "protected": "eyJhbGciOiJFZERTQSIsImtpZCI6IjFJRzJ0TUg3SjJ3Ykpabk9mOExKelFpdEtmN0xNdm9BRWxzdURNVk01NFkiLCJ0eXAiOiJKT1NFIn0",
      "signature": "bRXb7WqHfrn9eh7l-B79bmzUb_B32eOeASKITDbkhGMdodsLByfpEQuTPeEobVjjRyI57p4gIIMlE-8AdamLBQ"
    }
  ]
}
```

Its Signature Agent Card, from `agent-tag export sig-agent-card <tag> --client-id
https://agents.example.com/.well-known/signature-agent-card --client-name "release-bot (Example Team)"
--contact mailto:bots@example.com --trigger fetcher --purpose "cut releases"`:

```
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

This vector is checked by `TestSpecWorkedExample` in `internal/card`. A second test, `TestSignMatchesReferenceLibrary`,
checks that agent-tag signs a card byte for byte as the reference library does and verifies what it signed:
the vector recorded in `internal/card/testdata` was made with `a2a-go` v2.9.0 and is not fetched.

## 16. Allow-lists

An allow-list is an owner's signed statement of which MCP servers, skills, hooks and rules files
the agents of a fleet may be configured with. It is the counterpart of the revocation list: that
one says which tags to refuse, this one which agent configuration to accept. A machine reads the
configuration its agents load (`agent-tag inventory`, [docs/inventory.md](inventory.md)), computes a
hash of each artifact (section 16.3) and flags the artifacts that no allow-list of a trusted key
approves. The allow-list does not stop an agent from loading anything: it makes the difference
visible, to `scan`, `report` and whatever consumes their output.

### 16.1 Payload

An allow-list is a compact JWS (section 4.2), signed by an owner key, with the protected header

```
{"alg":"EdDSA","typ":"agent-tag-al+jwt","kid":"<fingerprint>"}
```

The header rules of section 4.2 apply: the `typ` keeps an allow-list from verifying as a tag, a
revocation list or an index. Payload:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1`. |
| `kid` | string | yes | Fingerprint of the signing key. MUST equal the header `kid`. |
| `seq` | integer | yes | 1 or more. Increases by one with every re-issue. |
| `iat` | integer | yes | Unix seconds when the list was signed. |
| `updated` | integer | yes | Unix seconds of the last change of `allowed`. |
| `allowed` | array | yes | Entries, at most 10000, sorted by `kind`, `name`, `hash`. |

An entry is `{"kind", "name", "hash", "at", "note"}`:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `kind` | string | yes | `mcp`, `skill`, `hook`, `rules` or `managed`. A `managed` entry (added in version 65) has the `name` `<agent>:<os>` (`codex:linux`) and the `hash` of the administrator-owned settings file that `agent-tag managed generate` wrote; it needs both. A verifier older than version 65 refuses a list that holds one, as this section says for an unknown `kind`: upgrade the machines that pull your registry before the first `managed generate`. |
| `name` | string | one of `name` and `hash` | At most 512 characters. The server name, the skill's directory name, the hook's `<event>: <command line>` or the rules file's path, as the inventory reports it. |
| `hash` | string | one of `name` and `hash` | `sha256:` and 64 lowercase hex characters: the artifact hash of section 16.3. |
| `at` | integer | yes | Unix seconds when the entry was added. |
| `note` | string | no | At most 512 characters; free text for people. |

Two entries MUST NOT have the same `kind`, `name` and `hash`. Verifiers MUST ignore unknown
members and MUST refuse an unknown `kind`.

### 16.2 Matching and trust

An entry approves an artifact of the same `kind` when every member the entry has equals the
artifact's: an entry with a `hash` approves exactly the artifact with that hash, whatever it is
called; an entry with only a `name` approves every artifact of that kind with that name, however
its content changes; an entry with both needs both. A name entry is therefore a statement about a
label, not about content, and the reference CLI writes hash entries unless it is given a name.

- A verifier MUST verify the signature with a key it trusts for the `kid`. An allow-list signed by
  a key that is not trusted approves nothing; it is not an error, and a verifier SHOULD say that
  it ignored one. An allow-list that is malformed or whose signature does not verify approves
  nothing and SHOULD be reported.
- The lists of all trusted keys apply together; an artifact is approved when any of them approves
  it. A list approves artifacts on every machine that trusts its key and has its latest version.
- A verifier MUST NOT replace a list by one with a lower `seq` of the same key than it has seen:
  an older list can approve what the newer one withdrew. The reference CLI records the highest
  `seq` it has stored per key, and a registry cannot roll back because its index `seq` cannot
  (section 10.4).
- No expiry: a list stays valid until a higher `seq` replaces it. A fleet that wants an expiry
  publishes through a registry, whose index expires (section 10.2).

### 16.3 Artifact hashes

Each hash is SHA-256 of a byte string that starts with a domain label, so that the hashes of
different kinds never collide, and covers the artifact, not a description of it:

| Kind | Hash over |
| --- | --- |
| `mcp` | `agent-tag/inventory/mcp\0` and the compact JSON `{"transport","command","args","url","exe_sha256","script_sha256"}`: the transport, the command as configured, its arguments, the URL without user, password, fragment and query values (query names stay), the SHA-256 of the file the command resolves to and, for an interpreter (`node`, `python`, `bun`, `deno`, `ruby`, `perl`, `php`, a shell, `java`, `dotnet`), of the script file its first non-flag argument names; each as 64 lowercase hex characters, or "" when there is none or it is not found. |
| `skill` | `agent-tag/inventory/skill\0` and one line per file, sorted and joined by LF: `file`, the path relative to the skill directory (slashes) and `sha256:<hex>` of the content, separated by NUL; a symbolic link is `link`, its path and its target (it is not followed), anything else `other` and its path. `.git` directories are skipped. |
| `hook` | `agent-tag/inventory/hook\0` and the compact JSON `{"event","matcher","type","command","args","text"}` of the handler, `text` being every field that can run (command, URL, server, tool, prompt) in full. |
| `rules` | the SHA-256 of the file's bytes, without a label. |

In the allow-list and in the tools a hash is written `sha256:<hex>`.

The hash of an MCP server therefore changes when its executable is replaced, not only when its
configuration is edited; the reference CLI shows the executable's hash apart.

## 17. Delegation receipts

An agent often starts sub-agents, and a sub-agent should have no more authority than the agent that
started it. A **delegation receipt** is a small statement, signed by the owner key, that hands a
named sub-agent a part of what its parent has: a tag, or another receipt. Receipts form a chain from
the tag down to the sub-agent that runs. Every hop can only narrow, and the whole chain can be checked
offline, by a launcher, a reconciler or a gateway. Receipts are optional: a tag without receipts, and
every verifier that does not know them, behave as before.

### 17.1 Receipt

A receipt is a compact JWS as in section 4.2, with `typ` `agent-tag-receipt+jwt` and the header
`{"alg":"EdDSA","typ":"agent-tag-receipt+jwt","kid":"<signer fingerprint>"}`. The signature is the
owner's: every receipt of a chain is signed by the key that signed the tag (17.8 says what this
means). Payload members, in this order:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | `1` |
| `id` | string | yes | `agr_<32 hex key fingerprint>_<16 hex random>` |
| `kid` | string | yes | fingerprint of the signing key, equal to the header `kid` and to the fingerprint in `id` |
| `owner` | string | yes | the principal: equal to the `owner` of the tag |
| `agent` | string | yes | the name of the sub-agent the receipt is for, 1 to 100 characters (the limit of `agent` in a tag) |
| `root` | string | yes | the id of the format 2 tag at the top of the chain |
| `parent` | string | yes | the id of the tag (first receipt) or of the receipt (every other) this one narrows |
| `par_hash` | string | yes | base64url, no padding, of the SHA-256 of the compact serialization of the parent: the whole tag or receipt as written |
| `depth` | integer | yes | 1 for the first receipt, then one more than the parent's |
| `max_depth` | integer | yes | how many receipts the chain may have in total, 1 to 8 |
| `purposes` | array | no | at most 8 strings: the purposes the sub-agent may act for |
| `routes` | array | no | at most 16 strings, each starting with `/`: path prefixes at a gateway the sub-agent may call |
| `hosts` | array | no | host names the sub-agent may run on, as in section 6.1 |
| `scope` | object | no | the tool scope of the sub-agent, as in section 6.8; it may narrow the parent's and not widen it |
| `iat`, `exp` | integer | yes | Unix seconds; `exp` is after `iat` |
| `status` | object | no | a status list reference as in 5.1, so a chain can be revoked by status list too |

Members are written in this order with no insignificant white space, and a verifier MUST NOT assume
the order: it checks the signature over the bytes it received. A receipt with an unknown member
verifies, and the member is ignored (the version stays `1`). A receipt is not a tag: a tag token
does not parse as a receipt and the other way round, because `typ` differs.

An absent `purposes`, `routes` or `hosts` means no restriction of that kind, which narrows nothing:
under a parent that has the restriction it is `widened` (17.2).

### 17.2 Narrowing

A receipt narrows its parent. The *scope* of a tag or receipt is its purposes (a tag has one,
`purpose`), its routes (a tag has none: it permits every route) and its hosts. A child's scope is
inside its parent's when:

- `purposes`: every purpose of the child is one of the parent's, by equality. A parent without
  purposes allows any; a tag's one `purpose` is its purposes.
- `routes`: every route of the child starts with a route of the parent (the gateway matches a route
  as a prefix of the request path, so a longer route is a narrower one). A parent without routes allows
  any; a child without routes, under a parent with routes, is wider and is refused. When issuing,
  `agent-tag receipt issue` copies the parent's purposes, routes and hosts into the receipt for what
  the caller does not narrow, so a receipt never drops a restriction by omission.
- `hosts`: every host of the child equals a host of the parent, or lies under a `*.suffix` entry of
  it, compared without case and without a trailing dot. The same rule for a missing member as `routes`.
- `exp`: the child's is no later than the parent's (for a tag, its `exp`).

- `scope` (the tool scope of section 6.8): for every matcher the parent restricts, the child's `allow`
  entries lie inside the parent's `allow` entries (a parent with an `allow` list needs a child with one),
  every `deny` entry of the parent lies inside a `deny` entry of the child, `outside_workspace` stays
  `false` and `strict` stays `true` where the parent has them. "Inside" is decided conservatively: an equal
  entry, `*`, a glob that matches the other entry's text with its own `*` taken as a plain character, and for
  `commands` a prefix of words; what it cannot prove is refused. A receipt that omits `scope` under a parent
  that has one is wider; `agent-tag receipt issue` copies the parent's.

A receipt that is not inside its parent's scope is `widened`, and one whose tool scope is wider than its
parent's is `scope-widened`; one that ends later is `outlives-parent`.

### 17.3 Depth and principal

`depth` is the receipt's place in the chain, counting from 1, and a chain has at most 8 receipts.
`max_depth` is the longest chain the issuer allows below the root: a receipt may lower the
limit of its parent and never raise it, and `depth` MUST NOT exceed it. Without `--max-depth`, the
reference CLI sets 3 for a receipt directly under a tag, and the parent's limit for the others. The
default lifetime of a receipt is the rest of its parent's, at most 24 hours.

The principal never changes along a chain: every receipt has the `owner`, the `kid` and the `root`
of the tag. A receipt for another owner, key or tag is `principal-changed`.

### 17.4 Verifying a chain

A verifier gets the tag and the receipts, root to leaf, and checks the receipts in this order, each
for the hop it is on (the first failure ends the check and names the hop, 1 for the first receipt;
hop 0 is the tag):

1. The tag verifies as in section 4.4 (`tag-invalid` when it does not).
2. The receipt parses: `typ`, members, limits (`malformed`).
3. The signature verifies with a trusted key (`untrusted-key`, `bad-signature`).
4. The principal: `root`, `owner` and `kid` are the tag's (`principal-changed`).
5. The link: `parent` is the id of the hop above (the tag or the receipt before), `par_hash` is the
   hash of that hop's token, and `depth` is the hop's position (`parent-mismatch`).
6. Depth: `depth` is at most `max_depth`, and `max_depth` at most the parent's (`depth-exceeded`).
7. Narrowing: `exp` (`outlives-parent`), then `purposes`, `routes` and `hosts` (`widened`), then `scope`
   (`scope-widened`).
8. Validity at the time of the check, with 5 minutes of skew for `iat` (`expired`, `not-yet-valid`).
9. Hosts: when the verifier knows the host it runs on, it is one of the receipt's `hosts` (`host`).
10. Revocation: the receipt id is not in the `receipts` list of section 5 and its `status`, when it
    has one, is valid in a list the verifier has (`revoked`, `status-unusable`).

A revoked or expired receipt therefore fails the whole chain below it, whatever the hops under it say.
The reason words are those in brackets. A verifier MUST fail closed on a chain it cannot evaluate.
The chain verifies when every hop passes; its scope is the leaf's, and it is valid until the
earliest `exp`.

### 17.5 Chain hash

The **chain hash** is the SHA-256 of the leaf receipt's compact serialization, in 64 lowercase hex
characters. The leaf commits to its parent by `par_hash`, and so on up to the tag, so the hash names
exactly one chain. It is the value of `chain` in the launch certificate (14.3), the launch log and the
marker, and what a reconciler and a passport (15.3) show.

### 17.6 Launching under a chain, and the gateway

`agent-tag run --receipt <receipt>` verifies the chain the way 17.4 says, for the host it runs on, and
starts the sub-agent under it. A receipt may be given by id when the chain is in the store, as the
token, or as a chain file (`agent-tag receipt export`): the tag on the first line and the receipts, root
to leaf, on the lines below. The tag is the chain's root, so `--tag` is not needed. The launcher records
the receipt, chain hash and depth in the marker, the launch log and the environment (`AGENT_TAG_RECEIPT`,
`AGENT_TAG_CHAIN`, `AGENT_TAG_SUBAGENT`), and the marker's `expires` is the chain's, the earliest `exp`.
With `--proxy` it signs a launch certificate with `chain`, no later than the leaf's `exp`, and the
sidecar sends `Agent-Tag-Receipts` (14.5) with every request.

A gateway that sees `chain` in the certificate runs step 8a of 14.6: it requires the field, checks the
chain as in 17.4 with its own trust, revocation lists and status lists, and requires the hash of the
receipts to equal `chain`. The certificate is signed, so the receipts it names cannot be swapped, and
the field itself does not need to be covered by the request signature. After verification, the
gateway enforces the **leaf's routes**: in `require` mode a request whose path does not start with one
of them, or has a `.` or `..` segment, is refused with 403 and the reason `receipt-route` (the rule is
the leaf's id); in `observe` mode it is forwarded, and logged with `receipt_route` `deny`
(14.7). A leaf without routes restricts none. Receipts only narrow: a gateway policy (14.10) and a
quota (14.11) still apply to the tag's owner, agent and purpose, and the receipt adds a further
restriction to them, never a permission of its own.

A gateway that predates receipts ignores `chain` and `Agent-Tag-Receipts` and enforces nothing of the
chain. A deployment that relies on them runs a gateway of this version.

### 17.7 Reconciliation

A reconciler (section 13) reads the receipt members of the launch log (7.5) and shows them in the
launch's rows (`receipt`, `chain`, `chain_depth`, `sub_agent`). They are self-reported, as the launch
id is. What it checks is revocation: a receipt id of the launch's chain that a revocation list revoked
before the launch makes the claim `claim-invalid` (`revoked`); one revoked after it is a `revoked`
lapse of the launch, like a tag (13.3). A command line with `--receipt` and no `--tag` is a launcher
that claims a tag the launch log names.

### 17.8 Relation to other drafts

Two Internet-Drafts define the same idea. Neither is deployed, and agent-tag has run against neither
of their implementations; what follows is a reading of the texts, not an interoperability claim.

| This section | draft-asor-wimse-agent-delegation-chain-03 | draft-le-agent-passport-03 section 5 |
| --- | --- | --- |
| a receipt, signed by the owner key | a delegation receipt, signed by the delegating agent's key | a Delegation Receipt, signed by the delegator's holder key |
| `parent`, `par_hash` of the parent's whole token | the digest of the parent's JWS signing input | `dlg_parent` over the parent token, SHA-256 |
| `owner` equal along the chain | the principal stays the same (`principal_altered`) | `sub` is the principal of every receipt |
| `purposes`, `routes`, `hosts` narrow | the authority narrows (`not_narrower`) | `dlg_grants` narrow, section 5.3 |
| `exp` no later than the parent's | no later than the parent's (`expired`) | the same |
| `depth`, `max_depth`, at most 8 | `depth_invalid` | at most 8 receipts |
| revocation list or status list | `revoked`, `status_unknown` | `status` |
| `parent-mismatch` | `par_hash_mismatch` | `dlg_parent` mismatch |
| `bad-signature`, `untrusted-key` | `signature_invalid` | signature step |

Where agent-tag differs, and why it matters:

- **The owner key signs every hop.** The drafts let each agent hold a key and sign the receipt it hands
  down, so a chain says who delegated to whom. In agent-tag the owner key signs all receipts: the
  owner decides every delegation, and an agent holds no signing key of its own. A sub-agent cannot
  issue a receipt itself; the owner (or a tool that has the owner key) does. The chain proves the owner
  authorized each hop, not that the parent agent did. The claims `iss` and `cnf` have no counterpart.
- **Own type and members.** `typ` is `agent-tag-receipt+jwt`, and the members above are agent-tag's
  own, not the drafts' claim names. `agent-tag export passport --receipt` renders the chain in the
  form of draft-le-agent-passport-03 (typ `agent-delegation+jwt`, `dlg_parent`, `dlg_grants`, `cnf.jkt`) with
  the owner key at every hop and the member `agent_tag` that joins each receipt back to the native
  chain; `agent-tag export verify --receipts` checks that form with the draft's section 5.8 rules and
  against the native chain. The drafts' own claims it cannot evaluate (`dlg_budget`,
  `dlg_approval`, `dlg_principal`) make a chain fail, as the draft requires of what a verifier cannot evaluate.
- **Routes are path prefixes at a gateway,** not the drafts' host, port, method and path grants. The
  export names one host (`--grant-host`) and the methods (`--grant-method`, `POST` by default), and each
  route becomes the path pattern `<route>/*`. The export has no way to carry `purposes` and `hosts`
  beyond `purp` and `agent_tag`.
- **The hash target differs from the WIMSE draft:** agent-tag hashes the whole compact token, as the
  Agent Passport draft does, and not the signing input. A WIMSE verifier cannot use `par_hash`.
- **No budgets, audience or approvals.** A receipt narrows what an agent may do, not how much.

### 17.9 Worked example

The key is that of section 4.5 (seed bytes `00` to `1f`) and the tag is that section's tag. Three
receipts narrow it. Header of every receipt:

```
{"alg":"EdDSA","typ":"agent-tag-receipt+jwt","kid":"56475aa75463474c0285df5dbf2bcab7"}
```

Receipt 1, `planner`, depth 1, routes `/anthropic/` and `/openai/`, for 12 hours, `par_hash` of the tag:

```
{"v":1,"id":"agr_56475aa75463474c0285df5dbf2bcab7_1111111111111111","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"planner","root":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","parent":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","par_hash":"FMNzrYyixOeCManaad3wHOBNo7y04Wg8JMmPi_VLMjE","depth":1,"max_depth":3,"purposes":["cut releases"],"routes":["/anthropic/","/openai/"],"hosts":["build-1.example.com"],"iat":1800000100,"exp":1800043300}
```

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18xMTExMTExMTExMTExMTExIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50IjoicGxhbm5lciIsInJvb3QiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJwYXJlbnQiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJwYXJfaGFzaCI6IkZNTnpyWXlpeE9lQ01hbmFhZDN3SE9CTm83eTA0V2c4Sk1tUGlfVkxNakUiLCJkZXB0aCI6MSwibWF4X2RlcHRoIjozLCJwdXJwb3NlcyI6WyJjdXQgcmVsZWFzZXMiXSwicm91dGVzIjpbIi9hbnRocm9waWMvIiwiL29wZW5haS8iXSwiaG9zdHMiOlsiYnVpbGQtMS5leGFtcGxlLmNvbSJdLCJpYXQiOjE4MDAwMDAxMDAsImV4cCI6MTgwMDA0MzMwMH0.re1NSBpY9X8zg2KHGxDhKOO6mGe0mtJfDvcBKA8OiUaatfjyxVpEoxkhX4rXNBGG-jvmbgdLAzsahIGEqHY6DQ
```

Receipt 2, `reviewer`, depth 2, route `/anthropic/` only, for 6 hours, `par_hash` of receipt 1:

```
{"v":1,"id":"agr_56475aa75463474c0285df5dbf2bcab7_2222222222222222","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"reviewer","root":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","parent":"agr_56475aa75463474c0285df5dbf2bcab7_1111111111111111","par_hash":"6U8Pjg2NZF3SXjofD6RH-NP1pAKJ_a5YQ7i54nYMokI","depth":2,"max_depth":3,"purposes":["cut releases"],"routes":["/anthropic/"],"hosts":["build-1.example.com"],"iat":1800000200,"exp":1800021700}
```

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18yMjIyMjIyMjIyMjIyMjIyIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50IjoicmV2aWV3ZXIiLCJyb290IjoiYWd0Ml81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18wMTIzNDU2Nzg5YWJjZGVmIiwicGFyZW50IjoiYWdyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzExMTExMTExMTExMTExMTEiLCJwYXJfaGFzaCI6IjZVOFBqZzJOWkYzU1hqb2ZENlJILU5QMXBBS0pfYTVZUTdpNTRuWU1va0kiLCJkZXB0aCI6MiwibWF4X2RlcHRoIjozLCJwdXJwb3NlcyI6WyJjdXQgcmVsZWFzZXMiXSwicm91dGVzIjpbIi9hbnRocm9waWMvIl0sImhvc3RzIjpbImJ1aWxkLTEuZXhhbXBsZS5jb20iXSwiaWF0IjoxODAwMDAwMjAwLCJleHAiOjE4MDAwMjE3MDB9.IVvR7n0KWXbP8G4aY9Zc10_giIYaNh-cbzjz_jtMZBDfaPa9NPZbw55vgUQ-jC8vSc2udzT-bzU9a4SZCfR3CA
```

Receipt 3, `scribe`, depth 3 (the limit), route `/anthropic/v1/messages`, for 1 hour, `par_hash` of receipt 2:

```
{"v":1,"id":"agr_56475aa75463474c0285df5dbf2bcab7_3333333333333333","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"scribe","root":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","parent":"agr_56475aa75463474c0285df5dbf2bcab7_2222222222222222","par_hash":"YkRa4Nc9EFERINBzGoUTuRDsmAypyl8GT83HbTYQetA","depth":3,"max_depth":3,"purposes":["cut releases"],"routes":["/anthropic/v1/messages"],"hosts":["build-1.example.com"],"iat":1800000300,"exp":1800003900}
```

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18zMzMzMzMzMzMzMzMzMzMzIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50Ijoic2NyaWJlIiwicm9vdCI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsInBhcmVudCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18yMjIyMjIyMjIyMjIyMjIyIiwicGFyX2hhc2giOiJZa1JhNE5jOUVGRVJJTkJ6R29VVHVSRHNtQXlweWw4R1Q4M0hiVFlRZXRBIiwiZGVwdGgiOjMsIm1heF9kZXB0aCI6MywicHVycG9zZXMiOlsiY3V0IHJlbGVhc2VzIl0sInJvdXRlcyI6WyIvYW50aHJvcGljL3YxL21lc3NhZ2VzIl0sImhvc3RzIjpbImJ1aWxkLTEuZXhhbXBsZS5jb20iXSwiaWF0IjoxODAwMDAwMzAwLCJleHAiOjE4MDAwMDM5MDB9.214ARBp2RTD0SV2PqUi63NVBLXhPVf_12ursQnt8ENqOqjsW2UqzKUprrOb7tM-GzqFqt2SIfwb9l6kL-tLRBw
```

Checked at Unix time 1800000400 on `build-1.example.com`, the chain verifies: depth 3, sub-agent
`scribe`, chain hash

```
648bd815680e297359cc9edb39eb7a7f82b6c5ae11ae636951c2dde980352242
```

At the gateway the leaf allows `/anthropic/v1/messages` and refuses `/anthropic/v1/models` and
`/openai/v1/chat/completions`. Changing receipt 3 and signing it again with the same key gives the
failures of 17.4, each with its own reason at hop 3: routes `/openai/v1/chat/completions` (`widened`),
purposes `cut releases` and `delete branches` (`widened`), host `build-2.example.com` (`widened`),
`exp` 1800021701, one second after receipt 2's (`outlives-parent`), owner `Other Team`
(`principal-changed`), `max_depth` 2 (`depth-exceeded`), `par_hash` of receipt 1
(`parent-mismatch`). Revoking receipt 2 (`agr_56475aa75463474c0285df5dbf2bcab7_2222222222222222`)
fails the chain at hop 2 (`revoked`).

This vector is checked by `TestSpecVectorReceipts` in `internal/tag`, which also reads this file and fails
when the tokens above are not the ones it computes.

## 18. Shared Signals

Status: implemented by `agent-tag ssf` and by `revoke` and `watch --enforce` (docs/shared-signals.md).

### 18.1 Security Event Tokens

A SET is a JWS compact serialisation whose header has `typ: secevent+jwt`, an `alg` of `EdDSA` or
`RS256` (a receiver MAY allow others, never `none` or an HMAC) and a `kid`, and whose payload is
the claim set of RFC 8417 with the SSF 1.0 restrictions:

| Claim | Rule |
| --- | --- |
| `iss` | The transmitter's issuer URL. |
| `aud` | The receiver's audience: a string or an array that contains it. |
| `iat` | Seconds since the epoch. A receiver refuses a SET more than 5 minutes in the future, and one older than its `max_age` (default 168 hours). |
| `jti` | Unique per issuer. A receiver refuses a second SET with the same `iss` and `jti`. |
| `sub_id` | A subject (18.2). Required. |
| `events` | An object with exactly one member: an event type URI and its payload. |
| `txn` | Optional, a string. |
| `exp`, `sub` | MUST NOT be present. |

A transmitter makes one event per SET. A SET is at most 16 KiB. The kid of an EdDSA SET is the owner key
fingerprint; for RS256 it is the RFC 7638 thumbprint. The key set of a transmitter is a JWKS file and
is never fetched by a receiver.

### 18.2 Subjects

`sub_id` is an RFC 9493 subject identifier or an SSF `complex` subject:

| `format` | Members | Names |
| --- | --- | --- |
| `opaque` | `id` | a tag id, a launch id or an Entra agent id |
| `uri` | `uri` | a SPIFFE ID link of a tag, or `urn:agent-tag:tag:<tag id>` |
| `iss_sub` | `iss`, `sub` | `sub` as a SPIFFE ID or an Entra agent id |
| `complex` | `application`, `session` (each a subject) | every member that is present must match; a member that is not understood makes the whole subject match nothing |

Matching is case-insensitive for `opaque` and `iss_sub`. A subject nesting deeper than two levels is
refused.

### 18.3 Events

| Event | URI | Sent when | Revokes |
| --- | --- | --- | --- |
| session revoked | `https://schemas.openid.net/secevent/caep/event-type/session-revoked` | `watch --enforce` stopped an agent, a tag expired under a running agent, a verdict went from `verified` to `claim-invalid` | the session |
| credential change | `https://schemas.openid.net/secevent/caep/event-type/credential-change` | `revoke` (`change_type: revoke`, `credential_type: agent-tag`, `initiating_entity: admin`) | the credential, when `change_type` is `revoke` or `delete` |
| credential compromise | `https://schemas.openid.net/secevent/risc/event-type/credential-compromise` | `revoke` when the reason says compromise, leak, stolen or exposed | the credential |
| credential revoked (WISE, draft 04) | `https://schemas.openid.net/secevent/wise/event-type/credential-revoked` | as credential change, with `profile: wise` | the credential, when `wise` is on |
| workload disabled (WISE, draft 04) | `https://schemas.openid.net/secevent/wise/event-type/workload-disabled` | as session revoked, with `profile: wise` | the session, when `wise` is on |

`event_timestamp` is the time of the occurrence. `reason_admin` is the reason of the person, as a
language map, when there is one.

A **credential** revocation names a tag (or the identities that link to it) and holds whenever the agent
started. A **session** revocation holds for agents that started at or before `event_timestamp` plus one
second, and for the gateway, for requests whose launch certificate was issued by then (a request with no
launch is covered). An event a receiver does not know, or a `credential-change` whose `change_type` is not
`revoke` or `delete`, is accepted and ignored.

### 18.4 Delivery

- **Push** (RFC 8935): `POST` of the SET with `Content-Type: application/secevent+jwt`; `202` accepts; a `400` carries
  `{"err": ..., "description": ...}` with `invalid_request`, `invalid_key`, `invalid_issuer` or
  `invalid_audience`. A transmitter retries a 5xx and a 429 with the same `jti` and gives up after 8 attempts.
- **Poll** (RFC 8936): `POST` with `maxEvents`, `ack` and `setErrs`; the answer is `{"sets": {"<jti>": "<SET>"}, "moreAvailable": bool}`, always
  immediately. The endpoint is `/ssf/poll/<receiver>` and wants the receiver's bearer token.
- **File:** one SET per file, written whole (to a dotfile and renamed).

A transmitter MAY publish `/.well-known/ssf-configuration` (SSF 1.0 section 7) with `spec_version`
`1_0`, `issuer`, `jwks_uri` and `delivery_methods_supported` (the push and poll URNs).

### 18.5 Receiving

A receiver checks, in order: the SET parses; `iss` is a configured transmitter; the signature verifies with
a key of that transmitter and an allowed algorithm; `aud` is the configured audience; the SSF rules of
18.1; `iat`; and last, so that a refused SET is never remembered, the `jti`. A SET that revokes is kept
as the original JWS and verified again on every read.

The enforcement reason of an agent that a received event covers is `ssf:<event>` (`ssf:session-revoked`)
and its detail `SSF: <event> from <issuer>[: <reason>]`; the gateway's is the refusal `ssf-revoked`
(403).
