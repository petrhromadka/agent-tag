# agent-tag specification, format version 2

Status: draft, implemented by the `agent-tag` CLI in this repository.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and scope

An agent tag is a small signed statement: "this AI agent belongs to this owner, for this
purpose, until this date, and may only run like this". A launcher checks the tag and then
starts the agent in a way that endpoint detection and response (EDR) tools record: on the
command line and as the agent's parent process, plus a marker file, a launch log and the
environment. Rules in EDR can then separate launches that *claim* my tags from those that claim
someone else's and from *untagged* ones; section 10 explains why these remain claims.

The format is vendor neutral and independent of any EDR, agent product or identity system. The
owner is free text: a person, a team, a company, anything. Format version 2 adds bindings
(section 6): which accounts may run the agent, which executables it may start as and how it may
be launched. A machine policy (section 9) lets an administrator decide which owner keys a
machine trusts, instead of each user.

Non-goals:

- It is not authentication of the agent process. A tag says who claims the agent; it does not
  stop a hostile process from copying tag ids (see section 10).
- It does not need or define a server. Keys, tags, revocation lists and the machine policy are
  files.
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
| Binding | A tag member that limits where and how the tag may be used: hosts, users, executables, launch modes (section 6). |
| Launcher | A program that verifies a tag and starts an agent, for example `agent-tag run`. |
| Verifier | Anything that checks a tag: the launcher, a proxy, a script. |
| Trusted key | A public key a verifier accepts tags from. |
| Machine policy | An administrator-owned directory that, when present, decides trust for every user of a machine (section 9). |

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
| `links` | object | no | Ids of the same agent in other systems (section 6.5). At most 16 members. |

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
revocation lists (`agent-tag-rl+jwt`, section 5), so one can never be accepted as the other.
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
3. `kid` names a key in the verifier's trusted key set (section 3).
4. The signature verifies with that key.
5. If the machine policy sets `min_version`, the format version is not lower (section 9).
6. The current time is before `exp`. (At exactly `exp` the tag is expired.)
7. The current time plus 5 minutes is not before `iat` (allowed clock skew).
8. If `hosts` is non-empty, the verifier's host name matches an entry (section 6.1).
9. The tag id is not in a verified revocation list (section 5).
10. If the machine policy requires revocation lists, a fresh list of the tag's key is available
    (section 9).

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
revoked, unless the machine policy requires lists (section 9). Revocation lists are small files
meant to be copied to machines by whatever mechanism the owner already uses (configuration
management, a file share, an artifact store). This version defines no transport.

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

Format 1 lists (section 8.1) are still accepted.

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
| `wrap` | started by an agent product's own process wrapper hook (reserved) |
| `gateway` | presented to a network gateway (reserved) |
| `attach` | attached to an agent that was started without a launcher, any kind (reserved) |
| `attach:<kind>` | the same, for one agent kind (reserved) |

The reference CLI implements `run`; the other modes are reserved for later versions of it and
never match today.

### 6.5 Links

`links` maps a name to the id of the same agent in another system, for example
`entra_agent_id`, `spiffe_id`, `oidc_sub` or `otel_agent_id`. Names match
`^[a-z][a-z0-9_.-]{0,63}$`; values are 1-500 characters. Links are signed information for
correlation; verifiers do not check them.

### 6.6 Enforcement

A launcher MUST check `users`, `exe` and `launch` against the launch it is about to make and
MUST NOT start the agent when one is not satisfied, exactly as when verification fails. It
resolves the command the way the operating system will, determines the image (section 6.3),
hashes it (and the script), and reads the code signature when an entry needs it. The reference
CLI exits with 125 and records a `refused` launch (section 7.5).

A verifier that is not a launcher MAY check the same bindings against facts it has from another
source, such as an EDR's record of a process (`agent-tag verify --exe <program>` checks the
executable bindings against a program on the local machine).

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
`<tag id>.<launcher pid>.json`. The file SHOULD be readable only by the account that runs the
launcher (mode `0600` on Unix; a new directory is created with mode `0700`). The content is a
JSON object, marker format 2:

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

The marker MUST NOT contain the signed tag. Marker format 1 carried it in a `token` member,
which made a world-readable file hold a credential that any local process could replay with a
launcher that trusts the owner's public key.

A marker is a claim: any process can write one. A reader decides whether a marker belongs to a
running launcher by checking that the process `launcher_pid` exists, that its creation time
matches `launcher_start` (the reference CLI allows 2 seconds, because Linux derives creation
times from the boot time), and that it runs a known launcher executable (the reference CLI
compares the SHA-256 of the process image with its own and with the machine policy's
`launcher_hashes`). `agent-tag list` reports such a marker as `running`, a marker whose process
is gone as `stale`, and any other marker as `unverified`.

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

### 7.4 HTTP header for proxies

The header `X-Agent-Tag: <full tag>` lets a proxy or gateway that sees the agent's HTTP traffic
attribute it, and verify the signature itself. A launcher cannot add headers to traffic it does
not control. On request it provides the value in `AGENT_TAG_HEADER`, and the CLI can also place
it in any named variable (`--header-env NAME`, which implies `--export-token`) for tools that
read custom headers from the environment. Agents built on an SDK can add the header themselves.

The header carries a bearer credential: whoever receives it can replay it, and can read the
owner and purpose. Send it only to a gateway the owner controls, never directly to a model
provider. EDR products do not see headers of HTTPS traffic.

### 7.5 Launch log

After starting the agent the launcher appends a `start` record to a launch log, and a `stop`
record when the agent exits. A launch refused because verification or a binding failed is
recorded as `refused` when the tag id is known (the tag parsed, or the reference was a tag id).
The log is `$AGENT_TAG_LAUNCH_LOG` if set, otherwise `launches.jsonl` in the parent directory of
the marker directory (for the default directories `.../agent-tag/launches.jsonl`). It is created
with mode `0600` and rotated to `launches.jsonl.1` at 10 MiB. A launcher SHOULD NOT refuse to
start the agent only because the log cannot be written.

Each line is one JSON object:

| Member | Events | Meaning |
| --- | --- | --- |
| `v` | all | `1` |
| `event` | all | `start`, `stop` or `refused` |
| `time` | all | RFC 3339 UTC with fractional seconds |
| `launch_id` | start, stop | as in the marker |
| `tag_id`, `kid` | all | the tag |
| `owner`, `agent`, `kind` | start, refused | copied from the tag when known |
| `host`, `user`, `launcher_pid`, `launcher_start` | all (`user` not on stop) | as in the marker |
| `child_pid`, `child_start` | start, stop | process id and creation time of the agent |
| `command`, `exe_path`, `exe_sha256`, `script_path`, `script_sha256` | start | as in the marker |
| `exe_signer` | start | publisher of the image's verified code signature, when it was read |
| `exit_code` | stop | exit code the launcher returns |
| `reason` | refused | why verification or a binding failed |

Members without a value are omitted. The process ids and creation times are the facts an EDR
records for the same processes, so the log can be joined with EDR process telemetry.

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
file the verifier reads from it, and the `trusted` and `revocations` subdirectories MUST be
owned by an administrator and writable by nobody else:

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

`policy.json` is a JSON object; unknown members are an error, so a rule a verifier does not
understand is never ignored:

| Member | Type | Meaning |
| --- | --- | --- |
| `v` | integer | `1` |
| `min_version` | integer | refuse tags of an older format version, for example `2` to refuse format 1 |
| `require_revocations` | object | `{"max_age": "<duration>"}`: refuse a tag unless a verified revocation list of its key, signed at most `max_age` ago, is available. Durations are Go durations or days, for example `"36h"` or `"7d"` |
| `launcher_hashes` | array of string | SHA-256 hashes of launcher executables that `agent-tag list` accepts besides its own (for example several installed versions) |

With a machine policy in force:

- the trusted keys are exactly those in `trusted/`; the user's trusted keys are ignored and
  `--pub` is refused;
- revocation lists from `revocations/`, from the user's store and given with `--revocations`
  all apply (each list only revokes tags of its own key, so more lists can only refuse more);
- `min_version` and `require_revocations` apply to every verification, including `run`.

The policy cannot stop an administrator, or anything running as one, from changing it.

## 10. Security considerations

- **EDR cannot verify the signature.** The launcher does, on the endpoint, before it starts the
  agent. What EDR sees is a claim: a launcher process, a file name, a command line. A tag id is
  not signed, so any process can put any tag id, with any key id, on its command line or in a
  marker file name without holding a secret. An attacker who can run arbitrary programs on the
  device can imitate all of it. Use agent-tag for attribution, inventory and detecting
  honest-but-untagged or foreign agents, not as a defence against an adversary who already has
  code execution. Where it matters, check claims against facts the process cannot forge (its
  executable, creation time and parent, as `agent-tag list` does for markers) or verify in a
  place the attacker does not control.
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
- **Expiry and the clock.** Expiry is checked at launch, not while the agent runs. Keep lifetimes
  short for high-risk agents. Verification trusts the local clock.
- **Revocation freshness.** A revocation only takes effect on a machine once it has the new list,
  and only for launches after that. A running agent is not stopped. A machine without the list
  treats the tag as not revoked, unless its policy requires a recent list.
- **Privacy.** Tags, markers and the launch log contain the owner string, purpose, bindings and
  links. EDR administrators can read whatever their EDR collects, and the header exposes them to
  every endpoint that receives it. Do not put secrets in them.
- **No network.** The reference CLI makes no network connection and sends no telemetry.
