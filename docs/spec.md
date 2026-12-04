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
from their own hooks or process wrapper settings (section 7.6).

Non-goals:

- It is not authentication of the agent process. A tag says who claims the agent; it does not
  stop a hostile process from copying tag ids (see section 12).
- It does not need or define a server. Keys, tags, revocation lists, registries, trust bundles
  and the machine policy are files. Registries (section 10) are a static file layout that any
  static file server, file share or git repository can serve; there is no server software to
  run.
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
| Registry | A directory of an owner's public material (public key, tags, revocation list) with a signed index, served as static files (section 10). |
| Registry index | The signed `index.jws` of a registry: a list of its files with their SHA-256, signed by the owner key (section 10.2). |
| Org key | An Ed25519 key pair whose owner signs trust bundles. Same key format as an owner key; the role differs. |
| Trust bundle | A signed list of owner public keys, and optionally registry sources, that a verifier trusts because it trusts the org key that signed it (section 11). |
| Source | Where a registry or bundle is fetched from: an `http://` or `https://` URL or a local path (section 10.3). |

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
| `wrap` | started by a launcher that an agent product's process wrapper setting runs (`agent-tag wrap`, section 7.6) |
| `gateway` | presented to a network gateway (reserved) |
| `attach` | attached to an agent that was started without a launcher, any kind (`agent-tag attach`, section 7.6) |
| `attach:<kind>` | the same, for one agent kind, as the agent catalog names it (`claude-code`, `codex`, ...) |

The reference CLI implements `run`, `wrap` and `attach`; `gateway` is reserved for a later
version and never matches today. An attach is checked as the mode `attach:<kind>`, where kind is
the agent the attach found (section 7.6); the entry `attach` matches every kind. A launcher of
version 5 or earlier knows only `run`.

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
| `gen_ai.agent.name` | agent name (OpenTelemetry GenAI semantic conventions) |

Pairs already in the variable are kept, in their order, except `agent_tag.*` pairs, which belong
to an outer launch and are replaced. A `gen_ai.agent.name` already present wins. Keys and values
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
provider. EDR products do not see headers of HTTPS traffic.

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
| `event` | all | `start`, `stop`, `refused` or `attach`; `agent-start`, `agent-change` or `agent-stop` (written by a tracker, see below) |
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
| `exit_code` | stop | exit code the launcher returns |
| `reason` | refused | why verification or a binding failed |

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
file the verifier reads from it, and the `trusted`, `revocations`, `org` and `registries`
subdirectories MUST be owned by an administrator and writable by nobody else:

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
| `org/*.pub` | public key files (section 3): org keys whose trust bundles (section 11) this machine accepts |
| `registries/` | the machine cache written by `agent-tag pull --machine` (section 10.5) |

`policy.json` is a JSON object; unknown members are an error, so a rule a verifier does not
understand is never ignored:

| Member | Type | Meaning |
| --- | --- | --- |
| `v` | integer | `1` |
| `min_version` | integer | refuse tags of an older format version, for example `2` to refuse format 1 |
| `require_revocations` | object | `{"max_age": "<duration>"}`: refuse a tag unless a verified revocation list of its key, signed at most `max_age` ago, is available. Durations are Go durations or days, for example `"36h"` or `"7d"`. A fresh, unexpired registry index can make a list current, see below |
| `launcher_hashes` | array of string | SHA-256 hashes of launcher executables that `agent-tag list` accepts besides its own (for example several installed versions) |
| `registries` | array of string | sources (section 10.3) that `agent-tag pull` without arguments fetches |
| `default_tags` | array of object | the tag `attach` and `wrap` use when given none (section 7.6): `{"kind": <agent kind or "*">, "users": [<users entries, section 6.2>, optional], "tag": <tag id>}`. The first entry whose kind is the agent's kind or `*` and whose `users` match the account (or are absent) wins. At most 256 |
| `attach_fail_closed` | boolean | a failed attach exits with status 2 instead of 0 (section 7.6) |

With a machine policy in force:

- the trusted owner keys are exactly those in `trusted/` plus the owners of unexpired trust
  bundles signed by a key in `org/` (section 11); the user's trusted keys and the user's `org/`
  are ignored and `--pub` is refused;
- registry data from the machine cache and from the user's cache both apply, after the same
  verification (section 10.5); neither can make a key trusted that is not in `trusted/` or listed
  by a bundle that a key in `org/` signed;
- revocation lists from `revocations/`, from the user's store and given with `--revocations`
  all apply (each list only revokes tags of its own key, so more lists can only refuse more);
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
tags/<tag id>.tag                  every tag of the key the publisher has, expired and revoked ones too
```

`index.jws` is the signed index (section 10.2). The other files are named by it. A publisher MUST
write every other file before `index.jws`, so that a reader never sees an index that lists files
that are not there yet, and SHOULD leave anything else in the directory alone, so that the
directory can be a git checkout. Only public material is written: the public key, tags
and the revocation list. A tag file holds the signed tag and a newline; its name MUST be the tag
id plus `.tag`. `jwks.json` is `{"keys":[<JWK of the owner key>]}` (section 11.2), exactly that
one key.

A new publication MUST NOT lose what the registry already carries. The reference CLI reads the
registry already in the directory, keeps its tags, and when its revocation list has a higher
`seq` than the publisher's own, publishes that list and stores it as the publisher's list.
Otherwise an owner publishing from a second machine, or from a fresh store, would drop the list
and un-revoke tags on every machine that has not seen it.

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
dot and no backslash. A file MUST NOT be larger than 1 MiB, a tag file not larger than 64 KiB
(a tag with every member at its maximum is about 50 KiB), and the files with known paths not
larger than 64 MiB together. The known paths are:

| Path | Content |
| --- | --- |
| `keys/<short key id>.pub` | the owner public key, key file format (section 3) |
| `jwks.json` | the owner public key as a JWK set (section 11.2) |
| `revocations/<short key id>.rl` | the owner's revocation list (section 5); at most one |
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
of section 5 apply unchanged. Freshness under a machine policy is in section 9.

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
- **Expiry and the clock.** Expiry is checked at launch, not while the agent runs. Keep lifetimes
  short for high-risk agents. Verification trusts the local clock.
- **Revocation freshness.** A revocation only takes effect on a machine once it has the new list,
  and only for launches after that. A running agent is not stopped. A machine without the list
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
- **Network use.** Only `agent-tag pull` and `agent-tag reconcile --registry` use the network.
  They send HTTP GET requests for registry and bundle files and nothing else; there is no
  telemetry. Every other command works offline.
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
`--revocations`, `--header-env` and `--home` take values): a `--tag` after that belongs to the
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
