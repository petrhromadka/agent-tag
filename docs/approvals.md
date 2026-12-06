# Human approvals: a person says yes to one call

A tag says **whose agent this is**, the [action log](audit.md) says **what it did**. Version 49
adds the missing half of the hook: **a call that a rule holds waits until a person approves
it**. An approver signs a short-lived attestation over the digest of that exact call, and the
agent's retry of the same call passes. Nothing else passes on it.

```
agent runs `git push origin main`
        │  PreToolUse hook: agent-tag hook
        ▼
rule "git-push" holds it ──► exit 2, and on stderr:
                              agent-tag: this tool call needs a human approval and was not run (rule git-push).
                                call:    Bash: git push origin main
                                request: apr_9f2c41d07be3a815
                              An approver runs:  agent-tag approve apr_9f2c41d07be3a815 --ttl 10m
        │
        │   a person, on a machine with the approver key:
        │   $ agent-tag approve apr_9f2c41d07be3a815 --ttl 10m
        ▼
the agent retries the same call ──► allowed, and the record says who approved it and until when
```

It is a **guardrail with a human in the loop, not a sandbox**; read [what it is not](#what-it-is-not)
before you depend on it.

## The parts

| Part | What it is |
| --- | --- |
| Approver key | A separate Ed25519 key, `agent-tag keygen --approver`. It is not an owner key: an approver key cannot sign a tag, and an owner key cannot approve. The key files have their own headers, so one is refused where the other is expected. |
| Trust | Machines trust approver keys the way they trust owner keys: `agent-tag trust --approver <file>`, or through an org [trust bundle](registry.md) (`agent-tag bundle --approver <file>`, repeatable). A machine policy directory can hold them too, in `approvers/`. |
| Hook policy | `hook-policy.json` with `require_approval` rules, in the machine policy directory (administrator-owned) and in the user's store directory. Rules of both files apply. |
| Request | What a refusal writes: `approvals/requests/apr_<16 hex>.json`. The id is the first 16 hex digits of the **request digest**, so a retry of the same call is the same request (counted, not duplicated). |
| Approval | A signed compact JWS (`typ` `agent-tag-approval+jwt`, EdDSA) over the request digest, the tag, a lifetime and a once flag. Stored as `approvals/grants/<request id>.jws`. |
| `agent-tag approve` | Shows the call, asks to confirm, signs. |
| Gateway rule | A `require_approval` rule in the [gateway policy](gateway.md#require-approval), with the approval in an `Agent-Tag-Approval` header. |
| Pending views | A **Pending** tab in [`agent-tag top`](top.md#the-pending-tab) and an **Approvals** page in the [dashboard](dashboard.md). Both are read-only and show the `approve` command as text. |

The approvals directory is `$AGENT_TAG_APPROVALS`, or `approvals/` next to the action log (the
directory of the launch log).

## Set it up

```sh
# 1. a key for the person who approves (on the machine where the agent cannot read it, see below)
agent-tag keygen --approver

# 2. the machine that runs the agent trusts it
agent-tag trust --approver approver-0d3f2c1a9b8e.pub        # or put it in an org bundle

# 3. a policy: start in report mode, which holds nothing and only logs
cat > ~/.local/state/agent-tag/hook-policy.json <<'EOF'
{
  "v": 1,
  "mode": "report",
  "require_approval": [
    {"id": "git-push", "commands": ["git push"], "message": "Pushes need a human. Ask in #platform."},
    {"id": "outside", "outside_workspace": true},
    {"id": "prod-mcp", "mcp_servers": ["prod-*"]}
  ]
}
EOF

# 4. install the tool hooks (the hook is the same one as for the audit)
agent-tag integrate claude-code --tag <tag id> --managed --audit --out ./claude
```

Read `actions.jsonl` (`approval` is `required` on every call a rule would have held) or the
**Pending** counts for a week, then change `"mode"` to `"enforce"`.

### The hook policy

| Member | |
| --- | --- |
| `v` | `1` |
| `mode` | `report` (default) or `enforce`. In **report** mode a gated call runs, its record says `approval: required`, and no request is written. In **enforce** mode a gated call is refused until it is approved. A machine policy that says `enforce` cannot be relaxed by the user's file: the strictest mode of the files wins. |
| `workspace` | An absolute path, the workspace for `outside_workspace`. Default: the working directory the hook input names, else the one the hook runs in. |
| `require_approval` | The rules. The first that matches gates the call. |

A rule has an `id` (unique across both files), an optional `message` (up to 512 bytes; the
operator's note to the agent's user and to the approver) and at least one matcher. A rule
matches when **every** matcher it sets matches; a list matches when **any** entry does. A rule
without a matcher is an error, so that no rule gates everything by accident.

| Matcher | Matches |
| --- | --- |
| `tools` | The tool name as the agent reports it (`Bash`, `Write`, `mcp__prod__query`). `*` matches any run of characters; case does not matter. |
| `classes` | `shell`, `file`, `mcp`, `web` or `other`. |
| `commands` | A shell command by its start, **word by word**: `git push` matches `git push origin main` and `sudo git push`, not `git pushx` and not `echo git push`. Each command of a line (`a && b \| c`, `;`, newlines, `(...)`) is checked; leading `VAR=value` words and the wrappers `sudo`, `doas`, `env`, `command`, `exec`, `nohup`, `time`, `nice`, `xargs` and `builtin` (and their options) are skipped; the command of `bash -c '...'` (also `sh`, `zsh`, with `-lc`) is read, to a depth of 3. |
| `paths` | The absolute path a file tool names. `*` matches any run of characters, `/` included. |
| `outside_workspace` | `true`: a file tool names a path outside the workspace. The path is made absolute and symbolic links are resolved first, so a link in the workspace that leads out does not hide it. |
| `mcp_servers`, `mcp_tools` | The MCP server and tool of an MCP call. |
| `hosts` | The host of a web tool's URL. |

The policy file is read on every call (the hook is a short process), at most 1 MiB, with unknown
members, a wrong version and bad rules refused. The machine file is checked like the machine
policy: it must be owned by the administrator and not writable by others.

### What a call is, for an approval

An approval covers **one call**: its digest is `SHA-256` over the tag id, the tool, the MCP server
and tool, and the digest of the arguments. The same command from the same tag is the same
request; `git push --force origin main` is another one, and so is the same command under another
tag. An approval signed for one request does not work for another (the replay is refused with
"another request"), and neither does one signed by a key the machine does not trust as an
approver.

## `agent-tag approve`

```
agent-tag approve <request id | request file> [--ttl 10m] [--once]
```

| | |
| --- | --- |
| `--ttl D` | How long the approval holds, from now (default `10m`, at most `24h`). The token counts whole seconds and its end is rounded up, so the approval holds for at least `D` and less than a second more (a token may claim 24 hours from the second it was signed in, so a `24h` approval can end up to a second early). |
| `--once` | The approval is good for one use. A second use is refused as "used up"; to allow another, approve again. The use is claimed with an exclusive file, so two retries at once do not both pass. |
| `--key FILE` | The approver private key (default: the one in the store). An owner key is refused. |
| `--dir DIR` | The approvals directory (default as above). |
| `--yes` | Do not ask. Without a terminal and without `--yes` the command refuses, so a script cannot approve by accident. |
| `--list` | List the requests (`--json` for scripts): pending, approved, and why an earlier approval no longer counts (`expired`, `used`). |
| `--install FILE` | Store an approval that was signed on another machine (`approve ... --out FILE` there). It is verified against the trusted approvers first. |
| `--out FILE` | Also write the token to a file. |
| `--json` | Machine-readable output. |

`approve` prints the call as the agent made it (secrets such as `Authorization: Bearer ...`,
`--password x`, `TOKEN=x` words and the credentials in URLs are replaced by `***`, and control
characters are removed, so a call cannot rewrite what you read), then asks `Approve for 10m? [y/N]`.

## The gateway

A [gateway policy](gateway.md#require-approval) can hold a **route** for an approval, with
`require_approval` rules that match like deny and allow rules (owners, agents, kinds, purposes,
routes). An approval is for a **tag and a rule**: it is the digest of the tag id and the rule id.
The gateway finds it in the `Agent-Tag-Approval` request header (which `approve` prints), else in
its approvals directory (`--approvals`). It answers `403` with the reason `approval-required`,
the request id and the command to approve it, and removes the header before it forwards the
request. In `observe` mode it only logs `approval: required`.

## What the log says

The action record ([schema](schema/action-record.schema.json)) and the gateway log carry
`approval` (`required` or `granted`), `approval_rule`, `approval_request`, and for a granted
call `approval_id` and `approved_by` (the short key id of the approver). A call the rule held has
`decision: deny`; one that passed on an approval has `decision: allow` and `approval: granted`.

**Chained.** Refusals and approved calls are ordinary records of the action log, and the gateway's
are records of its log, so they are in the [hash chain](audit.md#tamper-evident-logs) of version 42:
`agent-tag audit verify` finds a refusal that was removed, edited or reordered, and `evidence
export` carries them. The requests and the approvals themselves (the files in the approvals
directory) are not chained: an approval is a signed token, and a request is a note that `approve`
reads and that is rewritten on every refusal.

## What it is not

- **Not a sandbox.** The `commands` matcher reads the command the agent reports. An agent that
  wants to hide a `git push` (`eval "$(echo Z2l0IHB1c2g= | base64 -d)"`, a script file, a tool
  that pushes) is not held by a pattern. Use the matchers as a guardrail against an agent that
  does not try to hide, and combine them with a real boundary (a sandbox, scoped credentials, the
  [gateway](gateway.md)).
- **The key is only as safe as its owner account.** An agent that runs as the same user can read
  the approver private key and approve itself. Keep the approver key where the agent cannot
  read it: another account, another machine, a hardware-backed signer. `approve --out` and
  `approve --install` carry an approval across machines for this.
- **Fail-open on a broken policy.** The hook never stops the agent for a policy it cannot read
  (it says so on stderr and the call runs). A call that **is** gated and whose approver keys cannot
  be loaded is refused.
- **Blocking is as strong as the agent's hook.** Exit status 2 on stderr blocks a call for
  Claude Code, Codex, Gemini CLI and Cursor as documented, and Copilot CLI (whose generated
  command passes status 2 on and turns every other failure into success). It has not been tested
  against live installations of each, and an agent started with hooks off, or a user who removes a
  user hook file, is not held. Use `--managed` where the agent allows it. See [limits](limits.md).
- **Report mode holds nothing.** It is the default so that a rule can be tried without stopping
  anyone; it writes no request files.
- **Approvals expire, requests do not hold secrets.** Requests nobody touches for 7 days are
  removed; an approval is valid for at most 24 hours.
