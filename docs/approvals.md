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
| Approvals views | An **Approvals** tab in [`agent-tag top`](top.md#the-approvals-tab) and an **Approvals** page in the [dashboard](dashboard.md). Both are read-only and show the `approve` command as text. The dashboard's [activity timeline](dashboard.md#approvals-on-the-timeline-and-the-respond-card) shows each held call as waiting, approved, expired or used, and links to its request. |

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
**Approvals** counts for a week, then change `"mode"` to `"enforce"`.

### The hook policy

| Member | |
| --- | --- |
| `v` | `1` |
| `mode` | `report` (default) or `enforce`. In **report** mode a gated call runs, its record says `approval: required`, and no request is written. In **enforce** mode a gated call is refused until it is approved. A machine policy that says `enforce` cannot be relaxed by the user's file: the strictest mode of the files wins. |
| `workspace` | An absolute path, the workspace for `outside_workspace`. Default: the working directory the hook input names, else the one the hook runs in. |
| `require_approval` | The rules. The first that matches gates the call. |
| `deny` | Rules that refuse a call outright, with the same matchers ([scope and deny rules](#scope-and-deny-rules)). |
| `scope_mode` | `report` (default) or `enforce`: whether a call outside the tag's scope, or one that a `deny` rule matches, is refused. Separate from `mode`; the strictest of the files wins. It also decides whether a denial of the `authzen` policy decision point refuses the call. |
| `authzen` | An [AuthZEN](authzen.md) policy decision point the hook asks about every call: `url`, `timeout`, `on_error`, `cache_ttl`, `token_env` and `launch`. At most one across the files ([Ask a policy decision point](#ask-a-policy-decision-point)). |

A rule has an `id` (unique across both files), an optional `message` (up to 512 bytes; the
operator's note to the agent's user and to the approver) and at least one matcher. A rule
matches when **every** matcher it sets matches; a list matches when **any** entry does. A rule
without a matcher is an error, so that no rule gates everything by accident.

| Matcher | Matches |
| --- | --- |
| `tools` | The tool name as the agent reports it (`Bash`, `Write`, `mcp__prod__query`). `*` matches any run of characters; case does not matter. |
| `classes` | `shell`, `file`, `mcp`, `web` or `other`. |
| `commands` | A shell command by its start, **word by word**: `git push` matches `git push origin main` and `sudo git push`, not `git pushx` and not `echo git push`. Each command of a line (`a && b \| c`, `;`, newlines, `(...)`) is checked; leading `VAR=value` words and the wrappers `sudo`, `doas`, `env`, `command`, `exec`, `nohup`, `time`, `nice`, `xargs` and `builtin` (and their options) are skipped; the command of `bash -c '...'` (also `sh`, `zsh`, with `-lc`) is read, to a depth of 3. |
| `paths` | Every absolute path the call touches: the path a file tool names, and for a shell command the paths it reads from the line ([what it reads](#paths-a-shell-command-touches)). `*` matches any run of characters, `/` included; an entry may start with `~/`. |
| `outside_workspace` | `true`: the call touches a path outside the workspace. The path is made absolute and symbolic links are resolved first, so a link in the workspace that leads out does not hide it. |
| `mcp_servers`, `mcp_tools` | The MCP server and tool of an MCP call. |
| `hosts` | The host of a web tool's URL, and of the URLs a shell command names (`curl`, `wget`, `git clone`). |
| `args` | One member of the tool's input: `{"pointer": "/command", "glob": "*--force*"}`. The pointer is an [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901) JSON pointer into the input, the glob matches the member's value (a string as it is, a number or boolean as JSON, an object or array as compact JSON); `*` matches any run of characters. |
| `sensitive` | `true`: the call touches a path of a credential class of [`catalog/sensitive-paths.json`](../catalog/sensitive-paths.json) (SSH keys, cloud credentials, `.npmrc`, `.netrc`, browser credential stores, the login of an AI tool; the agent's own login too). The same classification puts `finding: secret-access` on the action record ([audit](audit.md#secret-access)). With `strict`, a shell command that cannot be read matches. |
| `strict` | `true`: a shell command whose paths or hosts cannot be read counts as matching `paths`, `outside_workspace`, `hosts` and `sensitive` ([cannot tell](#when-the-hook-cannot-tell)). |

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
| `--list` | List the requests (`--json` for scripts): pending, approved, and why an earlier approval no longer counts (`expired`, `used`), and for every approval whether the approved call [ran](#did-the-approved-call-run). |
| `--action-log FILE` | With `--list`: the action log to read for that (default `$AGENT_TAG_ACTION_LOG`, else `actions.jsonl` next to the launch log; the rotated `.1` file is read too). |
| `--install FILE` | Store an approval that was signed on another machine (`approve ... --out FILE` there). It is verified against the trusted approvers first. |
| `--out FILE` | Also write the token to a file. |
| `--json` | Machine-readable output. |

`approve` prints the call as the agent made it (secrets such as `Authorization: Bearer ...`,
`--password x`, `TOKEN=x` words and the credentials in URLs are replaced by `***`, and control
characters are removed, so a call cannot rewrite what you read), then asks `Approve for 10m? [y/N]`.

### Did the approved call run?

An approval says a person allowed a call. It does not say the agent made it: the agent may have
given up, run something else, or been stopped. `approve --list` joins each approval to the agent's
own after-tool hook record of the same call, the PostToolUse record of the [action log](audit.md):
the same tag, tool, MCP server and tool, and arguments digest as the request, written at or after the
second the approval was signed.

```
apr_c896e13f0f8267c8  approved  hook  Bash: git push origin main
  until 2026-12-06T12:02:39Z, rule git-push, asked 1 time(s), last 2026-12-06T11:52:38.64Z
  approved, ran (exit 0), last run 2026-12-06T11:53:10Z
apr_4f674e725bb8669a  approved  hook  Bash: git push origin dev
  until 2026-12-06T12:02:39Z, rule git-push, asked 1 time(s), last 2026-12-06T11:52:38.64Z
  approved, not run
apr_9a0e17c4d2b35f68  approved  hook  Bash: git push origin feature
  until 2026-12-06T12:02:39Z, rule git-push, asked 1 time(s), last 2026-12-06T11:52:38.64Z
  approved, ran, failed (exit 1), last run 2026-12-06T11:53:41Z
```

| Outcome (`ran.outcome` in `--json`) | Text | Meaning |
| --- | --- | --- |
| `ran` | `approved, ran (exit 0)` | A post record of the call exists and it ended well: exit status 0, or, where the agent gives no exit status, `(ok)`; `(status unknown)` for an agent that runs its after-tool hook whatever happened (Codex). |
| `failed` | `approved, ran, failed (exit 1)` | A post record exists and the call failed (a non-zero exit status, or an error the hook input carries). |
| `not-run` | `approved, not run` | The log was read and holds no post record of the call after the approval. |
| `unknown` | `approved, outcome unknown` | No action log could be read, or the request is a gateway request (the [gateway log](gateway.md) has those). |

An approval for repeated use can be run more than once; the text then adds `, 3 runs`, and the
state is that of the latest run. A pending request whose earlier approval expired or was used up
shows what became of that approval, as `earlier approval: ...`. The join is only as good as the
agent's after-tool hook: see [Approved calls in limits](limits.md#emergency-halt-and-approved-calls).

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

## Scope and deny rules

An approval answers "may it do this once?". Two more things answer "what may it do at all?", and neither
needs a person: the **scope** the owner signs into the tag, and the **deny rules** an administrator writes in
the hook policy. Both use the matchers above, and the hook checks them on every call before it looks at
`require_approval`.

```
agent runs `cat ~/.ssh/id_ed25519`
        │  PreToolUse hook: agent-tag hook
        ▼
the tag's scope denies paths ~/.ssh/* ──► exit 2, and on stderr:
   agent-tag: this tool call was not run: it is outside the tool scope of its tag
   (paths.deny: /home/me/.ssh/id_ed25519 matches the deny entry "~/.ssh/*").
     call:    Bash: cat ~/.ssh/id_ed25519
   The scope is signed in the agent's tag. Ask its owner for a tag or a delegation
   receipt whose scope covers this call.
```

### The scope in the tag

```sh
agent-tag issue --owner "Platform team" --agent ci-bot --kind claude-code --scope scope.json
```

The file has the members `tools`, `classes`, `commands`, `paths`, `mcp_servers`, `mcp_tools`, `hosts` and `args`,
each as `{"allow": [...], "deny": [...]}` (`args` entries are `{"pointer", "glob"}`), and `outside_workspace`
and `strict` ([the claim](spec.md#68-tool-scope), [an example](reference/bindings.md#tool-scope)). A call is
**out of scope** when

- an entry of a `deny` list matches a value of the call: the tool, a command, a path, an MCP server, a host or an
  argument; or
- a matcher has an `allow` list, the call has a value for that matcher, and no entry matches it. A matcher judges
  only the calls that have a value for it: an allow list of `hosts` does not refuse a shell command that names no
  URL, an allow list of `mcp_servers` judges MCP calls only, an allow list of `commands` judges shell commands
  (every command of the line has to be allowed, `cd` and `&&` included) and an allow list of `paths` every path a call
  touches. `tools` and `classes` judge every call, so `{"tools": {"allow": ["Read", "Grep"]}}` is a read-only agent;
- `outside_workspace` is `false` and the call touches a path outside the workspace.

The hook finds the tag by its id (`AGENT_TAG_ID`, `--tag`, or the attach marker) in the user's store, or in
`AGENT_TAG_TOKEN` when the launch exported the token, and checks its signature against the trusted owner keys
before it applies the scope. A scope it cannot verify is not applied, and the hook says so on stderr (the hook is
fail-open, see [what it is not](#what-it-is-not)). For a launch under a
[delegation receipt](receipts.md#narrow-what-a-sub-agent-may-do) (`AGENT_TAG_RECEIPT`) the scope of the receipt applies
as well, so the narrower of the two holds.

### Deny rules in the hook policy

```json
{
  "v": 1,
  "scope_mode": "report",
  "deny": [
    {"id": "no-force-push", "commands": ["git push"], "args": [{"pointer": "/command", "glob": "*--force*"}], "message": "Force pushes are not allowed here."},
    {"id": "keys", "paths": ["~/.ssh/*", "*/.env"], "strict": true},
    {"id": "prod-mcp", "mcp_servers": ["prod-*"]}
  ]
}
```

A `deny` rule is a `require_approval` rule that no approval lifts: the same matchers (`tools`, `classes`,
`commands`, `paths`, `outside_workspace`, `sensitive`, `mcp_servers`, `mcp_tools`, `hosts`, `args`, `strict`), the same
`id`, the same `message`, and an administrator can write it without touching any tag. The first rule that
matches refuses the call, and it is checked before the tag's scope. Rule ids are unique across both lists and
both files.

### Report first, then enforce

`scope_mode` is `report` unless a file says `enforce`; it applies to the tag's scope and to the deny rules, and
the approvals' `mode` stays separate. In **report** mode the call runs and its record says what would have
happened (`scope: would-deny`, with the matcher); in **enforce** mode the call is refused with exit status 2 and the
reason on stderr, the way an approval is, and the record says `decision: denied:scope` (the tag's scope or a
receipt's) or `denied:rule` (a deny rule). Put `"scope_mode": "enforce"` in the machine policy to make it
final: **the user's file cannot relax it, and it cannot remove a deny rule of the machine's.** The rules of both
files apply together, the strictest `scope_mode` wins, and a user file that cannot be read (a syntax error, or a rule id
that the machine file already uses) is dropped with a note on stderr while the machine file still applies.

Read `actions.jsonl` for `scope: would-deny` for a week (the [Activity tab of `top`](top.md#tool-scope-what-the-tag-allows-and-what-the-hook-refused)
and the dashboard timeline mark them), then change `scope_mode`.

### Paths a shell command touches

Version 49 matched only the path a file tool names, so `cat ~/.ssh/id_ed25519` slipped past a rule on
`~/.ssh/*`. The hook now reads the paths and URLs out of a shell command with the word splitter the `commands`
matcher uses:

| Read from the line | Examples |
| --- | --- |
| The arguments of programs that take paths | `cat ~/.ssh/key`, `cp a /etc/x`, `rm -rf ~/`, `ls`, `mv`, `chmod`, `tar -C /opt`, `sed`, `grep`, `ssh -i key` |
| Path-like arguments of any other program (a word with a `/`, starting with `~` or `.`) | `python3 /opt/x/run.py`, `git -C /srv/repo status` |
| Redirections | `> /etc/motd`, `>>log`, `2> err`, `< file`, `&>out` (`2>&1` and `/dev/null` are no paths) |
| Options that take a file or a directory | `curl -o`, `-T`, `-d @file`, `--output=...`, `wget -O`, `dd of=`, `tar -f`, `cp -t` |
| The command of a `bash -c`, `sh -c`, `eval` (to a depth of 3), and what is inside `$(...)` and backticks | `bash -c 'rm -rf ~/'` |
| URLs, for the `hosts` matcher | `curl https://example.com/x.sh` |

`~` and `$HOME` are expanded, relative paths are made absolute against the workspace (and against the directory a
`cd` of the line changed to), symbolic links are followed, and quotes, escapes and the bodies of here-documents are
handled (`cat "/etc/my file"`, `cat /etc/my\ file`). A shell glob is matched as the text it is: `rm -rf /etc/*` has the
path `/etc/*`.

### When the hook cannot tell

Some command lines cannot be read before the shell runs them: a command or process substitution (`$(cmd)`,
`` `cmd` ``, `<(cmd)`), a parameter expansion with an operator (`${x:-$(cmd)}`, the shape of CVE-2026-29783,
`${!name}`), a variable other than `HOME` in a path, ANSI-C quoting (`$'\x2fetc'`), `eval`, `source` and a pipe into a
shell (`curl ... | sh`). The hook judges what it can read of such a line (the inner commands of a substitution are
read too) and then:

- **without `strict`**, lets the call through if nothing it read is denied, and records `scope: cannot-tell` when the
  scope restricts paths, hosts, commands or the workspace, so the unreadable lines can be found in the log;
- **with `strict`** (`"strict": true` in the scope or in a deny rule), counts the unreadable line as matching the
  `paths`, `hosts` and `outside_workspace` matchers: a scope or rule that is strict refuses it, in enforce mode.

### What the records say

The action record gets `decision` `denied:scope` or `denied:rule` for a refused call, and `scope` (`denied`, `would-deny`
or `cannot-tell`), `scope_by` (`tag`, `receipt <id>` or `rule <id>`), `scope_matcher` (`paths.deny`, `tools.allow`,
`hosts.allow`, `args.deny`, `outside_workspace`, `paths.cannot-tell`; for a deny rule the matchers it sets, joined with `+`)
and `scope_detail` (the value, redacted and cut) for any call the scope or a rule found fault with. They are in the
[hash chain](audit.md#tamper-evident-logs) like every record, and in the [schema](schema/action-record.schema.json).
`agent-tag top` shows the scope on the agent and marks the refused calls (`denied`) and those that would be (`would deny`)
on the Activity tab; the dashboard shows the scope on the agent's card and in Tags, and marks the calls on the
timeline. A [gateway](gateway.md#tool-scope-on-the-route) maps the `hosts` and `mcp_servers` of the scope onto its routes.

### Ask a policy decision point

The hook policy can also name an [AuthZEN](authzen.md) policy decision point, in an `authzen` member
(`{"url": "https://pdp.example.com", "timeout": "2s", "on_error": "deny", "cache_ttl": "30s"}`). The hook asks it about
every call that the halt, the deny rules and the scope let through, before the `require_approval` rules: a denial is
`denied:authzen` in enforce mode (`scope_mode`), `authzen: would-deny` in report mode, and the PDP's reason is on stderr and in
the record. A PDP that cannot answer is a refusal when `on_error` is `deny` (the default) and a pass when it is `allow`. See
[AuthZEN](authzen.md).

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
