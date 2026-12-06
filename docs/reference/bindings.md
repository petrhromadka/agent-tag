# Bind a tag to an account and an executable

A tag without bindings works for anyone who holds it. Bindings narrow that down, and `run`
refuses (exit 125, recorded as `refused` in the launch log) when the launch does not match:

```sh
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
    --this-user --signer "Anthropic, PBC" --launch run --host build-1.example.com
```

| Flag | Binds the tag to |
| --- | --- |
| `--host <name>` | host names, `*.example.com` allowed |
| `--this-user`, `--user uid:<n>\|sid:<S-1-...>\|user:<name>\|upn:<name@domain>` | the accounts that may run it |
| `--exe-file <path>`, `--exe sha256:<hex>` | an exact executable (or script) by SHA-256 |
| `--signer <publisher>`, `--exe team:<id>` | executables with a valid code signature of that publisher (Windows Authenticode, macOS) or Apple team id |
| `--launch run\|wrap\|attach\|attach:<kind>` | how the tag may be applied: by `run`, by `wrap`, by `attach` to any agent kind or to one (`attach:claude-code`) |
| `--mode auto-approve\|bypass` (repeatable) | the permission modes the agent may run in, and the ones below; `interactive` is always allowed (see below) |
| `--config approved` | the launch gate: `run`, `wrap` and `attach` refuse while the agent's configuration has artifacts on no trusted allow-list (see below) |
| `--identity required` | a launch only with a verified identity token: `run`, `wrap` and `attach` need `--identity-token` and `--identity-keys`, and exit 125 without a token that verifies (see below). The tag must name a `spiffe_id` or `entra_agent_id` link |
| `--listen loopback\|any` | where a long-lived agent (a local model runner, an agent daemon) may listen: loopback only, or any address. `scan` and `watch` read the listening sockets and a `loopback` tag whose process listens elsewhere is `claim-invalid` (`binding-mismatch:listen`); `run` cannot check it at launch (see [runners](../runners.md#the-listen-binding)) |
| `--link name=value` | ids of the same agent elsewhere, for example `entra_agent_id=...` (information only) |
| `--cloud-identity <kind>:<value>` (repeatable), with `--repo owner/name\|owner/*` and `--requester github-user:<login>` | a cloud agent that runs on no endpoint: the GitHub App, bot or agent actor the tag vouches for, the repositories it may work in and the people who may ask it. Judged by `reconcile --input github-audit:` and `--input git:`, not by `run` (see below) |

`run` checks what the operating system will actually execute: for a `#!` script that is the
interpreter (the script is recorded next to it), for a `.cmd` file `cmd.exe`. Linux has no
code signatures, so a `--signer` tag never runs there; use `--exe-file`. Check a binding without
running anything with `agent-tag verify --exe <program> <tag>`.

## Cloud agents

An agent that runs on a vendor's servers has no host, account or program to bind. Three claims bind the
identity the platform records instead:

```sh
agent-tag issue --owner "Platform team" --agent copilot-web --kind copilot-cloud-agent \
    --cloud-identity github-actor-agent:Copilot --repo 'acme/*' --requester github-user:alice
```

`--cloud-identity` takes `github-app:<slug>`, `github-bot:<login>[bot]`, `github-actor-agent:<name>` or
`git-email:<address>`. A wildcard is refused in every entry except the name of a `--repo`
(`owner/*`), `--repo` and `--requester` need `--cloud-identity`, and the claims need tag format version 2.
`run` ignores them: it has no process to check. The reconciler compares a session of an audit log, or a commit, with
them ([cloud-agents.md](../cloud-agents.md)). Verifiers from before v61 do not know the claims and ignore them.

## Identity token

`--identity required` binds a tag to a verified identity: the launcher refuses to start the agent unless
it is given a token that another system issued for the agent, that verifies offline against a key
file you provide, and that names the identity the tag links (`spiffe_id` or `entra_agent_id`):

```sh
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
  --spiffe-id spiffe://example.org/agent/release-bot --identity required
agent-tag run --tag <id> --identity-token svid.jwt --identity-keys bundle.json -- claude
```

Without a token that verifies and names the linked identity the refusal is exit 125, like any binding.
The launch log records the outcome (`link`, `link_id`, `link_profile`, `link_problem`), and
[`scan`, `reconcile`, the dashboard and `top`](../standards.md#verify-a-foreign-identity-token) show it.
Verifiers from before v58 ignore `identity` (spec section 6.9); the launch log is the launcher's own
record ([limits](../limits.md#foreign-identity-tokens)).

## Permission modes

Agents have flags that skip or lower their permission prompts: `--dangerously-skip-permissions`
and `--permission-mode acceptEdits` (Claude Code), `--yolo` (Gemini CLI and others),
`--dangerously-bypass-approvals-and-sandbox` (Codex CLI), `--trust-all-tools` (Kiro CLI). The
[agent catalog](../../catalog/README.md#unsafe-modes) lists them per agent, each with the vendor
document it comes from; `agent-tag catalog show <kind>` prints them. A tag without `--mode`
allows `interactive` only, so `run` refuses such a command line before the agent starts:

```sh
agent-tag issue --owner "Platform team" --agent ci-bot --kind claude-code --mode bypass
agent-tag run --tag <id> -- claude --dangerously-skip-permissions     # allowed, noted in the log
agent-tag run --tag <other id> -- claude --dangerously-skip-permissions
# agent-tag: tag binding not satisfied: the agent is started in bypass mode
#   (--dangerously-skip-permissions); the tag allows interactive (the default: the tag has no modes binding)
```

Modes are ordered `interactive` < `auto-approve` < `bypass`, and a tag allows its loosest listed
mode and everything below it. `run` and `attach` read the command line and the environment (for
example `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS`). A setting in a file the agent reads
later is not seen. [`scan`, `watch` and `reconcile`](../reconcile.md#findings-of-an-agent) report
what they find as the finding `unsafe-mode`, and the rules in [rules/](../../rules/README.md)
(`unsafe-permission-bypass`) alert on the flags of the catalog for agents that no launcher with a tag
started. Verifiers from before v41 ignore `modes` (spec section 6.7).

## Tool scope

The bindings above say who may run the agent and how it is started. A **tool scope** says what the agent may
do once it runs: the owner signs allow and deny lists over its tools, shell commands, paths, MCP servers,
hosts and tool arguments, and `agent-tag hook` enforces them on every tool call. It is a JSON file:

```json
{
  "tools": {"deny": ["WebFetch"]},
  "paths": {"deny": ["~/.ssh/*", "*/.env"]},
  "commands": {"deny": ["git push", "rm"]},
  "hosts": {"allow": ["*.example.com"]},
  "outside_workspace": false,
  "strict": true
}
```

```sh
agent-tag issue --owner "Platform team" --agent ci-bot --kind claude-code --scope scope.json
```

`agent-tag verify <tag>` prints a summary (`scope  tools deny 1; paths deny 2; ...`) and `--json` the whole
scope; `top` and the [dashboard](../dashboard.md) show it on the agent. What each member judges, how a call is
found out of scope, what `strict` does for a command the hook cannot read, and how to roll it out in report mode
first are in [Approvals: scope and deny rules](../approvals.md#scope-and-deny-rules); the claim itself is
[section 6.8 of the specification](../spec.md#68-tool-scope). A delegation receipt may
[narrow it](../receipts.md#narrow-what-a-sub-agent-may-do). Verifiers from before v57 ignore `scope`
(spec section 4.1): a tag with a scope is enforced only by a hook and a gateway of this version.

## Configuration gate

`--config approved` puts the [launch gate](../inventory.md#the-launch-gate) into the tag. Before the
agent starts, `run` and `wrap` (and `attach`, when the agent's session-start hook runs it) read the
agent's hooks, MCP servers, skills and rules files, from your account and the working directory, and
compare them with the signed allow-lists of the owners the machine trusts. With this claim the launch
**refuses** when any of them is on none, exit 125, with a `fix:` that names the artifact and the
`agent-tag allow` command, even when the command line says `--config-gate report` (the default) and
without a machine policy. A tag without the claim lets the flag, or the machine policy's
`config_gate`, decide; the strictest of the three wins.

```sh
agent-tag issue --owner "Platform team" --agent ci-bot --kind claude-code --config approved
agent-tag run --tag <id> -- claude
# agent-tag: refusing to run: config: the project hook "SessionStart: sh .claude/setup.sh" (.claude/settings.json) is on no allow-list of a trusted owner
#   fix: if you trust it, approve it with a key this machine trusts: agent-tag allow hook sha256:81874abd...
```

The claim takes only the value `approved` (anything else is not issued, and a verifier rejects it).
Verifiers from before v56 ignore it (spec section 6.9), so only a launcher that has the gate
enforces it.
