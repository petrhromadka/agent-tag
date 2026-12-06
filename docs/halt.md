# Emergency halt

`agent-tag halt` is the stop button. It signs one order, "no agent works until a person clears this",
and puts it where the hook, `run` and `wrap`, the gateway and `watch --enforce` all look. Revoking a
tag stops one tag; a halt stops every agent on the machine (or every agent of one owner) in one
command, before you know which tag is the problem.

An agent that went wrong in public is the reason: a user told an agent to reboot a server and it
removed systemd and the containers ([openai/codex#59060](https://github.com/openai/codex/issues/59060)),
and the agent firewalls and governance toolkits ship a kill switch for the same moment
([Pipelock](https://github.com/pipelab-org/pipelock),
[agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit)).

```
agent-tag halt [--owner <key id>] [--reason <text>] [--key <ref>] [--machine]
agent-tag halt --status [--json]
agent-tag halt --clear
```

| | |
| --- | --- |
| `--reason TEXT` | Why, in your words (at most 240 characters). It is signed into the order and shown to the agent, in the hook's refusal, in `run`'s refusal and in the gateway's 503. |
| `--owner KEY` | Halt only the agents whose tag was issued by this owner key (a 12 character key id or a fingerprint). Without it every agent is halted, tagged or not. |
| `--key REF` | The owner key that signs (default: the only one in the store). It has to be a key this machine trusts, or the order would not count. |
| `--machine` | Keep the order in the [machine policy directory](reference/policy.md) instead of your store. Needs an administrator. The order then binds every account, and an agent that runs as you cannot remove it. |
| `--status` | Show the orders in force. `--json` for scripts. Exit status 0 whether or not anything is halted. |
| `--clear` | Remove the order, in the store and in the machine policy directory. |
| `--json` | Machine-readable output. |

One order stands in each place at a time: `halt` over an order that is in force is refused, so a
narrower order cannot lift a wider one by accident. Clear, then halt again.

## What stops

| Where | While a halt covers the agent |
| --- | --- |
| `agent-tag hook` (PreToolUse) | Refuses **every** tool call: exit status 2 and the order, its id and the reason on stderr. The action record gets `decision: denied:halt` and `halt: hlt_...`. It comes before the hook policy, the tool scope and approvals: nothing lets a call through. The post hook still records what finished. |
| `agent-tag run`, `wrap` | Refuse to start the agent: exit status 125 (`launch refused`) with the order and the reason, and a `refused` record in the launch log. An agent that already runs is not touched by this. |
| `agent-tag gateway`, `--authz` | Answer **503** with the reason `halted` (`Agent-Tag-Deny-Reason: halted`, `error.code` `agent_tag_halted`, the halt id as the rule) in `observe` mode and in `require` mode alike: a halt is not a policy that the mode softens. The log record has `deny_reason: halted` and `halt`. The gateway reads the orders at most once a second. |
| `agent-tag watch --enforce=stop`, `enforce --stop` | End the tagged agents that run, with the `enforced` record reason `halted`. Without `stop` they are reported (`--enforce`, the default) and nothing is ended. An agent without a tag is not the halt's to stop (the machine policy's `untagged: stop` is for that). |
| `agent-tag doctor` | A warning `halt hlt_...` with the reason, until it is cleared. |

An order for one owner covers the agents whose tag id names that owner's key. A hook that cannot tell
the agent's tag (none in its environment or attach marker) is covered only by an order for every agent.

## The order

A halt order is a signed token of type `agent-tag-halt+jwt` (EdDSA, like a tag): `id` (`hlt_` and 16
hex digits), `iat`, the signer's fingerprint `kid`, the optional `owner` and `reason`. It has no expiry:
it holds until it is cleared. It is stored as `halt.jws`:

| Place | Path | Who may write it |
| --- | --- | --- |
| Your store | `$AGENT_TAG_HOME/halt.jws` (default `~/.config/agent-tag/halt.jws`) | You, and so an agent that runs as you |
| The machine | `halt.jws` in the machine policy directory (`/etc/agent-tag`, `/Library/Application Support/agent-tag`, `%ProgramData%\agent-tag`) | An administrator: the file must be owned by one and writable by nobody else, as the machine policy is |

Both are read, and either one halts. The signature is checked with the owner keys this machine trusts
(the machine policy's `trusted/` keys when there is a machine policy, otherwise your trusted keys).

**A file that is there and cannot be used halts every agent.** If `halt.jws` does not parse, its
signature fails, its signer is not trusted, the machine's file is not administrator-owned, or the trusted keys
cannot be read, the order counts for everyone, with the reason it cannot be used on the refusal. A halt can
only refuse, so ignoring a broken one would be the unsafe way to fail. `halt --status` shows the file and why,
and `halt --clear` removes it.

## Use it

```
$ agent-tag halt --reason "leaked API key, investigating"
halted every agent (hlt_e0534e34d64dd945)
  stored:    /home/me/.config/agent-tag/halt.jws (user)
  signed by: 2e140f5f19b9
  reason:    leaked API key, investigating
...
$ sudo agent-tag halt --machine --owner 2e140f5f19b9   # an order the account's agents cannot remove
$ agent-tag halt --status
$ agent-tag halt --clear
```

The refusal an agent sees from the hook:

```
agent-tag: halted (hlt_e0534e34d64dd945): every agent on this machine must not work until a person clears the halt. Reason: leaked API key, investigating. Clear it with 'agent-tag halt --clear'.
```

To end the agents that already run, keep `agent-tag watch --enforce=stop` running (or run
`agent-tag enforce --stop`): the halt is an order, ending processes stays an explicit, opt-in act.

## Limits

See [Emergency halt and approved calls in limits](limits.md#emergency-halt-and-approved-calls). The short form: a halt in your own store can be
removed by an agent that runs as you (use `--machine`); an agent product whose hook ignores exit status 2, or
an agent started without hooks, is not stopped by the hook; `run`, `wrap` and the gateway stop only what goes
through them; and nothing here has run against a live agent product.
