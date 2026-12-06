# Five-minute quickstart

From nothing to a tagged agent, a view of what runs on the machine, a report, and a revocation that
sticks, in five minutes and with no account anywhere. Every command below is run by CI against the
binary (see [Executable docs](development.md#executable-docs)), so the output shown is what you get.
Without an agent installed, any command works where the page says `claude`: the page uses
`sh -c "echo hello"` (Linux and macOS) or `cmd /c echo hello` (Windows) for the run, and a copy of
the sample agent where it needs one that stays alive.

When you have run it, [`examples/`](../examples/README.md) has seven longer scenarios that run from
a checkout, among them a revocation that ends a running agent
([05](../examples/05-revoke-a-running-agent.sh)), a human approval of a held tool call
([06](../examples/06-human-approval.sh)) and drift of an agent's configuration
([07](../examples/07-config-drift.sh)).

## 1. Install

`agent-tag` is one static binary. Build it with Go 1.26 or newer (`@latest` is the release
[v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0), `@main` has the commands
that the README's [capability table](../README.md#what-agent-tag-can-do) marks as `main`), or take a
release binary that the [installer](install.md) checks against its `SHA256SUMS`:

<!-- doctest: skip builds from the Go module proxy, needs the network -->
```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
```

`go install` puts the binary in `$(go env GOPATH)/bin`; add that directory to your `PATH` if
`agent-tag` is not found. Check it:

<!-- doctest: run fresh -->
```sh
agent-tag version
```

## 2. Set up this account (30 seconds)

`init` creates an owner key, trusts it, signs a first tag and looks for agents it can hook, in one
command. The owner is the name that your agents claim in their tags and that an EDR records; the agent, its kind and its
purpose go on the tag:

<!-- doctest: run -->
```sh
agent-tag init --owner "Platform team" --agent release-bot --kind claude-code --purpose "release automation" --yes
# agent-tag init - set up ... on ...
# ...
# [2/5] Owner key
# ...
#       created        56475aa75463  (fingerprint 56475aa75463474c0285df5dbf2bcab7)
# ...
# [4/5] First tag
#       Agents run under a tag. This one works for this account on this host only.
#       issued         agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
# ...
# Done. Next:
# ...
```

The id on the `issued` line is your tag. Use it in every command below, in place of the one shown.
The private key stays in the state directory (`~/.config/agent-tag/` on Linux, see the
[CLI reference](reference/cli.md#state)); nothing here is sent anywhere.

## 3. Start an agent under the tag

`run` checks the tag (signature, expiry, host, revocation, bindings) before it starts the agent,
and leaves what an EDR sees: the tag id on the launcher's command line, a marker file and a line in
the launch log. With a real agent, this is `agent-tag run --tag <id> -- claude`:

<!-- doctest: run -->
```sh
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
# hello
```

## 4. See what runs on the machine

From a second terminal while the agent runs: `list` shows the tagged agents with their launcher
checked, `top` is the live view of every agent on the machine and its verdict (on a terminal it takes over
the screen, `q` quits and `?` lists the keys; `--once` prints the table once, as here), and `scan`
prints the same verdicts with their reasons:

<!-- doctest: run agent -->
```sh
agent-tag list
# TAG ID  OWNER          AGENT        COMMAND  LAUNCH  PID  STARTED  STATE
# agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815  Platform team  release-bot  claude  run  4243  2026-12-05T11:59:20Z  running
agent-tag top --once
# ...
# VERDICT AGENT OWNER PURPOSE LISTENS TAG PID UPTIME
# ● mine release-bot ...
agent-tag scan
# ...
# Mine
#   claude  pid ...
#     tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815: Platform team, release-bot (release automation)
# ...
```

The verdicts are *mine* (the claim holds and you issued the tag), *other* (it holds, someone else's
key that you trust), *invalid* (it claims a tag and does not hold) and *untagged* (nobody launched
it under a tag). [Scan and watch](scan.md) and [Top](top.md) describe them.

## 5. Write a report

`report` turns the verdicts into one file with its own styles and no network access: open it in a
browser, print it, or attach it to a ticket.

<!-- doctest: run agent -->
```sh
agent-tag report --html report.html
```

Open `report.html`. The totals come first, then the untagged and foreign agents, a table per owner
and the list of what to do ([Report](report.md)).

## 6. Revoke the tag

Revoke the tag, and `run` refuses it from then on (exit status 125):

<!-- doctest: run exit=125 -->
```sh
agent-tag revoke agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --reason "quickstart finished"
# revoked agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 (list 56475aa75463, seq 1)
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
# agent-tag: refusing to run: tag revoked: agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
#   fix: a revoked tag stays revoked: ask the owner for a new one ('agent-tag issue'); ...
```

An agent that already runs under the tag keeps running until something checks it. Keep
`agent-tag watch --enforce=stop` running (or run `agent-tag enforce --stop`) and the revocation ends
the agent and the processes it started, within seconds:
[`examples/05-revoke-a-running-agent.sh`](../examples/05-revoke-a-running-agent.sh) shows it.

## Where to go next

- Every step with more detail, and bindings, delegation and the registry:
  [Getting started](getting-started.md) and [Onboarding](onboarding.md).
- Hold a tool call until a person approves it, and prove it afterwards:
  [Approvals](approvals.md), [`examples/06-human-approval.sh`](../examples/06-human-approval.sh).
- Notice when an agent's hooks, MCP servers or rules files change:
  [Inventory](inventory.md), [`examples/07-config-drift.sh`](../examples/07-config-drift.sh).
- Verify what your EDR recorded: [Reconcile](reconcile.md),
  [`examples/03-reconcile.sh`](../examples/03-reconcile.sh).
- Something does not work: `agent-tag doctor` prints a fix for each problem ([Doctor](doctor.md)).
