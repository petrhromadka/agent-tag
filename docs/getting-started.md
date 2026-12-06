# Getting started

This page walks through the whole life of a tag: install, key, issue, launch, check, revoke. It
takes a few minutes and works the same on Linux, macOS and Windows. For the one-screen version, see
the [quick start in the README](../README.md#quick-start).

## Install

agent-tag is one static binary. The latest release is
[v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0), and [Install](install.md)
has installers that check the download against its `SHA256SUMS`. To build it from source instead
(Go 1.26 or newer):

<!-- doctest: skip builds from the Go module proxy, needs the network -->
```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
```

`@latest` is that release. The README's [capability table](../README.md#what-agent-tag-can-do)
marks what is on `main` only; for those commands install `main` with
`go install github.com/petrhromadka/agent-tag/cmd/agent-tag@main`.

`go install` puts the binary in `$(go env GOPATH)/bin` (on Windows `%USERPROFILE%\go\bin`); make sure
that directory is on your `PATH`. Check with `agent-tag version`. Where the state lives is described
in the [CLI reference](reference/cli.md#state).

## Create a key, a tag, and launch an agent

Create an owner key and a tag, then launch an agent under it:

<!-- doctest: run -->
```sh
agent-tag keygen
# created owner key 56475aa75463
#
#   key id:      56475aa75463
#   fingerprint: 56475aa75463474c0285df5dbf2bcab7
#   private key: ~/.config/agent-tag/keys/56475aa75463.key  (keep it secret)
#   public key:  ~/.config/agent-tag/keys/56475aa75463.pub

agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code \
    --purpose "release automation" --ttl 90d
# issued agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 (expires 2027-03-04T14:58:44Z)
# eyJhbGciOiJFZERTQSIs...     <- the signed tag (a JWS), on stdout

agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

Replace the id with the one `issue` printed. To try the launcher without an agent installed, run any
command instead of `claude`, for example `-- sh -c 'echo hello'` (Linux and macOS) or
`-- cmd /c echo hello` (Windows).

## Check what is running

While the agent runs, from another terminal:

<!-- doctest: run agent -->
```sh
agent-tag list                  # running tagged agents, each launcher process checked
agent-tag list --tags           # all tags you issued and their status
agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
```

## Revoke a tag

Revoke a tag; from then on `verify` and `run` refuse it on machines that have your new
revocation list:

<!-- doctest: run exit=125 -->
```sh
agent-tag revoke agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --reason "agent retired"
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
# agent-tag: refusing to run: tag revoked: agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
#   fix: a revoked tag stays revoked: ask the owner for a new one ('agent-tag issue'); ...
```

`run` verifies the signature, expiry, host restriction, revocation and the tag's bindings
**before** it starts the agent and refuses otherwise. Pass the tag **id** to `--tag`: the id then
shows on the launcher's command line, which every EDR records. A tag file also works. Passing the
signed tag itself puts a replayable credential on the command line, so `run` warns about it.

## When something does not work

`agent-tag doctor` checks keys and their permissions, trust, the age of registries and revocation
lists, attach hooks, the launch log and the clock, and prints a fix for each problem
([doctor](doctor.md)). Every error also ends with a `fix:` line, and every command that prints
data takes `--json` for scripts ([Output and exit codes](reference/output.md)).

## Where to go next

- Narrow a tag to an account, an executable or a host: [Bindings](reference/bindings.md).
- Use your tags and revocations on other machines without copying files by hand:
  [Registry: publish and pull](registry.md).
- Tag agents that an IDE extension or a desktop app starts: [Attach](attach.md).
- See what your EDR records about a launch: [What EDR sees](edr-traces.md).
- Verify those records offline: [Reconcile](reconcile.md), or on one machine without an EDR,
  [Scan and watch](scan.md).
- Every command and flag: [CLI reference](reference/cli.md).
