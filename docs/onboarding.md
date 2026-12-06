# Onboarding: init, shell completion and man pages

`agent-tag init` sets up one account on one machine in a single command. `agent-tag completion`
makes the shell complete commands, flags and tag ids. `agent-tag help` and the man pages carry the
same text for every command. This page covers all three.

## agent-tag init

<!-- doctest: skip asks its questions on a terminal; the next block is the same run, with the answers of the page as flags -->
```sh
agent-tag init
```

In a terminal it asks a few questions and walks through five steps, each with one line that says what
it does:

<!-- doctest: output unix cmd: agent-tag init --yes --owner "Platform team" --agent claude-code --kind claude-code --attach auto -->
```text
agent-tag init - set up builder on build-1
state directory: /home/builder/.config/agent-tag

[1/5] Owner
      The name your agents claim in their tags; EDR tools record it. A person, team or company.
      owner [builder]: Platform team

[2/5] Owner key
      Signs your tags. The private key stays in this state directory and is never shared.
      created        56475aa75463  (fingerprint 56475aa75463474c0285df5dbf2bcab7)
      private key    /home/builder/.config/agent-tag/keys/56475aa75463.key  (mode 0600, only you can read it)

[3/5] Trust
      Tags verify only against trusted keys. Yours is; trust another owner's key on purpose.
      trusting       56475aa75463  your key

[4/5] First tag
      Agents run under a tag. This one works for this account on this host only.
      agent name [claude-code]:
      issued         agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
      agent          claude-code (claude-code), expires 2027-03-05 (89 days left)
      bound to       account uid:1001 on host build-1
      verified       signature, expiry, host and revocation check out

[5/5] Agent hooks
      For agents that an IDE or an app starts, a hook in their own settings tags every session.
      found claude-code (claude on PATH): write its hook configuration? (Y/n): y
      claude-code    wrote 3 files in /home/builder/.config/agent-tag/integrations/claude-code
                     settings.json                for ~/.claude/settings.json
      ...

Done. Next:
  # launch an agent under your tag
  agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
  ...
```

What each step does:

| Step | What happens |
| --- | --- |
| Owner | The owner is free text that goes into every tag. `--owner` sets it; the default is the account name. |
| Owner key | Uses the only key in the store (`--key <id>` picks one of several), or creates one. The state directory and `keys/` are created readable by you only (`0700`) and the private key is `0600`. On Windows the files inherit the permissions of your profile folder, which init says instead of a mode. |
| Trust | The key is trusted on this machine, so its tags verify. `--trust <file.pub>` (repeatable) also trusts another owner's key, `--org-trust <file.pub>` an org key that signs trust bundles. If a [machine policy](reference/policy.md) is in force, init says that only its keys count. |
| First tag | A tag for this account and this host: `--this-user` and `--host` bindings, 90 days (`--ttl`). `--any-user` and `--any-host` drop a binding. The tag is verified before init reports it. |
| Agent hooks | Looks for Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor and OpenCode (an executable on `PATH` or a configuration directory in your home) and, for the ones you choose, writes what [`integrate`](attach.md) generates into `integrations/<agent>/` of the state directory. |

init never edits an agent's own settings file. The generated files say where they belong
(`for ~/.claude/settings.json`); merge them by hand, and use `agent-tag integrate <agent> --tag <id>`
for the notes on each file and what the agent can enforce. The hook configuration follows vendor
documentation and has not been tested against live agents ([Limits](limits.md#test-status)).

### In scripts and CI

init asks questions only on a terminal. Anywhere else it refuses to guess and exits 2 unless you
pass `--yes`, which takes the flags and the defaults:

<!-- doctest: run -->
```sh
agent-tag init --yes --owner "Platform team" --agent release-bot --kind claude-code
agent-tag init --yes --owner "Platform team" --attach auto     # also write hooks for the agents found
agent-tag init --yes --json                                    # print what was done as JSON
```

`--interactive` reads the answers from standard input even when it is not a terminal, in the order
the questions come: owner, agent name, then yes or no for each agent found. At the end of the input
every question takes its default.

`--json` prints one object (implies `--yes`; nothing else goes to standard output):

| Field | Meaning |
| --- | --- |
| `home`, `host`, `account` | The state directory, the host name and the account init set up. |
| `owner`, `key_id`, `fingerprint`, `key_created` | The owner and the key; `key_created` is false when init found it. |
| `tag_id`, `tag_created`, `expires` | The first tag; `tag_created` is false when init reused one. |
| `trusted_keys`, `detected_agents`, `hooks` | The keys trusted here, the agent products found and the files written for each. |
| `changed` | False when the run changed nothing. |
| `next` | The commands init printed as next steps (`command<TAB>comment`). |

### Running it twice

init is idempotent. The second run finds the key, finds the tag that says exactly what the flags say
(same owner, agent, kind, purpose, bindings and key, not revoked, valid for more than a week or a
quarter of its lifetime, whichever is shorter) and rewrites only hook files whose content changed.
It then prints `Already set up, nothing changed.` and the same next commands. A different owner,
agent name or binding is a new tag under the same key. Several keys in the store need `--key`.

## Shell completion

<!-- doctest: skip writes into the shell's own completion directories; e2e TestCompletionScriptsParse loads every script into its shell -->
```sh
mkdir -p ~/.local/share/bash-completion/completions
agent-tag completion bash > ~/.local/share/bash-completion/completions/agent-tag
agent-tag completion zsh  > "${fpath[1]}/_agent-tag"
mkdir -p ~/.config/fish/completions
agent-tag completion fish > ~/.config/fish/completions/agent-tag.fish
agent-tag completion powershell | Out-String | Invoke-Expression    # put this in $PROFILE
```

For the current session only: `source <(agent-tag completion bash)`. The scripts complete:

- commands and subcommands (`device init`), with their one-line descriptions in zsh, fish and
  PowerShell;
- every flag of every command, with its help text;
- fixed values (`--os`, `--attach`, `integrate <agent>`, `completion <shell>`, `help <command>`);
- tag ids after `--tag` and `verify`, `revoke`, and key ids after `--key`, read from your store by
  the hidden `agent-tag __complete tags|keys`;
- files where a flag takes one (`--out`, `--pub`, `--trust`, ...).

The bash script needs no `bash-completion` package and works with bash 3.2. The scripts are generated
from the same table and flag sets as `agent-tag help`, so a new flag shows up without anyone
editing them.

## Help and man pages

`agent-tag help` lists the commands and `agent-tag help <command>` (or `<command> -h`) shows one
command: a usage line, a description, every flag in an aligned table and an example that a test runs
against the real flag set, so it cannot go stale.

<!-- doctest: output cmd: agent-tag help verify -->
```text
$ agent-tag help verify
Usage: agent-tag verify <tag>

Check a tag: signature, expiry, host, revocation.

Checks a tag: signature, expiry, host restriction, revocation and, with --exe, the executable
bindings. ...

Flags:
  --exe string  also check the tag's executable bindings against this program (a path
                or a command name)
  ...

Example:
  agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
```

The man pages are in [`docs/man/`](man/): `agent-tag.1` and one page per command
(`agent-tag-issue.1`, `agent-tag-device-init.1`, ...). Read one without installing it with
`man -l docs/man/agent-tag-init.1`, or install them under `share/man/man1`.

`scripts/gen-man.sh` regenerates them from the binary (`agent-tag man --out docs/man`). It is a
bash script that runs the binary with `go run`, so it needs `bash` and Go on `PATH`: run it as
`scripts/gen-man.sh` or `bash scripts/gen-man.sh`, not with `sh` (that fails with "Bad
substitution"; on Windows use Git Bash or WSL).
`scripts/gen-man.sh --check` fails when they are out of date, and the Go test
`TestManPagesAreUpToDate` does the same in `go test ./...`. After adding a command or a flag, run the
script and commit the pages.

## Adding a command

A new command needs: a `case` in `Run` and a line in the command list (`internal/cli/cli.go`), an
entry in the `docs` table (`internal/cli/help.go`: summary, example, and `Long` for a paragraph), and
`scripts/gen-man.sh`. Tests fail until all three agree: the command list against the table, every
example against the flags of its command, and the man pages against the binary.

## Tests

`TestOnboarding` (in `e2e/`) runs the real binary: `init` with no state, again, then `verify`,
`list --tags` and `run` under the tag it issued. CI runs the same steps as a shell script on Linux,
macOS and Windows (the "scripted init" step of the test job), loads the completion scripts into
zsh, fish and PowerShell and asks them to complete (`TestCompletionScriptsParse`), and renders every
man page with groff.
