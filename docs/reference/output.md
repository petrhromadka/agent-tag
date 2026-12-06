# Output, `--json`, errors and exit codes

How every agent-tag command talks to a person and to a script. The commands themselves are in the
[CLI reference](cli.md); the setup checker is [`agent-tag doctor`](../doctor.md). This page is the
one place that documents the exit codes; a test keeps the table below equal to the code.

## Output

- **Tables and headings.** Commands that list things (`list`, `list --tags`, `list --revoked`,
  `pull`, `device`) print an aligned table with a bold header row. Commands that describe one thing
  (`verify`, `keygen`, `publish`, `device init`) print a status word and an aligned `key: value`
  block. Columns are separated by two spaces and lines carry no trailing blanks, so the output
  still works with `cut`, `awk` and `grep`.
- **Colour only on a terminal.** Status words are green, yellow or red, headings are bold. Colour
  is used only when the stream is a terminal, `TERM` is not `dumb`, and `NO_COLOR` is unset or
  empty ([no-color.org](https://no-color.org)). It is never used with `--json`. Each stream decides
  for itself: `agent-tag list | less` stays plain while its errors on a terminal are coloured.
  `AGENT_TAG_COLOR=always` forces colour (for a pager that understands it, or a screenshot) and
  `AGENT_TAG_COLOR=never` forbids it; `NO_COLOR` beats both.
- **What goes where.** Data goes to stdout: the table, the block, the signed token that `issue`,
  `delegate` and `bundle` print on a line of its own. Progress, notes and errors go to stderr. A
  token is never styled, so `TOKEN=$(agent-tag issue ...)` and `agent-tag issue ... > my.tag`
  always work.

## `--json`

Every command that prints data takes `--json`: the result is JSON on stdout, with stable key
names, no colour and nothing else on stdout.

| Command | `--json` prints |
| --- | --- |
| `version` | `{"version"}`, plus `build` for a release build and `roadmap_step` (a number) for a `v0.M.x` release |
| `keygen` | key id, fingerprint, paths of the private and public key |
| `issue` | the signed `token` and the tag's fields |
| `verify` | `valid`, `error` and `fix` when not valid, the tag, what was checked, where trust came from |
| `revoke` | the revoked id, the list's key and `seq`, how many are revoked |
| `trust` | the key id and fingerprint, whether a machine policy is in force |
| `list`, `list --tags`, `list --revoked` | an array of agents, tags or revoked ids |
| `scan`, `top`, `reconcile` | the full report ([schema](../schema/reconcile.schema.json)); `reconcile --json` is `--format json` |
| `watch` | one JSON object (a launch log record) per line, as they happen |
| `publish`, `bundle`, `pull` | what was written or fetched: keys, seq numbers, counts, expiry times |
| `device`, `device init`, `device install`, `delegate` | the device key, its delegations; the installed or signed delegation |
| `export passport`, `export verify` | the claim set and, with `--sign`, the `passport` token; the checks of the verification with `valid`, `signed`, the claims and the tag it joined |
| `integrate` | the generated files with their content, what is enforced, and notes |
| `doctor` | the checklist ([doctor](../doctor.md#json)) |

`run`, `wrap`, `attach` and `gateway` print no data of their own (`run` and `wrap` hand the
terminal to the agent, `attach` runs inside an agent's hook, `gateway` is a server), so they have
no `--json`.

With `--json` an error also goes to stderr as one JSON object, `{"error": "...", "fix": "..."}`,
and a note as `{"note": "..."}`. The exit code is unchanged.

## Errors

Every error names the problem and what to do about it:

```
agent-tag: tag revoked: agt2_3fa9c2e41b07..._91c04d6e2a7f
  fix: a revoked tag stays revoked: ask the owner for a new one ('agent-tag issue'); 'agent-tag list --revoked' shows the revoked ids
```

The first line is the problem, the second the concrete next step. Warnings that need no action
start with `note:` and have no fix line. A flag error says what was wrong with the flag and points
to `agent-tag <command> -h`. If you hit an error without a useful fix line, that is a bug: please
report it.

## Exit codes

`agent-tag help exit-codes` prints this table.

<!-- exit-codes:begin -->
| Code | Name | Meaning |
| ---: | --- | --- |
| 0 | ok | The command did what was asked. verify: the tag is valid. doctor: no check failed. scan, watch and reconcile: the run finished (a verdict such as untagged is output, not an error). enforce: every agent that fails was reported or stopped. |
| 1 | failed | The command ran and the answer is no, or it could not do its job. verify: the tag is not valid. doctor: a check failed (with --strict, also a warning). enforce: an agent could not be stopped (denied or failed). Everything else: an operation failed; the message says what and ends with a 'fix:' line. |
| 2 | usage | The command line is wrong: an unknown command or flag, a missing or surplus argument, flags that exclude each other. Nothing was done. attach under fail-closed also exits 2, and so does hook for a call that a require_approval rule holds (docs/approvals.md) or that an emergency halt refuses (docs/halt.md): agents that can block the hooked event treat it as a block. |
| 125 | launch refused | run and wrap: agent-tag refused or failed to start the agent (tag invalid, revoked, expired, binding not satisfied, configuration gate set to refuse and a hook, MCP server, skill or rules file on no trusted allow-list, an emergency halt in force, marker or signing proxy failed). Distinct from the agent's own status; the refusal is in the launch log. |
| 126 | cannot execute | run and wrap: the agent command was found but could not be executed (not executable, wrong format). |
| 127 | not found | run and wrap: the agent command was not found on PATH. |

Run and wrap exit with the agent's own status once it has started, so any value 0-255 can come from the agent; a signal gives 128 plus its number.
<!-- exit-codes:end -->
