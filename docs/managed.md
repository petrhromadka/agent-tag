# Managed settings: generate and verify the vendors' administrator files

A hook that sits in a user's own settings file is a claim: the user can edit it away, and a project
can add hooks beside it ([limit 3](limits.md)). The one place a user cannot reach is the file the
vendor reads from a system directory that only an administrator can write. `agent-tag integrate
<agent> --managed` already prints the hook entries for it. `agent-tag managed` goes further: it
writes the whole file, with the switch against the permission bypass modes of the
[catalog](catalog.md), says what makes a deployed file weaker, and tells you when a file is not the one
you signed.

agent-tag **writes files only**. Deployment stays with your MDM or configuration management (Jamf,
Fleet, Intune, Ansible, Puppet, Group Policy, a package). Nothing here installs a file, restarts an
agent or reaches a vendor.

| Command | What it does |
| --- | --- |
| `agent-tag managed generate --agent claude-code\|codex [--os linux\|macos\|windows] [--tag ID] [--bin PATH] [--fail-closed] [--record-args] [--out DIR] [--no-sign] [--key REF]` | Print, or with `--out` write, the file for the agent and the OS. Records its SHA-256 in your signed allow-list. |
| `agent-tag managed verify [--root DIR] [--os OS] [--agent KIND]... [--allow-list FILE]...` | Read the deployed files and report `ok`, `managed-missing`, `managed-weaker` or `managed-drift`. Exit 1 when anything is not ok. |

## What is generated

| Agent | OS | File | What it holds |
| --- | --- | --- | --- |
| Claude Code | Linux and WSL | `/etc/claude-code/managed-settings.json` | `SessionStart` runs `agent-tag attach`; `PreToolUse`, `PostToolUse` and `PostToolUseFailure` run `agent-tag hook`; `allowManagedHooksOnly: true`; `permissions.disableBypassPermissionsMode: "disable"`; the `OTEL_RESOURCE_ATTRIBUTES` env entry of `integrate`. |
| Claude Code | macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` | the same |
| Claude Code | Windows | `C:\Program Files\ClaudeCode\managed-settings.json` | the same. Claude Code does not read the legacy `C:\ProgramData\ClaudeCode` path. |
| Codex | Linux | `/etc/codex/requirements.toml` | `[[hooks.SessionStart]]` runs `agent-tag attach`; `[[hooks.PreToolUse]]` and `[[hooks.PostToolUse]]` run `agent-tag hook`; `allow_managed_hooks_only = true`; `[features] hooks = true`; `allowed_sandbox_modes = ["read-only", "workspace-write"]`. |
| Codex | macOS | `/etc/codex/requirements.toml`, and `agent-tag-codex.mobileconfig` | the same, and a configuration profile with the file base64 encoded in the `requirements_toml_base64` key of the `com.openai.codex` domain. Use the profile or the file. |
| Codex | Windows | `%ProgramData%\OpenAI\Codex\requirements.toml` | the same |

The paths, keys and sources are in the `managed` member of each agent in
[the catalog](../catalog/README.md#managed). The TOML is written by hand in its fixed shape; the
tests check every generated file with a second, minimal TOML reader.

### What each setting does, and the source

Read from the vendors' documentation on 2026-12-06 (`ctx7`, source in the catalog):

- Claude Code: [managed settings](https://code.claude.com/docs/en/managed-settings) names the
  three system paths. `allowManagedHooksOnly`
  blocks user, project and local hooks ([settings reference](https://code.claude.com/docs/en/settings-reference));
  `permissions.disableBypassPermissionsMode: "disable"` makes `bypassPermissions` mode and
  `--dangerously-skip-permissions` unavailable, "most useful in managed settings where they can't be overridden"
  ([permissions](https://code.claude.com/docs/en/permissions)).
- Codex: `requirements.toml` is the administrator layer
  ([loader](https://github.com/openai/codex/blob/main/codex-rs/config/src/loader/mod.rs): `/etc/codex/requirements.toml`
  on Unix, `%ProgramData%\OpenAI\Codex\requirements.toml` on Windows). `allow_managed_hooks_only = true` skips user,
  project, session and plugin hooks while managed hooks load, and `[features] hooks = true` pins hooks on
  ([hooks](https://learn.chatgpt.com/docs/hooks)). `allowed_sandbox_modes` constrains `sandbox_mode`
  (`read-only`, `workspace-write`, `danger-full-access`); the catalog's only bypass setting for Codex is
  `danger-full-access`, which `--yolo`, `--sandbox danger-full-access` and `-c sandbox_mode=danger-full-access`
  all set. macOS MDM delivers `requirements_toml_base64` in the `com.openai.codex` domain
  ([managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration)).

The bypass modes forbidden are the ones the catalog lists as `bypass` (v41). The `auto-approve` modes
(Claude Code `acceptEdits` and `auto`, Codex `approval_policy = "never"`) are not forbidden: a team may want them.
`go test ./internal/managed` fails when the catalog gets a bypass setting the generated file does not forbid.

## Deploy

```sh
agent-tag managed generate --agent claude-code --os linux --out stage/     # writes stage/etc/claude-code/managed-settings.json
agent-tag managed generate --agent codex --os macos --out stage/           # stage/etc/codex/requirements.toml and stage/agent-tag-codex.mobileconfig
agent-tag publish --out registry/                                           # the signed digests travel with your registry
```

`--out` writes the settings file below the directory in the layout of the target machine (`etc/codex/requirements.toml`,
`Program Files/ClaudeCode/managed-settings.json`, `ProgramData/OpenAI/Codex/requirements.toml`): copy the tree with
your tooling (`rsync stage/ /`), or point the tool at the file you need. Put the files where only an administrator can
write them. If the machine already has a managed file, merge: Claude Code also reads a `managed-settings.d/` drop-in
directory next to `managed-settings.json`, and Codex merges the hook groups of several requirements layers but fails
closed when two layers name different `managed_dir` values (agent-tag sets none).

The hook commands run `agent-tag` by its absolute path (`--bin`, default this executable): install the binary at the same
path on every machine.

## Verify

```
$ agent-tag managed verify
Managed settings (linux)
AGENT        STATUS          FILE                                        DIGEST
claude-code  ok              /etc/claude-code/managed-settings.json      signed by key 1a6ad33d1b2b, seq 3
codex        managed-weaker  /etc/codex/requirements.toml                differs from the signed digest (key 1a6ad33d1b2b, seq 3)
  codex: 'agent-tag hook PreToolUse' (the tool hook) is missing
```

| Status | Meaning |
| --- | --- |
| `ok` | The file holds everything below, and, when a digest is signed, is the file that was signed. |
| `managed-missing` | The agent is installed here (or you named it, or a signed digest names it) and there is no managed file. For Codex on macOS the preferences of an installed profile (`/Library/Managed Preferences/com.openai.codex.plist`, XML only) count as the file. |
| `managed-weaker` | The file lacks a hook (`agent-tag attach` on `SessionStart`, `agent-tag hook <event>` on each tool event), or does not keep user and project hooks out (`allowManagedHooksOnly`, `allow_managed_hooks_only`, `[features] hooks`), or allows the bypass mode (`disableBypassPermissionsMode` is not `disable`, `allowed_sandbox_modes` is unset or has `danger-full-access`), or is not valid JSON or TOML. More content than required is not weaker: an administrator may add rules. |
| `managed-drift` | The file is as strong as it must be, and is not the one you signed: someone changed it, or you generated a newer one and did not deploy it. |

Without `--agent`, `verify` checks the agents installed on this machine, the agents that have a managed file below
`--root`, and the agents a signed digest names. With `--root DIR` it reads the files below DIR in the layout `generate
--out` writes, for another machine's copy or a staging tree; `--os` says whose paths.

### The signed digest

`managed generate` records `sha256:<hex>` of the settings file in your allow-list as an entry of kind `managed` named
`<agent>:<os>` (`codex:linux`), signs the list with your owner key as the next `seq`, and replaces the digest of an
earlier file of the same name. `agent-tag publish` carries the allow-list in your registry like any other
([registry](registry.md), spec section 16), and `pull` verifies it, with its rollback protection. `verify` takes the
digests from the allow-lists of the keys this machine trusts, the registries it pulled, and `--allow-list FILE`. A list
signed by a key the machine does not trust is **refused**: with `--allow-list` it is an error (exit 1) and the digest counts
for nothing, so a planted list cannot make a changed file look signed (or an unsigned one look drifted).

A digest is an entry of a new kind in the allow-list, which a verifier older than this version refuses ([limit 9](limits.md#managed-settings)): upgrade the machines that pull your registry first.

`--no-sign` skips it. Without a signed digest `verify` still finds a missing file and a weaker one; it cannot see a change that keeps
every required entry, and says so in the DIGEST column.

## Where else it shows

- **`agent-tag doctor`** has a "Managed settings" section for each agent found here: a managed file that is as strong as
  generated is a pass; one that is weaker is a failure; a changed one or none at all is a warning (a pass that says "not
  managed" when a user hook is installed, because the "Attach hooks" section already knows).
- **`agent-tag scan --inventory`** adds a "Managed settings" section, and a `managed` member to the JSON report
  ([schema](schema/reconcile.schema.json)), for the agents whose configuration it found or that run now.
- **`agent-tag watch`** says once per agent, on stderr, when a catalogued agent runs that has neither an attach hook
  in its settings nor a managed file ([node9-proxy#522](https://github.com/node9-ai/node9-proxy/issues/522): an agent installed
  later that nothing hooks).

## Not done

See [Managed settings in limits](limits.md#managed-settings). In short: the files follow the vendors' documentation and
have not been tested against a live Claude Code or Codex; only Claude Code and Codex are generated (other agents have no
documented system file that does all of it: `integrate --managed` prints what exists); `verify` reads files, not what the
agent actually loaded; nothing deploys, protects or monitors the file between two runs.
