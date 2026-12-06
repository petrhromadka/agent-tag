# CLI reference

Every `agent-tag` command, with its main flags. Run `agent-tag help <command>` (or `<command> -h`)
for the complete flags and an example of a command; the same text is in the man pages in
[`docs/man/`](../man/). The tag fields and `--this-user`, `--signer` and the other bindings are
described in [Bindings](bindings.md); the machine-wide settings in [Machine policy](policy.md).

Every command that prints data takes `--json`; colour appears only on a terminal and never with
`NO_COLOR` or `--json`; every error ends with a `fix:` line. The conventions and the exit codes are
in [Output, `--json`, errors and exit codes](output.md).

## Commands

| Command | What it does |
| --- | --- |
| `doctor [--json] [--strict]` | Check this machine's setup and print a pass/warn/fail checklist with a fix for each problem: keys and their permissions, trust and machine policy, registry and revocation freshness, attach hooks of the agents found here, the launch log, the clock. Exit 1 when a check fails (`--strict`: also on a warning). See [doctor](../doctor.md). |
| `help [<command>\|exit-codes]`, `version [--json]` | The command list, the usage, flags and an example of one command (the same as `<command> -h`, printed to stdout), the exit code table; the version, with the commit, build date and Go version of a release build and, for a `v0.M.0` release, its roadmap step ([Releasing](../releasing.md#version-scheme)). |
| `init [--owner] [--agent] [--kind] [--ttl] [--key] [--trust <file.pub>]... [--attach auto\|none\|<agents>] [--yes] [--json]` | First-run setup of this account: owner, key (state directory `0700`, key `0600`), trust, a first tag bound to this account and host, and the hook files for the agent products it finds. Asks in a terminal; `--yes` takes the flags and defaults. Running it again changes nothing already set up. See [Onboarding](../onboarding.md). |
| `keygen` | Create an Ed25519 owner key pair and trust the public key on this machine. Prints the short key id (for EDR rules and file names) and the full fingerprint. |
| `issue --owner --agent [--kind --purpose --ttl --key --out --spiffe-id --entra-agent-id --link name=value] [bindings]` | Sign a tag and print it. Stored under its id. `--ttl` takes `90d`, `24h`, ... Bindings: see [Bindings](bindings.md). |
| `export passport <tag> --issuer URL --controller ORIGIN --model vendor/id [--launch ID] [--holder FILE] [--config FILE] [--tool ID[=sha256:HEX]]... [--ttl 1h] [--sign] [--out FILE]` | Render a tag and one launch as the claim set of an Agent Passport (draft-le-agent-passport-03), unsigned or, with `--sign`, as a JWT signed with the owner key. See [Standards interop](../standards.md). |
| `export verify <file\|token\|-> [--pub FILE]... [--controller-doc FILE] [--json]` | Check a passport or claim set offline: header, signature against this machine's trust, claims, lifetime, holder key, build, and the tag it names. Exit 1 when a check fails; skipped checks are listed. |
| `verify <id\|file\|token\|->` | Check signature, trusted key, validity window, host and revocation. `--exe <program>` also checks the executable bindings. A tag id is looked up in your store, then in the verified cached registry of the key in the id. Exit 0 valid, 1 invalid. `--json` for scripts; it gains `registry`, the source the tag came from. |
| `revoke <id> [--reason --out]`, `revoke --refresh` | Add the tag to your signed revocation list for that key. `--out` writes the list to a file for distribution. `--refresh` re-signs the list unchanged, for machines that require a recent list. |
| `revoke agd_...` | The same for a device delegation ([Gateway](../gateway.md#org-mode-devices-and-delegations)): it goes into the `delegations` member of the list, which older verifiers ignore. |
| `device [init\|show\|install <file\|->]` | `init` creates this machine's device key (`device/device.key`, mode 0600) and prints the public key file to send to the owner. `show` (the default, `--json`) lists the key and the installed delegations with their status. `install` verifies a delegation and stores it under `delegations/`. See [Gateway](../gateway.md#org-mode-devices-and-delegations). |
| `delegate --device <device.pub> --host <name>... [--tag <id>]... [--ttl 30d] [--key <ref>] [--out <file>]` | Owner side: sign a delegation that lets that device key certify launches of your tags on those hosts (`*.example.com` allowed). Without `--tag` it covers every tag of the key. |
| `gateway [--listen 127.0.0.1:8443] [--mode observe\|require] [--route /prefix/=URL]... [--log FILE [--log-max-size 100MiB --log-keep 5]] [--tls-cert F --tls-key F] [--public-url URL] [--policy FILE] [--ops-listen ADDR] [--reload-file FILE] [--drain-delay D] [--shutdown-timeout D] [--check] [--authz ...]` | Verify the launch proof of each model API request and forward it, or with `--authz` answer allow or deny for Envoy `ext_authz` and LiteLLM. One JSON log line per request. Serves `/healthz`, `/readyz` and Prometheus `/metrics`; SIGHUP reloads the trust, the policy and the log file; `--policy` limits owners, agents and purposes to routes in `require` mode; `--check` validates the configuration and exits. See [Gateway](../gateway.md) and its [Operations](../gateway.md#operations). |
| `run --tag <ref> [--export-token] [--header-env NAME] [--no-otel] [--proxy <gateway URL> [--proxy-ca F] [--proxy-cert-ttl 1h] [--proxy-listen ADDR] [--proxy-max-body 64MiB]] -- <command...>` | Verify, check bindings, write the marker file and the launch log, start the command with the tag id in its environment and in `OTEL_RESOURCE_ATTRIBUTES`, remove the marker when it exits. A tag id is resolved as for `verify`. Exit code is the agent's; 125 means the launcher refused or failed. With `--proxy` it also starts the signing sidecar for the gateway and points the agent's API base URLs at it (format 2 tags only; the `--proxy-*` flags need `--proxy`). |
| `wrap [--tag <ref>] [run options] [--] <binary> [args...]` | `run` for an agent product's process wrapper setting: starts the binary with its arguments unchanged, launch mode `wrap`; it takes the `--proxy*` flags too. Without `--tag`, the machine policy's default tag. See [Attach](../attach.md). |
| `attach [--tag <id>] [--agent <kind>] [--fail-closed]` | Run from an agent's session-start hook: find the agent among the processes above, verify the tag against it, record the attachment. Silent on stdout; exit 0 also on failure unless fail-closed (exit 2). |
| `integrate <agent> --tag <id> [--managed] [--fail-closed] [--os ...] [--bin <path>] [--out <dir>]` | Print or write the hook (or wrapper) configuration for one of 17 agents (`claude-code`, `codex`, `goose`, `kiro`, ...; `agent-tag catalog --attach` lists them), and what that agent can enforce. |
| `catalog [list\|search <term>...\|show <kind>] [--class <c>] [--attach] [--json]` | List and search the AI agents agent-tag knows (process names, install paths, model hosts, sources) and how each can be attached, enforced or bypassed. See [Agent catalog](../catalog.md). |
| `list [--tags] [--json] [--prune]` | Running tagged agents from marker files, each checked against the live process (`running`, `unverified`, `stale`, or `attached` for an agent `attach` tagged), or issued tags with status. `--tags` also lists tags from verified cached registries (column `SOURCE`, JSON `source`: `store` or the registry source). A marker also counts as `running` when its launcher hash is in the verified registry index of the marker's own key. `--prune` removes stale markers. |
| `list --revoked [--format text\|json\|cdb\|csv\|falcon\|elastic]` | The revoked tag ids of every revocation list this machine verifies, as a table, JSON, a Wazuh CDB list, a CSV for Defender `externaldata` and SIEM lookups, Falcon Custom IOA regexes or Elastic `_bulk` lines for an indicator index. `--json` and `--cdb` still work. |
| `scan [--json] [--events <file>] [--me <kid>]... [--launcher <file or sha256:hex>]... [--catalog <file>]` | Verify the agents running on this machine from its process table, with reconcile's verdicts, and list them with the processes they started. See [Scan and watch](../scan.md). |
| `watch [--interval 10s] [scan options]` | Scan every interval and append `agent-start`, `agent-change` and `agent-stop` records to the launch log. |
| `top [--interval 3s] [--theme <name>] [--charset auto\|unicode\|ascii] [--once] [--json] [--launch-log <file>] [--gateway-log <file>]... [scan options]` | A live full-screen view of the running agents and their verdicts, with the launch log and the gateway on a second tab; one plain table without a terminal or with `--once`. Colors follow `--theme`, `$AGENT_TAG_THEME` and `NO_COLOR`. See [Top](../top.md). |
| `dashboard [--listen 127.0.0.1:0] [--allow-remote --token-file <file>] [--report <reconcile.json>] [--gateway-log <file>] [--open] [scan options]` | Serve a read-only web dashboard of this machine on the loopback interface, with a random access token in the printed URL: agents and verdicts, tags and revocations, the launch log, a reconcile report and a gateway log. See [Dashboard](../dashboard.md). |
| `trust [--org] <file.pub>` | Trust another owner's public key, so their tags verify here (not under a machine policy). `--org` trusts the key to sign org trust bundles instead. |
| `publish --to <dir> [--key <ref>] [--ttl 7d] [--next-update 24h] [--launcher <file or sha256:hex>]... [--authority <host>]` | Write your registry (public key, tags, revocation list, signed index) into a directory, and a Web Bot Auth style key directory of your owner key and the device keys you delegated to; `--authority` signs that directory for a host. See [Registry](../registry.md) and [Standards interop](../standards.md#publish-a-key-directory). |
| `pull [--machine] [<source>...]` | Fetch, verify and cache registries and org trust bundles. Without sources, it pulls the sources it already knows. `--machine` writes the machine cache. |
| `bundle --key <ref> --owner <file.pub>... [--registry <source>]... [--name <org>] [--ttl 30d] [--next-update 7d] [--out <file>]` | Sign an org trust bundle that lists owner keys and registries. |
| `reconcile --input <format>:<file>... [--registry <source>]... [--me <kid>]... [--launcher <file or sha256:hex>]... [--out <dir>] [--format md\|json\|csv]` | Verify the agent launches in exported EDR process telemetry, offline. See [Reconcile](../reconcile.md). |
| `reconcile --from <source>... [--push <target>]... [--connectors <file>] [--interval 1h \| --since <time>] [reconcile options]` | Pull the telemetry from EDR and SIEM APIs (or osquery logs), reconcile it, and push the verdicts where the rules read them; once, or every interval. See [Connectors](../connectors.md). |
| `report [file ...] [--out <dir>] [--html <file>] [--md <file>] [--format md\|html\|json] [--json] [--title <text>] [--fail] [--generated-at <time>]` | Build one fleet report from `scan --json`, `reconcile --format json` and gateway logs (or from a scan of this machine when no file is given): `report.html`, `report.md` and `report.json` with the totals, untagged and foreign agents first, owners, hosts, timeline and a list of what to do. See [Fleet report](../report.md). |

| `completion bash\|zsh\|fish\|powershell` | Print the completion script of a shell: commands, flags, fixed values, tag ids and key ids, files. See [Onboarding](../onboarding.md#shell-completion). |
| `man [--out <dir>]` | Write the man pages (`agent-tag.1` and one per command); without `--out` print `agent-tag.1`. They are committed in [`docs/man/`](../man/) and kept up to date by `scripts/gen-man.sh`. |

## State

State lives in `$AGENT_TAG_HOME` (default: your user config directory, `agent-tag/`):
`keys/`, `trusted/`, `org/`, `tags/`, `revocations/`, `registries/` (the pull cache), `device/`
(this machine's device key), `delegations/` (installed device delegations) and `state/`
(including `published-seq.json`). To use someone else's tags, `agent-tag trust` their public key
or pull a registry from them. To distribute revocations, publish them in your registry and let
other machines pull. Copying the `.rl` file (or `--revocations <file>` on `verify` and `run`)
still works. Each machine remembers the newest revocation list it has seen per key and refuses an
older one, so an old list cannot be swapped in to un-revoke a tag.

Tags issued by earlier versions (`agt_...` ids, `agt1.` tokens) keep verifying. They have no
bindings; re-issue them to use bindings, and a machine policy can refuse them.
