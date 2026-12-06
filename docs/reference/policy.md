# Machine policy

By default each user decides whose tags to accept (`trust`). On managed machines an
administrator can take that decision away from users with a machine policy, a directory only
administrators can write:

| OS | Directory |
| --- | --- |
| Linux | `/etc/agent-tag` |
| macOS | `/Library/Application Support/agent-tag` |
| Windows | `C:\ProgramData\agent-tag` (the ProgramData known folder) |

```
policy.json          {"v": 1, "min_version": 2, "require_revocations": {"max_age": "7d"},
                      "registries": ["https://example.com/alice/registry"],
                      "enforce": "stop", "untagged": "ignore"}
trusted/*.pub        the owner public keys this machine accepts
org/*.pub            org keys whose trust bundles this machine accepts
revocations/*.rl     revocation lists you distribute
registries/          machine cache, written by `agent-tag pull --machine`
```

When `policy.json` exists, only `trusted/` and the owners of bundles signed by a key in `org/`
count: keys users trusted, the user's `org/` and `--pub` are ignored. `min_version: 2` refuses
tags of the old format. `require_revocations` refuses a tag unless a revocation list of its key
signed within `max_age` is present (owners re-sign with `revoke --refresh`), so a machine that
stops receiving lists fails closed. A fresh, unexpired registry index of the key that carries the
same list also makes it current, so an owner who keeps publishing keeps machines current; this
reuses `max_age` instead of adding a second setting. `registries` lists the sources that
`agent-tag pull` without arguments fetches. Run `agent-tag pull --machine` as administrator on a
schedule: it writes the verified data to `registries/` in the policy directory, which every
user's `verify` and `run` read, so users do not have to pull themselves. `launcher_hashes` lists
the SHA-256 of other agent-tag builds that `list` should accept as genuine launchers.
`default_tags` (`[{"kind": "claude-code", "users": ["uid:1001"], "tag": "agt2_..."}]`) is the tag
`attach` and `wrap` use when given none, by agent kind and account, so one managed hook can tag
every user's sessions with that user's tag. `attach_fail_closed: true` makes a failed attach fail
the hook. `enforce` (`"report"` or `"stop"`) sets the least that `agent-tag watch` and `agent-tag
enforce` do about a running agent whose tag was revoked, expired or fails a binding: with `"stop"` they
end it (SIGTERM, then SIGKILL after `--grace`; Windows: `TerminateProcess`) even when started
without `--enforce`, and a command line cannot lower it. Without the key the command line decides,
and its default is to report only. `untagged: "stop"` puts the agents that run without a tag in
the scope of that enforcement; they are otherwise never touched (`"ignore"`, the default).
`config_gate: "refuse"` makes `run`, `wrap` and `attach` refuse to start or tag an agent whose
configuration (hooks, MCP servers, skills, rules files of the user and the project) has artifacts
that no trusted allow-list approves, even when the command line says `--config-gate report`
([the launch gate](../inventory.md#the-launch-gate)); `"report"`, the default, records them in the
launch log and goes on. Both keys
and their limits are in [Scan and watch](../scan.md#enforce-revocation-that-reaches-running-agents).
The
directory and its files must be owned by root (Windows: SYSTEM or Administrators) and writable by
nobody else; otherwise `verify` and `run` refuse to work rather than ignore a tampered policy. On
Windows, remove the inherited `Users` write permission from the new folder. The location cannot
be changed through the environment. Details: [the specification](../spec.md), sections 9 to 11.
