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
| `--link name=value` | ids of the same agent elsewhere, for example `entra_agent_id=...` (information only) |

`run` checks what the operating system will actually execute: for a `#!` script that is the
interpreter (the script is recorded next to it), for a `.cmd` file `cmd.exe`. Linux has no
code signatures, so a `--signer` tag never runs there; use `--exe-file`. Check a binding without
running anything with `agent-tag verify --exe <program> <tag>`.
