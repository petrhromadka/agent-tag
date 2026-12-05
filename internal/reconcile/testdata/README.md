# Reconcile golden fixtures

Every input adapter of `agent-tag reconcile` has a golden test: a fixture in the product's own
export format describes the same launches, the adapter turns it into normalized process events,
the reconciler decides the verdicts, and the JSON, CSV and Markdown outputs are compared byte for
byte with `<name>.golden.json`, `.golden.csv` and `.golden.md`. Run a test with `-update` to
rewrite its golden files, then review the diff.

The fixtures are synthetic. They follow the documented schema of each product (sources are named
in each adapter's package documentation), but none was exported from a live tenant.

The world they describe is defined in `internal/reconcile/scenario` (keys from fixed seeds, signed
tags, a revocation list, genuine launcher builds). `events.ndjson` here is the same world in the
normalized format, plus cases only that format can express.

## Facts

| Fact | Value |
| --- | --- |
| Devices | `build-1.example.com`; case 5 runs on `build-2.example.com` |
| Account (Windows) | SID `S-1-5-21-1000-1000-1000-1001`, name `EXAMPLE\builder` |
| Account (Unix) | uid `1001`, name `builder` |
| Wrong account (case 4) | SID `S-1-5-21-1000-1000-1000-1002`, `EXAMPLE\intruder`; uid `1002`, `intruder` |
| Genuine launcher (current build) | SHA-256 `11..11` (64 hex), SHA-1 `11..11` (40 hex) |
| Genuine launcher (old build, no binding enforcement) | SHA-256 `22..22`, SHA-1 `22..22` |
| Fake launcher (lab attack A) | SHA-256 `ff..ff`, SHA-1 `ff..ff` |
| Claude binary (bound by T1) | SHA-256 `c1c1..c1`, SHA-1 `c1c1..c1` |
| Wrong binary (case 3) | SHA-256 `e1e1..e1`, SHA-1 `e1e1..e1` |
| Codex binary | SHA-256 `c0c0..c0` |
| node | SHA-256 `4e4e..4e` |
| Shell (bash, powershell, explorer) | SHA-256 `5e5e..5e` |
| T1 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001`: bound to host `build-1.example.com`, users `sid:S-1-5-21-1000-1000-1000-1001`, `uid:1001`, `user:EXAMPLE\builder`, exe `sha256:c1c1..c1`, launch `run` |
| T2 | `agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002`: revoked 2026-11-20 |
| T3 | `agt2_03396219237f75a64f12aeb7f39723ab_0000000000000003`: another owner's key (trusted, not "mine") |
| Unknown id | `agt2_56475aa75463474c0285df5dbf2bcab7_deadbeefdeadbeef` |

The reconciler trusts both owner keys, counts key `56475aa7...` as "mine", accepts the current
and the old launcher build (by SHA-256 and by SHA-1), and knows the SHA-1 of the Claude and the
wrong binary as aliases of their SHA-256 (telemetry that records only SHA-1, as Defender often
does, still matches).

## Cases

Case *k* launches at 2026-12-01 10:*k*:00 UTC. Process ids follow one pattern: `1000k` is the
shell that starts the launcher (started 10 s earlier), `1000k+1` the launcher, `1000k+2` the
agent (started 250 ms after the launcher) and `1000k+3` a process the agent starts (1 s later).
The launcher's command line is `agent-tag run --tag <tag id> -- claude` (`codex` in case 10).

| Case | Launch | Agent verdict |
| --- | --- | --- |
| 1 | genuine launcher, T1, the Claude binary, the right account; the agent starts an MCP server (`node`, pid 1003) | `verified` (mine); the MCP server inherits it (case 9 of the roadmap) |
| 2 | fake launcher, T1 | `claim-invalid`, `launcher-not-genuine` |
| 3 | old genuine launcher, T1, the wrong binary | `claim-invalid`, `binding-mismatch:exe` |
| 4 | old genuine launcher, T1, the Claude binary, the wrong account | `claim-invalid`, `binding-mismatch:user` |
| 5 | genuine launcher, T1, on `build-2.example.com` | `claim-invalid`, `binding-mismatch:host` |
| 6 | genuine launcher, T2 | `claim-invalid`, `revoked` |
| 7 | genuine launcher, the unknown id | `claim-invalid`, `unknown-tag` |
| 8 | no launcher: Claude Code through its npm shim. Windows: shell -> `cmd.exe /d /s /c ""C:\Users\builder\AppData\Roaming\npm\claude.cmd" "` (pid 8001) -> `node.exe` running `...\node_modules\@anthropic-ai\claude-code\cli.js` (pid 8002). Unix: shell -> `node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js` (pid 8002) | `untagged` |
| 10 | genuine launcher, T3, `codex` (SHA-256 `c0c0..c0`) | `other-owner` |

Only `events.ndjson` has cases 11 to 16: an expired tag, a tag revoked after its launch, the
signed tag on the command line with a broken signature and signed by an untrusted key, a tag file
on the command line with the tag id from the launch log, and a launch known only from the launch
log.

## Gateway correlation (`TestGoldenGateway`)

`TestGoldenGateway` reconciles `events.ndjson` together with `gateway.launches.jsonl` (a launch log
whose `start` records carry the self-reported `gateway` member) and `gateway.jsonl` (the log of
`agent-tag gateway`, spec section 13.6), and compares `gateway.golden.json`, `.csv` and `.md`.
Regenerate them with `go test ./internal/reconcile/ -run TestGoldenGateway -update` and review the diff.
The launch log reuses the pids and start times of cases 1, 5 and 12; the three launches with a
`gateway` member are:

| Launch id | Case | Gateway records | Expected |
| --- | --- | --- | --- |
| `1a1a..1a` | 1 | three `verified` requests (sessions `sess-a`, `sess-b`) and a rejected `replay` | listed with 4 requests, 3 forwarded, 1 rejected |
| `5a5a..5a` | 5 (on `build-2`) | one request whose host is `build-1.example.com` | `host-mismatch` |
| `7c7c..7c` | 12 | none | `no-gateway-traffic` |

`gateway.jsonl` also has two requests under the launch id `9d9d..9d` that no launch log or
telemetry knows (`unknown-launch`), requests without a launch id (counted per gateway and verdict
under "untagged"), and three lines that are not usable records (not JSON, version 2, a malformed
launch id), which the report lists as input problems.
