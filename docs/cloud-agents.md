# Cloud and background coding agents

A cloud coding agent runs on a vendor's servers. GitHub Copilot's coding agent, Cursor's Cloud Agents,
Devin, Jules and Codex cloud tasks open pull requests from there, and no process of theirs ever runs on
a machine you manage: `scan`, EDR telemetry and the launcher cannot see them. What they leave behind are
records on the platform where they work: the audit log of the GitHub organisation and the commits in the
repositories.

v61 reads those records and gives each agent session the same verdicts as an agent process:

| Verdict | Meaning |
| --- | --- |
| `verified` | a tag you trust names the agent, and the session is inside what the tag allows |
| `other-owner` | the same, under a tag of another owner whose key you trust |
| `claim-invalid` | a tag names the agent, and something it claims does not hold (the reason says what) |
| `untagged` | an agent is at work and no tag you trust names it |

It does not start, stop or block anything. The cloud agent is already running somewhere else; the output
is the evidence, in the same reconcile report, report and fleet view as everything else.

## What the verdicts are worth

Read this before you rely on one.

- **The audit log is the platform's word.** `actor`, `actor_is_agent`, `agent_session_id` and `user` are
  written by GitHub, not by the agent. A verdict from the audit log (evidence `audit-log`) is as good as
  GitHub's account of who did what, and as complete as the export you give. An export with the events
  cut out cannot be told from a quiet organisation.
- **A commit is only what git says.** Git does not authenticate the author name, the author address or a
  trailer. Anyone can write `Co-authored-by:` under their own name. A commit whose author is the agent's
  address (evidence `commit-author`) is verified only as far as that address is hard to forge in your
  setup, for example because the repository accepts only signed commits from the platform. A commit that
  names the agent in a trailer under a human author (evidence `commit-trailer`) is a **claim**: it is
  reported `claim-invalid` with the reason `trailer-only` when a tag names the agent, and never
  `verified`. agent-tag does not verify commit signatures.
- **A tag is a policy, not an identity proof.** The tag says which identities, repositories and people
  you allow. The platform says who acted. The verdict is the comparison of the two.
- **No live check.** Nothing here talks to GitHub or to a vendor. The inputs are files.

## The tag: identities, repos, requesters

A cloud agent has no process, so the bindings of a tag (host, account, program) do not apply. Three claims
take their place. They are signed with the rest of the tag and need tag format version 2.

```sh
agent-tag issue --agent copilot-web --kind copilot-cloud-agent \
  --cloud-identity github-actor-agent:Copilot \
  --repo 'acme/*' \
  --requester github-user:alice --requester github-user:bob \
  --ttl 90d
```

| Claim | Flag | Meaning |
| --- | --- | --- |
| `identities` | `--cloud-identity` (repeatable) | the actors the tag vouches for |
| `repos` | `--repo` (repeatable) | the repositories they may work in; absent means every repository |
| `requesters` | `--requester` (repeatable) | the people who may ask them; absent means anybody |

Identity kinds:

| Entry | Matches |
| --- | --- |
| `github-app:<slug>` | the actor `<slug>[bot]` of a GitHub App |
| `github-bot:<login>[bot]` | a bot account |
| `github-actor-agent:<name>` | the actor of an audit event whose `actor_is_agent` is true, for example `Copilot` |
| `git-email:<address>` | commits authored under that address, for an agent that commits under an address of its own |
| `github-user:<login>` | (requesters only) the person named in the `user` of an agent event |

Rules the tag enforces when it is signed and when it is read:

- every entry has the shape of its kind;
- a wildcard is refused everywhere except in a `repos` entry of the form `owner/*` (every repository of
  one literal owner). `*/web`, `acme/we*` and `github-app:*` are refused: one tag must never vouch for every
  agent, every person or every repository;
- `repos` and `requesters` narrow `identities` and are refused without it;
- a kind this version does not know validates, so that a newer tag is readable by an older verifier, but
  it never matches (the tag can only become stricter), and `issue` refuses to sign it.

`agent-tag verify <tag id>` and the dashboard list the three claims.

## Reading the evidence

### The GitHub audit log

```sh
gh api --paginate /orgs/acme/audit-log > audit.json
agent-tag reconcile --input github-audit:audit.json
```

The reader takes what GitHub's REST API and the audit log export write: one array, the arrays that
`gh api --paginate` prints one after the other, the array of arrays of `--slurp`, or one event per line
(NDJSON). A byte order mark is skipped. Values are read leniently (a flag written `"true"`, a number as a
user). The events of enterprise audit logs and of organisation audit logs have the same members.

Members read from each event: `@timestamp` (or `created_at`), `action`, `actor`, `actor_is_agent`,
`actor_is_bot`, `agent_session_id`, `user`, `org`, `repo` (or `repository`), `token_scopes` and
`programmatic_access_type`. Everything else is ignored. Events that cannot be about an agent (no agent flag,
no bot flag, no session id) are counted and dropped as they are read, so an export of millions of events is
not held in memory. A bot that no tag and no catalog entry names is counted as ignored (Dependabot is not
an agent).

Events are grouped into sessions by `agent_session_id`. An agent's events without one are grouped by
actor, repository and requester. Each session gets a verdict:

1. find the tags whose `identities` name the actor (an actor `release-bot[bot]` is both
   `github-bot:release-bot[bot]` and `github-app:release-bot`; an actor `Copilot` is
   `github-actor-agent:Copilot`); none means `untagged`;
2. for each such tag, check it was valid when the session happened: not expired, not before its start, not
   revoked (a tag issued after the work does not vouch for it: `not-yet-valid`);
3. check `repos` against every repository of the session, then `requesters` against the `user` of the
   events. A session that names nobody who asked cannot satisfy a `requesters` claim;
4. the first tag that holds decides (yours before another owner's); if none holds, the reason is the one of
   the tag that got furthest.

Reasons of a `claim-invalid` cloud verdict: `expired`, `not-yet-valid`, `revoked`,
`binding-mismatch:repo`, `binding-mismatch:requester`, `trailer-only`.

### Commits

```sh
agent-tag reconcile --input git:/path/to/clone
```

The reader runs `git log --all` with a fixed format and a hardened configuration (no pager, no user
configuration, no notes, a bound on the number of commits) and parses the raw commit text itself. It
does not use a git library and runs nothing the repository configures. The repository is named by
`remote.origin.url` (an `https://github.com/owner/name.git` or `git@github.com:owner/name.git` URL).

A commit is attributed to an agent by its **author** (or committer) when that is the agent's address, and
by its **trailers**. Trailers are read from every paragraph after the subject that consists only of
`Key: value` lines, which is deliberately lenient so that the two-block form the Copilot CLI writes is found.
A trailer carrying a session id joins the commit to that session of the audit log, so one session can
show both its events and its commits; the audit events decide the verdict when both are present.

A commit that only names a local agent in a trailer (for example Claude Code's `Co-Authored-By:` trailer
with `noreply@anthropic.com`) and that no tag names is shown as **attributed**: it says which agent the
commit claims, and no tag could bind it. It has no verdict.

### What each vendor documents

The catalog records, for each cloud agent, the actor, bot, author address and trailers its vendor
documents, with the source (`agent-tag catalog show <kind>`). An agent whose vendor documents none is
listed as "no identity documented": its work cannot be told from its user's own, no tag can bind it, and
the report says so.

| Agent | Catalog kind | Documented identity |
| --- | --- | --- |
| GitHub Copilot coding agent | `copilot-cloud-agent` | audit actor `Copilot` (`actor_is_agent`), commit author `Copilot` with an address `<id>+Copilot@users.noreply.github.com`, an `Agent-Logs-Url` trailer, the requester as `Co-authored-by` |
| Cursor Cloud Agents | `cursor-cloud-agent` | commit author `Cursor Agent <cursoragent@cursor.com>` |
| Devin | `devin` | none documented for the cloud agent |
| Jules | `jules` | none documented (a setting of the user decides whether Jules is author) |
| Codex cloud | `codex-cloud` | none documented |
| Claude Code, Copilot CLI | `claude-code`, `copilot-cli` | trailers only (`Co-Authored-By`, `Claude-Session`, `Copilot-Session`); these also run on endpoints |

The sources, and the date they were read, are in `catalog/agents.json`. They describe what vendors
documented, and vendors change it: a shape that stops matching shows up as `untagged`, never as
`verified`.

## Findings

| Finding | Meaning |
| --- | --- |
| `cloud-agent-untagged` | an agent session or commit that no tag you trust names |
| `cloud-agent-workflow-write` | the token scopes in the audit log show the permission to write workflow files: an agent that can edit the CI that is supposed to check its work can approve its own change |

Both carry threat framework ids (`rules/frameworks.json`, `docs/threat-model.md`) like every other result.

## Where it shows

- `reconcile` prints the counts and has a `cloud` member in its JSON (`docs/schema/reconcile.schema.json`),
  and a Markdown section. The CSV and the SIEM formats carry processes only (see Not covered below).
- The report has a **Cloud agents** section (sessions, repositories, commits, findings), an entry in
  What to do for each kind of failure, and the status in its header (`docs/report.md`).
- The fleet view has a **Cloud agents** card: the sessions and repositories of every report in the
  directory, joined, with the verdicts. Cloud agents belong to no host, so they are counted apart from the
  hosts (`docs/fleet.md`). A directory with only cloud reports is a fleet with no hosts and this card.

Nothing here enforces. The dashboard stays read-only and loopback-only.

## Not covered

- Only GitHub: GitLab, Bitbucket and Azure DevOps audit logs and commits are not read.
- Only files: the audit log export has to be fetched by you; there is no connector, and the SIEM formats
  (CEF, LEEF, OCSF, OTLP) do not carry cloud sessions.
- Commit signatures are not verified, so a commit's author is a claim.
- An agent whose vendor documents no identity cannot be bound or even told apart.
- An audit log shows what GitHub records: a cloud agent that works through a user's own token looks like the
  user.
