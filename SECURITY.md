# Security policy

agent-tag verifies signatures, enforces bindings and revocation, and reads telemetry from other
systems, so a flaw in it can make an agent look like it belongs to someone it does not. Reports of
such flaws are welcome and taken seriously.

## Supported versions

agent-tag is pre-1.0 and has one release so far,
[v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0) (`agent-tag version`
prints `dev` for a build from source). While the minor version is a roadmap step
([Releasing](docs/releasing.md#version-scheme)), the newest release line and `main` are supported:

| Version | Supported |
| --- | --- |
| `main` (the latest commit) | Yes: fixes land here first. |
| `v0.35.x` (the latest release line) | Yes: a vulnerability fix is released as the next patch version (`v0.35.1`, which carries the fix and nothing else from `main`) or, when the maintainers judge that upgrading is no harder, in the next release. |
| Anything older than the latest release line, forks, your own builds | No: upgrade to the latest release or rebuild from `main`. |

A release line stops being supported when the next minor release is published. The advisory for
a fix says which versions it affects. The format itself is versioned
([specification](docs/spec.md)); a fix that has to change the format says so in the
[changelog](CHANGELOG.md) and in the specification.

## Report a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.** Report it
privately through GitHub security advisories:

1. Open the [Security tab](https://github.com/petrhromadka/agent-tag/security) of the repository.
2. Choose **Report a vulnerability**
   ([direct link](https://github.com/petrhromadka/agent-tag/security/advisories/new)).
3. Describe the problem as below and submit.

If the Security tab does not offer **Report a vulnerability**, private reporting is not switched on
yet. Open a public issue that says only that you have a security report for the maintainers, with
**no details** (no affected component, no proof of concept), and ask for a private channel. Do not
send details until a maintainer has answered in that issue with one.

A useful report has:

- what is affected: the command, package or file, and the version or commit (`agent-tag version`);
- what an attacker needs (a local account, a readable file, network access to a gateway, a crafted
  telemetry export) and what they gain;
- the steps to reproduce, ideally as commands or a failing test, with synthetic keys. **Never send
  a private key, a signed tag token you use for real, or credentials of an EDR or SIEM.** A tag
  token is a replayable credential.

### What to expect

agent-tag is maintained by volunteers, so these are intentions, not a service level:

- an acknowledgement of your report within **7 days**;
- an assessment (accepted, needs more information, or not a vulnerability, with the reason) within
  **30 days**;
- for an accepted report, a fix prepared in a private advisory fork, a published
  [security advisory](https://github.com/petrhromadka/agent-tag/security/advisories) with a CVE
  where one applies, and credit to you if you want it, at the same time as the fix;
- coordinated disclosure: please keep the details private until the fix is public. We aim to
  publish within **90 days** of the report at the latest, sooner for what is easy to fix, and we
  will tell you if a fix needs longer.

There is no bug bounty.

## Scope

In scope, because the project's promises depend on them:

- **Verification:** accepting a tag, revocation list, registry index, org bundle, delegation, launch
  certificate or passport that is forged, expired, revoked, replayed, rolled back or bound to
  something else; accepting a weaker format than the machine policy allows.
- **Bindings and policy:** a launch or an attach that runs although the account, host, executable,
  signer or launch mode binding does not match; a machine policy that a non-administrator can
  change or that is read from a place they can write.
- **The gateway and sidecar:** a request that passes `require` mode without a valid, fresh launch
  proof; a proof that can be replayed; the proof or a token leaking to the upstream, a log or a
  metric; the ops endpoints answering where they should not.
- **The reconciler and readers:** a crafted telemetry export, launch log, gateway log or catalog
  file that crashes the process, runs code, writes outside its output directory or produces a
  `verified` verdict it should not.
- **The dashboard and reports:** bypassing the loopback and token guard, cross-site or DNS
  rebinding access, script injection through text that came from telemetry into the dashboard,
  the terminal interface or the HTML report.
- **Secrets and files:** private keys or tokens written with loose permissions, printed, or sent
  anywhere; a connector that sends a credential in a log, an error or to the wrong host;
  following a symlink or a path outside the state directory.
- **Installation:** an installer or a release script that installs a binary which does not match the
  published checksums, or a build that is not reproducible although it claims to be.
- **Supply chain of this repository:** a CI workflow or script that exposes a secret or runs
  untrusted input with privileges.

Out of scope:

- The limits the project states about itself in [Limits and test status](docs/limits.md): an EDR
  cannot verify signatures, code that runs as the bound account can use the account's tags, tags
  are readable by those who receive them, revocation is checked at launch and afterwards only
  where `watch --enforce` runs (limit 7: it reports by default, polls, and stops processes, not
  effects), and an agent whose binary was renamed is not recognized by the catalog. A report that
  only restates one of them is not a vulnerability; one that shows the documentation overstating
  what the code proves is welcome as a normal issue.
- Vulnerabilities in the agents agent-tag wraps, in EDR, SIEM and registry products, in Go or in
  an operating system. Report those to their owners. If agent-tag makes one worse, tell us.
- Findings that need an attacker who already controls the machine's administrator account or the
  owner's private key.
- Denial of service by a user of their own machine, and missing hardening that has no concrete
  attack (for example a header that no browser needs).
- Detection rules that miss an evasion. Open a [detection rule request](https://github.com/petrhromadka/agent-tag/issues/new?template=detection_rule.yml)
  or a pull request; the rules say that they are claims to look at.
- Results from automated scanners without a demonstrated impact.

If you are not sure whether something is in scope, report it privately; we would rather read it.

## Safe harbour

Good-faith research on your own machines and test data, within this policy, is welcome. Do not
test against systems you do not own, other people's tags or registries, or live EDR and SIEM
tenants, and do not access data that is not yours. We will not pursue anyone who follows these
rules and reports in good faith.
