# Support

agent-tag is maintained by volunteers. There is no support contract and no chat channel; the
channels below are the ones that exist.

## I want to use it

Start with the documentation, which is the same for every operating system:

- [Getting started](docs/getting-started.md): install, a first tag, launch, list, verify and revoke.
- [`agent-tag init`](docs/onboarding.md): the first run in one command.
- [`agent-tag doctor`](docs/doctor.md): checks keys, trust, revocation freshness, hooks, the launch
  log and the clock, and prints a fix for each problem. Run it first when something does not work.
- [What EDR sees](docs/edr-traces.md) and [Limits and test status](docs/limits.md): what a tag proves,
  what it does not, and what has been tested.
- [The documentation index](docs/README.md), the [CLI reference](docs/reference/cli.md), and
  `agent-tag help <command>`, `agent-tag <command> -h` and `man agent-tag` (see
  [Onboarding](docs/onboarding.md#shell-completion)).
- Every error ends with a `fix:` line; the [exit codes](docs/reference/output.md#exit-codes) are
  documented.

Using it with your EDR or SIEM: [Detection content](docs/detection.md), [Connectors](docs/connectors.md)
and the page for your product ([Microsoft](docs/connectors/microsoft.md),
[Elastic](docs/connectors/elastic.md), [CrowdStrike Falcon](docs/connectors/falcon.md),
[Wazuh](docs/connectors/wazuh.md)).

## Something is broken or missing

Open an issue at <https://github.com/petrhromadka/agent-tag/issues/new/choose> and pick the form:

| You have | Use |
| --- | --- |
| A command that fails, a wrong verdict, a crash, documentation that is wrong | Bug report |
| An idea for a command, flag, format or integration | Feature request |
| A rule for a SIEM or EDR, or a gap in the existing ones | Detection rule request |
| An AI agent that the catalog does not know or describes wrongly | New agent for the catalog |

Search the open and closed issues first. Include `agent-tag version`, your operating system and the
output of `agent-tag doctor`, and remove tag tokens, private keys and credentials before you paste
anything: the tracker is public.

## I have a question

There is no discussion forum. Open an issue with the feature request form and start the title with
"Question:" if you could not find the answer in the documentation; an answer that the docs should
have given becomes a documentation fix.

## I found a vulnerability

Do not open an issue. Follow [SECURITY.md](SECURITY.md).

## I want to help

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to set up, run the checks and send a pull request.
