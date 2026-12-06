# Governance

agent-tag is a small project with one maintainer. This page says who decides what and how that can
change, so that contributors know what to expect.

## Maintainers

| Maintainer | GitHub | Role |
| --- | --- | --- |
| Petr Hromádka | [@petrhromadka](https://github.com/petrhromadka) | Owner and sole maintainer: reviews and merges pull requests, triages issues, handles security reports and Code of Conduct reports, and is the only person who cuts releases. |

[CODEOWNERS](.github/CODEOWNERS) asks for the maintainer's review on every change.

## How decisions are made

- **Day to day:** a pull request is merged when CI is green, the checklist of the
  [template](.github/PULL_REQUEST_TEMPLATE.md) is honest and the maintainer approves. Anyone can
  comment; the maintainer decides.
- **Larger changes** (a new command, a new input format, a change to the tag format, a verdict or
  a default) are agreed in an issue before the code is written. The [roadmap](docs/roadmap.md) is where
  the direction lives: a step is added to it with what it closes, and its section records what was
  built, what changed from the plan and what was not validated.
- **The format is a public contract.** [The specification](docs/spec.md) is versioned. A change that
  makes an existing tag, revocation list, registry or launch record stop verifying is made only
  with a version bump and a note in the [changelog](CHANGELOG.md).
- **What the project claims is part of the review.** A change that makes the documentation promise
  more than the code and the tests prove is changed or rejected, whatever else is good about it
  ([Limits and test status](docs/limits.md)).
- **Disagreements** are settled in the issue or pull request, in the open, by the maintainer, with
  the reason written down.

## Becoming a maintainer

There is one maintainer today, and the project would be better with more. A contributor who has
sent several accepted changes over some months, has reviewed other people's, and follows the
[Code of Conduct](CODE_OF_CONDUCT.md) can be invited by the maintainer to become a maintainer. A
maintainer is added to CODEOWNERS and to this table in a pull request, so the change is public.
A maintainer who stops taking part for a long time is moved to an "emeritus" line in the same way.

## Releases and the repository

Only a maintainer publishes a release, from a reproducible build, by pushing a tag
([Releasing](docs/releasing.md#cut-a-release)); the only one so far is
[v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0). Repository settings, branch
protection and secrets belong to the maintainers.

## Security and conduct

Vulnerabilities are handled as [SECURITY.md](SECURITY.md) describes, and conduct reports as the
[Code of Conduct](CODE_OF_CONDUCT.md) describes. Both are private until resolved.

## Changing this page

Through a pull request, like anything else. The maintainer decides.
