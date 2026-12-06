# Releasing agent-tag

A release is made by one GitHub Actions workflow, [`release.yml`](../.github/workflows/release.yml),
that runs when a maintainer pushes a tag `vMAJOR.MINOR.PATCH`. It rebuilds the six binaries, their
archives and the Linux `.deb` and `.rpm` packages reproducibly, signs and attests them, builds and pushes the gateway image, and publishes the
release only after it has downloaded and verified its own draft. Run by hand from the Actions tab
it does the same without publishing anything: that is the [dry run](#dry-run). This page has the
version scheme, the exact maintainer steps and how anyone checks a release. For installing a release
see [Install, verify and rebuild](install.md).

> **Status.** The first release, [v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0),
> was made with this workflow. The keyless signatures, the attestations and the push to ghcr.io
> can only be exercised by a real release (see
> [What the dry run does not cover](#what-the-dry-run-does-not-cover)).

## Version scheme

The [roadmap](roadmap.md) numbers its steps `v1`, `v2`, and so on: one pull request each, merged in
order. Releases use [semantic versioning](https://semver.org/), and the two are tied together so
that nobody has to guess what a release contains:

- **Before 1.0, the minor version is the highest roadmap step the release includes.** `v0.35.0` is
  `main` after roadmap step v35, and `agent-tag version` says so. The patch version counts fixes of
  that step: `v0.35.1` is v0.35.0 with bug fixes and nothing from step v36. There is no other
  numbering to keep: the next release after v0.35.0 that includes step v38 is v0.38.0.
- **Versions before the first release are not tagged afterwards.** Step v1 would be `v0.1.0` and
  step v30 `v0.30.0`, but no one built, checksummed or signed those commits, and a tag is a promise
  about its files. The notes of the first release list every step it includes. The first release is
  `v0.M.0` with M the highest step that is done when it is cut, `v0.35.0` once steps v31 to v35 are
  merged.
- **Why 0.x.** The tag format, the JSON schemas and the CLI are specified ([spec](spec.md),
  [CLI reference](reference/cli.md)) but have run only against synthetic data and local fakes, never
  a live EDR tenant ([limits](limits.md#test-status)). Semantic versioning allows breaking changes in
  a 0.x minor, and the roadmap has made some. A 0.x version says that without a footnote.
- **1.0.0 is cut when a compatibility promise is worth making**, not when a step number is reached:
  the tag format, registry and revocation format, reconcile JSON schema, launch log and gateway
  proof are frozen except for additions, and at least one of the connectors or rule sets has run
  against a live tenant of its product. From 1.0.0 on, breaking changes need a new major version,
  roadmap steps stop being version numbers, and the release notes name the steps they include.
- **Pre-release and development builds.** The workflow builds only plain `vX.Y.Z` tags. A build from
  source says `dev`; `git describe` builds such as `v0.35.0-3-g1a2b3c4` say that and have no
  roadmap step.

| Roadmap step | Release | `agent-tag version` |
| --- | --- | --- |
| v1 to v34 | `v0.1.0` to `v0.34.0`: not tagged, see above | n/a |
| v35 | `v0.35.0`: the first release, cut | `agent-tag v0.35.0 (roadmap step v35; commit ..., ...)` |
| a fix after v35 | `v0.35.1` | `agent-tag v0.35.1 (roadmap step v35; ...)` |
| v36 | `v0.36.0` | `agent-tag v0.36.0 (roadmap step v36; ...)` |
| 1.0 and later | `v1.0.0` | `agent-tag v1.0.0 (commit ..., ...)`: no roadmap step |

`agent-tag version --json` has `roadmap_step` as a number for such releases and leaves it out for the
others. The version reaches the binary through `-ldflags -X main.version=...` of
[`scripts/build-release.sh`](../scripts/build-release.sh), as for every build
([reproducible builds](install.md#rebuild-and-compare)); the workflow passes the tag.

## What a release contains

| File | What it is |
| --- | --- |
| `agent-tag-linux-amd64`, `-linux-arm64`, `-darwin-amd64`, `-darwin-arm64`, `-windows-amd64.exe`, `-windows-arm64.exe` | the six static binaries, byte-for-byte reproducible |
| `agent-tag_X.Y.Z_<os>_<arch>.tar.gz` (Linux, macOS), `.zip` (Windows) | an archive of each target: the binary, `LICENSE`, man pages and completions, [byte-for-byte reproducible](install.md#linux-packages-and-archives) |
| `agent-tag_X.Y.Z_<arch>.deb`, `agent-tag-X.Y.Z-1.<arch>.rpm` | the Debian and RPM packages of the two Linux targets (`amd64`/`arm64`, `x86_64`/`aarch64`), reproducible too |
| `SHA256SUMS`, `BUILD-INFO` | the hashes of the binaries, archives and packages, which the installers check; the inputs of the build (version, commit, `SOURCE_DATE_EPOCH`, Go version, flags, and for the packages the nfpm version) |
| `SHA256SUMS.sigstore.json` | the Sigstore signature of `SHA256SUMS`, made by the release workflow: signature, certificate and transparency log entry in one bundle |
| `sbom.spdx.json` and `.sigstore.json` | an SPDX 2.3 SBOM of the six binaries (Go modules, standard library, hash of each binary), made by [Syft](https://github.com/anchore/syft), and its signature |
| `install.sh`, `install.ps1` and their `.sigstore.json` | the installers of this commit, and their signatures |
| `agent-tag.rb`, `agent-tag.json` | the Homebrew formula and Scoop manifest with the hashes of these binaries, for the tap and the bucket |

Every binary, archive and package also has a [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance)
attestation and the SBOM an SBOM attestation (against the six binaries, which it describes), both in
GitHub's attestation store for this repository; they are made from the checksums, so they cover
exactly the files above. The packages have no GPG signature and are not in a package repository
([limits](limits.md#linux-packages-and-archives-v75)). The **gateway image**
`ghcr.io/petrhromadka/agent-tag-gateway` has the tags `X.Y.Z` and `latest`, two architectures
(`linux/amd64`, `linux/arm64`), a keyless cosign signature and a provenance attestation on its
digest. The binary inside it is the release binary of the same architecture (the workflow compares
them); the image digest itself is not promised to be reproducible.

## Verify a release

Download a release's files into one directory, then, with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
and the [GitHub CLI](https://cli.github.com/) installed:

```sh
scripts/verify-release.sh DIR --repo petrhromadka/agent-tag     # DIR: the downloaded files
```

It checks, in this order, and stops at the first failure: every binary against `SHA256SUMS`; that
`BUILD-INFO` names the version; for a release with archives and packages (`packages=true` in its
`BUILD-INFO`, every release from the one that added them on) that all ten are there, listed once
and unchanged, that `SHA256SUMS` lists nothing else, and that each archive and package holds the
binary of its target (a `.deb` or `.rpm` is also opened with `dpkg-deb` or `rpm` when the machine has
them); the Sigstore signature of every `.sigstore.json` file against the
identity of the release workflow at that tag
(`https://github.com/petrhromadka/agent-tag/.github/workflows/release.yml@refs/tags/vX.Y.Z`, issued by
`https://token.actions.githubusercontent.com`); the build provenance of every binary, archive and package (`gh attestation
verify`, which needs the `gh` login of any GitHub account); and that the binary for this machine runs
and reports the version. The same checks by hand:

```sh
sha256sum -c --ignore-missing SHA256SUMS           # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/petrhromadka/agent-tag/.github/workflows/release.yml@refs/tags/v0.35.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify agent-tag-linux-amd64 --repo petrhromadka/agent-tag \
  --signer-workflow petrhromadka/agent-tag/.github/workflows/release.yml
```

The image, by digest or tag:

```sh
cosign verify ghcr.io/petrhromadka/agent-tag-gateway:0.35.0 \
  --certificate-identity https://github.com/petrhromadka/agent-tag/.github/workflows/release.yml@refs/tags/v0.35.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/petrhromadka/agent-tag-gateway:0.35.0 --repo petrhromadka/agent-tag
```

To check that the binaries are what the source says, rebuild them
([Rebuild and compare](install.md#rebuild-and-compare)): with the tag checked out,
`scripts/build-release.sh` gives the same `SHA256SUMS`.

What this proves, and what it does not: the files were built by this repository's release workflow
from the tagged commit, and were not changed afterwards. It does not say the code is good, and it
depends on GitHub and Sigstore: whoever can push a `v*` tag of this repository can make the workflow
build and sign whatever that tag points at (it must be on `main` and CI must be green, see below).
Restrict who can create `v*` tags in the repository's rulesets.

## Release notes

The notes of a release are the changes from [`CHANGELOG.md`](../CHANGELOG.md), taken by
[`scripts/release-notes.sh`](../scripts/release-notes.sh), plus a "Verify this release" block with the
commands above. The script looks for, in this order:

1. a section of the version itself, `## [0.35.1] - 2026-12-20` (also `## 0.35.1` and `## v0.35.1`):
   how a patch release is written, and how every release after 1.0 is;
2. for `v0.M.0`, the sections of the roadmap steps since the last release, up to step M, newest first:
   `## [v35] - 2026-12-06`, the form the changelog uses for every finished step. The previous release
   is the highest `v0.*.*` tag; the first release takes every step.

Section M must exist, and a release refuses to start without its notes, before anything is built.
The [contribution guide](../CONTRIBUTING.md#versions-and-the-roadmap) has a step's entry go under
`Unreleased` when it merges, so the last thing before tagging is a small pull request that moves it
into its own `## [v35] - date` section. Relative links in the changelog are rewritten to the tagged
tree, because a release page is not in the repository. Where there is no changelog (a branch that
predates it), the dry run uses [`.github/release-notes-stub.md`](../.github/release-notes-stub.md) and
says so; a release never does.

### Security fixes in the notes

The notes of a release have to name every publicly known vulnerability of agent-tag itself that the
release fixes and that already has a CVE or a GitHub advisory (a criterion of the
[OpenSSF Best Practices](openssf-best-practices.md) badge, `release_notes_vulns`). Nothing can check
that automatically, so it is a step of the person who writes the changelog section:

1. Look at the [published advisories](https://github.com/petrhromadka/agent-tag/security/advisories)
   and at the findings of code scanning that were fixed since the last release.
2. Put each fix in the section's **Security** group (the Keep a Changelog group of that name; the
   notes carry the group along, one heading deeper for a roadmap step), one line per fix: the CVE or
   advisory id, the severity, the versions affected and what to do. A fix with no advisory is named
   too when users can be affected.
3. Where the changelog has no section for the version (a dry run), the notes fall back to
   [`.github/release-notes-stub.md`](../.github/release-notes-stub.md), which has a "Security fixes"
   section that says there are none known; replace that line the same way.

A vulnerability of a dependency or of the Go toolchain that the binary was affected by is worth a line
too ([Code quality](quality.md#vulnerabilities-in-dependencies-and-the-toolchain) says how those are
found and fixed), though the criterion covers only the project's own code.

## Dry run

A dry run builds and checks everything a release does and publishes nothing: no tag, no release, no
image, no signature in a public log.

```sh
gh workflow run release.yml --ref main -f version=v0.35.0     # or: Actions, release, Run workflow
gh run watch                                                   # pick the run it just started
gh run download <run-id> --dir dry-run                         # files, notes and the image archive
```

It runs the `plan`, `build` and `image` jobs as a release does and ends in a `dry-run` job instead of
`release`. The summary of the run shows the plan, the notes (a changelog without the section falls
back to its `Unreleased` section or the stub, which a release refuses), the SHA-256 of every file
and the digest of the image. The artifacts, kept for seven days, are `release-files` (what a release
would upload, apart from the signatures), `release-notes` and `gateway-image-dry-run` (the OCI
archive of the image).

What it does:

- builds the six binaries, their archives and the Linux packages twice, in two directories, with an
  empty build cache and another time zone and umask, and fails unless every byte matches
  ([check-reproducible](install.md#rebuild-and-compare)), and checks that the binary reports the version;
- writes the SBOM (of the six binaries) and renders the Homebrew and Scoop files from the new `SHA256SUMS`;
- builds the gateway image for both architectures, checks that the binary inside each is the release
  binary and writes the two-architecture image to an archive;
- signs the checksums, SBOM and installers with a **throwaway key** made on the runner, without a
  transparency log entry, and runs `scripts/verify-release.sh` on the result;
- installs the binary with `install.sh` from the files and checks `agent-tag version`.

### What the dry run does not cover

Three steps need GitHub's identity token for a real tag and write to a public record, so only a
release runs them: the keyless Sigstore signatures (the dry run signs with a key, which tests the
bundle format and `verify-release.sh`, not the Fulcio certificate), the artifact attestations (the
provenance checks of `verify-release.sh` are skipped in a dry run), and the push, signature and
provenance of the image on ghcr.io. If one of them fails in a real run, nothing is public yet: the
release is created only after they have passed, and published only after its draft has been
downloaded and verified. Cut the next patch version after fixing it (a tag that ran the workflow is
not reused: the image tags may already exist).

## Cut a release

The exact steps. `v0.35.0` stands for the version; do not push any other tag.

1. **`main` is green and the step is finished.** The CI run of the commit you will tag has succeeded
   (the workflow checks it again). The roadmap row of the step is `done`, and `CHANGELOG.md` has its
   `## [v35] - date` section instead of an `Unreleased` entry ([notes](#release-notes)); if it does
   not, merge a pull request that moves it first.
2. **Check the one-time settings** (below), the first time only.
3. **Dry run** on `main` with the version you are about to tag, and read the summary: the notes, the
   file list, the image digest. Fix what looks wrong first.
4. **Tag the commit and push the tag**, from an up-to-date `main`:
   ```sh
   git switch main && git pull --ff-only
   git tag -a v0.35.0 -m "agent-tag 0.35.0"        # or -s, to sign the tag
   git push origin v0.35.0
   ```
5. **Watch the run** (`gh run watch`). `plan` refuses a tag that is not on `main`, whose commit has
   no successful CI run, that already has a release, or whose notes are missing. `build` and `image`
   make the files and the image. `release` signs, attests, creates a **draft** release with all
   files, downloads the draft, runs `scripts/verify-release.sh` and `install.sh` on it, and only
   then publishes it as the latest release.
6. **Check it as a user would**, from a clean directory: the [verify](#verify-a-release) commands
   against the published files, then `sh install.sh` and `agent-tag version`, which must print the
   tag and its roadmap step.
7. **After the release:** make the package `agent-tag-gateway` public if this is its first push
   (below); copy `agent-tag.rb` to `Formula/agent-tag.rb` of the tap and `agent-tag.json` to
   `bucket/agent-tag.json` of the bucket once those exist ([packages](install.md#homebrew-and-scoop));
   and in a pull request make sure no page still says that no release exists
   (`grep -rn -i "no release" --include=*.md .` outside the changelog and the roadmap history), and
   that the supported-versions table of [SECURITY.md](../SECURITY.md) and the "Since" column of the
   README's capability table name the new release.

If a step fails:

| What happened | What to do |
| --- | --- |
| `plan` fails | Nothing was built. Fix the cause (notes, CI, tag on `main`), delete the tag (`git push origin :refs/tags/v0.35.0` and `git tag -d v0.35.0`) and tag again. |
| `build` or `image` fails before the push | Nothing is public. Fix on `main`, delete the tag, tag the new commit. |
| `image` fails after the push, or `release` fails after `image` | The image tags `0.35.0` and `latest` may exist. Fix on `main`, then **tag the next patch version** (`v0.35.1`) and leave the old tag alone, or delete the tag and the image tag by hand. |
| `release` fails after it created the draft | The release is a draft, nobody sees it. Delete the draft (`gh release delete v0.35.0`) and treat it as the row above. |
| A published release is wrong | Never replace it: hashes others pinned must not change under a version. Publish the next patch version, say in its notes what was wrong, and mark the bad release as a pre-release or delete it if it is dangerous. |

### One-time settings

The workflow changes no repository setting and nothing here is done for you. Check them before the
first release:

- **Actions** are enabled for the repository. Each job declares its own `permissions`; none needs
  the repository default to be read-write.
- **The container package** `ghcr.io/petrhromadka/agent-tag-gateway` is created private by the first
  push. Make it public under the repository's Packages, and it is linked to the repository by the
  image's `org.opencontainers.image.source` label. Until then, `docker pull` needs a login.
- **Tags**: add a ruleset that lets only maintainers create `v*` tags and forbids deleting or moving
  them. A tag push is what releases.
- **Immutable releases**, if you enable that GitHub setting, work with the workflow: the draft gets
  all its files before it is published.

## How the workflow is built

| Job | What it does | Permissions beyond read |
| --- | --- | --- |
| `plan` | Decides the version and whether this run publishes (only a pushed tag does). For a tag: it is `vX.Y.Z` on `main`, CI succeeded for the commit, no release of it exists. Writes the notes. | `actions: read` |
| `build` | `scripts/check-reproducible.sh --version <tag> --packages`: build A is the release (binaries, archives, `.deb` and `.rpm`), build B must match it. Checks the version, writes the SBOM of the binaries, renders the Homebrew and Scoop files. Uploads the files as one artifact, so the later jobs sign and publish exactly what was built. | none |
| `image` | Builds the image for both architectures from the release's `BUILD-INFO`, checks the binaries inside, and for a release pushes it, signs it (cosign, keyless), attests its provenance and verifies both. | `packages`, `id-token`, `attestations`, `artifact-metadata` |
| `release` (tag pushes) | Signs the checksums, SBOM and installers (cosign, keyless), attests the binaries, archives and packages and (the SBOM) the binaries, creates a draft release, downloads it, runs `verify-release.sh` and `install.sh` on it and publishes it. | `contents: write`, `id-token`, `attestations`, `artifact-metadata` |
| `dry-run` (other runs) | The throwaway-key counterpart of `release`; it can write nothing. | none |

Every third-party action is pinned to a commit with its version in a comment, and `permissions` start
empty. Tag, version and input values reach shell steps only through environment variables. To update
a pin, take the commit of the new release tag (`gh api repos/OWNER/REPO/commits/vX.Y.Z --jq .sha`),
read its changelog, change the comment, and run a dry run. cosign comes from `cosign-installer` (v4.1.4
installs cosign v3.1.5) and Syft is pinned in the workflow's `SYFT_VERSION`. CI lints the workflow
with [actionlint](https://github.com/rhysd/actionlint) and runs `scripts/test-release.sh`, which
covers the version a release reports, the notes extraction and `verify-release.sh` (signing with a
throwaway key, tampered files, a missing signature).

## Files

| Path | What |
| --- | --- |
| `.github/workflows/release.yml` | the release workflow and its dry run |
| `scripts/build-release.sh`, `scripts/check-reproducible.sh` | the reproducible build, and the check that it is ([Install](install.md#rebuild-and-compare)) |
| `scripts/release-notes.sh` | release notes from `CHANGELOG.md`, with the verification block |
| `scripts/verify-release.sh` | checks a downloaded release: hashes, signatures, provenance, version |
| `scripts/test-release.sh` | test of the version, the notes and the verification (CI: `release scripts`) |
| `.github/release-notes-stub.md` | the notes of a dry run on a tree without a changelog |
| `scripts/render-packaging.sh`, `packaging/` | the Homebrew and Scoop files and the gateway Dockerfile |
