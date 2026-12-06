# Install, verify and rebuild

agent-tag is one static binary. This page covers installing a release binary and checking it,
rebuilding a release to see that the bytes match, the package templates and the gateway image,
and, for maintainers, how a release is made ([Releasing](releasing.md)).

> **The first release is [v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0).**
> The installers below download the latest release. To build from source instead, use
> `go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest` (Go 1.26 or newer), which
> is that release too; `...@main` builds the repository's current state, which has the commands
> the [README](../README.md#what-agent-tag-can-do) marks `main`.
> [Releasing](releasing.md) has the workflow that makes a release, and the signatures and
> attestations it carries.

## Release assets

A release carries these files; the release workflow builds them with `scripts/build-release.sh`
([Releasing](releasing.md#what-a-release-contains) says what each is for):

| File | What it is |
| --- | --- |
| `agent-tag-linux-amd64`, `agent-tag-linux-arm64` | static binaries for Linux |
| `agent-tag-darwin-amd64`, `agent-tag-darwin-arm64` | static binaries for macOS |
| `agent-tag-windows-amd64.exe`, `agent-tag-windows-arm64.exe` | static binaries for Windows |
| `SHA256SUMS` | `<sha256>  <file>` for every binary, the format `sha256sum -c` reads |
| `BUILD-INFO` | the inputs of the build: version, commit, `SOURCE_DATE_EPOCH`, Go version, flags |
| `install.sh`, `install.ps1` | the installers of this page, of the same commit |
| `SHA256SUMS.sigstore.json`, `sbom.spdx.json`, `*.sigstore.json` | the Sigstore signature of `SHA256SUMS`, an SPDX SBOM, and the signatures of the SBOM and the installers |
| `agent-tag.rb`, `agent-tag.json` | the Homebrew formula and Scoop manifest, filled in for this release |

## Install on Linux and macOS

```sh
curl -fsSLO https://github.com/petrhromadka/agent-tag/releases/latest/download/install.sh
sh install.sh
```

Download first and run second: you can read the script (about 180 lines of POSIX `sh`) before
it runs, and a failed download does not execute half a script. The output is one line per step:

```
Installing agent-tag latest for linux/amd64
  from      https://github.com/petrhromadka/agent-tag/releases/latest/download
  download  agent-tag-linux-amd64  9916 KiB
  verify    sha256 813dc750df5be9f6... matches SHA256SUMS
  install   /home/you/.local/bin/agent-tag
  version   agent-tag v1.2.3 (commit 18bdfd2b4b7e, 2026-12-05, go1.27.3 linux/amd64)

Next: agent-tag keygen
```

| Flag | Meaning |
| --- | --- |
| `--version v1.2.3` | install this release instead of the latest |
| `--bin-dir DIR` | install into `DIR` (default `~/.local/bin`; use `/usr/local/bin` with `sudo`) |
| `--base-url URL_OR_DIR` | read the assets from an `https://` mirror, a loopback `http://` URL or a directory instead of the GitHub release |

If `--bin-dir` is not on your `PATH` the script says so and prints the line to add. Run it
again to upgrade; the old binary is replaced atomically and the output shows which version it
replaced.

## Install on Windows

```powershell
Invoke-WebRequest https://github.com/petrhromadka/agent-tag/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

It installs `agent-tag.exe` into `%LOCALAPPDATA%\Programs\agent-tag` and adds that directory to
your user `PATH` (open a new terminal to see it). Parameters: `-Version v1.2.3`,
`-InstallDir DIR`, `-BaseUrl URL_OR_DIR` and `-NoPath`. It works in Windows PowerShell 5.1 and in
PowerShell 7. It does not need administrator rights.

## What the check proves

Both installers do the same, in this order, and stop at the first failure with exit status 1:

1. fetch `SHA256SUMS` and the binary for this platform;
2. require exactly one entry for that binary in `SHA256SUMS`, with a valid SHA-256 value;
3. hash the download and require it to equal that entry;
4. only then copy it next to its destination and rename it into place.

```
install.sh: refusing to install: agent-tag-linux-amd64 does not match SHA256SUMS
  expected  813dc750df5be9f6df25cb8bbc9ed7fd47fcbe6de8d63c8a5b43f8825e299eb4
  got       0b36f5ae4bd9a1b8a6c1ac0aa7a60d7d4a31c4ec0c7b4a0d5aafe2b5a0f8a6d3
Nothing was installed.
```

An existing install is never touched by a failed run. What this does **not** prove:

- `SHA256SUMS` comes from the same release as the binary, so the check catches a damaged
  download, a mirror that serves other files than its manifest, and a wrong asset. It does not
  catch a release whose manifest and binaries were both replaced.
- To close that gap, check the Sigstore signature of `SHA256SUMS` and the build provenance of the
  binary against this repository's release workflow
  ([Verify a release](releasing.md#verify-a-release): `scripts/verify-release.sh`), or rebuild the
  release yourself: [Rebuild and compare](#rebuild-and-compare) gives the same bytes from the
  source. Signatures exist only for releases made by that workflow.
- The installers fetch over `https` and refuse plain `http` except to loopback.

## Reproducible builds

For the same source tree, version, commit, `SOURCE_DATE_EPOCH` and Go toolchain,
`scripts/build-release.sh` produces the same bytes on any machine, in any directory:

- the toolchain is pinned in `go.mod` (`toolchain go1.27.4`) and the script refuses any other;
- `CGO_ENABLED=0`, `-trimpath` (no build paths), `-buildvcs=false` (no checkout state),
  `-buildid=` (no build cache id), `GOAMD64=v1`, `GOARM64=v8.0`, `-mod=readonly`;
- the only inputs that vary are three `-X` values: `main.version`, `main.commit` and
  `main.date`, the UTC date of `SOURCE_DATE_EPOCH` (default: the commit time). They show in
  `agent-tag version`.

```sh
scripts/build-release.sh                       # all six targets into dist/
scripts/build-release.sh --targets host        # only this machine's
scripts/build-release.sh --jobs 1              # one target after the other (default: all at once)
scripts/build-release.sh --version v1.2.3 --commit 18bdfd2b4b7e --epoch 1796433492 --out /tmp/rebuild
```

`scripts/check-reproducible.sh` is the proof, and CI runs it on every change (the `reproducible`
job). It builds every target from your checkout, then again from a copy of the tree in another
directory with an empty build cache, time zone UTC+14, the `C` locale and `umask 077`,
and compares every file. A third build with another `SOURCE_DATE_EPOCH` has to differ, so that
the comparison cannot pass because the build date went nowhere. CI builds the six targets once, as
the release candidate, and has the `reproducible` job rebuild them with `--use-a DIR` and compare
(see [Development](development.md#ci)).

```
check-reproducible: OK, 6 binaries are byte-identical across two independent builds
```

Reproducibility is a property of one toolchain: a different Go gives different bytes, which is
why the version is pinned. It was checked here between Linux builds; the Windows and macOS
binaries are cross-compiled on Linux, as in CI and as releases are cut.

### Rebuild and compare

To check that a release is what its source says:

```sh
git clone https://github.com/petrhromadka/agent-tag && cd agent-tag
git switch --detach v1.2.3
# the release's BUILD-INFO has the commit and the build time; with the tag checked out the
# defaults are the same
scripts/build-release.sh --out /tmp/rebuild
curl -fsSL https://github.com/petrhromadka/agent-tag/releases/download/v1.2.3/SHA256SUMS | diff - /tmp/rebuild/SHA256SUMS && echo identical
```

You need the Go version in `go.mod`'s `toolchain` line; with `GOTOOLCHAIN=auto` (the default) a
newer `go` command downloads it by itself.

## Homebrew and Scoop

`packaging/homebrew/agent-tag.rb.in` and `packaging/scoop/agent-tag.json.in` are templates for a
tap and a bucket. They are not installable as they stand: `scripts/render-packaging.sh` fills in
the version and the six hashes from a release's `SHA256SUMS`:

```sh
scripts/render-packaging.sh dist/SHA256SUMS --version 1.2.3 --out /tmp/packaging
# /tmp/packaging/agent-tag.rb     -> Formula/agent-tag.rb in the tap
# /tmp/packaging/agent-tag.json   -> bucket/agent-tag.json in the bucket
```

No tap or bucket exists yet. When they do (say `petrhromadka/homebrew-agent-tag` and
`petrhromadka/scoop-agent-tag`), users install with:

```sh
brew install petrhromadka/agent-tag/agent-tag
scoop bucket add agent-tag https://github.com/petrhromadka/scoop-agent-tag && scoop install agent-tag
```

Both download the release binary and check it against the hash in the formula or manifest. The
Scoop manifest has `checkver` and `autoupdate` set up to read the new hashes from `SHA256SUMS`.
Neither file has been through `brew audit` or `scoop checkver` yet.

## Gateway image

`packaging/docker/Dockerfile` builds `agent-tag gateway` as a small image: `distroless/static` on
Debian 13 (no shell, no package manager), the one static binary, a non-root user (65532), port 8443.
The binary is built by `scripts/build-release.sh` inside the build stage, so it is byte-identical
to the release's `agent-tag-linux-<arch>` when built from the same inputs (CI compares them).
Both base images are pinned by digest.

```sh
docker build -f packaging/docker/Dockerfile -t agent-tag-gateway .
```

Each release also pushes the image, for `linux/amd64` and `linux/arm64`, to
`ghcr.io/petrhromadka/agent-tag-gateway` as `X.Y.Z` and `latest`, signed with cosign and with a
provenance attestation ([how to verify it](releasing.md#verify-a-release)). Pin a version, or better
its digest.

The trust the gateway checks proofs against, a store with the owner keys in `trusted/` (and
registries or revocation lists, see [gateway.md](gateway.md)), is mounted read-only at
`/etc/agent-tag`. Arguments after the image name are `agent-tag gateway` flags; the image already
sets `--listen 0.0.0.0:8443`.

```sh
docker run --rm -p 8443:8443 -v "$PWD/trust:/etc/agent-tag:ro" --read-only --cap-drop ALL \
    agent-tag-gateway --mode require --public-url https://gw.example.com
```

The gateway speaks plain HTTP unless you pass `--tls-cert` and `--tls-key`, and warns about it
at start-up: put a TLS terminator in front of the container, or mount a certificate and key.
Without the mounted trust no proof verifies. The log is JSON lines on
standard output, so `docker logs` is the log.

To rebuild a release's image, pass the values in its `BUILD-INFO`:

```sh
docker build -f packaging/docker/Dockerfile -t agent-tag-gateway \
    --build-arg VERSION=v1.2.3 --build-arg COMMIT=18bdfd2b4b7e --build-arg SOURCE_DATE_EPOCH=1796433492 .
```

Without them the image says version `dev` and build date 1970-01-01, which is deliberate: it
never carries a time that differs from build to build.

## Cutting a release

A maintainer cuts a release by pushing a `vX.Y.Z` tag: the release workflow does the build, the
checks, the signatures, the image and the publication, and its dry run rehearses all of it without
publishing. The steps, the version scheme and what to do when a step fails are in
[Releasing](releasing.md). To look at what a release would contain without GitHub, the build steps
run anywhere:

```sh
out="$(mktemp -d)"                                    # keep the build out of the checkout (without --out it writes dist/)
scripts/build-release.sh --version v0.35.0 --out "$out"   # all six targets and SHA256SUMS into $out
scripts/check-reproducible.sh --version v0.35.0       # builds twice and compares every byte
sh install.sh --base-url "$out" --bin-dir "$(mktemp -d)"   # the installer against the real files; a directory works as a mirror
scripts/render-packaging.sh "$out/SHA256SUMS" --version 0.35.0 --out "$out/packaging"
```

Read `$out/BUILD-INFO`: version, commit and Go version are what the release would carry. On a second
machine or in a container, `scripts/build-release.sh` of the same commit must give an identical
`SHA256SUMS`; that is the step that makes a release checkable by others.

## Files

| Path | What |
| --- | --- |
| `scripts/build-release.sh` | the reproducible cross-build, `SHA256SUMS` and `BUILD-INFO` |
| `scripts/check-reproducible.sh` | builds twice and compares every byte (CI: `reproducible`) |
| `install.sh`, `install.ps1` | the installers |
| `scripts/test-install.sh`, `scripts/test-install.ps1` | their end-to-end tests (CI: `install-sh`, `install-ps1`) |
| `scripts/render-packaging.sh` | fills the package templates from `SHA256SUMS` |
| `.github/workflows/release.yml`, `scripts/verify-release.sh` | the release workflow and the check of a downloaded release ([Releasing](releasing.md)) |
| `packaging/homebrew/`, `packaging/scoop/` | the templates |
| `packaging/docker/` | the gateway Dockerfile (CI: `gateway-image`) |
