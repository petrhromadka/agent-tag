#!/usr/bin/env bash
# Test of the parts of the release workflow that can run without publishing anything: the version
# the binary reports for a release tag, the release notes taken from a changelog, and the
# verification of a release (binaries, archives and packages) signed with a throwaway key (when
# cosign is installed; CI installs it). The packages need nfpm: set NFPM to a ready one, or the
# script installs it with go. Needs go. docs/releasing.md describes the workflow these belong to.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0
ok() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() { # check DESCRIPTION COMMAND...
  local what="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}
refuses() { # refuses DESCRIPTION EXPECTED-TEXT COMMAND...: exit 1 and the text on stderr
  local what="$1" text="$2"; shift 2
  local err
  if err="$("$@" 2>&1 >/dev/null)"; then fail "$what (it succeeded)"
  elif printf '%s' "$err" | grep -qF -- "$text"; then ok "$what"
  else fail "$what (stderr: $err)"; fi
}

host="$(go env GOOS)-$(go env GOARCH)"
[ "$(go env GOOS)" = windows ] && host="$host.exe"

echo "== the version a release reports"
for v in v0.35.0 v1.2.3 v0.35.0-3-g1a2b3c4; do
  "$root/scripts/build-release.sh" --out "$work/v-$v" --targets host --version "$v" >/dev/null
done
bin() { printf '%s/v-%s/agent-tag-%s' "$work" "$1" "$host"; }
check "v0.35.0 is roadmap step v35" grep -q '^agent-tag v0.35.0 (roadmap step v35; commit ' < <("$(bin v0.35.0)" version)
check "v0.35.0 --json has roadmap_step 35" grep -q '"roadmap_step": 35' < <("$(bin v0.35.0)" version --json)
check "v1.2.3 has no roadmap step" bash -c "! \"$(bin v1.2.3)\" version | grep -q roadmap"
check "v1.2.3 --json has no roadmap_step" bash -c "! \"$(bin v1.2.3)\" version --json | grep -q roadmap_step"
check "a build after a release has no roadmap step" bash -c "! \"$(bin v0.35.0-3-g1a2b3c4)\" version | grep -q roadmap"

echo "== release notes: sections of a version"
notes="$root/scripts/release-notes.sh"
stub="$work/stub.md"
printf 'stub for @VERSION@\n' >"$stub"
cl="$work/CHANGELOG.md"
cat >"$cl" <<'EOF'
# Changelog

## [Unreleased]

Work in progress.

## [1.2.0] - 2026-12-06

### Added

- Release automation, see [the page](docs/releasing.md#release-notes) and [the site](https://example.invalid/x).

### Fixed

- A thing.

## v1.1.0 (2026-12-01)

Older.

## 1.0.0

Oldest.

[Unreleased]: https://example.invalid/compare/v1.2.0...HEAD
[1.2.0]: https://example.invalid/compare/v1.1.0...v1.2.0
EOF
out="$work/notes"
"$notes" v1.2.0 --changelog "$cl" --stub "$stub" --out "$out" 2>"$work/err" || { cat "$work/err"; fail "notes for v1.2.0"; }
check "bracketed heading with a date: the section is the body" grep -qx -- '### Added' "$out"
check "the next section is not in the notes" bash -c "! grep -q 'Older' \"$out\""
check "the link definitions are not in the notes" bash -c "! grep -q 'compare/v1.1.0' \"$out\""
check "the notes start with the section, not its heading" bash -c "[ \"\$(head -n 1 \"$out\")\" = '### Added' ]"
check "a relative link points at the tagged tree" grep -qF '(https://github.com/petrhromadka/agent-tag/blob/v1.2.0/docs/releasing.md#release-notes)' "$out"
check "an absolute link is left alone" grep -qF '(https://example.invalid/x)' "$out"
check "the verification block names the signer identity" grep -qF 'https://github.com/petrhromadka/agent-tag/.github/workflows/release.yml@refs/tags/v1.2.0' "$out"
check "the verification block names the image" grep -qF 'ghcr.io/petrhromadka/agent-tag-gateway:1.2.0' "$out"
check "--repo changes the links" grep -qF 'github.com/example/fork/blob/v1.2.0/docs/releasing.md' < <("$notes" 1.2.0 --changelog "$cl" --repo example/fork 2>/dev/null)
check "v is optional, and a v-prefixed heading is found" grep -qx 'Older.' < <("$notes" 1.1.0 --changelog "$cl" 2>/dev/null)
check "a bare heading is found" grep -qx 'Oldest.' < <("$notes" v1.0.0 --changelog "$cl" 2>/dev/null)
refuses "no section for the version fails" "has no section for 1.3.0" "$notes" v1.3.0 --changelog "$cl" --stub "$stub"
refuses "no changelog fails" "no changelog at" "$notes" v1.2.0 --changelog "$work/missing.md" --stub "$stub"
refuses "a pre-release version is refused" "without a pre-release" "$notes" v1.2.0-rc.1 --changelog "$cl"
check "--allow-missing falls back to Unreleased" grep -qx 'Work in progress.' < <("$notes" v1.3.0 --changelog "$cl" --stub "$stub" --allow-missing 2>/dev/null)
check "--allow-missing without a changelog uses the stub" grep -qx 'stub for 1.3.0' < <("$notes" v1.3.0 --changelog "$work/missing.md" --stub "$stub" --allow-missing 2>/dev/null)
printf '## [1.2.0]\n\n[1.2.0]: https://example.invalid\n' >"$work/empty.md"
refuses "an empty section fails" "has no section for 1.2.0 (or it is empty)" "$notes" v1.2.0 --changelog "$work/empty.md" --stub "$stub"
check "the stub of the repository exists and names the version" grep -q '@VERSION@' "$root/.github/release-notes-stub.md"

echo "== release notes: roadmap steps of a 0.M.0 release"
steps="$work/STEPS.md"
cat >"$steps" <<'EOF'
# Changelog

## [Unreleased]

### Added

- Nothing released yet.

## [v36] - 2026-12-09

### Added

- Thirty-six, see [the doc](docs/x.md).

## [v35] - 2026-12-08

[Pull request #35](https://example.invalid/pull/35).

### Added

- Thirty-five.

### Fixed

- A fix of thirty-five.

## v34 - 2026-12-07

### Changed

- Thirty-four.

## [v33] - 2026-12-06

- Thirty-three.

[Unreleased]: https://example.invalid/compare/HEAD
[v36]: https://example.invalid/pull/36
EOF
sout="$work/steps-notes"
"$notes" 0.35.0 --changelog "$steps" --since-step 33 --out "$sout" 2>/dev/null || fail "notes of 0.35.0 from roadmap steps"
check "step 35 is in the notes under its own heading" grep -qx '### v35 - 2026-12-08' "$sout"
check "a bare heading of step 34 is found" grep -qx '### v34 - 2026-12-07' "$sout"
check "the headings of a step go one level deeper" grep -qx '#### Added' "$sout"
check "the newest step comes first" bash -c "[ \"\$(grep -n '^### v' \"$sout\" | head -n 1 | cut -d: -f2)\" = '### v35 - 2026-12-08' ]"
check "step 33 (the earlier release) is not in the notes" bash -c "! grep -q 'Thirty-three' \"$sout\""
check "step 36 (not in this release) is not in the notes" bash -c "! grep -q 'Thirty-six' \"$sout\""
check "Unreleased is not in the notes" bash -c "! grep -q 'Nothing released' \"$sout\""
check "the link definitions are not in the notes" bash -c "! grep -q 'compare/HEAD' \"$sout\""
check "the notes say which steps they cover" grep -q '^Roadmap steps v34 to v35, newest first\.' "$sout"
check "a single step is named as one" grep -q '^Roadmap step v36\.' < <("$notes" 0.36.0 --changelog "$steps" --since-step 35 2>/dev/null)
check "a first release has every step" grep -q '^This is the first release\. It includes every roadmap step, v1 to v35' < <("$notes" 0.35.0 --changelog "$steps" --since-step 0 2>/dev/null)
check "relative links of a step point at the tagged tree" grep -qF '(https://github.com/petrhromadka/agent-tag/blob/v0.36.0/docs/x.md)' < <("$notes" 0.36.0 --changelog "$steps" --since-step 35 2>/dev/null)
refuses "a step without a section fails" "has no section for the roadmap step v37" "$notes" 0.37.0 --changelog "$steps" --since-step 36
refuses "a changelog without the step fails" "has no section for the roadmap step v35" "$notes" 0.35.0 --changelog "$work/empty.md" --since-step 34
refuses "0.35.1 is not roadmap step 35" "has no section for 0.35.1" "$notes" 0.35.1 --changelog "$steps"
printf '## [0.35.1] - 2026-12-10\n\n- A patch.\n' >"$work/patch.md"
check "a section of the version itself wins, and serves a patch release" grep -qx -- '- A patch.' < <("$notes" 0.35.1 --changelog "$work/patch.md" 2>/dev/null)
mkdir "$work/gitrepo"
check "the previous release is read from the tags of the repository" bash -c "
  git init -q '$work/gitrepo' && git -C '$work/gitrepo' -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m x &&
  git -C '$work/gitrepo' tag v0.33.0 && git -C '$work/gitrepo' tag v0.34.1 && git -C '$work/gitrepo' tag v0.34.0-rc1 &&
  mkdir -p '$work/gitrepo/scripts' && cp '$notes' '$work/gitrepo/scripts/' &&
  '$work/gitrepo/scripts/release-notes.sh' 0.36.0 --changelog '$steps' 2>/dev/null | grep -q '^Roadmap steps v35 to v36, newest first\.'"

echo "== verify a release signed with a throwaway key"
if ! command -v cosign >/dev/null 2>&1; then
  echo "  skip  cosign is not installed"
else
  rel="$work/release"
  "$root/scripts/build-release.sh" --out "$rel" --version v0.35.0 --packages >/dev/null
  mkdir "$work/keys"
  # cosign has no flag for an empty password, and writes cosign.key and cosign.pub where it runs.
  ( cd "$work/keys" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1 )
  sign() { # sign DIR: the signature of DIR/SHA256SUMS
    rm -f "$1/SHA256SUMS.sigstore.json"
    COSIGN_PASSWORD="" cosign sign-blob "$1/SHA256SUMS" --key "$work/keys/cosign.key" --bundle "$1/SHA256SUMS.sigstore.json" \
      --use-signing-config=false --tlog-upload=false --yes >/dev/null 2>&1
  }
  sign "$rel"
  verify="$root/scripts/verify-release.sh"
  check "a signed release verifies" "$verify" "$rel" --key "$work/keys/cosign.pub" --no-attestations
  check "it names the archives and packages it checked" bash -c "'$verify' '$rel' --key '$work/keys/cosign.pub' --no-attestations | grep -q '10 archives and packages match SHA256SUMS'"
  check "SHA256SUMS lists sixteen files: six binaries, six archives, four packages" test "$(wc -l <"$rel/SHA256SUMS" | tr -d ' ')" = 16
  cp -R "$rel" "$work/bad-deb"
  printf 'x' >>"$work/bad-deb/agent-tag_0.35.0_arm64.deb"
  refuses "a changed .deb fails" "agent-tag_0.35.0_arm64.deb does not match its hash" "$verify" "$work/bad-deb" --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/no-rpm"
  rm "$work/no-rpm/agent-tag-0.35.0-1.aarch64.rpm"
  refuses "a missing .rpm fails" "has no agent-tag-0.35.0-1.aarch64.rpm" "$verify" "$work/no-rpm" --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/no-line"
  grep -v 'agent-tag_0.35.0_windows_arm64.zip' "$rel/SHA256SUMS" >"$work/no-line/SHA256SUMS"
  refuses "an archive that SHA256SUMS does not list fails" "SHA256SUMS must list agent-tag_0.35.0_windows_arm64.zip exactly once" "$verify" "$work/no-line" --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/extra-line"
  printf '%s  %s\n' "$(printf x | sha256sum | cut -d' ' -f1)" "something-else.bin" >>"$work/extra-line/SHA256SUMS"
  refuses "a file in SHA256SUMS that is not part of the release fails" "lists files that are not binaries, archives or packages" "$verify" "$work/extra-line" --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/swapped"
  # the archive of linux/arm64 made to hold the amd64 binary, with a SHA256SUMS that agrees with it
  mkdir "$work/swap-tmp" && tar -xzf "$rel/agent-tag_0.35.0_linux_arm64.tar.gz" -C "$work/swap-tmp"
  cp "$rel/agent-tag-linux-amd64" "$work/swap-tmp/agent-tag_0.35.0_linux_arm64/agent-tag"
  tar -czf "$work/swapped/agent-tag_0.35.0_linux_arm64.tar.gz" -C "$work/swap-tmp" agent-tag_0.35.0_linux_arm64
  { grep -v 'agent-tag_0.35.0_linux_arm64.tar.gz' "$rel/SHA256SUMS"
    printf '%s  agent-tag_0.35.0_linux_arm64.tar.gz\n' "$(sha256sum "$work/swapped/agent-tag_0.35.0_linux_arm64.tar.gz" | cut -d' ' -f1)"; } | LC_ALL=C sort -k2 >"$work/swapped/SHA256SUMS"
  sign "$work/swapped"
  refuses "an archive that holds another binary fails, even with a matching SHA256SUMS" "does not hold agent-tag-linux-arm64" "$verify" "$work/swapped" --key "$work/keys/cosign.pub" --no-attestations
  # a release made before the archives and packages existed has none, and says so
  cp -R "$rel" "$work/old"
  rm "$work"/old/agent-tag_* "$work"/old/agent-tag-*.rpm
  grep -E '  agent-tag-(linux|darwin|windows)-' "$rel/SHA256SUMS" >"$work/old/SHA256SUMS"
  grep -v '^packages=\|^package_version=\|^nfpm=' "$rel/BUILD-INFO" >"$work/old/BUILD-INFO"
  sign "$work/old"
  check "a release without archives and packages still verifies, and says so" bash -c "'$verify' '$work/old' --key '$work/keys/cosign.pub' --no-attestations | grep -q 'skip  archives and packages'"
  refuses "a release verified with the workflow identity fails for a throwaway signature" "does not verify SHA256SUMS as made by" \
    "$verify" "$rel" --no-attestations
  refuses "a wrong tag fails" "BUILD-INFO says version v0.35.0, not v0.36.0" "$verify" "$rel" --tag v0.36.0 --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/tampered"
  printf 'x' >>"$work/tampered/agent-tag-linux-arm64"
  refuses "a changed binary fails" "agent-tag-linux-arm64 does not match its hash" "$verify" "$work/tampered" --key "$work/keys/cosign.pub" --no-attestations
  cp -R "$rel" "$work/resigned"
  printf '\n' >>"$work/resigned/SHA256SUMS"
  refuses "a changed SHA256SUMS fails the signature" "does not verify SHA256SUMS" "$verify" "$work/resigned" --key "$work/keys/cosign.pub" --no-attestations
  rm "$rel/SHA256SUMS.sigstore.json"
  refuses "a release without a signature fails" "has no SHA256SUMS.sigstore.json" "$verify" "$rel" --key "$work/keys/cosign.pub" --no-attestations
fi

if [ "$failures" -gt 0 ]; then echo "$failures check(s) failed"; exit 1; fi
echo "all release checks passed"
