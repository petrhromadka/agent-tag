#!/usr/bin/env bash
# Test of the parts of the release workflow that can run without publishing anything: the version
# the binary reports for a release tag, the release notes taken from a changelog, and the
# verification of a release signed with a throwaway key (when cosign is installed; CI installs it).
# Needs go. docs/releasing.md describes the workflow these belong to.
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
  "$root/scripts/build-release.sh" --out "$rel" --version v0.35.0 >/dev/null
  mkdir "$work/keys"
  # cosign has no flag for an empty password, and writes cosign.key and cosign.pub where it runs.
  ( cd "$work/keys" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1 )
  COSIGN_PASSWORD="" cosign sign-blob "$rel/SHA256SUMS" --key "$work/keys/cosign.key" --bundle "$rel/SHA256SUMS.sigstore.json" \
    --use-signing-config=false --tlog-upload=false --yes >/dev/null 2>&1
  verify="$root/scripts/verify-release.sh"
  check "a signed release verifies" "$verify" "$rel" --key "$work/keys/cosign.pub" --no-attestations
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
