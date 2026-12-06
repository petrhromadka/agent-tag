#!/usr/bin/env bash
# Writes the notes of a GitHub release: the changes from CHANGELOG.md, then a short "Verify this
# release" block with the commands that check the downloads. The release workflow
# (.github/workflows/release.yml) uses the output as the body of the release;
# docs/releasing.md#release-notes describes the changelog format it reads.
#
# Usage: scripts/release-notes.sh VERSION [--repo OWNER/REPO] [--changelog FILE] [--stub FILE]
#                                 [--since-step N] [--allow-missing] [--out FILE]
#
#   VERSION            the release, with or without the leading v (0.35.0 and v0.35.0 are the same)
#   --repo OWNER/REPO  the repository the links and commands name (default: petrhromadka/agent-tag)
#   --changelog FILE   the changelog (default: CHANGELOG.md in the repository)
#   --stub FILE        the text used when the changelog is missing or has no section for the
#                      version, with --allow-missing (default: .github/release-notes-stub.md)
#   --since-step N     for a release 0.M.0, take the roadmap steps after step N (default: the minor
#                      number of the highest earlier release tag of this repository, 0 if none)
#   --allow-missing    do not fail when the changelog has nothing for the version: use its
#                      "Unreleased" section, or the stub, and say so on stderr. The dry run of the
#                      release workflow uses this; a release never does.
#   --out FILE         write the notes to FILE instead of standard output
#
# What is taken from the changelog, in this order:
#   1. A section of the version itself: "## [0.35.0] - 2026-12-06", "## 0.35.0" or "## v0.35.0".
#   2. For 0.M.0, the sections of the roadmap steps since the last release, up to step M, newest
#      first: "## [v35] - 2026-12-06" or "## v35" ("version scheme" in docs/releasing.md maps the
#      roadmap steps to versions). The section of step M must exist.
# A section ends at the next second-level heading or at the link definitions ("[v35]: https://...")
# that a Keep a Changelog file ends with.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "release-notes: $*" >&2; exit 1; }

version=""
repo="petrhromadka/agent-tag"
changelog="$root/CHANGELOG.md"
stub="$root/.github/release-notes-stub.md"
since=""
allow_missing=false
out=""

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) [ $# -ge 2 ] || die "--repo needs OWNER/REPO"; repo="$2"; shift 2 ;;
    --changelog) [ $# -ge 2 ] || die "--changelog needs a file"; changelog="$2"; shift 2 ;;
    --stub) [ $# -ge 2 ] || die "--stub needs a file"; stub="$2"; shift 2 ;;
    --since-step) [ $# -ge 2 ] || die "--since-step needs a step number"; since="$2"; shift 2 ;;
    --allow-missing) allow_missing=true; shift ;;
    --out) [ $# -ge 2 ] || die "--out needs a file"; out="$2"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) [ -z "$version" ] || die "one VERSION only"; version="$1"; shift ;;
  esac
done
[ -n "$version" ] || die "usage: scripts/release-notes.sh VERSION [--out FILE] (try --help)"
version="${version#v}"
printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
  die "the version must look like 1.2.3, without a pre-release or build part (got \"$version\")"
printf '%s\n' "$repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' || die "--repo must look like OWNER/REPO (got \"$repo\")"
case "$since" in ''|*[!0-9]*) [ -z "$since" ] || die "--since-step must be a number, got: $since" ;; esac

# The roadmap step a release is the state of: 0.M.0 is step M (docs/releasing.md#version-scheme).
step=0
case "$version" in
  0.*.0) step="${version#0.}"; step="${step%.0}"; [ "$step" -ge 1 ] 2>/dev/null || step=0 ;;
esac

# The awk functions both extractions share: the first word of a second-level heading without the
# optional bracket and v, so "## [0.35.0] - 2026-12-06" and "## v0.35.0" give 0.35.0 and "## [v35]" gives 35.
heading_words='
  function word(line) {
    sub(/^##[ \t]+\[?v?/, "", line)
    if (match(line, /^[0-9A-Za-z._+-]+/)) return substr(line, 1, RLENGTH)
    return ""
  }
  function rest(line,   w) {
    w = word(line)
    sub(/^##[ \t]+\[?v?/, "", line)
    line = substr(line, length(w) + 1)
    sub(/^\]?[ \t]*/, "", line)
    return line
  }'

# section FILE WORD: the lines under the heading whose first word is WORD, without the heading and
# without the blank lines at either end. Nothing when there is no such heading.
section() {
  awk -v want="$2" "$heading_words"'
    /^##[ \t]/ {
      if (inside) exit
      inside = (tolower(word($0)) == tolower(want)); next
    }
    inside && /^\[[^]]+\]:[ \t]/ { exit }
    inside { lines[++n] = $0 }
    END {
      first = 1; while (first <= n && lines[first] ~ /^[ \t]*$/) first++
      last = n;  while (last >= first && lines[last] ~ /^[ \t]*$/) last--
      for (i = first; i <= last; i++) print lines[i]
    }' "$1"
}

# step_sections FILE FROM TO: the sections of the roadmap steps FROM+1 to TO, newest first, each
# under "### vN - date" with its own headings one level deeper. Nothing for a step that has none.
step_sections() {
  awk -v from="$2" -v to="$3" "$heading_words"'
    function close_section() { cur = 0 }
    /^##[ \t]/ {
      w = word($0)
      if (w ~ /^[0-9]+$/ && w + 0 > from && w + 0 <= to) {
        cur = w + 0
        title[cur] = "### v" cur (rest($0) == "" ? "" : " " rest($0))
        body[cur] = ""
      } else close_section()
      next
    }
    cur && /^\[[^]]+\]:[ \t]/ { close_section(); next }
    cur {
      line = $0
      if (line ~ /^#{3,5}[ \t]/) line = "#" line
      body[cur] = body[cur] line "\n"
    }
    END {
      first = 1
      for (i = to; i > from; i--) {
        if (!(i in title)) continue
        text = body[i]; sub(/^(\n)+/, "", text); sub(/\n+$/, "", text)
        if (!first) printf "\n"
        first = 0
        printf "%s\n", title[i]
        if (text != "") printf "\n%s\n", text
      }
    }' "$1"
}

# previous_step N: the highest roadmap step of a release tag that is older than step N.
previous_step() {
  { git -C "$root" tag --list 'v0.*.*' 2>/dev/null | grep -E '^v0\.[0-9]+\.[0-9]+$' || true; } |
    awk -F. -v n="$1" '{ m = $2 + 0; if (m < n && m > best) best = m } END { print best + 0 }'
}

body=""
source_note=""
if [ -f "$changelog" ]; then
  body="$(section "$changelog" "$version")"
  [ -z "$body" ] || source_note="$changelog, section $version"
  if [ -z "$body" ] && [ "$step" -ge 1 ]; then
    [ -n "$since" ] || since="$(previous_step "$step")"
    if [ "$step" -gt "$since" ]; then
      steps="$(step_sections "$changelog" "$since" "$step")"
      if printf '%s\n' "$steps" | grep -Eq "^### v$step( |\$)"; then
        if [ "$since" -eq 0 ]; then
          intro="This is the first release. It includes every roadmap step, v1 to v$step, newest first."
        elif [ "$step" -eq $((since + 1)) ]; then
          intro="Roadmap step v$step."
        else
          intro="Roadmap steps v$((since + 1)) to v$step, newest first."
        fi
        body="$intro See [the version scheme](https://github.com/$repo/blob/v$version/docs/releasing.md#version-scheme)."$'\n\n'"$steps"
        source_note="$changelog, roadmap steps $((since + 1)) to $step"
      fi
    fi
  fi
  if [ -z "$body" ]; then
    if ! $allow_missing; then
      if [ "$step" -ge 1 ]; then
        die "$changelog has no section for the roadmap step v$step (\"## [v$step] - date\") or for $version: write it before tagging, see docs/releasing.md#release-notes"
      fi
      die "$changelog has no section for $version (or it is empty): write it before tagging, see docs/releasing.md#release-notes"
    fi
    body="$(section "$changelog" "unreleased")"
    [ -z "$body" ] || source_note="$changelog, section Unreleased (there is nothing for $version yet)"
  fi
elif ! $allow_missing; then
  die "no changelog at $changelog: a release needs its notes, see docs/releasing.md#release-notes"
fi
if [ -z "$body" ]; then
  [ -f "$stub" ] || die "nothing in the changelog for $version and no stub at $stub"
  body="$(sed "s/@VERSION@/$version/g" "$stub")"
  source_note="$stub (the changelog has nothing for $version)"
fi
echo "release-notes: notes of $version from $source_note" >&2

tag="v$version"
# A release page is not in the repository, so the relative links of the changelog ("docs/x.md#y",
# "CONTRIBUTING.md") point at the tagged tree instead.
body="$(printf '%s\n' "$body" | sed -E "s#\]\(([^)#:/][^):]*)\)#](https://github.com/$repo/blob/$tag/\1)#g")"
image="ghcr.io/$repo-gateway"
identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"

notes() {
  printf '%s\n\n' "$body"
  cat <<EOF
## Verify this release

Every file of this release is built by [the release workflow](https://github.com/$repo/blob/$tag/.github/workflows/release.yml)
from the tagged commit, and the binaries, archives and Linux packages rebuild byte for byte from it.
\`SHA256SUMS\` is signed with Sigstore (keyless, by that workflow), and every binary, archive and
package has a SLSA build provenance attestation. The
installers (\`install.sh\`, \`install.ps1\`) check the hashes. To check the signature and the provenance
as well, download the files next to each other and run:

\`\`\`sh
sha256sum -c --ignore-missing SHA256SUMS   # on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \\
  --certificate-identity $identity \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify agent-tag-linux-amd64 --repo $repo
\`\`\`

\`scripts/verify-release.sh\` does all of it for a downloaded release. The gateway image is
\`$image:$version\`; \`cosign verify\` and \`gh attestation verify oci://$image:$version --repo $repo\`
check it. The full steps, and how to rebuild the binaries yourself, are in
[docs/releasing.md](https://github.com/$repo/blob/$tag/docs/releasing.md#verify-a-release).
EOF
}

if [ -n "$out" ]; then notes >"$out"; else notes; fi
