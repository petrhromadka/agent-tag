#!/usr/bin/env bash
# Checks a downloaded release: every binary against SHA256SUMS, the Sigstore signatures of the
# signed files, the SLSA build provenance of every binary, and that the binary of this machine
# reports the version of the release. The release workflow runs it on the draft release before it
# publishes, and docs/releasing.md#verify-a-release shows how to run it on a download.
#
# Usage: scripts/verify-release.sh DIR [--repo OWNER/REPO] [--tag vX.Y.Z] [--key FILE.pub]
#                                  [--no-attestations]
#
#   DIR                the directory the release assets were downloaded to
#   --repo OWNER/REPO  the repository that must have built the release (default: petrhromadka/agent-tag)
#   --tag vX.Y.Z       the release (default: the version in DIR/BUILD-INFO)
#   --key FILE.pub     check the signatures against this public key instead of the identity of the
#                      release workflow; for the dry run, which signs with a throwaway key
#   --no-attestations  skip the check of the build provenance (it needs the gh CLI, signed in,
#                      and a release that was really built by the workflow)
#
# Needs cosign for the signatures and gh for the provenance. Exit 0 only when every check passed.
set -euo pipefail

die() { echo "verify-release: $*" >&2; exit 1; }
ok() { printf '  ok    %s\n' "$*"; }

dir=""
repo="petrhromadka/agent-tag"
tag=""
key=""
attestations=true
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) [ $# -ge 2 ] || die "--repo needs OWNER/REPO"; repo="$2"; shift 2 ;;
    --tag) [ $# -ge 2 ] || die "--tag needs a version"; tag="$2"; shift 2 ;;
    --key) [ $# -ge 2 ] || die "--key needs a public key file"; key="$2"; shift 2 ;;
    --no-attestations) attestations=false; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) [ -z "$dir" ] || die "one DIR only"; dir="$1"; shift ;;
  esac
done
[ -n "$dir" ] || die "usage: scripts/verify-release.sh DIR [--repo OWNER/REPO] [--tag vX.Y.Z] (try --help)"
[ -d "$dir" ] || die "no such directory: $dir"
dir="$(cd "$dir" && pwd)"
printf '%s\n' "$repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' || die "--repo must look like OWNER/REPO (got \"$repo\")"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "need sha256sum or shasum"; fi
}

[ -f "$dir/SHA256SUMS" ] || die "$dir has no SHA256SUMS"
[ -f "$dir/BUILD-INFO" ] || die "$dir has no BUILD-INFO"
built="$(sed -n 's/^version=//p' "$dir/BUILD-INFO")"
[ -n "$tag" ] || tag="$built"
[ -n "$tag" ] || die "no --tag, and $dir/BUILD-INFO has no version"
echo "verify-release: $repo $tag in $dir"

# --- hashes: all six binaries are listed, present and unchanged.
binaries=()
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64.exe windows-arm64.exe; do
  name="agent-tag-$target"
  want="$(awk -v n="$name" '{ f = $2; sub(/^\*/, "", f); if (f == n) print tolower($1) }' "$dir/SHA256SUMS")"
  [ "$(printf '%s\n' "$want" | grep -c .)" = 1 ] || die "SHA256SUMS must list $name exactly once"
  [ -f "$dir/$name" ] || die "$dir has no $name"
  [ "$(sha256_of "$dir/$name")" = "$want" ] || die "$name does not match its hash in SHA256SUMS"
  binaries+=("$name")
done
ok "${#binaries[@]} binaries match SHA256SUMS"
[ "$built" = "$tag" ] || die "BUILD-INFO says version $built, not $tag"
ok "BUILD-INFO names $tag"

# --- signatures: every file that has a <file>.sigstore.json next to it.
bundles=()
for path in "$dir"/*.sigstore.json; do
  [ -f "$path" ] && bundles+=("$(basename "$path")")
done
[ -f "$dir/SHA256SUMS.sigstore.json" ] || die "$dir has no SHA256SUMS.sigstore.json (every release has one)"
command -v cosign >/dev/null 2>&1 || die "cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)"
identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
for bundle in "${bundles[@]}"; do
  blob="${bundle%.sigstore.json}"
  [ -f "$dir/$blob" ] || die "$bundle signs $blob, which is not in $dir"
  if [ -n "$key" ]; then
    cosign verify-blob "$dir/$blob" --bundle "$dir/$bundle" --key "$key" --insecure-ignore-tlog >/dev/null 2>&1 ||
      die "the signature $bundle does not verify $blob with $key"
  else
    cosign verify-blob "$dir/$blob" --bundle "$dir/$bundle" \
      --certificate-identity "$identity" --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 ||
      die "the signature $bundle does not verify $blob as made by $identity"
  fi
  if [ -n "$key" ]; then ok "$blob is signed with $key"; else ok "$blob is signed by the release workflow of $tag"; fi
done

# --- provenance: every binary was built by the release workflow from this tag.
if $attestations; then
  command -v gh >/dev/null 2>&1 || die "gh is not installed; install it, or pass --no-attestations"
  for name in "${binaries[@]}"; do
    gh attestation verify "$dir/$name" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
      --source-ref "refs/tags/$tag" >/dev/null 2>&1 || die "no valid build provenance for $name from $repo at $tag (run: gh attestation verify $name --repo $repo)"
  done
  ok "${#binaries[@]} binaries have SLSA build provenance from $tag"
else
  echo "  skip  build provenance (--no-attestations)"
fi

# --- the binary of this machine runs and says what the release says.
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) host="linux-amd64" ;; Linux-aarch64|Linux-arm64) host="linux-arm64" ;;
  Darwin-x86_64) host="darwin-amd64" ;; Darwin-arm64) host="darwin-arm64" ;;
  *) host="" ;;
esac
if [ -n "$host" ]; then
  said="$("$dir/agent-tag-$host" version | head -n 1)"
  case "$said" in
    "agent-tag $tag "*|"agent-tag $tag") ok "agent-tag-$host runs: $said" ;;
    *) die "agent-tag-$host says \"$said\", not $tag" ;;
  esac
else
  echo "  skip  running a binary (no binary of the release fits $(uname -s) $(uname -m))"
fi
echo "verify-release: $tag verified"
