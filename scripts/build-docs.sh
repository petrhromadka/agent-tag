#!/usr/bin/env bash
# Builds the documentation site and checks it (docs/development.md#documentation-site).
#
#   scripts/build-docs.sh [output dir]    default dist/docsite; the site is <output dir>/site
#
# 1. go run ./scripts/docsite stage    the pages of the site from docs/ and the files it links to,
#                                      the manual pages as Markdown, and zensical.toml
# 2. zensical build --strict           the generator, installed from scripts/requirements/docs.txt
#                                      (by version and hash) into <output dir>/venv
# 3. go run ./scripts/docsite check    every link and anchor, the search index, nothing from the
#                                      network
#
# The site is a folder of static files that opens from disk (file://) with working search; nothing is
# published. Needs Go, and uv or python3 with venv (Python 3.11 or newer) and network access to PyPI
# for the first install.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
out="${1:-$root/dist/docsite}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
requirements="$root/scripts/requirements/docs.txt"
venv="$out/venv"

# Installed once per version of the requirements file; a copy of it records which one is in the venv.
if [ ! -x "$venv/bin/zensical" ] || ! cmp -s "$requirements" "$venv/requirements.txt"; then
  rm -rf "$venv"
  if command -v uv >/dev/null 2>&1; then
    uv venv --quiet "$venv"
    uv pip install --quiet --require-hashes --python "$venv/bin/python" -r "$requirements"
  else
    python3 -m venv "$venv"
    "$venv/bin/python" -m pip install --quiet --require-hashes -r "$requirements"
  fi
  cp "$requirements" "$venv/requirements.txt"
fi

go run ./scripts/docsite stage -out "$out"
(cd "$out" && NO_COLOR=1 "$venv/bin/zensical" build --clean --strict -f zensical.toml)
# 404.html is for a web server; its links start with "/" and mean nothing in a folder.
rm -f "$out/site/404.html"
go run ./scripts/docsite check -site "$out/site"
echo "documentation site: $out/site/index.html ($(du -sh "$out/site" | cut -f1))"
