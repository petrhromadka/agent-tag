#!/usr/bin/env bash
# Generates the configuration 'agent-tag integrate' prints for every agent and
# validates what can be validated offline from the product's own tooling:
#   - Claude Code settings against the published JSON schema,
#   - the Codex requirements.toml structure,
#   - every other generated JSON file parses.
# None of this proves that a product accepts the configuration at run time.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tag="agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"
schema="https://json.schemastore.org/claude-code-settings.json"
checker_version="0.40.0" # check-jsonschema on PyPI, 2026-12-04

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# need <what>: a tool is missing. Fail in CI, skip with a message elsewhere.
skip_or_fail() {
  if [ -n "${CI:-}" ]; then
    echo "validate-integrations: $1 (required in CI)" >&2
    exit 1
  fi
  echo "validate-integrations: SKIPPED $2: $1" >&2
}

# Build agent-tag and generate the configurations.
GOFLAGS="${GOFLAGS:-} -buildvcs=false" go build -C "$root" -o "$work/agent-tag" ./cmd/agent-tag
export AGENT_TAG_HOME="$work/home"
mkdir -p "$AGENT_TAG_HOME"

# Agents with an administrator-owned level get --managed; the others have only
# per-user files, and --managed must be refused for them, with the reason.
agents=(claude-code codex gemini-cli copilot-cli cursor opencode crush qwen-code droid kimi-cli)
user_only=(antigravity goose amp cline kiro windsurf mistral-vibe)
for os in linux windows; do
  for agent in "${agents[@]}"; do
    # Crush's system-wide file exists on Unix only.
    if [ "$agent" = crush ] && [ "$os" = windows ]; then
      continue
    fi
    "$work/agent-tag" integrate "$agent" --tag "$tag" --managed --os "$os" --out "$work/out/$os/$agent" >/dev/null 2>&1
  done
  user_agents=("${user_only[@]}")
  if [ "$os" = windows ]; then
    user_agents+=(crush)
  fi
  for agent in "${user_agents[@]}"; do
    "$work/agent-tag" integrate "$agent" --tag "$tag" --os "$os" --out "$work/out/$os/$agent" >/dev/null 2>&1
    if "$work/agent-tag" integrate "$agent" --tag "$tag" --managed --os "$os" >/dev/null 2>"$work/refusal"; then
      echo "integrate $agent --managed succeeded, but $agent has no administrator-owned location" >&2
      exit 1
    fi
    grep -q "no administrator-owned location" "$work/refusal" || { echo "integrate $agent --managed: no reason given" >&2; cat "$work/refusal" >&2; exit 1; }
  done
  for agent in claude-code codex; do
    "$work/agent-tag" integrate "$agent" --tag "$tag" --managed --fail-closed --os "$os" --out "$work/out/$os/$agent-fail-closed" >/dev/null 2>&1
  done
  "$work/agent-tag" integrate claude-code --tag "$tag" --os "$os" --out "$work/out/$os/claude-code-user" >/dev/null 2>&1
done

# (c) every JSON file parses.
count=0
while IFS= read -r f; do
  python3 -I -m json.tool "$f" >/dev/null || { echo "invalid JSON: $f" >&2; exit 1; }
  count=$((count + 1))
done < <(find "$work/out" -name '*.json' | sort)
echo "ok: $count generated JSON files parse"

# (b) Codex requirements.toml.
for f in "$work"/out/*/codex*/requirements.toml; do
  python3 -I - "$f" <<'PY'
import sys, tomllib

path = sys.argv[1]
with open(path, "rb") as fh:
    doc = tomllib.load(fh)
assert doc.get("allow_managed_hooks_only") is True, "allow_managed_hooks_only must be true"
assert doc.get("features", {}).get("hooks") is True, "features.hooks must be true"
groups = doc.get("hooks", {}).get("SessionStart", [])
cmds = [h.get("command", "") for g in groups for h in g.get("hooks", [])]
assert any("attach" in c for c in cmds), "no SessionStart hook runs attach"
PY
done
echo "ok: Codex requirements.toml files parse and pin managed hooks"

# (b2) The other TOML files (Kimi Code, Mistral Vibe) parse and hold an attach hook.
toml_count=0
while IFS= read -r f; do
  python3 -I - "$f" <<'PY'
import sys, tomllib

with open(sys.argv[1], "rb") as fh:
    doc = tomllib.load(fh)
hooks = doc.get("hooks", [])
text = repr(hooks)
assert "attach" in text, "no hook runs attach"
PY
  toml_count=$((toml_count + 1))
done < <(find "$work/out" \( -path '*/kimi-cli/*.toml' -o -path '*/mistral-vibe/*.toml' \) -type f | sort)
echo "ok: $toml_count Kimi Code and Mistral Vibe TOML files parse and run attach"

# (a) Claude Code settings against the published schema.
claude_files=()
for f in "$work"/out/*/claude-code*/managed-settings.json "$work"/out/*/claude-code-user/settings.json; do
  claude_files+=("$f")
done
if command -v pipx >/dev/null 2>&1; then
  checker=(pipx run "check-jsonschema==$checker_version")
elif command -v uvx >/dev/null 2>&1; then
  checker=(uvx "check-jsonschema==$checker_version")
elif command -v check-jsonschema >/dev/null 2>&1; then
  checker=(check-jsonschema)
elif python3 -m pip --version >/dev/null 2>&1 && python3 -m pip install --user --quiet "check-jsonschema==$checker_version" >/dev/null 2>&1; then
  checker=(python3 -m check_jsonschema)
else
  checker=()
  skip_or_fail "neither pipx, check-jsonschema nor pip is available" "the Claude Code schema check"
fi
if [ "${#checker[@]}" -gt 0 ]; then
  "${checker[@]}" --schemafile "$schema" "${claude_files[@]}"
  echo "ok: ${#claude_files[@]} Claude Code settings files match the published schema"
fi
