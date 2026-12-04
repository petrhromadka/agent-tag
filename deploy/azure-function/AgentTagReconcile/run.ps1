# agent-tag: one reconcile run, started every hour by the timer in function.json (minute 17).
# A recipe for a PowerShell function app on Linux, see docs/connectors.md and README.md next to
# this folder. STATUS: not deployed and not run (no Azure subscription was used); it follows the
# Azure Functions PowerShell and timer trigger documentation of 2026-12.
param($Timer)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# The app's files are read-only, and a zip deployment can drop the executable bit, so the run
# uses a copy of the binary in the temporary directory.
$tmp = [System.IO.Path]::GetTempPath()
$exe = Join-Path $root 'bin/agent-tag'
$run = Join-Path $tmp 'agent-tag'
Copy-Item -LiteralPath $exe -Destination $run -Force
chmod 0755 $run

# Checkpoints and pulled events: on an Azure Files share mounted into the app when
# AGENT_TAG_STATE names its path, else in the temporary directory, which the platform may clear
# between runs (a run that finds no state pulls the whole lookback again).
$state = if ($env:AGENT_TAG_STATE) { $env:AGENT_TAG_STATE } else { Join-Path $tmp 'agent-tag-state' }
$agentHome = Join-Path $tmp 'agent-tag-home'

# REPLACE the connector names. The secrets that connectors.json refers to ("env:NAME") are app
# settings, ideally Key Vault references.
$argv = @(
    'reconcile',
    '--home', $agentHome,
    '--connectors', (Join-Path $root 'agent-tag/connectors.json'),
    '--state', $state,
    '--registry', $env:AGENT_TAG_REGISTRY
)
foreach ($k in Get-ChildItem -LiteralPath (Join-Path $root 'agent-tag/keys') -Filter '*.pub') {
    $argv += @('--pub', $k.FullName)
}
if ($env:AGENT_TAG_LAUNCHER_SHA256) {
    $argv += @('--launcher', "sha256:$($env:AGENT_TAG_LAUNCHER_SHA256)")
}
$argv += @('--from', 'defender', '--push', 'watchlist', '--push', 'lookup-csv')

& $run @argv 2>&1 | ForEach-Object { Write-Host "$_" }
if ($LASTEXITCODE -ne 0) {
    throw "agent-tag reconcile exited with status $LASTEXITCODE"
}
