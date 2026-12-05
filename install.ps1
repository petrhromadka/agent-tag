<#
.SYNOPSIS
Installs the agent-tag release binary for this Windows machine (amd64 or arm64).

.DESCRIPTION
Downloads the binary and the release's SHA256SUMS, checks the binary against it, and only then
puts it in place. A mismatch, a missing entry or a missing manifest stops the install with
nothing written. Linux and macOS: use install.sh. What the check does and does not prove:
docs/install.md. Works in Windows PowerShell 5.1 and PowerShell 7.

.PARAMETER Version
Release to install, such as v1.2.3. Default: the latest release.

.PARAMETER InstallDir
Where agent-tag.exe goes. Default: %LOCALAPPDATA%\Programs\agent-tag.

.PARAMETER BaseUrl
Read the assets from here instead of the GitHub release: an https:// URL, a loopback http:// URL,
or a directory holding agent-tag-windows-<arch>.exe and SHA256SUMS (a mirror, or a release
downloaded by hand).

.PARAMETER NoPath
Do not add InstallDir to your user PATH.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v1.2.3
#>
[CmdletBinding()]
param(
    [string]$Version = 'latest',
    [string]$InstallDir = '',
    [string]$BaseUrl = '',
    [switch]$NoPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$ProgressPreference = 'SilentlyContinue'   # Windows PowerShell 5.1 downloads are slow with the progress bar

$repo = 'petrhromadka/agent-tag'

function Fail([string]$message, [int]$code = 1) {
    [Console]::Error.WriteLine("install.ps1: $message")
    exit $code
}

function Show([string]$label, [string]$text) {
    Write-Host ('  {0,-9} {1}' -f $label, $text)
}

# --- platform
if ($env:OS -ne 'Windows_NT') { Fail 'this is not Windows: use install.sh' }
$cpu = $env:PROCESSOR_ARCHITEW6432
if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
switch ($cpu) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { Fail "no agent-tag release for $cpu; build from source: go install github.com/$repo/cmd/agent-tag@latest" }
}
$asset = "agent-tag-windows-$arch.exe"

if (-not $InstallDir) {
    if (-not $env:LOCALAPPDATA) { Fail 'LOCALAPPDATA is not set: pass -InstallDir' }
    $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\agent-tag'
}

# --- where the assets come from
$local = $false
if (-not $BaseUrl) {
    if ($Version -eq 'latest') { $BaseUrl = "https://github.com/$repo/releases/latest/download" }
    elseif ($Version -match '^[0-9]') { $BaseUrl = "https://github.com/$repo/releases/download/v$Version" }
    else { $BaseUrl = "https://github.com/$repo/releases/download/$Version" }
}
elseif (Test-Path -LiteralPath $BaseUrl -PathType Container) {
    $BaseUrl = (Resolve-Path -LiteralPath $BaseUrl).ProviderPath
    $local = $true
}
if (-not $local) {
    if ($BaseUrl -notmatch '^(https://|http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$))') {
        Fail "refusing to download from ${BaseUrl}: use https://, a loopback http:// URL or a directory"
    }
    $BaseUrl = $BaseUrl.TrimEnd('/')
    # Windows PowerShell 5.1 offers TLS 1.0 and 1.1 by default.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

function Get-Asset([string]$name, [string]$dest) {
    if ($local) {
        $src = Join-Path $BaseUrl $name
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { return $false }
        Copy-Item -LiteralPath $src -Destination $dest
        return $true
    }
    try { Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$name" -OutFile $dest }
    catch { return $false }
    return $true
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('agent-tag-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$staged = $null
try {
    Write-Host "Installing agent-tag $Version for windows/$arch"
    Show 'from' $BaseUrl

    $sums = Join-Path $tmp 'SHA256SUMS'
    $bin = Join-Path $tmp $asset
    if (-not (Get-Asset 'SHA256SUMS' $sums)) { Fail "cannot get $BaseUrl/SHA256SUMS (is there a release $Version with assets?)" }
    if (-not (Get-Asset $asset $bin)) { Fail "cannot get $BaseUrl/$asset" }
    Show 'download' ('{0}  {1} KiB' -f $asset, [int]((Get-Item -LiteralPath $bin).Length / 1024))

    # --- verify: the manifest must list this asset (always with the same hash), and the downloaded
    # bytes must hash to it.
    $want = @()
    foreach ($line in (Get-Content -LiteralPath $sums)) {
        $f = $line.Trim() -split '\s+', 2
        if ($f.Count -eq 2 -and $f[1].TrimStart('*') -ceq $asset) { $want += $f[0].ToLowerInvariant() }
    }
    $want = @($want | Select-Object -Unique)
    if ($want.Count -eq 0) { Fail "refusing to install: SHA256SUMS has no entry for $asset. Nothing was installed." }
    if ($want.Count -ne 1) { Fail "refusing to install: SHA256SUMS lists $asset with different hashes. Nothing was installed." }
    if ($want[0] -notmatch '^[0-9a-f]{64}$') { Fail "refusing to install: the SHA256SUMS entry for $asset is not a SHA-256 hash. Nothing was installed." }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash.ToLowerInvariant()
    if ($got -ne $want[0]) {
        [Console]::Error.WriteLine("install.ps1: refusing to install: $asset does not match SHA256SUMS")
        [Console]::Error.WriteLine(('  {0,-9} {1}' -f 'expected', $want[0]))
        [Console]::Error.WriteLine(('  {0,-9} {1}' -f 'got', $got))
        [Console]::Error.WriteLine('Nothing was installed.')
        exit 1
    }
    Show 'verify' ('sha256 {0}... matches SHA256SUMS' -f $got.Substring(0, 16))

    # --- install: write next to the target and rename, so the target is never half written.
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $target = Join-Path $InstallDir 'agent-tag.exe'
    $previous = $null
    if (Test-Path -LiteralPath $target) { try { $previous = (& $target version 2>$null | Select-Object -First 1) } catch { $previous = $null } }
    $staged = Join-Path $InstallDir ('.agent-tag-{0}.tmp' -f $PID)
    Copy-Item -LiteralPath $bin -Destination $staged -Force
    try { Move-Item -LiteralPath $staged -Destination $target -Force }
    catch { Fail "cannot replace ${target}: is agent-tag running? ($($_.Exception.Message))" }
    $staged = $null
    Show 'install' $target

    try { $now = (& $target version 2>&1 | Select-Object -First 1) }
    catch { Fail "installed $target but it does not run: $($_.Exception.Message)" }
    Show 'version' $now
    if ($previous -and ($previous -ne $now)) { Show 'replaced' $previous }

    # --- PATH
    $inPath = @($env:PATH -split ';') -contains $InstallDir.TrimEnd('\')
    if ($inPath) {
        Write-Host "`nNext: agent-tag keygen"
    }
    elseif ($NoPath) {
        Write-Host "`n$InstallDir is not on your PATH. Add it, or run $target directly. Then: agent-tag keygen"
    }
    else {
        $user = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not (@($user -split ';') -contains $InstallDir.TrimEnd('\'))) {
            $joined = if ($user) { $user.TrimEnd(';') + ';' + $InstallDir } else { $InstallDir }
            [Environment]::SetEnvironmentVariable('Path', $joined, 'User')
        }
        $env:PATH = $env:PATH.TrimEnd(';') + ';' + $InstallDir
        Write-Host "`nAdded $InstallDir to your user PATH; terminals that are already open need a restart to see it.`nNext: agent-tag keygen"
    }
}
finally {
    if ($staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
