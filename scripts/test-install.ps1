<#
.SYNOPSIS
End-to-end test of install.ps1 against a release built here: a good install from a directory and
over loopback HTTP, and the refusals (tampered binary, entry missing from SHA256SUMS, malformed
entry, no SHA256SUMS, plain http to a remote host), each of which must leave the install directory
as it was. Needs go, unless -ReleaseDir names a release that is already built. CI runs it on Windows
in Windows PowerShell 5.1 and in PowerShell 7, with the release-candidate artifact of the run;
scripts/test-install.sh is the counterpart for install.sh.

.PARAMETER ReleaseDir
A directory made by scripts/build-release.sh (the binaries, SHA256SUMS and BUILD-INFO). The test
installs the Windows binary of this machine's architecture from it instead of building one.
#>
param([string]$ReleaseDir = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$work = Join-Path ([IO.Path]::GetTempPath()) ('agent-tag-test-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$script:failures = 0
$job = $null

function Ok([string]$what) { Write-Host "  ok    $what" }
function Bad([string]$what) { Write-Host "  FAIL  $what"; $script:failures++ }
function Check([string]$what, [bool]$condition) { if ($condition) { Ok $what } else { Bad $what } }
# Ends the loopback HTTP server that serves the release (a background job): a request for /__stop__
# makes it leave its loop, so that the job is over in a moment.
function Stop-Server {
    if (-not $script:job) { return }
    try { $null = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$($script:port)/__stop__" -TimeoutSec 10 } catch { Write-Verbose "stop request: $_" }
    $null = Wait-Job $script:job -Timeout 15
    Remove-Job $script:job -Force -ErrorAction SilentlyContinue
    $script:job = $null
}
function Write-Lf([string]$path, [string]$text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))
}

# Runs install.ps1 in its own PowerShell, as a user would, and returns its exit code and output.
function Install([string[]]$installArgs) {
    $exe = (Get-Process -Id $PID).Path
    $stdout = Join-Path $work 'stdout.txt'
    $stderr = Join-Path $work 'stderr.txt'
    # Start-Process joins its arguments without quoting them, and the temp directory may have spaces.
    $argList = (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'install.ps1')) + $installArgs) | ForEach-Object { '"' + $_ + '"' }
    $p = Start-Process -FilePath $exe -ArgumentList $argList -NoNewWindow -Wait -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    return [pscustomobject]@{
        Code   = $p.ExitCode
        Stdout = (Get-Content -Raw -LiteralPath $stdout)
        Stderr = (Get-Content -Raw -LiteralPath $stderr)
    }
}

try {
    $goarch = if ($ReleaseDir) { if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' } } else { (& go env GOARCH).Trim() }
    $asset = "agent-tag-windows-$goarch.exe"
    $dist = Join-Path $work 'dist'
    New-Item -ItemType Directory -Path $dist | Out-Null
    if ($ReleaseDir) {
        Write-Host "== use the release built once for this run ($ReleaseDir)"
        $ReleaseDir = (Resolve-Path -LiteralPath $ReleaseDir).ProviderPath
        Copy-Item -LiteralPath (Join-Path $ReleaseDir $asset) -Destination (Join-Path $dist $asset)
        $info = @{}
        foreach ($line in Get-Content -LiteralPath (Join-Path $ReleaseDir 'BUILD-INFO')) {
            if ($line -match '^([a-z_]+)=(.*)$') { $info[$Matches[1]] = $Matches[2] }
        }
        $version = $info['version']
        if (-not $version) { throw 'BUILD-INFO has no version' }
    }
    else {
        Write-Host '== build a release of this checkout for this machine'
        $version = 'v0.0.0-test'
        $env:CGO_ENABLED = '0'
        Push-Location $root
        try { & go build -trimpath -ldflags "-s -w -X main.version=$version" -o (Join-Path $dist $asset) ./cmd/agent-tag }
        finally { Pop-Location }
        if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
    }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dist $asset)).Hash.ToLowerInvariant()
    if ($ReleaseDir) {
        # What was downloaded is what the release job wrote down.
        $want = (Get-Content -LiteralPath (Join-Path $ReleaseDir 'SHA256SUMS') | Where-Object { $_ -match ('  ' + [regex]::Escape($asset) + '$') }) -replace '\s.*$', ''
        if ($want -ne $hash) { throw "$asset does not match the SHA256SUMS of the release: $hash, want $want" }
    }
    Write-Lf (Join-Path $dist 'SHA256SUMS') "$hash  $asset`n"
    Write-Host "  $asset"

    Write-Host '== install from a directory'
    $bin1 = Join-Path $work 'bin1'
    $r = Install @('-BaseUrl', $dist, '-InstallDir', $bin1, '-NoPath')
    Write-Host $r.Stdout
    Check 'exits 0' ($r.Code -eq 0)
    Check 'binary is installed' (Test-Path -LiteralPath (Join-Path $bin1 'agent-tag.exe'))
    Check "it is the release (version $version)" ((& (Join-Path $bin1 'agent-tag.exe') version) -match ('^agent-tag ' + [regex]::Escape($version) + ' '))
    Check 'it is byte-identical to the build' ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $bin1 'agent-tag.exe')).Hash.ToLowerInvariant() -eq $hash)
    Check 'no temporary file is left behind' (@(Get-ChildItem -Force -LiteralPath $bin1).Count -eq 1)

    Write-Host '== install over HTTP on loopback'
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    $job = Start-Job -ArgumentList $dist, $port -ScriptBlock {
        param($dir, $port)
        $http = New-Object Net.HttpListener
        $http.Prefixes.Add("http://127.0.0.1:$port/")
        $http.Start()
        while ($http.IsListening) {
            $ctx = $http.GetContext()
            # GetContext cannot be interrupted, and Stop-Job on a job that sits in it waits two
            # minutes before it gives up: the test asks the server to end instead.
            if ($ctx.Request.Url.AbsolutePath -eq '/__stop__') {
                $ctx.Response.StatusCode = 204
                $ctx.Response.Close()
                $http.Stop()
                break
            }
            $file = Join-Path $dir ([IO.Path]::GetFileName($ctx.Request.Url.AbsolutePath))
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                $bytes = [IO.File]::ReadAllBytes($file)
                $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            }
            else { $ctx.Response.StatusCode = 404 }
            $ctx.Response.Close()
        }
    }
    for ($i = 0; $i -lt 100; $i++) {
        try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $port); $c.Close(); break } catch { Start-Sleep -Milliseconds 100 }
    }
    $bin2 = Join-Path $work 'bin2'
    $r = Install @('-BaseUrl', "http://127.0.0.1:$port", '-InstallDir', $bin2, '-NoPath')
    Check 'exits 0' ($r.Code -eq 0)
    Check 'binary installed over HTTP is byte-identical' ((Test-Path -LiteralPath (Join-Path $bin2 'agent-tag.exe')) -and ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $bin2 'agent-tag.exe')).Hash.ToLowerInvariant() -eq $hash))
    Stop-Server

    function Refuses([string]$what, [string]$text, [string]$base) {
        $bin = Join-Path $work 'bin-refuse'
        if (Test-Path -LiteralPath $bin) { Remove-Item -Recurse -Force -LiteralPath $bin }
        New-Item -ItemType Directory -Path $bin | Out-Null
        Write-Lf (Join-Path $bin 'agent-tag.exe') "previous install`n"
        $r = Install @('-BaseUrl', $base, '-InstallDir', $bin, '-NoPath')
        if ($r.Code -ne 1) { Bad "${what}: exit status $($r.Code), want 1"; return $r }
        if ($r.Stderr -notmatch [regex]::Escape($text)) { Bad "${what}: stderr lacks `"$text`": $($r.Stderr)"; return $r }
        $files = @(Get-ChildItem -Force -LiteralPath $bin)
        if ($files.Count -ne 1 -or (Get-Content -Raw -LiteralPath (Join-Path $bin 'agent-tag.exe')) -ne "previous install`n") { Bad "${what}: the install directory changed"; return $r }
        Ok $what
        return $r
    }

    Write-Host '== refusals'
    $tampered = Join-Path $work 'tampered'
    Copy-Item -Recurse $dist $tampered
    [IO.File]::AppendAllText((Join-Path $tampered $asset), 'x')
    $r = Refuses 'a tampered binary is refused' 'does not match SHA256SUMS' $tampered
    Check 'the refusal shows both hashes' (($r.Stderr -match 'expected') -and ($r.Stderr -match 'got'))

    $noentry = Join-Path $work 'noentry'
    Copy-Item -Recurse $dist $noentry
    Write-Lf (Join-Path $noentry 'SHA256SUMS') ('0' * 64 + "  agent-tag-plan9-amd64`n")
    $null = Refuses 'an asset missing from SHA256SUMS is refused' 'has no entry' $noentry

    $badhash = Join-Path $work 'badhash'
    Copy-Item -Recurse $dist $badhash
    Write-Lf (Join-Path $badhash 'SHA256SUMS') "not-a-hash  $asset`n"
    $null = Refuses 'a malformed SHA256SUMS entry is refused' 'not a SHA-256 hash' $badhash

    $nosums = Join-Path $work 'nosums'
    Copy-Item -Recurse $dist $nosums
    Remove-Item (Join-Path $nosums 'SHA256SUMS')
    $null = Refuses 'a missing SHA256SUMS is refused' 'cannot get' $nosums

    $null = Refuses 'plain http to a remote host is refused' 'refusing to download' 'http://example.com/releases'
}
finally {
    Stop-Server
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}

Write-Host ''
if ($script:failures -ne 0) { Write-Host "test-install: $($script:failures) failure(s)"; exit 1 }
Write-Host 'test-install: OK'
