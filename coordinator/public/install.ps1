param(
    [string]$Coordinator = $env:DEVCTL_COORDINATOR,
    [string]$InstallDir = $env:DEVCTL_INSTALL_DIR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$DefaultCoordinator = 'https://devctl.yosuang.dev'
if ([string]::IsNullOrWhiteSpace($Coordinator)) {
    $Coordinator = $DefaultCoordinator
}
$Coordinator = $Coordinator.Trim().TrimEnd('/')

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $configDir = $env:DEVCTL_CONFIG_DIR
    if ([string]::IsNullOrWhiteSpace($configDir)) {
        $configDir = Join-Path $HOME '.devctl'
    }
    $InstallDir = Join-Path $configDir 'bin'
}

# Check whether devctl is already installed before making any network calls.
$destExe = Join-Path $InstallDir 'devctl.exe'
$existingBin = $null
if (Test-Path -LiteralPath $destExe) {
    $existingBin = $destExe
} else {
    $existingCmd = Get-Command devctl -ErrorAction SilentlyContinue
    if ($existingCmd -and $existingCmd.Source) {
        $existingBin = $existingCmd.Source
    }
}

if ($existingBin) {
    Write-Host "devctl is already installed at $existingBin."
    Write-Host 'To update to the latest version, run:'
    Write-Host '  devctl update'
    return
}

# Validate coordinator origin (HTTPS or loopback HTTP for local testing).
$parsedUri = $null
if (-not [Uri]::TryCreate($Coordinator, [UriKind]::Absolute, [ref]$parsedUri)) {
    throw "Invalid coordinator URL: $Coordinator"
}
if ($parsedUri.Scheme -eq 'http') {
    $h = $parsedUri.Host.ToLowerInvariant()
    if ($h -ne 'localhost' -and $h -ne '127.0.0.1' -and $h -ne '::1') {
        throw "http coordinator is allowed only on loopback: $Coordinator"
    }
} elseif ($parsedUri.Scheme -ne 'https') {
    throw "Coordinator URL must use https: $Coordinator"
}
if (-not [string]::IsNullOrEmpty($parsedUri.UserInfo) -or -not [string]::IsNullOrEmpty($parsedUri.Query) -or -not [string]::IsNullOrEmpty($parsedUri.Fragment) -or ($parsedUri.AbsolutePath -ne '' -and $parsedUri.AbsolutePath -ne '/')) {
    throw "Coordinator URL must be an origin without path or query: $Coordinator"
}

# Ensure TLS 1.2+ on Windows PowerShell 5.1.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

function Get-TargetArch {
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($arch) {
            'x64' { return 'amd64' }
            'arm64' { return 'arm64' }
        }
    } catch {
    }
    $rawArch = if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($rawArch.ToUpperInvariant()) {
        'AMD64' { return 'amd64' }
        'ARM64' { return 'arm64' }
        default { throw "Unsupported architecture: $rawArch" }
    }
}

function Invoke-ResumableDownload {
    param(
        [string]$Url,
        [string]$DestPath,
        [long]$ExpectedSize
    )

    try {
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    } catch {
    }

    $handler = New-Object System.Net.Http.HttpClientHandler
    $http = New-Object System.Net.Http.HttpClient($handler)
    $http.Timeout = [TimeSpan]::FromMinutes(2)
    $http.DefaultRequestHeaders.UserAgent.ParseAdd('devctl-installer')

    $maxRetries = 5
    $maxAttempts = 16
    $consecutiveFailures = 0
    $attempts = 0
    [long]$offset = 0
    [long]$expectedTotal = $ExpectedSize
    $expectedETag = ''

    $fs = [System.IO.File]::Open($DestPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        while ($true) {
            $attempts++
            if ($attempts -gt $maxAttempts) {
                throw "Download exceeded $maxAttempts attempts"
            }

            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $Url)
            if ($offset -gt 0) {
                $req.Headers.Range = New-Object System.Net.Http.Headers.RangeHeaderValue($offset, $null)
            }

            $resp = $null
            [long]$bytesThisAttempt = 0
            try {
                $resp = $http.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                $status = [int]$resp.StatusCode

                if ($status -eq 200) {
                    $cl = $resp.Content.Headers.ContentLength
                    if ($ExpectedSize -gt 0 -and $null -ne $cl -and [long]$cl -ne $ExpectedSize) {
                        throw "Content-Length $cl does not match expected size $ExpectedSize"
                    }
                    if ($offset -gt 0) {
                        $fs.SetLength(0)
                        $fs.Seek(0, [System.IO.SeekOrigin]::Begin) | Out-Null
                        $offset = 0
                    }
                    if ($expectedTotal -le 0 -and $null -ne $cl -and [long]$cl -gt 0) {
                        $expectedTotal = [long]$cl
                    }
                    if ($resp.Headers.ETag) {
                        $expectedETag = $resp.Headers.ETag.Tag
                    }

                    $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    try {
                        $buf = New-Object byte[] 65536
                        while (($read = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                            $fs.Write($buf, 0, $read)
                            $bytesThisAttempt += $read
                            $offset += $read
                        }
                    } finally {
                        $stream.Dispose()
                    }
                    $fs.Flush()

                    if (($null -ne $cl -and $bytesThisAttempt -lt [long]$cl) -or ($expectedTotal -gt 0 -and $offset -lt $expectedTotal)) {
                        if ($bytesThisAttempt -gt 0) {
                            $consecutiveFailures = 0
                            continue
                        }
                        throw 'Truncated 200 response'
                    }
                    break
                } elseif ($status -eq 206) {
                    $cr = $resp.Content.Headers.ContentRange
                    if ($null -eq $cr -or $cr.Unit -ne 'bytes' -or $null -eq $cr.From -or $null -eq $cr.To -or $null -eq $cr.Length) {
                        throw 'Invalid Content-Range header on 206 response'
                    }
                    if ([long]$cr.From -ne $offset) {
                        throw "Unexpected Content-Range start $($cr.From), want $offset"
                    }
                    $total = [long]$cr.Length
                    if ($ExpectedSize -gt 0 -and $total -ne $ExpectedSize) {
                        throw "Content-Range total $total does not match expected size $ExpectedSize"
                    }
                    if ($expectedTotal -gt 0 -and $total -ne $expectedTotal) {
                        $fs.SetLength(0)
                        $fs.Seek(0, [System.IO.SeekOrigin]::Begin) | Out-Null
                        $offset = 0
                        $expectedETag = ''
                        throw 'Remote size changed mid-download'
                    }
                    $expectedTotal = $total

                    if ($resp.Headers.ETag) {
                        $tag = $resp.Headers.ETag.Tag
                        if ($expectedETag -ne '' -and $tag -ne $expectedETag) {
                            $fs.SetLength(0)
                            $fs.Seek(0, [System.IO.SeekOrigin]::Begin) | Out-Null
                            $offset = 0
                            $expectedETag = ''
                            throw 'Remote ETag changed mid-download'
                        }
                        if ($expectedETag -eq '') {
                            $expectedETag = $tag
                        }
                    }

                    $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    try {
                        $buf = New-Object byte[] 65536
                        while (($read = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                            $fs.Write($buf, 0, $read)
                            $bytesThisAttempt += $read
                            $offset += $read
                        }
                    } finally {
                        $stream.Dispose()
                    }
                    $fs.Flush()

                    if ($offset -eq $expectedTotal) {
                        break
                    }
                    if ($bytesThisAttempt -gt 0) {
                        $consecutiveFailures = 0
                        continue
                    }
                    throw 'Empty 206 chunk'
                } elseif ($status -eq 408 -or $status -eq 429 -or $status -ge 500) {
                    throw "Transient HTTP status $status"
                } else {
                    throw "Download failed with HTTP status $status"
                }
            } catch {
                $errMsg = $_.Exception.Message
                if ($errMsg -like 'Download failed with HTTP status *' -or
                    $errMsg -like 'Invalid Content-Range*' -or
                    $errMsg -like 'Unexpected Content-Range*' -or
                    $errMsg -like 'Content-Length*' -or
                    $errMsg -like 'Content-Range total*') {
                    throw
                }
                if ($bytesThisAttempt -gt 0) {
                    $consecutiveFailures = 0
                    continue
                }
                $consecutiveFailures++
                if ($consecutiveFailures -gt $maxRetries -or $attempts -ge $maxAttempts) {
                    throw
                }
                $delayMs = [Math]::Min(5000, [int](250 * [Math]::Pow(2, $consecutiveFailures - 1)))
                Start-Sleep -Milliseconds $delayMs
            } finally {
                if ($null -ne $resp) { $resp.Dispose() }
                $req.Dispose()
            }
        }
    } finally {
        $fs.Dispose()
        $http.Dispose()
        $handler.Dispose()
    }
}

$targetArch = Get-TargetArch
$manifestUrl = "$Coordinator/artifacts/devctl?format=json"
Write-Host "Fetching manifest from $manifestUrl..."

$ProgressPreference = 'SilentlyContinue'
$manifest = Invoke-RestMethod -Uri $manifestUrl -Headers @{ 'Accept' = 'application/json'; 'User-Agent' = 'devctl-installer' } -Method Get

if ($null -eq $manifest -or $manifest.source -ne 'manifest' -or [string]::IsNullOrWhiteSpace($manifest.latest)) {
    throw 'Artifact gateway response is not a valid manifest'
}

$latestVer = [string]$manifest.latest
$verObj = $manifest.versions | Where-Object { $_.version -eq $latestVer } | Select-Object -First 1
if ($null -eq $verObj) {
    throw "Latest version $latestVer not found in manifest"
}

$matched = $verObj.files | Where-Object {
    ($_.PSObject.Properties['os'] -and [string]$_.os -ieq 'windows') -and
    ($_.PSObject.Properties['arch'] -and [string]$_.arch -ieq $targetArch)
} | Select-Object -First 1

if ($null -eq $matched) {
    throw "No published devctl artifact found for windows/$targetArch"
}

$fileName = [string]$matched.name
$downloadPath = [string]$matched.download_url
$expectedSha = ([string]$matched.sha256).Trim().ToLowerInvariant()
[long]$expectedSize = if ($matched.PSObject.Properties['size'] -and $null -ne $matched.size) { [long]$matched.size } else { 0 }

if ($expectedSha -notmatch '^[0-9a-f]{64}$') {
    throw 'Invalid sha256 in manifest'
}
if ($downloadPath -notmatch '^/artifacts/devctl/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' -or $downloadPath.Contains('..')) {
    throw "Unsafe download_url in manifest: $downloadPath"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("devctl-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $fileName
    $downloadUrl = "$Coordinator$downloadPath"

    Write-Host "Downloading devctl $latestVer (windows/$targetArch)..."
    Invoke-ResumableDownload -Url $downloadUrl -DestPath $archivePath -ExpectedSize $expectedSize

    if ($expectedSize -gt 0) {
        $actualSize = (Get-Item -LiteralPath $archivePath).Length
        if ($actualSize -ne $expectedSize) {
            throw "Size mismatch: got $actualSize bytes, want $expectedSize"
        }
    }

    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-256 mismatch: got $actualSha, want $expectedSha"
    }

    $extractDir = Join-Path $tmpDir 'extracted'
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null

    if ($fileName.ToLowerInvariant().EndsWith('.zip')) {
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
        $found = Get-ChildItem -Path $extractDir -Filter 'devctl.exe' -Recurse -File | Sort-Object { $_.FullName.Length } | Select-Object -First 1
        if ($null -eq $found) {
            throw "devctl.exe not found in archive $fileName"
        }
        $srcBin = $found.FullName
    } elseif ($fileName.ToLowerInvariant().EndsWith('.exe')) {
        $srcBin = $archivePath
    } else {
        throw "Unsupported archive format: $fileName"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $tmpStage = Join-Path $InstallDir ('.devctl.exe.tmp.' + $PID)
    Copy-Item -LiteralPath $srcBin -Destination $tmpStage -Force
    Move-Item -LiteralPath $tmpStage -Destination $destExe -Force

    Write-Host "installed devctl $latestVer -> $destExe"
    Write-Host "sha256: $actualSha (verified)"

    $cleanInstallDir = $InstallDir.TrimEnd('\').ToLowerInvariant()
    $inPath = $false
    foreach ($entry in ($env:Path -split ';')) {
        if (-not [string]::IsNullOrWhiteSpace($entry) -and $entry.TrimEnd('\').ToLowerInvariant() -eq $cleanInstallDir) {
            $inPath = $true
            break
        }
    }

    if (-not $inPath) {
        Write-Host ''
        Write-Host "Add $InstallDir to your PATH to run devctl directly:"
        Write-Host "  `$env:Path = `"$InstallDir;`$env:Path`""
        Write-Host 'To persist for your user account:'
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$InstallDir;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
