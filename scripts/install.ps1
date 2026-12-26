# Install a prebuilt Ratchet release binary for Windows x86_64 from GitHub Releases.
# Usage:
#   irm https://raw.githubusercontent.com/itsthecsguy/ratchet/main/scripts/install.ps1 | iex
#   $env:RATCHET_VERSION = "v0.1.4"; .\scripts\install.ps1
#   $env:RATCHET_INSTALL_DIR = "$env:LOCALAPPDATA\ratchet\bin"; .\scripts\install.ps1
#
# The archive is checked against SHA256SUMS.txt of its release. Where `gh` is
# installed and signed in, its build provenance attestation is verified too:
# built by this repository's release workflow, from the tag. An archive that
# fails that check is not installed. $env:RATCHET_SKIP_ATTESTATION = "1"
# installs on the checksum alone. $env:RATCHET_REQUIRE_ATTESTATION = "1"
# installs nothing unless `gh` verified the attestation.

$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 on Windows PowerShell 5.1.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# Downloads a file with the limits of install.sh and `ratchet update`: a try
# ends when there is no answer within 15 seconds or when nothing arrives for
# 15 seconds, and the next one goes on from the bytes that are there. A server
# that cannot do that sends the file from its start. After a try that got no
# further the next one waits twice as long, for a server or a proxy that needs
# its time before the file comes. Three such tries in a row end it (10,000
# bytes more are further), and so do 30 minutes. An answer such as 404 is not
# asked for twice. The checksum is taken of the whole file, whatever tries it
# came from. (HttpWebRequest is what Windows PowerShell and PowerShell 7 both
# have, and what can go on inside a file.)
function Get-RatchetFile([string]$Uri, [string]$OutFile) {
    $StallMs = 15000
    $End = [DateTime]::UtcNow.AddMinutes(30)
    $Best = [long]0
    $Idle = 0
    $Resume = $true
    while ($true) {
        $Have = [long]0
        if ($Resume -and (Test-Path -LiteralPath $OutFile)) {
            $Have = (Get-Item -LiteralPath $OutFile).Length
        }
        $Response = $null
        $File = $null
        $Request = [System.Net.WebRequest]::Create($Uri)
        try {
            $Request.UserAgent = "ratchet-install"
            $Request.Timeout = $StallMs -shl $Idle
            $Request.ReadWriteTimeout = $StallMs -shl $Idle
            if ($Have -gt 0) { $Request.AddRange($Have) }
            $Response = $Request.GetResponse()
            if ([int]$Response.StatusCode -ne 206) { $Have = [long]0 }
            $Mode = if ($Have -gt 0) { [System.IO.FileMode]::Append } else { [System.IO.FileMode]::Create }
            $Source = $Response.GetResponseStream()
            $File = [System.IO.File]::Open($OutFile, $Mode)
            $Buffer = New-Object byte[] 65536
            $Got = [long]0
            while (($Count = $Source.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
                $File.Write($Buffer, 0, $Count)
                $Got += $Count
                if ([DateTime]::UtcNow -gt $End) { throw "it took more than 30 minutes" }
            }
            # Windows PowerShell reports a connection that was cut as the end.
            if ($Response.ContentLength -ge 0 -and $Got -lt $Response.ContentLength) {
                throw "the connection was cut"
            }
            return
        } catch {
            $Failure = $_
            $Web = $Failure.Exception
            while ($Web -and -not ($Web -is [System.Net.WebException])) { $Web = $Web.InnerException }
            $Status = if ($Web -and $Web.Response) { [int]$Web.Response.StatusCode } else { 0 }
        } finally {
            if ($File) { $File.Dispose() }
            $Request.Abort()
            if ($Response) { $Response.Dispose() }
        }
        if ($Status -eq 416) { $Resume = $false }
        $Again = $Status -in 0, 408, 416, 429 -or $Status -ge 500
        $Size = if (Test-Path -LiteralPath $OutFile) { (Get-Item -LiteralPath $OutFile).Length } else { 0 }
        if ($Size -ge $Best + 10000) {
            $Best = $Size
            $Idle = 0
        } else {
            $Idle++
        }
        if (-not $Again -or $Idle -ge 3 -or [DateTime]::UtcNow.AddSeconds(5) -gt $End) {
            throw "ratchet install: could not download ${Uri}: $($Failure.Exception.Message)"
        }
        Write-Host "The download stopped, trying again ($($Failure.Exception.Message))"
        Start-Sleep -Seconds ($Idle + 1)
    }
}

$Repo = "itsthecsguy/ratchet"
$Target = "x86_64-pc-windows-msvc"

$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -ne "AMD64") {
    throw "ratchet install: unsupported Windows architecture: $arch (build from source with: cargo install --git https://github.com/$Repo --locked ratchet-cli)"
}

$InstallDir = if ($env:RATCHET_INSTALL_DIR -and $env:RATCHET_INSTALL_DIR.Trim()) {
    $env:RATCHET_INSTALL_DIR.Trim()
} else {
    Join-Path $env:LOCALAPPDATA "ratchet\bin"
}

if ($env:RATCHET_VERSION -and $env:RATCHET_VERSION.Trim()) {
    $Version = $env:RATCHET_VERSION.Trim()
    if (-not $Version.StartsWith("v")) {
        $Version = "v$Version"
    }
} else {
    $latestUrl = "https://github.com/$Repo/releases/latest"
    $resp = Invoke-WebRequest -Uri $latestUrl -Method Head -UseBasicParsing -TimeoutSec 30
    $finalUri = if ($resp.BaseResponse -and $resp.BaseResponse.RequestMessage -and $resp.BaseResponse.RequestMessage.RequestUri) {
        $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    } elseif ($resp.BaseResponse -and $resp.BaseResponse.ResponseUri) {
        $resp.BaseResponse.ResponseUri.AbsoluteUri
    } else {
        $null
    }
    if (-not $finalUri) {
        throw "ratchet install: could not resolve latest release tag (set `$env:RATCHET_VERSION = 'v0.1.4')"
    }
    $cleanUri = ($finalUri -split '\?')[0].TrimEnd('/')
    $Version = ($cleanUri -split '/')[-1]
    if (-not $Version.StartsWith("v")) {
        throw "ratchet install: could not parse latest release tag from $finalUri (set `$env:RATCHET_VERSION = 'v0.1.4')"
    }
    # /releases/latest never names a prerelease; one there was published as
    # a release by mistake, and is installed only when asked for by name.
    if ((($Version -split '\+', 2)[0]).Contains('-')) {
        throw "ratchet install: the latest release resolves to $Version, a prerelease; a prerelease is installed only when asked for: `$env:RATCHET_VERSION = '$Version'"
    }
}

$PackageName = "ratchet-$Version-$Target"
$Archive = "$PackageName.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ratchet-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading ratchet $Version ($Target)..."
    Get-RatchetFile "$BaseUrl/$Archive" $ArchivePath
    Get-RatchetFile "$BaseUrl/SHA256SUMS.txt" $SumsPath

    $Expected = $null
    foreach ($line in Get-Content -Path $SumsPath) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Length -eq 2) {
            $hash = $parts[0].ToLowerInvariant()
            $file = $parts[1].TrimStart('*')
            if ($file -eq $Archive) {
                $Expected = $hash
                break
            }
        }
    }

    if (-not $Expected) {
        throw "ratchet install: $Archive not listed in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        throw "ratchet install: checksum mismatch for $Archive`n  expected: $Expected`n  actual:   $Actual"
    }

    # The checksum comes from the same release as the archive, so it says
    # the download is whole, not who built it. The attestation says that.
    $Attested = $false
    try {
        $Attested = ([version](($Version.TrimStart('v')) -replace '[-+].*$', '')) -ge ([version]"0.2.1")
    } catch {
        $Attested = $false
    }
    $Gh = Get-Command gh -ErrorAction SilentlyContinue
    $NotChecked = $null
    if ($env:RATCHET_SKIP_ATTESTATION -and $env:RATCHET_SKIP_ATTESTATION.Trim()) {
        $NotChecked = "RATCHET_SKIP_ATTESTATION is set"
    } elseif (-not $Attested) {
        $NotChecked = "releases before v0.2.1 have no attestation"
    } elseif (-not $Gh) {
        $NotChecked = "``gh`` is not installed"
    } else {
        # A native command that writes to stderr is not an error of this script.
        $PrevPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $env:GH_PROMPT_DISABLED = "1"
        try {
            & gh attestation verify --help 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                $NotChecked = "this ``gh`` has no ``attestation verify`` (update ``gh``)"
            } else {
                # $LASTEXITCODE still holds the --help probe's 0: a gh that
                # did not run must not pass for one that verified.
                $global:LASTEXITCODE = -1
                $GhOut = (& gh attestation verify $ArchivePath --repo $Repo --hostname github.com --signer-workflow "$Repo/.github/workflows/release.yml" --source-ref "refs/tags/$Version" 2>&1 | Out-String)
                $GhCode = $LASTEXITCODE
            }
        } finally {
            $ErrorActionPreference = $PrevPreference
        }
        if (-not $NotChecked) {
            if ($GhCode -eq 4) {
                $NotChecked = "``gh`` is not signed in to github.com (``gh auth login``)"
            } elseif ($GhCode -ne 0) {
                throw "ratchet install: the build provenance of $Archive could not be verified: ``gh attestation verify`` exited $GhCode`n$GhOut`nNothing was installed. An archive that the release workflow of $Repo did not build fails this check, and so does a check that cannot reach GitHub: try again. `$env:RATCHET_SKIP_ATTESTATION = '1' installs on the checksum alone."
            }
        }
    }
    if ($NotChecked) {
        if ($env:RATCHET_REQUIRE_ATTESTATION -and $env:RATCHET_REQUIRE_ATTESTATION.Trim()) {
            throw "ratchet install: the build provenance of $Archive was not checked: $NotChecked.`nNothing was installed: RATCHET_REQUIRE_ATTESTATION is set, so an archive is installed only once ``gh`` has verified it. In GitHub Actions, give the step the job's token (GH_TOKEN: `${{ github.token }}) and ``attestations: read``."
        }
        Write-Host "Verified: SHA-256. Build provenance not checked: $NotChecked."
    } else {
        Write-Host "Verified: SHA-256, and the build provenance attestation (release workflow of $Repo at $Version)."
    }

    Expand-Archive -LiteralPath $ArchivePath -DestinationPath $TmpDir -Force
    $ExtractedExe = Join-Path $TmpDir (Join-Path $PackageName "ratchet.exe")
    if (-not (Test-Path -LiteralPath $ExtractedExe -PathType Leaf)) {
        throw "ratchet install: archive $Archive did not contain expected $PackageName\ratchet.exe"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestExe = Join-Path $InstallDir "ratchet.exe"
    $OldExe = "$DestExe.old"
    if (Test-Path -LiteralPath $OldExe) {
        Remove-Item -LiteralPath $OldExe -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $DestExe) {
        Move-Item -LiteralPath $DestExe -Destination $OldExe -Force
    }
    try {
        Copy-Item -LiteralPath $ExtractedExe -Destination $DestExe -Force
    } catch {
        if (Test-Path -LiteralPath $OldExe) {
            Move-Item -LiteralPath $OldExe -Destination $DestExe -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    Remove-Item -LiteralPath $OldExe -Force -ErrorAction SilentlyContinue

    # Add install directory to user Path if not already present.
    $NormalizedInstall = $InstallDir.TrimEnd('\')
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $UserEntries = @()
    if ($UserPath) {
        # One entry comes out of a pipeline as a string, and `+` would then
        # join the install directory to it without a separator.
        $UserEntries = @($UserPath -split ';' | Where-Object { $_ -and $_.Trim() })
    }
    $AlreadyOnUserPath = $false
    foreach ($entry in $UserEntries) {
        if ($entry.Trim().TrimEnd('\').Equals($NormalizedInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyOnUserPath = $true
            break
        }
    }
    if (-not $AlreadyOnUserPath) {
        $NewUserPath = if ($UserEntries.Count -gt 0) {
            ($UserEntries + $InstallDir) -join ';'
        } else {
            $InstallDir
        }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to pick it up)."
    }

    $SessionEntries = ($env:Path -split ';') | Where-Object { $_ -and $_.Trim() }
    $AlreadyOnSessionPath = $false
    foreach ($entry in $SessionEntries) {
        if ($entry.Trim().TrimEnd('\').Equals($NormalizedInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyOnSessionPath = $true
            break
        }
    }
    if (-not $AlreadyOnSessionPath) {
        $env:Path = "$InstallDir;$env:Path"
    }

    $VersionOutput = & $DestExe --version
    if ($LASTEXITCODE -ne 0) {
        throw "ratchet install: installed binary failed '--version' check (exit code $LASTEXITCODE)"
    }
    Write-Host "Installed $VersionOutput to $DestExe"
} finally {
    Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
