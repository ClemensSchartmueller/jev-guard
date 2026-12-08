# jev-guard automated installer for Windows (PowerShell)
#
# Installs to ~\.jevguard\bin and adds it to the user PATH. From a jev-guard source checkout
# with Go available, it builds from source; otherwise it downloads a release binary and
# verifies its SHA-256 against the release's checksums.txt before installing it.
#
# Environment:
#   JEV_GUARD_REPO     GitHub repository to download from, as owner/name
#                      (default: ClemensSchartmueller/jev-guard).
#   JEV_GUARD_VERSION  Release tag to install, such as v0.6.0 (default: latest). -Version
#                      takes precedence.
param (
    [switch]$Global,
    [string]$Version = $(if ($env:JEV_GUARD_VERSION) { $env:JEV_GUARD_VERSION } else { "latest" }),
    [string]$InstallDir = (Join-Path $HOME ".jevguard\bin"),
    [switch]$NoPathUpdate
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

Write-Host "Installing jev-guard..." -ForegroundColor Cyan

$Repo = if ($env:JEV_GUARD_REPO) { $env:JEV_GUARD_REPO } else { "ClemensSchartmueller/jev-guard" }
if ($Repo -cnotmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\z' -or $Repo -match '(^|/)\.\.?(/|\z)') {
    throw "JEV_GUARD_REPO must be a GitHub repository in the form owner/name."
}
if ($Version -cne "latest" -and $Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z') {
    throw "JEV_GUARD_VERSION (or -Version) must be 'latest' or a release tag such as v0.6.0."
}

if (!(Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
# .NET resolves relative paths against the process directory, not the PowerShell location.
$InstallDir = (Get-Item -LiteralPath $InstallDir).FullName
$BinaryTarget = Join-Path $InstallDir "jev-guard.exe"

# Everything is staged next to the target and renamed into place, so an interrupted or failed
# install never leaves a partial binary at $BinaryTarget.
function New-StagingPath([string]$Prefix) {
    Join-Path $InstallDir ("." + $Prefix + "." + [guid]::NewGuid().ToString("N") + ".tmp")
}

function Get-Sha256([string]$Path) {
    # Use .NET directly so verification works even when module discovery is broken.
    try {
        $Hasher = [System.Security.Cryptography.SHA256]::Create()
        if ($null -eq $Hasher) { throw "SHA-256 provider is unavailable." }
    } catch {
        throw "No SHA-256 tool found ($($_.Exception.Message)); refusing to install an unverified binary."
    }

    $Stream = $null
    try {
        $Stream = [System.IO.File]::OpenRead($Path)
        return [BitConverter]::ToString($Hasher.ComputeHash($Stream)).Replace("-", "").ToLowerInvariant()
    } catch {
        throw "Could not compute the SHA-256 of the download ($($_.Exception.Message)); refusing to install an unverified binary."
    } finally {
        if ($null -ne $Stream) { $Stream.Dispose() }
        $Hasher.Dispose()
    }
}

$Staged = New-StagingPath "jev-guard"
$Checksums = $null
$PreserveStaged = $false
try {
    # If go is installed and source is available locally, build directly
    if ((Get-Command go -ErrorAction SilentlyContinue) -and (Test-Path ".\main.go") -and (Test-Path ".\go.mod") -and ((Get-Content ".\go.mod" -Raw) -match '(?m)^module\s+jev-guard\b')) {
        Write-Host "Building jev-guard from local source with Go..." -ForegroundColor Yellow
        $GitCommit = try { (git rev-parse --short HEAD 2>$null).Trim() } catch { "none" }
        if (!$GitCommit) { $GitCommit = "none" }
        $GitDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $GitTag = try { (git describe --tags --exact-match 2>$null).Trim() } catch { "dev" }
        if (!$GitTag) { $GitTag = "dev" }
        $LdFlags = "-s -w -X jev-guard/pkg/cli.Version=$GitTag -X jev-guard/pkg/cli.Commit=$GitCommit -X jev-guard/pkg/cli.Date=$GitDate"
        go build -ldflags $LdFlags -o $Staged .
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed with exit code $LASTEXITCODE."
        }
    } else {
        if (![Environment]::Is64BitOperatingSystem) {
            throw "Unsupported architecture: 32-bit Windows is not supported by prebuilt binaries. Please install Go and compile from source."
        }
        $Asset = "jev-guard-windows-amd64.exe"
        $BaseUrl = if ($Version -eq "latest") {
            "https://github.com/$Repo/releases/latest/download"
        } else {
            "https://github.com/$Repo/releases/download/$Version"
        }

        $Checksums = New-StagingPath "checksums"
        Write-Host "Downloading $BaseUrl/checksums.txt..." -ForegroundColor Yellow
        Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $Checksums -UseBasicParsing

        Write-Host "Downloading $BaseUrl/$Asset..." -ForegroundColor Yellow
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $Staged -UseBasicParsing

        $Expected = @(
            Get-Content -LiteralPath $Checksums | ForEach-Object {
                $Fields = $_.Trim() -split '\s+'
                if ($Fields.Count -eq 2 -and ($Fields[1] -ceq $Asset -or $Fields[1] -ceq "*$Asset")) {
                    $Fields[0].ToLowerInvariant()
                }
            }
        )
        if ($Expected.Count -ne 1 -or $Expected[0] -cnotmatch '^[0-9a-f]{64}\z') {
            throw "checksums.txt has no single SHA-256 entry for $Asset; refusing to install."
        }
        $Actual = Get-Sha256 $Staged
        if ($Actual -cne $Expected[0]) {
            throw "SHA-256 checksum mismatch for $Asset (expected $($Expected[0]), got $Actual); refusing to install."
        }
        Write-Host "Verified SHA-256 checksum for $Asset." -ForegroundColor Green
    }

    if (Test-Path -LiteralPath $BinaryTarget) {
        try {
            [System.IO.File]::Replace($Staged, $BinaryTarget, [NullString]::Value)
        } catch {
            if (!(Test-Path -LiteralPath $BinaryTarget)) {
                # ReplaceFile can leave the destination missing. Preserve the staged binary
                # if recovery fails, and let Move refuse to overwrite a concurrent install.
                $PreserveStaged = $true
                Write-Warning "Replacing $BinaryTarget failed ($($_.Exception.GetBaseException().Message)); moving the verified binary into place."
                [System.IO.File]::Move($Staged, $BinaryTarget)
            } else {
                # ERROR_UNABLE_TO_REMOVE_REPLACED (1175) leaves both files intact.
                $PreserveStaged = $_.Exception.GetBaseException().HResult -eq 0x80070497
                throw
            }
        }
    } else {
        [System.IO.File]::Move($Staged, $BinaryTarget)
    }
} finally {
    if ($PreserveStaged -and (Test-Path -LiteralPath $Staged)) {
        Write-Warning "The staged binary is still available at $Staged."
        $Staged = $null
    }
    foreach ($Leftover in @($Staged, $Checksums)) {
        if ($Leftover -and (Test-Path -LiteralPath $Leftover)) {
            Remove-Item -LiteralPath $Leftover -Force -ErrorAction SilentlyContinue
        }
    }
}

# Ensure the install directory is in the User PATH
if (!$NoPathUpdate) {
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        Write-Host "Adding $InstallDir to User PATH..." -ForegroundColor Green
        [Environment]::SetEnvironmentVariable("Path", "$InstallDir;$UserPath", "User")
        $env:Path = "$InstallDir;$env:Path"
    }
}

Write-Host "jev-guard successfully installed at $BinaryTarget" -ForegroundColor Green
Write-Host "Run 'jev-guard --version' to verify." -ForegroundColor Cyan
