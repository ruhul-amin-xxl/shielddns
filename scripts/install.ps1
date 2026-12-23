# ShieldDNS installer (Windows PowerShell)
#
#   irm https://raw.githubusercontent.com/ruhul-amin-xxl/shielddns/main/scripts/install.ps1 | iex
#
# No GitHub API calls (the unauthenticated API rate-limits with HTTP 403,
# which used to leave the version empty and the download URL broken).
# Instead: try the versionless asset on the latest release, and fall back
# to a pinned known-good release. Override with $env:SHIELDDNS_VERSION="vX.Y.Z".
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "ruhul-amin-xxl/shielddns"
# Pinned fallback if "latest" has no versionless asset yet.
# Update this on every release.
$FallbackTag = "v3.0.0"

$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "ARM64" { "arm64" }
    "AMD64" { "amd64" }
    default { throw "Unsupported architecture '$env:PROCESSOR_ARCHITECTURE' (need AMD64 or ARM64)." }
}

$Dir = Join-Path $env:LOCALAPPDATA "ShieldDNS"
$Dest = Join-Path $Dir "shielddns.exe"
New-Item -ItemType Directory -Force $Dir | Out-Null

# --- warn about an existing (possibly ancient) install --------------------
$Old = Get-Command shielddns -ErrorAction SilentlyContinue
if ($Old) {
    $OldVer = try { & $Old.Source version 2>$null } catch { "unknown version" }
    Write-Host "Found existing ShieldDNS: $($Old.Source) ($OldVer) - it will be replaced."
}

# --- download (latest versionless asset, then pinned fallback) ------------
$Tmp = Join-Path $env:TEMP ("shielddns-" + [guid]::NewGuid().ToString("N") + ".exe")

function Try-Download($Url, $Label) {
    Write-Host "Downloading ShieldDNS ($Label) for windows/$Arch..."
    try {
        Invoke-WebRequest $Url -OutFile $Tmp -UseBasicParsing
        return $true
    } catch {
        Write-Host "  not available: $Url"
        return $false
    }
}

$Got = $null
if ($env:SHIELDDNS_VERSION) {
    $Tag = $env:SHIELDDNS_VERSION
    if (-not $Tag.StartsWith("v")) { $Tag = "v$Tag" }
    if (Try-Download "https://github.com/$Repo/releases/download/$Tag/shielddns-$Tag-windows-$Arch.exe" $Tag) { $Got = $Tag }
    elseif (Try-Download "https://github.com/$Repo/releases/download/$Tag/shielddns-windows-$Arch.exe" $Tag) { $Got = $Tag }
} else {
    if (Try-Download "https://github.com/$Repo/releases/latest/download/shielddns-windows-$Arch.exe" "latest") { $Got = "latest" }
    elseif (Try-Download "https://github.com/$Repo/releases/download/$FallbackTag/shielddns-$FallbackTag-windows-$Arch.exe" "$FallbackTag fallback") { $Got = $FallbackTag }
}

if (-not $Got) {
    Remove-Item $Tmp -ErrorAction SilentlyContinue
    throw "Could not download ShieldDNS. Check your connection, or grab a binary manually: https://github.com/$Repo/releases"
}

# --- verify the download before touching any existing binary --------------
$Size = (Get-Item $Tmp).Length
if ($Size -lt 1000000) {
    Remove-Item $Tmp -ErrorAction SilentlyContinue
    throw "Downloaded file is only $Size bytes - that is not a ShieldDNS binary. Aborting, nothing changed."
}
$NewVer = try { & $Tmp version 2>$null } catch { $null }
if ($NewVer -notmatch '^shielddns \d+\.\d+\.\d+') {
    Remove-Item $Tmp -ErrorAction SilentlyContinue
    throw "Downloaded binary did not report a valid version (got: '$NewVer'). Aborting, nothing changed."
}
if ($NewVer -eq "shielddns 0.1.0") {
    Remove-Item $Tmp -ErrorAction SilentlyContinue
    throw "Downloaded binary is the ancient 0.1.0 build. Aborting, nothing changed."
}
Write-Host "Verified download: $NewVer ($Size bytes)"

# --- install (replace old copy) --------------------------------------------
Move-Item -Force $Tmp $Dest

# Add install dir to the user PATH if missing.
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($UserPath -split ';') -notcontains $Dir) {
    [Environment]::SetEnvironmentVariable("Path", ($UserPath.TrimEnd(';') + ';' + $Dir), "User")
    $env:Path = $env:Path + ';' + $Dir
    Write-Host "Added $Dir to your user PATH (new terminals will pick it up)."
}

Write-Host ""
Write-Host "Installed: $(& $Dest version) -> $Dest"
Write-Host "Run: shielddns init ; shielddns run"
Write-Host "LAN mode (whole home, run PowerShell as Admin): shielddns run --dns 0.0.0.0:53"
