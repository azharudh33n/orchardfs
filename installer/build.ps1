#Requires -Version 7.2
<#
.SYNOPSIS
  Builds the Orchard MSI and the OrchardSetup.exe bundle.

.DESCRIPTION
  1. cargo build --release --locked for orchard.exe, orchard-service.exe, orchard-app.exe
  2. cargo about generate -> installer/THIRD-PARTY-NOTICES.txt (installer/about.toml, about.hbs)
  3. Downloads the WinFsp MSI into installer/deps/ and checks its SHA-256
  4. wix build installer/Orchard.wxs  -> dist/Orchard-<version>-x64.msi
  5. wix msi validate (ICE checks)
  6. wix build installer/Bundle.wxs   -> dist/OrchardSetup-<version>-x64.exe
  7. dist/SHA256SUMS.txt for the MSI and the setup program (not for stub builds)

  The version comes from [workspace.package] in the root Cargo.toml.
  Needs the WiX v6 .NET tool:  dotnet tool install --global wix --version 6.0.2
  Needs cargo-about:           cargo install cargo-about --locked --features cli --version 0.9.3

.PARAMETER Stub
  Local validation only. Replaces missing binaries and icons with placeholders
  so that the installer itself can be built and validated. Outputs go to
  dist/stub/ and their names end in "-stub". No SHA256SUMS.txt is written.
  If cargo-about is missing, the committed THIRD-PARTY-NOTICES.txt is used.
  Never ship a stub build.

.PARAMETER SkipCargo
  Do not run cargo. Use the binaries that are already in target/release.

.PARAMETER SkipValidation
  Do not run "wix msi validate".

.PARAMETER ExpectVersion
  Fail when the workspace version is not this value (the release workflow
  passes the tag without the leading "v").
#>
[CmdletBinding()]
param(
    [switch] $Stub,
    [switch] $SkipCargo,
    [switch] $SkipValidation,
    [string] $ExpectVersion
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Pinned WinFsp release (https://github.com/winfsp/winfsp/releases/tag/v2.2).
$WinFspMsiName = 'winfsp-2.2.26323.msi'
$WinFspUrl     = "https://github.com/winfsp/winfsp/releases/download/v2.2/$WinFspMsiName"
$WinFspSha256  = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'

# cargo-about version that installer/about.toml and about.hbs are written for.
$CargoAboutVersion = '0.9.3'

# Cargo package -> binary. Package names follow the workspace plan.
$Binaries = [ordered]@{
    'orchardfs-cli'     = 'orchard.exe'
    'orchardfs-service' = 'orchard-service.exe'
    'orchardfs-app'     = 'orchard-app.exe'
}

$InstallerDir = $PSScriptRoot
$Root         = Split-Path -Parent $InstallerDir
$DistDir      = Join-Path $Root 'dist'
$OutDir       = if ($Stub) { Join-Path $DistDir 'stub' } else { $DistDir }
$NoticesFile  = Join-Path $InstallerDir 'THIRD-PARTY-NOTICES.txt'
$DepsDir      = Join-Path $InstallerDir 'deps'
$AssetsDir    = Join-Path $Root 'assets\brand'

function Write-Step([string] $Message) {
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Invoke-Native {
    param([string] $Exe, [string[]] $Arguments)
    Write-Host "    $Exe $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'$Exe' failed with exit code $LASTEXITCODE."
    }
}

function Get-WorkspaceVersion {
    $toml = Get-Content (Join-Path $Root 'Cargo.toml') -Raw
    $section = [regex]::Match($toml, '(?ms)^\[workspace\.package\]\s*$(.*?)(^\[|\z)')
    if (-not $section.Success) { throw 'No [workspace.package] section in Cargo.toml.' }
    $version = [regex]::Match($section.Groups[1].Value, '(?m)^\s*version\s*=\s*"([^"]+)"')
    if (-not $version.Success) { throw 'No version in [workspace.package] in Cargo.toml.' }
    return $version.Groups[1].Value
}

function Find-Wix {
    $cmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $toolPath = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
    if (Test-Path $toolPath) { return $toolPath }
    throw 'WiX not found. Install it with: dotnet tool install --global wix --version 6.0.2'
}

# Checks the cargo-about JSON before the notices are rendered:
# - about.hbs leaves out license entries whose first crate is an Orchard
#   workspace crate, so an entry must not mix Orchard and third-party crates;
# - a third-party crate must have its own license file (with its copyright
#   line) unless the license text has no copyright line to fill in.
# Returns the number of third-party crates.
function Test-NoticeData([string] $JsonPath) {
    $canonicalOk = 'Apache-2.0', 'MPL-2.0', 'GPL-3.0', 'GPL-3.0-only', 'GPL-3.0-or-later',
        'CC0-1.0', 'Unlicense', 'MIT-0', '0BSD', 'BSL-1.0'
    $data = Get-Content $JsonPath -Raw -Encoding utf8 | ConvertFrom-Json
    $problems = @()
    foreach ($lic in $data.licenses) {
        $own = @($lic.used_by | Where-Object { -not $_.crate.source })
        $ext = @($lic.used_by | Where-Object { $_.crate.source })
        $names = ($ext | ForEach-Object { "$($_.crate.name) $($_.crate.version)" }) -join ', '
        if ($own.Count -gt 0 -and $ext.Count -gt 0) {
            $problems += "$($lic.id): Orchard and third-party crates share one entry ($names)."
        }
        if ($ext.Count -gt 0 -and -not $lic.source_path -and $canonicalOk -notcontains $lic.id) {
            $problems += "$($lic.id): no license file found for $names. Add a clarification to installer/about.toml."
        }
    }
    if ($problems) { throw "THIRD-PARTY-NOTICES check failed:`n  $($problems -join "`n  ")" }
    return @($data.crates | Where-Object { $_.package.source }).Count
}

# Regenerates installer/THIRD-PARTY-NOTICES.txt with cargo-about.
function Update-ThirdPartyNotices {
    $aboutVersion = (& cargo about --version 2>$null) -join ' '
    if ($LASTEXITCODE -ne 0) {
        throw "cargo-about not found. Install it with: cargo install cargo-about --locked --features cli --version $CargoAboutVersion"
    }
    if ($aboutVersion -notmatch "\b$([regex]::Escape($CargoAboutVersion))\b") {
        Write-Warning "cargo-about $CargoAboutVersion expected, found '$aboutVersion'. The notices can differ."
    }
    # --workspace: all workspace members. about.toml limits the graph to the
    # Windows target and leaves out build and dev dependencies.
    $common = @('about', 'generate', '--workspace', '--locked', '--fail',
        '--manifest-path', (Join-Path $Root 'Cargo.toml'),
        '--config', (Join-Path $InstallerDir 'about.toml'))
    $json = Join-Path $ObjDir 'about.json'
    Invoke-Native 'cargo' ($common + @('--format', 'json', '--output-file', $json))
    $count = Test-NoticeData $json
    $rendered = Join-Path $ObjDir 'THIRD-PARTY-NOTICES.txt'
    Invoke-Native 'cargo' ($common + @('--output-file', $rendered, (Join-Path $InstallerDir 'about.hbs')))
    $text = [System.IO.File]::ReadAllText($rendered) -replace "`r`n", "`n"
    $old = if (Test-Path $NoticesFile) { [System.IO.File]::ReadAllText($NoticesFile) -replace "`r`n", "`n" } else { '' }
    if ($text -ceq $old) {
        Write-Step "THIRD-PARTY-NOTICES.txt is up to date ($count third-party crates)"
    } else {
        [System.IO.File]::WriteAllText($NoticesFile, $text, [System.Text.UTF8Encoding]::new($false))
        Write-Step "THIRD-PARTY-NOTICES.txt regenerated ($count third-party crates). Commit the change."
    }
}

# Writes a 64x64 placeholder PNG (Stub builds only).
function New-PlaceholderPng([string] $Path, [string] $Letter) {
    Add-Type -AssemblyName System.Drawing
    $bmp = [System.Drawing.Bitmap]::new(64, 64)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.FillEllipse([System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(255, 46, 125, 50)), 2, 2, 60, 60)
    $font = [System.Drawing.Font]::new('Segoe UI', 26, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $fmt = [System.Drawing.StringFormat]::new()
    $fmt.Alignment = 'Center'; $fmt.LineAlignment = 'Center'
    $g.DrawString($Letter, $font, [System.Drawing.Brushes]::White, [System.Drawing.RectangleF]::new(0, 0, 64, 64), $fmt)
    $g.Dispose()
    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

# Wraps a PNG into a single-image .ico file (PNG-compressed entry, Vista and later).
function ConvertTo-Ico([string] $PngPath, [string] $IcoPath) {
    $png = [System.IO.File]::ReadAllBytes($PngPath)
    $ms = [System.IO.MemoryStream]::new()
    $w = [System.IO.BinaryWriter]::new($ms)
    $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]1)      # ICONDIR
    $w.Write([byte]64); $w.Write([byte]64); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)                           # planes, bpp
    $w.Write([uint32]$png.Length); $w.Write([uint32]22)                 # size, offset
    $w.Write($png)
    $w.Flush()
    [System.IO.File]::WriteAllBytes($IcoPath, $ms.ToArray())
    $w.Dispose()
}

# --- Version -----------------------------------------------------------------
$Version = Get-WorkspaceVersion
if ($ExpectVersion -and $ExpectVersion -ne $Version) {
    throw "Version mismatch: tag says '$ExpectVersion', Cargo.toml [workspace.package] says '$Version'."
}
# MSI ProductVersion must be numeric major.minor.build: drop "-pre" and "+meta".
$MsiVersion = ($Version -split '[-+]')[0]
if ($MsiVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Cannot make an MSI version from '$Version'." }
$Suffix = if ($Stub) { '-stub' } else { '' }
Write-Step "Orchard $Version (MSI version $MsiVersion)$(if ($Stub) { ' - STUB BUILD, do not ship' })"

# --- WiX -----------------------------------------------------------------------
$Wix = Find-Wix
$WixVersion = ((& $Wix --version) -split '\+')[0].Trim()
if (-not $WixVersion.StartsWith('6.')) { throw "WiX v6 is required, found $WixVersion." }
Write-Step "WiX $WixVersion ($Wix)"
$Extensions = 'WixToolset.Util.wixext', 'WixToolset.UI.wixext', 'WixToolset.BootstrapperApplications.wixext'
$installed = (& $Wix extension list -g) -join "`n"
foreach ($ext in $Extensions) {
    if ($installed -notmatch [regex]::Escape("$ext $WixVersion")) {
        Invoke-Native $Wix @('extension', 'add', '-g', "$ext/$WixVersion")
    }
}
function Get-ExtArgs([string[]] $Names) {
    $Names | ForEach-Object { '-ext'; "$_/$WixVersion" }
}

# --- Rust binaries -----------------------------------------------------------
$metadataJson = & cargo metadata --no-deps --format-version 1 --locked --manifest-path (Join-Path $Root 'Cargo.toml')
if ($LASTEXITCODE -eq 0) {
    $metadata = $metadataJson | ConvertFrom-Json
    $TargetDir = $metadata.target_directory
    $workspacePackages = @($metadata.packages | ForEach-Object name)
} elseif ($Stub) {
    Write-Warning 'STUB: cargo metadata failed (the workspace does not load). Skipping cargo.'
    $TargetDir = Join-Path $Root 'target'
    $workspacePackages = @()
    $SkipCargo = $true
} else {
    throw 'cargo metadata failed: the workspace does not load. Fix the Cargo.toml errors first.'
}
$ReleaseDir = Join-Path $TargetDir 'release'
$ObjDir = Join-Path $TargetDir 'installer'
New-Item -ItemType Directory -Force $ObjDir, $OutDir, $DepsDir | Out-Null
if (-not $Stub) {
    # Older versions of this script wrote stub outputs next to the real ones.
    Get-ChildItem $DistDir -File -Filter '*-stub.*' | Remove-Item -Force
}

$toBuild = @($Binaries.Keys | Where-Object { $workspacePackages -contains $_ })
foreach ($pkg in $Binaries.Keys) {
    if ($workspacePackages -notcontains $pkg) {
        Write-Warning "Package '$pkg' is not in the workspace yet, so $($Binaries[$pkg]) is not built."
    }
}
if (-not $SkipCargo -and $toBuild.Count -gt 0) {
    Write-Step "cargo build --release --locked -p $($toBuild -join ' -p ')"
    Invoke-Native 'cargo' (@('build', '--release', '--locked', '--manifest-path', (Join-Path $Root 'Cargo.toml')) + ($toBuild | ForEach-Object { '-p'; $_ }))
}

$BinDir = Join-Path $ObjDir 'bin'
Remove-Item $BinDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $BinDir | Out-Null
$missing = @()
foreach ($exe in $Binaries.Values) {
    $src = Join-Path $ReleaseDir $exe
    if (Test-Path $src) { Copy-Item $src $BinDir } else { $missing += $exe }
}
if ($missing) {
    if (-not $Stub) {
        throw "Missing release binaries: $($missing -join ', '). Build them, or use -Stub for a local installer test."
    }
    Write-Warning "STUB: placeholder binaries for $($missing -join ', ')."
    $stubSrc = Join-Path $ObjDir 'stub.rs'
    Set-Content $stubSrc 'fn main() { eprintln!("Orchard placeholder build: this program is not built yet."); std::process::exit(1); }'
    $stubExe = Join-Path $ObjDir 'stub.exe'
    Invoke-Native 'rustc' @('-O', '--edition', '2021', '-o', $stubExe, $stubSrc)
    foreach ($exe in $missing) { Copy-Item $stubExe (Join-Path $BinDir $exe) }
}

# --- Third-party notices -----------------------------------------------------
if ($workspacePackages.Count -gt 0) {
    try {
        Update-ThirdPartyNotices
    } catch {
        if (-not $Stub) { throw }
        Write-Warning "STUB: notices not regenerated, using the committed file. $_"
    }
} else {
    Write-Warning 'STUB: the workspace does not load; using the committed THIRD-PARTY-NOTICES.txt.'
}

# --- Icons and logo ----------------------------------------------------------
$IconDir = Join-Path $ObjDir 'assets'
Remove-Item $IconDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $IconDir | Out-Null
foreach ($ico in 'orchard.ico', 'orchard-drive.ico') {
    $src = Join-Path $AssetsDir $ico
    if (Test-Path $src) {
        Copy-Item $src $IconDir
    } elseif ($Stub) {
        Write-Warning "STUB: placeholder for assets/brand/$ico."
        $png = Join-Path $ObjDir "$ico.png"
        New-PlaceholderPng $png $(if ($ico -eq 'orchard.ico') { 'O' } else { 'D' })
        ConvertTo-Ico $png (Join-Path $IconDir $ico)
    } else {
        throw "Missing assets/brand/$ico."
    }
}
# Bundle logo: assets/brand/png/app-64.png when present, else a 64x64 render of orchard.ico.
$LogoFile = Join-Path $IconDir 'logo.png'
$brandLogo = Join-Path $AssetsDir 'png\app-64.png'
if (Test-Path $brandLogo) {
    Copy-Item $brandLogo $LogoFile
} else {
    Add-Type -AssemblyName System.Drawing
    $icon = [System.Drawing.Icon]::new((Join-Path $IconDir 'orchard.ico'), 64, 64)
    $bmp = $icon.ToBitmap()
    $bmp.Save($LogoFile, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose(); $icon.Dispose()
}

# --- WinFsp ------------------------------------------------------------------
$WinFspMsi = Join-Path $DepsDir $WinFspMsiName
if ((Test-Path $WinFspMsi) -and (Get-FileHash $WinFspMsi -Algorithm SHA256).Hash -eq $WinFspSha256) {
    Write-Step "WinFsp MSI present, SHA-256 OK"
} else {
    Write-Step "Downloading $WinFspUrl"
    $tmp = "$WinFspMsi.download"
    Invoke-WebRequest -Uri $WinFspUrl -OutFile $tmp
    $hash = (Get-FileHash $tmp -Algorithm SHA256).Hash
    if ($hash -ne $WinFspSha256) {
        Remove-Item $tmp -Force
        throw "WinFsp MSI SHA-256 mismatch. Expected $WinFspSha256, got $hash."
    }
    Move-Item $tmp $WinFspMsi -Force
    Write-Step "WinFsp MSI SHA-256 OK"
}

# --- MSI -----------------------------------------------------------------------
$MsiPath = Join-Path $OutDir "Orchard-$Version-x64$Suffix.msi"
Write-Step "wix build -> $MsiPath"
Invoke-Native $Wix (@('build', (Join-Path $InstallerDir 'Orchard.wxs'),
        '-arch', 'x64',
        '-d', "Version=$MsiVersion",
        '-d', "BinDir=$BinDir",
        '-d', "AssetsDir=$IconDir",
        '-d', "RepoRoot=$Root",
        '-d', "InstallerDir=$InstallerDir",
        '-intermediatefolder', (Join-Path $ObjDir 'msi'),
        '-pdb', (Join-Path $ObjDir 'Orchard.wixpdb'),
        '-o', $MsiPath) + (Get-ExtArgs 'WixToolset.Util.wixext', 'WixToolset.UI.wixext'))

if (-not $SkipValidation) {
    Write-Step 'wix msi validate'
    # ICE43 and ICE57 assume ProgramMenuFolder can be per-user. This package is
    # per-machine only (ALLUSERS=1), so the Start-menu shortcut goes to the
    # all-users Start menu and a file key path is correct.
    Invoke-Native $Wix @('msi', 'validate', '-sice', 'ICE43', '-sice', 'ICE57',
        '-intermediatefolder', (Join-Path $ObjDir 'validate'), $MsiPath)
}

# --- Bundle --------------------------------------------------------------------
$BundlePath = Join-Path $OutDir "OrchardSetup-$Version-x64$Suffix.exe"
Write-Step "wix build -> $BundlePath"
Invoke-Native $Wix (@('build', (Join-Path $InstallerDir 'Bundle.wxs'),
        '-arch', 'x64',
        '-d', "Version=$MsiVersion",
        '-d', "AssetsDir=$IconDir",
        '-d', "InstallerDir=$InstallerDir",
        '-d', "LogoFile=$LogoFile",
        '-d', "WinFspMsi=$WinFspMsi",
        '-d', "OrchardMsi=$MsiPath",
        '-intermediatefolder', (Join-Path $ObjDir 'bundle'),
        '-pdb', (Join-Path $ObjDir 'OrchardSetup.wixpdb'),
        '-o', $BundlePath) + (Get-ExtArgs 'WixToolset.Util.wixext', 'WixToolset.BootstrapperApplications.wixext'))

# --- Checksums -----------------------------------------------------------------
# sha256sum format. Only real builds get dist/SHA256SUMS.txt, and it lists only
# the two files of this build.
if (-not $Stub) {
    $sums = foreach ($f in $MsiPath, $BundlePath) {
        '{0}  {1}' -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path $f -Leaf)
    }
    $SumsPath = Join-Path $DistDir 'SHA256SUMS.txt'
    [System.IO.File]::WriteAllText($SumsPath, (($sums -join "`n") + "`n"))
    Write-Step "SHA256SUMS.txt -> $SumsPath"
}

Write-Step "Done$(if ($Stub) { ' - STUB build in dist\stub, do not ship' })"
foreach ($f in $MsiPath, $BundlePath) {
    $item = Get-Item $f
    '{0}  {1,10} bytes  {2}' -f (Get-FileHash $f -Algorithm SHA256).Hash, $item.Length, $item.FullName | Write-Host
}
