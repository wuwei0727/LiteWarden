param(
  [switch]$Build,
  [switch]$Install
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..\..")
$ReleaseExe = Join-Path $RepoRoot "target\release\litewarden.exe"

if ($Build -or -not (Test-Path $ReleaseExe)) {
  Write-Host "Building release executable (pnpm tauri build --no-bundle)..." -ForegroundColor Cyan
  Push-Location $RepoRoot
  $previousTarget = $env:CARGO_TARGET_DIR
  $previousFlags = $env:CARGO_ENCODED_RUSTFLAGS
  try {
    # The package must use this checkout's executable even with a shared Cargo cache.
    $env:CARGO_TARGET_DIR = Join-Path $RepoRoot "target"
    # Keep build-machine paths out of Rust panic locations embedded in release packages.
    $flags = if ($previousFlags) { @($previousFlags) } else { @($env:RUSTFLAGS -split ' ' | Where-Object { $_ }) }
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    $env:CARGO_ENCODED_RUSTFLAGS = (@($flags) + @(
      "--remap-path-prefix=$cargoHome=/cargo",
      "--remap-path-prefix=$RepoRoot=/litewarden"
    )) -join [char]31
    pnpm tauri build --no-bundle
    if ($LASTEXITCODE -ne 0) { throw "pnpm tauri build failed" }
  } finally {
    $env:CARGO_TARGET_DIR = $previousTarget
    $env:CARGO_ENCODED_RUSTFLAGS = $previousFlags
    Pop-Location
  }
}

if (-not (Test-Path $ReleaseExe)) {
  throw "Release executable not found: $ReleaseExe"
}

$SdkBin = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64" -Directory -ErrorAction SilentlyContinue |
  Sort-Object Name -Descending |
  Where-Object { (Test-Path (Join-Path $_.FullName "makeappx.exe")) -and (Test-Path (Join-Path $_.FullName "signtool.exe")) } |
  Select-Object -First 1

if (-not $SdkBin) {
  throw "Windows SDK x64 tools (makeappx.exe / signtool.exe) not found."
}
$MakeAppx = Join-Path $SdkBin.FullName "makeappx.exe"
$SignTool = Join-Path $SdkBin.FullName "signtool.exe"

# 1. Prepare Assets icons
$AssetsDir = Join-Path $ScriptDir "Assets"
New-Item -ItemType Directory -Force -Path $AssetsDir | Out-Null
$SourceIcon = Join-Path $RepoRoot "src-tauri\icons\icon.png"
if (-not (Test-Path $SourceIcon)) {
  throw "Source icon not found: $SourceIcon"
}

Add-Type -AssemblyName System.Drawing
function Save-ResizedPng([string]$Src, [string]$Dst, [int]$Size) {
  $img = [System.Drawing.Image]::FromFile($Src)
  $bmp = New-Object System.Drawing.Bitmap($Size, $Size)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.DrawImage($img, 0, 0, $Size, $Size)
  $bmp.Save($Dst, [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose()
  $bmp.Dispose()
  $img.Dispose()
}
Save-ResizedPng $SourceIcon (Join-Path $AssetsDir "Square44x44Logo.png") 44
Save-ResizedPng $SourceIcon (Join-Path $AssetsDir "Square150x150Logo.png") 150
Save-ResizedPng $SourceIcon (Join-Path $AssetsDir "StoreLogo.png") 50

# 2. Ensure self-signed cert exists and is trusted in LocalMachine\Root
$Subject = "CN=LiteWarden SelfSigned"
$Cert = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
  Select-Object -First 1

if (-not $Cert) {
  Write-Host "Creating self-signed certificate ($Subject)..." -ForegroundColor Cyan
  $Cert = New-SelfSignedCertificate `
    -Type Custom `
    -Subject $Subject `
    -KeyUsage DigitalSignature `
    -FriendlyName "LiteWarden Self-Signed Passkey Identity" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}") `
    -NotAfter (Get-Date).AddYears(5)
}

$BuildDir = Join-Path $ScriptDir "out"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
$CerPath = Join-Path $BuildDir "LiteWardenSelfSigned.cer"
Export-Certificate -Cert $Cert -FilePath $CerPath -Force | Out-Null

$LocalRootExists = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
  Where-Object { $_.Thumbprint -eq $Cert.Thumbprint }
if ($Install -and -not $LocalRootExists) {
  Write-Host "Requesting UAC elevation to trust certificate in LocalMachine\Root..." -ForegroundColor Yellow
  $proc = Start-Process -FilePath "certutil.exe" -ArgumentList "-addstore", "Root", "`"$CerPath`"" -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -ne 0) {
    throw "Failed to import certificate into LocalMachine\Root (exit code: $($proc.ExitCode))."
  }
}

# 3. Stage full MSIX payload (manifest without AllowExternalContent + litewarden.exe + Assets)
$TauriConf = Get-Content (Join-Path $RepoRoot "src-tauri\tauri.conf.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$AppBaseVersion = [string]$TauriConf.version
$ManifestPath = Join-Path $ScriptDir "AppxManifest.xml"
$ManifestRaw = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.UTF8Encoding]::new($false))
if ($ManifestRaw -match '<Identity\b[^>]*\sVersion="(\d+\.\d+\.\d+)\.(\d+)"') {
  $CurBase = $Matches[1]
  $CurRev = [int]$Matches[2]
  $NextRev = if ($Build) { if ($CurBase -eq $AppBaseVersion) { $CurRev + 1 } else { 0 } } else { if ($CurBase -eq $AppBaseVersion) { $CurRev } else { 0 } }
  $NextMsixVer = "$AppBaseVersion.$NextRev"
  $ManifestRaw = $ManifestRaw -replace '(?<=<Identity\b[^>]*\s)Version="\d+\.\d+\.\d+\.\d+"', "Version=`"$NextMsixVer`""
  [System.IO.File]::WriteAllText($ManifestPath, $ManifestRaw, [System.Text.UTF8Encoding]::new($false))
  Write-Host "MSIX Version: $NextMsixVer" -ForegroundColor Cyan
}

$StageDir = Join-Path $BuildDir "msix-pkg"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$FullManifest = $ManifestRaw -replace '\s*<uap10:AllowExternalContent>true</uap10:AllowExternalContent>\s*', "`r`n  "
[System.IO.File]::WriteAllText((Join-Path $StageDir "AppxManifest.xml"), $FullManifest, [System.Text.UTF8Encoding]::new($false))

Copy-Item $AssetsDir (Join-Path $StageDir "Assets") -Recurse
# Explorer requires a signed executable to keep the tray GUID across versioned MSIX paths.
$StagedExe = Join-Path $StageDir "litewarden.exe"
Copy-Item $ReleaseExe $StagedExe
& $SignTool sign /fd SHA256 /sha1 $Cert.Thumbprint $StagedExe | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Failed to sign the packaged LiteWarden executable" }
& $SignTool verify /pa $StagedExe | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Failed to verify the packaged LiteWarden executable" }

# 4. Pack and sign full MSIX
$MsixOut = Join-Path $BuildDir "LiteWarden_${AppBaseVersion}_x64.msix"
if (Test-Path $MsixOut) { Remove-Item -Force $MsixOut }

Write-Host "Packing full MSIX: $MsixOut" -ForegroundColor Cyan
& $MakeAppx pack /d $StageDir /p $MsixOut /nv /o | Out-Host
if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed with exit code $LASTEXITCODE" }

Write-Host "Signing full MSIX..." -ForegroundColor Cyan
& $SignTool sign /fd SHA256 /sha1 $Cert.Thumbprint $MsixOut | Out-Host
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed with exit code $LASTEXITCODE" }

# 5. Build single-file LiteWarden_Setup.exe (embeds .cer + .msix)
$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$SetupOut = Join-Path $BuildDir "LiteWarden_Setup.exe"
if (Test-Path $Csc) {
  Write-Host "Building single-file installer: $SetupOut" -ForegroundColor Cyan
  $SetupCs = Join-Path $ScriptDir "SetupStub.cs"
  $SetupManifest = Join-Path $ScriptDir "setup.manifest"
  $IconIco = Join-Path $RepoRoot "src-tauri\icons\icon.ico"
  $cscArgs = @(
    "/nologo",
    "/target:winexe",
    "/platform:x64",
    "/optimize+",
    "/out:$SetupOut",
    "/win32manifest:$SetupManifest",
    "/resource:$CerPath,LiteWarden.cer",
    "/resource:$MsixOut,LiteWarden.msix",
    "/reference:System.Drawing.dll",
    "/reference:System.Windows.Forms.dll",
    $SetupCs
  )
  if (Test-Path $IconIco) {
    $cscArgs = @("/win32icon:$IconIco") + $cscArgs
  }
  & $Csc @cscArgs | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "csc.exe failed to build LiteWarden-Setup.exe" }
} else {
  throw "Cannot build Setup without csc.exe"
}

# Hash the final, signed payloads and the finished installer.
$Checksums = Join-Path $BuildDir "SHA256SUMS.txt"
$Artifacts = @($SetupOut, $MsixOut, $CerPath)
$Lines = foreach ($Artifact in $Artifacts) {
  $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Artifact).Hash.ToLowerInvariant()
  "$Hash  $([IO.Path]::GetFileName($Artifact))"
}
Set-Content -LiteralPath $Checksums -Value $Lines -Encoding ascii
foreach ($Artifact in $Artifacts) {
  $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Artifact).Hash.ToLowerInvariant()
  if ((Get-Content -LiteralPath $Checksums) -notcontains "$Hash  $([IO.Path]::GetFileName($Artifact))") {
    throw "SHA-256 verification failed for $Artifact"
  }
}
Write-Host "Verified SHA-256: $Checksums"

if ($Install) {
  Write-Host "Installing / upgrading $MsixOut ..." -ForegroundColor Cyan
  try {
    Add-AppxPackage -Path $MsixOut -ForceApplicationShutdown -ErrorAction Stop
  } catch {
    throw "In-place upgrade failed. Keeping the installed package. $_"
  }
}

Write-Host ""
Write-Host "Full MSIX ready: $MsixOut" -ForegroundColor Green
Write-Host "Certificate (for other PCs): $CerPath" -ForegroundColor Green
if (Test-Path $SetupOut) {
  Write-Host "Single-file Setup (recommended for sharing): $SetupOut" -ForegroundColor Green
}
