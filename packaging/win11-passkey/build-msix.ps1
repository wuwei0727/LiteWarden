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

# 2. Select the signing certificate; never substitute a different key for a release.
$Subject = "CN=LiteWarden SelfSigned"
$Cert = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object { $_.HasPrivateKey -and $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date).AddDays(30) -and
    (!$env:LITEWARDEN_SIGNING_THUMBPRINT -or $_.Thumbprint -eq $env:LITEWARDEN_SIGNING_THUMBPRINT) } |
  Sort-Object NotAfter -Descending |
  Select-Object -First 1

if (!$Cert -and $env:LITEWARDEN_SIGNING_THUMBPRINT) { throw "Required signing key unavailable or expiring" }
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

$InstallScript = Join-Path $ScriptDir 'install-package.ps1'
# GitHub-hosted runners are disposable. They need explicit trust for SignTool /pa.
if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
  Import-Certificate -FilePath $CerPath -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
}

# 3. Stage full MSIX payload (manifest without AllowExternalContent + litewarden.exe + Assets)
$TauriConf = Get-Content (Join-Path $RepoRoot "src-tauri\tauri.conf.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$AppBaseVersion = [string]$TauriConf.version
$ManifestPath = Join-Path $ScriptDir "AppxManifest.xml"
$ManifestRaw = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.UTF8Encoding]::new($false))
if ($ManifestRaw -match '<Identity\b[^>]*\sVersion="(\d+\.\d+\.\d+)\.(\d+)"') {
  $CurBase = $Matches[1]
  $CurRev = [int]$Matches[2]
  $NextRev = if ($CurBase -eq $AppBaseVersion) { $CurRev + [int]$Build.IsPresent } else { 0 }
  # A fresh checkout can have an older manifest than the installed release.
  # Only local installs should depend on this machine's package history.
  if ($Install) {
    $installed = Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction Stop |
      Where-Object Publisher -eq $Cert.Subject | Select-Object -First 1
    if ($installed) {
      $localVersion = [version]$installed.Version
      if ([version]$localVersion.ToString(3) -gt [version]$AppBaseVersion) {
        throw "Installed LiteWarden $localVersion is newer than $AppBaseVersion. Update the checkout before installing."
      }
      if ($localVersion.ToString(3) -eq $AppBaseVersion) {
        $NextRev = [Math]::Max($NextRev, $localVersion.Revision + 1)
      }
    }
  }
  if ($NextRev -gt 65535) { throw 'MSIX revision exhausted. Increase the app version.' }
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
Copy-Item (Join-Path $ScriptDir "export-diagnostics.ps1") $StageDir
# Explorer requires a signed executable to keep the tray GUID across versioned MSIX paths.
$StagedExe = Join-Path $StageDir "litewarden.exe"
Copy-Item $ReleaseExe $StagedExe
& $SignTool sign /fd SHA256 /sha1 $Cert.Thumbprint $StagedExe | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Failed to sign the packaged LiteWarden executable" }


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
    "/resource:$InstallScript,Install.ps1",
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

& $SignTool sign /fd SHA256 /sha1 $Cert.Thumbprint $SetupOut | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Setup signing failed" }
function Test-LiteWardenArtifacts {
  foreach ($file in @($StagedExe, $MsixOut, $SetupOut)) {
    & $SignTool verify /pa $file | Out-Host
    if ($LASTEXITCODE -ne 0 -or (Get-AuthenticodeSignature -LiteralPath $file).SignerCertificate.Thumbprint -ne $Cert.Thumbprint) {
      throw "Signature verification failed: $file"
    }
  }
}
if (!$Install) { Test-LiteWardenArtifacts }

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
  $CertificateBase64 = [Convert]::ToBase64String($Cert.RawData)
  $ExpectedHash = (Get-FileHash -LiteralPath $MsixOut -Algorithm SHA256).Hash
  $PackagePath = $MsixOut
  $SetupPath = $SetupOut
  $prefix = foreach ($var in 'CertificateBase64','ExpectedHash','PackagePath','SetupPath') {
    '$' + $var + "='" + (Get-Variable -Name $var -ValueOnly).Replace("'","''") + "';"
  }
  $caller = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $command = ($prefix -join '') + "if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne '$caller') { throw 'Wrong elevation account' };" + [IO.File]::ReadAllText($InstallScript) + "`nexit 0"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
  $params = @{ FilePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; ArgumentList = @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded); Wait=$true; PassThru=$true; WindowStyle='Hidden' }
  if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrator')) {
    $params.Verb = 'RunAs'
  }
  if ($encoded.Length -gt 30000) { throw 'Installation command exceeds Windows limits' }
  $proc = Start-Process @params
  if ($proc.ExitCode -ne 0) { throw "Elevated MSIX install or migration failed ($($proc.ExitCode))" }
  Test-LiteWardenArtifacts

  # Use the same packaged entry point as Setup, outside the elevated installer.
  try {
    $package = Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction Stop |
      Where-Object Publisher -eq $Cert.Subject | Select-Object -First 1
    if (!$package -or $package.Status -ne 'Ok' -or $package.Version -ne $NextMsixVer) {
      throw "Expected installed package $NextMsixVer is not ready."
    }
    $appId = $package.PackageFamilyName + '!LiteWardenApp'
    Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList "shell:AppsFolder\$appId" -WindowStyle Hidden
    Write-Host "Requested launch of LiteWarden $NextMsixVer" -ForegroundColor Green
  } catch {
    Write-Warning "LiteWarden installed, but could not launch. Open it from Start. $($_.Exception.Message)"
  }
}

Write-Host ""
Write-Host "Full MSIX ready: $MsixOut" -ForegroundColor Green
Write-Host "Certificate (for other PCs): $CerPath" -ForegroundColor Green
if (Test-Path $SetupOut) {
  Write-Host "Single-file Setup (recommended for sharing): $SetupOut" -ForegroundColor Green
}
