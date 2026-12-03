param(
  [string]$ExeDir = "",
  [switch]$Release
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..\..")

if ([string]::IsNullOrWhiteSpace($ExeDir)) {
  if ($Release) {
    $ExeDir = Join-Path $RepoRoot "target\release"
  } else {
    $ExeDir = Join-Path $RepoRoot "target\debug"
  }
}

if (-not (Test-Path (Join-Path $ExeDir "litewarden.exe"))) {
  throw "litewarden.exe not found in: $ExeDir. Please build the app first or pass -ExeDir."
}
$ExeDir = (Resolve-Path $ExeDir).Path

# 1. Locate Windows SDK tools (makeappx.exe & signtool.exe)
$SdkBin = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64" -Directory -ErrorAction SilentlyContinue |
  Sort-Object Name -Descending |
  Where-Object { (Test-Path (Join-Path $_.FullName "makeappx.exe")) -and (Test-Path (Join-Path $_.FullName "signtool.exe")) } |
  Select-Object -First 1

if (-not $SdkBin) {
  throw "Windows SDK x64 tools (makeappx.exe / signtool.exe) not found."
}
$MakeAppx = Join-Path $SdkBin.FullName "makeappx.exe"
$SignTool = Join-Path $SdkBin.FullName "signtool.exe"

# 2. Prepare Assets icons from src-tauri/icons/icon.png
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

# 3. Create or reuse self-signed code-signing certificate in CurrentUser\My & Root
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
if (-not $LocalRootExists) {
  Write-Host "AppXSVC requires the certificate in LocalMachine\Root. Requesting UAC elevation to trust certificate..." -ForegroundColor Yellow
  $proc = Start-Process -FilePath "certutil.exe" -ArgumentList "-addstore", "Root", "`"$CerPath`"" -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -ne 0) {
    throw "Failed to import certificate into LocalMachine\Root (exit code: $($proc.ExitCode))."
  }
}

# 4. Pack sparse MSIX and sign it
$StageDir = Join-Path $BuildDir "pkg"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
Copy-Item (Join-Path $ScriptDir "AppxManifest.xml") (Join-Path $StageDir "AppxManifest.xml")
Copy-Item $AssetsDir (Join-Path $StageDir "Assets") -Recurse

$MsixPath = Join-Path $BuildDir "LiteWardenIdentity.msix"
if (Test-Path $MsixPath) { Remove-Item -Force $MsixPath }

Write-Host "Packing sparse MSIX: $MsixPath" -ForegroundColor Cyan
& $MakeAppx pack /d $StageDir /p $MsixPath /nv /o | Out-Host
if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed with exit code $LASTEXITCODE" }

Write-Host "Signing sparse MSIX..." -ForegroundColor Cyan
& $SignTool sign /fd SHA256 /sha1 $Cert.Thumbprint $MsixPath | Out-Host
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed with exit code $LASTEXITCODE" }

# 5. Reinstall sparse package with ExternalLocation pointing to ExeDir
$ExistingPkg = Get-AppxPackage -Name "com.litewarden.app" -ErrorAction SilentlyContinue
if ($ExistingPkg) {
  Write-Host "Removing previous sparse package..." -ForegroundColor Yellow
  Remove-AppxPackage -Package $ExistingPkg.PackageFullName
}

Write-Host "Registering sparse package for: $ExeDir" -ForegroundColor Cyan
Add-AppxPackage -Path $MsixPath -ExternalLocation $ExeDir

Write-Host ""
Write-Host "Done! LiteWarden now has Windows Package Identity." -ForegroundColor Green
Write-Host "Restart LiteWarden, then open Settings -> Passkey to register the system plugin." -ForegroundColor Green
