$ErrorActionPreference = "Stop"
$ExistingPkg = Get-AppxPackage -Name "com.litewarden.app" -ErrorAction SilentlyContinue
if ($ExistingPkg) {
  Remove-AppxPackage -Package $ExistingPkg.PackageFullName
  Write-Host "Removed LiteWarden sparse package ($($ExistingPkg.PackageFullName))." -ForegroundColor Green
} else {
  Write-Host "LiteWarden sparse package is not installed." -ForegroundColor Yellow
}
