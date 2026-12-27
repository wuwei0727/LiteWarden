param([switch]$Sparse, [string]$SparsePackage, [switch]$Interactive)
$ErrorActionPreference = 'Stop'
$cleanup = {
  param($sparseMode, $packageFile, $owner)
  $ErrorActionPreference = 'Stop'
  if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $owner) { throw 'Use the same Windows account for elevation.' }
  $packages = @(Get-AppxPackage -Name 'com.litewarden.app')
  foreach ($pkg in $packages) {
    $manifest = Get-AppxPackageManifest -Package $pkg.PackageFullName
    $external = $manifest.SelectSingleNode("//*[local-name()='AllowExternalContent' and text()='true']")
    if ([bool]$external -ne $sparseMode) { continue }
    if ($pkg.Publisher -notmatch '^CN=LiteWarden (SelfSigned|Local [a-zA-Z0-9_-]+)$') { continue }
    $source = if ($sparseMode) { $packageFile } else { Join-Path $pkg.InstallLocation 'litewarden.exe' }
    $thumb = $null
    if ($source -and (Test-Path -LiteralPath $source -PathType Leaf)) {
      $sig = Get-AuthenticodeSignature -LiteralPath $source
      if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -eq $pkg.Publisher -and
          $sig.SignerCertificate.Issuer -eq $pkg.Publisher) {
        $thumb = $sig.SignerCertificate.Thumbprint
      }
    }
    Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop
    if (!$sparseMode) {
      foreach ($name in 'LiteWardenAdminLaunch','LiteWardenAdminAutostart') {
        $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
        if ($task -and $task.Actions.Execute -eq $source) { $task | Unregister-ScheduledTask -Confirm:$false }
      }
    }
    if (!$thumb) { Write-Warning 'No verified package signer. Leaving certificates untouched.'; continue }
    $remaining = Get-AppxPackage -AllUsers -Name 'com.litewarden.app' | Where-Object { $_.Publisher -eq $pkg.Publisher -and $_.PackageUserInformation.InstallState -contains 'Installed' }
    if ($remaining) { Write-Warning 'Another installation still needs this certificate.'; continue }
    foreach ($location in 'TrustedPeople','Root') {
      $path = "Cert:\LocalMachine\$location\$thumb"
      if ((Test-Path -LiteralPath $path) -and !(Get-Item -LiteralPath $path).HasPrivateKey) {
        Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $path) { throw "Failed to clean $location" }
      }
    }
  }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($Interactive) { Start-Sleep -Milliseconds 1200 }
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole('Administrator')) {
  & $cleanup $Sparse.IsPresent $SparsePackage $identity.User.Value
} else {
  $mode = if ($Sparse) { '$true' } else { '$false' }
  $code = "& {" + $cleanup.ToString() + "} " + $mode + " '" + $SparsePackage.Replace("'","''") + "' '" + $identity.User.Value + "'"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
  $process = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile','-EncodedCommand',$encoded -Verb RunAs -Wait -PassThru
  if ($process.ExitCode -ne 0) { throw 'Uninstall or certificate cleanup failed.' }
}
if ($Interactive) { Read-Host 'LiteWarden removal finished. Press Enter to close' }
