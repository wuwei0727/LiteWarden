param([switch]$StopInstalledOnly)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Stop-InstalledLiteWarden {
    $packageRoots = @(Get-AppxPackage -Name 'com.litewarden.app' |
        ForEach-Object { $_.InstallLocation.TrimEnd('\') + '\' })
    if (!$packageRoots.Count) { return }

    foreach ($appProcess in @(Get-Process -Name litewarden -ErrorAction SilentlyContinue)) {
        if ($appProcess.HasExited) { continue }
        $exePath = $appProcess.Path
        if (!$exePath) {
            throw 'Cannot inspect the running LiteWarden process. Administrator access is required.'
        }
        $installed = $false
        foreach ($packageRoot in $packageRoots) {
            if ($exePath.StartsWith($packageRoot, [StringComparison]::OrdinalIgnoreCase)) {
                $installed = $true
                break
            }
        }
        if (!$installed) { continue }

        Write-Host "Stopping installed LiteWarden (PID $($appProcess.Id))..."
        try {
            Stop-Process -Id $appProcess.Id -Force -ErrorAction Stop
        } catch {
            if (!$appProcess.HasExited) { throw }
        }
        if (!$appProcess.WaitForExit(10000)) {
            throw 'The installed LiteWarden did not exit within 10 seconds.'
        }
    }
}

try {
    Stop-InstalledLiteWarden
} catch {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($StopInstalledOnly -or $isAdmin) { throw }
    Write-Host 'Requesting administrator access to stop the installed LiteWarden...'
    # Only the cleanup helper is elevated; the development server keeps this shell's permissions.
    $helper = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
        '-NoProfile', '-File', ('"' + $PSCommandPath + '"'), '-StopInstalledOnly'
    )
    if ($helper.ExitCode -ne 0) { throw 'Failed to stop the installed LiteWarden.' }
}

if ($StopInstalledOnly) { exit 0 }

Push-Location $RepoRoot
try {
    pnpm tauri dev
    if ($LASTEXITCODE -ne 0) { throw "pnpm tauri dev failed (exit $LASTEXITCODE)" }
} finally {
    Pop-Location
}
