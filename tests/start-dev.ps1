$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$global:LiteWardenDevTestState = @{
    Stopped = @()
    Launches = @()
    PackageRows = @([pscustomobject]@{ InstallLocation = 'C:\Apps\LiteWarden' })
    ProcessRows = @(
    [pscustomobject]@{ Id = 101; Path = 'C:\Apps\LiteWarden\litewarden.exe'; HasExited = $false },
    [pscustomobject]@{ Id = 102; Path = 'C:\Other\target\debug\litewarden.exe'; HasExited = $false },
    [pscustomobject]@{ Id = 103; Path = 'C:\Apps\LiteWarden-other\litewarden.exe'; HasExited = $false }
    )
}
foreach ($row in $global:LiteWardenDevTestState.ProcessRows) {
    $row | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($timeout) return $timeout -eq 10000 }
}
function Get-AppxPackage { param($Name) return $global:LiteWardenDevTestState.PackageRows }
function Get-Process { param($Name, $ErrorAction) return $global:LiteWardenDevTestState.ProcessRows }
function Stop-Process { param($Id, [switch]$Force, $ErrorAction) $global:LiteWardenDevTestState.Stopped += $Id }
function Start-Process { throw 'Unexpected elevation in mock test.' }
function pnpm {
    $global:LiteWardenDevTestState.Launches += [pscustomobject]@{ Args = $args -join ' '; Directory = (Get-Location).Path }
    $global:LASTEXITCODE = 0
}

$before = (Get-Location).Path
& (Join-Path $RepoRoot 'packaging/start-dev.ps1')
if (($global:LiteWardenDevTestState.Stopped -join ',') -ne '101') { throw 'Only the installed package process should stop.' }
if ($global:LiteWardenDevTestState.Launches.Count -ne 1 -or $global:LiteWardenDevTestState.Launches[0].Args -ne 'tauri dev' -or $global:LiteWardenDevTestState.Launches[0].Directory -ne $RepoRoot) {
    throw 'Development must start in this checkout after cleanup.'
}
if ((Get-Location).Path -ne $before) { throw 'Working directory was not restored.' }

$global:LiteWardenDevTestState.Stopped = @()
$global:LiteWardenDevTestState.PackageRows = @()
& (Join-Path $RepoRoot 'packaging/start-dev.ps1')
if ($global:LiteWardenDevTestState.Stopped.Count -or $global:LiteWardenDevTestState.Launches.Count -ne 2) { throw 'Development should start without an installed package.' }
Remove-Variable -Name LiteWardenDevTestState -Scope Global
Write-Host 'start-dev passed (mock processes only)'
