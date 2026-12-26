# Install for the current interactive user only. No administrator rights or saved password.
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'LiteWarden-Monitor'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$name = 'LiteWarden-Monitor-' + $identity.User.Value
$existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($Uninstall) {
    if ($existing) {
        Stop-ScheduledTask -TaskName $name
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
    return
}
$exe = (Get-Command pwsh.exe -CommandType Application | Select-Object -First 1).Source
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($script in 'monitor-common.ps1','monitor-litewarden.ps1','monitor-status.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination $dir -Force
}
$arguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "{0}\monitor-litewarden.ps1" -Directory "{0}"' -f $dir
$action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
$login = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$retry = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([timespan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($login,$retry) -Principal $principal -Settings $settings -Force | Out-Null
if ($existing) { Stop-ScheduledTask -TaskName $name }
Start-ScheduledTask -TaskName $name
