# Exercise the embedded Setup updater with isolated package and launch commands.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw "$PSScriptRoot/../src-tauri/src/lib.rs"
$template = [regex]::Match($source, '(?s)let ps_script = r#"(.*?)"#').Groups[1].Value
if (!$template -or !$template.Contains("--update")) { throw 'Updater template missing' }
function Get-AppxPackage($Name) { return $state }
function Start-Process($FilePath, $ArgumentList, $Verb, [switch]$PassThru, [switch]$Wait) {
    if ($FilePath -eq $file) {
        $state.Attempts++
        if ($ArgumentList -ne '--update' -or $Verb -ne 'RunAs' -or !$Wait -or !$PassThru) { throw 'Unexpected launch options' }
        if ($scenario -eq 'cancelled') { throw 'UAC declined' }
        if ($scenario -eq 'deployment-error') { return @{ExitCode=1} }
        $state.Version = '2.0.0.0'
        return @{ExitCode=0}
    }
    if ($FilePath -eq 'explorer.exe' -and $ArgumentList -eq 'shell:AppsFolder\fixture!LiteWardenApp') {
        $state.Launched = $state.Version
    }
}
foreach ($scenario in 'deployment-error', 'cancelled', 'tampered', 'success') {
    $fail = $scenario -ne 'success'
    $state = [pscustomobject]@{Version='1.0.0.0'; PackageFamilyName='fixture'; Launched='';Attempts=0}
    $file = [IO.Path]::GetTempFileName()
    $trace = [IO.Path]::GetTempFileName()
    try {
        $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($scenario -eq 'tampered') { Set-Content -LiteralPath $file -Value 'modified' }
        $code = $template.Replace('__DIGEST__',$digest).Replace('__LOG__',$trace.Replace("'","''")).Replace('__PATH__',$file.Replace("'","''")).Replace('__PID__','2147483647').Replace('__NAME__','LiteWarden_Setup.exe')
        & ([scriptblock]::Create($code))
        if ($state.Attempts -ne [int]($scenario -ne 'tampered')) { throw 'Wrong number of installer attempts' }
        $expected = if ($fail) {'1.0.0.0'} else {'2.0.0.0'}
        if ($state.Launched -ne $expected -or (Test-Path -LiteralPath $file) -ne $fail) { throw "Unexpected result for $expected" }
        Write-Output "Simulated relaunch passed $scenario $expected"
    } finally {
        Remove-Item -LiteralPath $trace,$file -Force -ErrorAction SilentlyContinue
    }
}

# Exercise the installer's task repair block without accessing Task Scheduler.
$source = Get-Content -Raw "$PSScriptRoot/win11-passkey/install-package.ps1"
$probe = [regex]::Match($source, '(?s)function Get-LiteWardenPackage.*?(?=\$deployed = \$false)')
if (!$probe.Success) { throw 'Package verification missing' }
& {
    . ([scriptblock]::Create($probe.Value))
    $cert = @{ Subject='CN=Fixture' }
    $state = @{ Reads=0; Sleeps=0 }
    function Start-Sleep($Milliseconds) { $state.Sleeps++ }
    function Get-AppxPackage($Name) {
        $state.Reads++
        if ($state.Reads -eq 1) { return }
        [pscustomobject]@{
            Publisher = $cert.Subject
            Version = if ($state.Reads -eq 2) { '1.0.0.0' } else { '2.0.0.0' }
            Status = if ($state.Reads -eq 3) { 'Modified' } else { 'Ok' }
        }
    }
    $pkg = Wait-LiteWardenPackage '2.0.0.0'
    if ($pkg.Status -ne 'Ok' -or $state.Reads -ne 4 -or $state.Sleeps -ne 3) { throw 'Invalid retry behavior' }
    try {
        Wait-LiteWardenPackage '3.0.0.0'
        throw 'Accepted the wrong version'
    } catch {
        if ($_.Exception.Message -notlike 'Installed package verification failed*' -or $state.Sleeps -ne 23) { throw }
    }
    Write-Output 'Package state recovery and timeout passed'
}
$offset = $source.IndexOf('$existingTasks = Get-ScheduledTask')
if ($offset -lt 0) { throw 'Task repair block missing' }
$repair = [scriptblock]::Create($source.Substring($offset))
$exe = 'C:\Fixture\Installed\litewarden.exe'
function Get-ScheduledTask { $fixtures }
function New-ScheduledTaskAction($Execute, $Argument) { @{ Execute=$Execute; Argument=$Argument } }
function Set-ScheduledTask($TaskName, $TaskPath, $Action) {
    if ($TaskPath -ne '\' -or $Action.Execute -ne $exe) { throw 'Incorrect upgrade path' }
    $changes[$TaskName] = $Action.Argument
}
foreach ($case in 'empty','dev-only','upgrade') {
    $fixtures = @()
    $changes = @{}
    $names = switch ($case) {
        'dev-only' { 'LiteWardenDevAdminLaunch'; 'LiteWardenDevAdminAutostart' }
        'upgrade' { 'LiteWardenAdminLaunch'; 'LiteWardenAdminAutostart'; 'LiteWardenDevAdminLaunch' }
    }
    foreach ($name in $names) {
        $fixtures += @{ TaskName=$name; TaskPath='\'; Actions=@(@{Execute='C:\Fixture\debug\litewarden.exe'}) }
    }
    & $repair | Out-Null
    if (!$?) { throw "Installer failure in $case" }
    if ($case -eq 'upgrade') {
        if ($changes.Count -ne 2 -or $changes.LiteWardenAdminLaunch -ne '--relaunch' -or $changes.LiteWardenAdminAutostart -ne '--minimized') {
            throw 'Expected exactly two production tasks'
        }
    } elseif ($changes.Count) { throw 'Dev task unexpectedly modified' }
    Write-Output "Task isolation passed $case"
}
