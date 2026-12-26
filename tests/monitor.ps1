$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../packaging/monitor-common.ps1"
function New-MonitorFixture($Id, $Parent, $Path, $Memory, $Session = 1) {
    [pscustomobject]@{
        ProcessId=$Id; ParentProcessId=$Parent; SessionId=$Session
        Name=if ($Path) { 'litewarden.exe' } else { 'msedgewebview2.exe' }
        ExecutablePath=$Path; CreationDate=[datetime]'2026-01-01'
        PrivatePageCount=$Memory * 1MB; KernelModeTime=0; UserModeTime=10000000
    }
}
$rows = @(
    New-MonitorFixture 1 0 'D:\cargo\debug\litewarden.exe' 20
    New-MonitorFixture 2 0 'D:\target\release\litewarden.exe' 30
    New-MonitorFixture 3 0 'C:\Program Files\WindowsApps\com.litewarden.app_0.1.6.141_x64__demo\litewarden.exe' 40
    New-MonitorFixture 4 5 '' 10
    New-MonitorFixture 5 1 '' 15
    New-MonitorFixture 6 2 '' 7
    New-MonitorFixture 7 3 '' 5
    New-MonitorFixture 8 0 'C:\other\litewarden.exe' 2
    New-MonitorFixture 9 0 'D:\cargo\debug\litewarden.exe' 999 2
    New-MonitorFixture 10 99 '' 999
    New-MonitorFixture 11 3 '' 999
)
$rows[-1].CreationDate = [datetime]'2025-01-01'
$first = Measure-LiteWardenProcesses $rows 1 @{} 0
$expected = @{ Dev=45; Release=37; MSIX=45; Unknown=2; All=129 }
foreach ($kind in $expected.Keys) {
    if ($first.samples[$kind].privateMiB -ne $expected[$kind]) { throw "Bad accounting: $kind" }
}
$rows[3].UserModeTime += 10000000
$second = Measure-LiteWardenProcesses $rows 1 $first.previous 1
if ($second.samples.Dev.cpuPercent -le 0 -or $second.samples.Release.cpuPercent -ne 0) { throw 'CPU attribution failed' }
if ((Measure-LiteWardenProcesses @() 1 @{} 1).samples.All.processes -ne 0) { throw 'Empty sample failed' }
$dir = Join-Path ([IO.Path]::GetTempPath()) ('lw-monitor-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $csv = Join-Path $dir 'daily-2026-01-01-Dev.csv'
    & "$PSScriptRoot/../packaging/monitor-litewarden.ps1" -OutputFile $csv -DurationSeconds 1 -IntervalSeconds 1
    Remove-Item -LiteralPath "$csv.summary.json"
    Close-LiteWardenArchives $dir '2026-01-01' 1
    if (Test-Path "$csv.summary.json") { throw 'Closed current day' }
    Close-LiteWardenArchives $dir '2026-01-02' 1
    if ((Get-Content "$csv.summary.json" -Raw | ConvertFrom-Json).samples -lt 2) { throw 'Missing archive' }
    'Process attribution, CPU, session isolation, idle sampling and midnight rollover passed'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
