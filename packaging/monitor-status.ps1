param(
    [switch]$Start,
    [string]$Directory = (Join-Path $env:LOCALAPPDATA 'LiteWarden-Monitor'),
    [ValidateRange(1,86400)][int]$DurationSeconds = 86400,
    [ValidateRange(1,600)][int]$IntervalSeconds = 60
)
$ErrorActionPreference = 'Stop'
$liveFile = Join-Path $Directory 'live.json'
$continuous = Test-Path -LiteralPath $liveFile
$stateFile = if ($continuous) { $liveFile } else { Join-Path $Directory 'current.json' }
$state = if (Test-Path -LiteralPath $stateFile) { Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json }
$running = if ($state) {
    $process = Get-Process -Id $state.pid -ErrorAction SilentlyContinue
    $process -and $process.StartTime.ToFileTimeUtc().ToString() -eq $state.started
}
if ($Start -and !$running -and $continuous) {
    Start-ScheduledTask -TaskName ('LiteWarden-Monitor-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    return
}
if ($Start -and !$running) {
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    $file = Join-Path (Resolve-Path $Directory) ("litewarden-" + (Get-Date -Format yyyyMMdd-HHmmss-fff) + ".csv")
    $worker = Join-Path $PSScriptRoot 'monitor-litewarden.ps1'
    $arguments = '-NoProfile -NonInteractive -File "{0}" -OutputFile "{1}" -DurationSeconds {2} -IntervalSeconds {3}' -f $worker,$file,$DurationSeconds,$IntervalSeconds
    $process = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $arguments -WindowStyle Hidden -RedirectStandardError "$file.err" -PassThru
    $state = [pscustomobject]@{pid=$process.Id; started=$process.StartTime.ToFileTimeUtc().ToString(); file=$file; interval=$IntervalSeconds; duration=$DurationSeconds}
    $state | ConvertTo-Json | Set-Content -LiteralPath $stateFile
    for ($i=0; $i -lt 50 -and !(Test-Path -LiteralPath $file); $i++) { Start-Sleep -Milliseconds 100 }
    $running = !$process.HasExited
}
if (!$state) { throw 'No monitor found. Run with -Start.' }
if (!(Test-Path -LiteralPath $state.file)) { throw "Missing samples. See $($state.file).err" }
$rows = @(Import-Csv -LiteralPath $state.file | Where-Object { $_.privateMiB -ne $null })
if (!$rows.Count) { throw 'Waiting for first complete sample' }
$last = $rows[-1]
$gaps = 0
for ($i=1; $i -lt $rows.Count; $i++) {
    if (([datetimeoffset]$rows[$i].utc - [datetimeoffset]$rows[$i-1].utc).TotalSeconds -gt 2 * $state.interval) { $gaps++ }
}
$active = @($rows | Where-Object rootIds)
$age = ([datetimeoffset]::UtcNow - [datetimeoffset]$last.utc).TotalSeconds
[pscustomobject]@{
    status = if ($running) { if ($age -gt 2*$state.interval) {'stalled'} else {'running'} } elseif (Test-Path -LiteralPath "$($state.file).summary.json") {'finished'} else {'interrupted'}
    samples = $rows.Count
    initialSecondsMissing = [math]::Floor([double]$rows[0].elapsed)
    gaps = $gaps
    missingProcessSamples = $rows.Count - $active.Count
    rootIds = @($active.rootIds | Select-Object -Unique)
    elapsedSeconds = if ($continuous) {
        [math]::Round(([datetimeoffset]$last.utc - [datetimeoffset]$rows[0].utc).TotalSeconds,2)
    } else { $last.elapsed }
    latestUtc = $last.utc
    latestPrivateMiB = $last.privateMiB
    averageCpuPercent = ($active | Where-Object cpuPercent | Measure-Object cpuPercent -Average).Average
    file = $state.file
    continuous = $continuous
    activeBuilds = @($state.versions.psobject.Properties.Name | Where-Object { $_ -and $_ -ne 'All' }) -join ', '
    versions = $state.versions
}
