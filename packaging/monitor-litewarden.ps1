[CmdletBinding(DefaultParameterSetName='Once')]
param(
    [Parameter(Mandatory,ParameterSetName='Once')][string]$OutputFile,
    [Parameter(ParameterSetName='Once')][ValidateRange(1,86400)][int]$DurationSeconds = 86400,
    [Parameter(Mandatory,ParameterSetName='Continuous')][string]$Directory,
    [ValidateRange(1,600)][int]$IntervalSeconds = 60
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/monitor-common.ps1"
$continuous = $PSCmdlet.ParameterSetName -eq 'Continuous'
if ($continuous) {
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    $lock = [IO.File]::Open((Join-Path $Directory 'worker.lock'),'OpenOrCreate','ReadWrite','None')
} elseif (Test-Path -LiteralPath $OutputFile) {
    throw 'Choose a new output file'
}
try {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $previous = @{}
    $last = 0
    $day = ''
    do {
        $now = $clock.Elapsed.TotalSeconds
        $all = @(Get-CimInstance Win32_Process -Filter "Name='litewarden.exe' OR Name='msedgewebview2.exe'" -Property Name,ProcessId,ParentProcessId,CreationDate,PrivatePageCount,KernelModeTime,UserModeTime,SessionId,ExecutablePath -OperationTimeoutSec 20)
        $measurement = Measure-LiteWardenProcesses $all $session $previous ($now - $last)
        $stamp = [datetimeoffset]::Now
        $today = $stamp.ToString('yyyy-MM-dd')
        if ($continuous -and $day -ne $today) {
            Close-LiteWardenArchives $Directory $today $IntervalSeconds
            $day = $today
        }
        foreach ($kind in $measurement.samples.Keys) {
            if (!$continuous -and $kind -ne 'All') { continue }
            $file = if ($continuous) { Join-Path $Directory "daily-$day-$kind.csv" } else { $OutputFile }
            $row = [ordered]@{ utc=$stamp.UtcDateTime.ToString('o'); elapsed=[math]::Round($now,2) }
            $row += $measurement.samples[$kind]
            [pscustomobject]$row | Export-Csv -LiteralPath $file -Append -NoTypeInformation
        }
        if ($continuous) {
            $state = @{
                pid=$PID; started=(Get-Process -Id $PID).StartTime.ToFileTimeUtc().ToString()
                interval=$IntervalSeconds; duration=0; file=(Join-Path $Directory "daily-$day-All.csv")
                versions=$measurement.samples
            }
            $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$Directory/live.tmp"
            [IO.File]::Move("$Directory/live.tmp","$Directory/live.json",$true)
        }
        $previous = $measurement.previous
        $last = $now
        if (!$continuous -and $now -ge $DurationSeconds) { break }
        $next = if ($continuous) { $now + $IntervalSeconds } else { [math]::Min($DurationSeconds,$now+$IntervalSeconds) }
        $wait = $next - $clock.Elapsed.TotalSeconds
        if ($wait -gt 0) { Start-Sleep -Milliseconds ([math]::Ceiling(1000 * $wait)) }
    } while ($true)
    Complete-LiteWardenDay $OutputFile $IntervalSeconds
} catch {
    if ($continuous) {
        $line = $_.InvocationInfo.ScriptLineNumber
        $code = $_.Exception.GetType().Name
        "$(Get-Date -Format o) $code line $line" | Add-Content -LiteralPath "$Directory/monitor-errors.log"
    }
    throw
} finally {
    if ($continuous) { $lock.Dispose() }
}
