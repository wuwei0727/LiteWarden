param(
    [Parameter(Mandatory)][string]$OutputFile,
    [ValidateRange(1,86400)][int]$DurationSeconds = 86400,
    [ValidateRange(1,600)][int]$IntervalSeconds = 60
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputFile) { throw 'Choose a new output file' }
$clock = [Diagnostics.Stopwatch]::StartNew()
$previous = @{}
$last = 0
do {
    $now = $clock.Elapsed.TotalSeconds
    $all = @(Get-CimInstance Win32_Process -Filter "Name='litewarden.exe' OR Name='msedgewebview2.exe'" -Property Name,ProcessId,ParentProcessId,CreationDate,PrivatePageCount,KernelModeTime,UserModeTime,SessionId)
    $roots = @($all | Where-Object { $_.Name -eq 'litewarden.exe' -and $_.SessionId -eq [Diagnostics.Process]::GetCurrentProcess().SessionId })
    $tree = @{}
    foreach ($p in $roots) { $tree[$p.ProcessId] = $p }
    do {
        $count = $tree.Count
        foreach ($p in $all) {
            if ($tree.ContainsKey($p.ParentProcessId) -and $p.CreationDate -ge $tree[$p.ParentProcessId].CreationDate) {
                $tree[$p.ProcessId] = $p
            }
        }
    } while ($count -lt $tree.Count)
    $current = @{}
    $delta = 0.0
    $bytes = 0.0
    foreach ($p in $tree.Values) {
        $key = "$($p.ProcessId)-$($p.CreationDate.Ticks)"
        $bytes += $p.PrivatePageCount
        $current[$key] = ($p.KernelModeTime + $p.UserModeTime) / 1e7
        if ($previous.ContainsKey($key)) { $delta += $current[$key] - $previous[$key] }
    }
    [pscustomobject]@{
        utc = [DateTime]::UtcNow.ToString('o')
        elapsed = [math]::Round($now,2)
        rootIds = $roots.ProcessId -join ','
        processes = $tree.Count
        privateMiB = [math]::Round($bytes / 1MB,2)
        cpuPercent = if ($previous.Count -and $tree.Count) { [math]::Round(100 * $delta / ($now - $last) / [Environment]::ProcessorCount,3) }
    } | Export-Csv -LiteralPath $OutputFile -Append -NoTypeInformation
    $previous = $current
    $last = $now
    if ($now -ge $DurationSeconds) { break }
    $wait = [math]::Min($DurationSeconds,$now + $IntervalSeconds) - $clock.Elapsed.TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([math]::Ceiling(1000 * $wait)) }
} while ($true)
$rows = @(Import-Csv -LiteralPath $OutputFile)
$gaps = 0
for ($i = 1; $i -lt $rows.Count; $i++) {
    if (([datetimeoffset]$rows[$i].utc - [datetimeoffset]$rows[$i-1].utc).TotalSeconds -gt 2 * $IntervalSeconds) { $gaps++ }
}
$active = @($rows | Where-Object rootIds)
$memory = $active | Measure-Object privateMiB -Minimum -Maximum -Average
$cpu = $active | Where-Object { $_.cpuPercent -ne '' } | Measure-Object cpuPercent -Maximum -Average
[pscustomobject]@{
    startUtc = $rows[0].utc
    endUtc = $rows[-1].utc
    samples = $rows.Count
    missingProcessSamples = $rows.Count - $active.Count
    gapsOverTwoIntervals = $gaps
    rootHistory = @($active.rootIds | Select-Object -Unique)
    minPrivateMiB = $memory.Minimum
    peakPrivateMiB = $memory.Maximum
    averagePrivateMiB = $memory.Average
    averageCpuPercent = $cpu.Average
    peakCpuPercent = $cpu.Maximum
} | ConvertTo-Json | Set-Content -LiteralPath "$OutputFile.summary.json" -Encoding utf8
