# Only query the executable path for LiteWarden roots, never browser command lines.
function Get-LiteWardenKind([string]$Path) {
    switch -Regex ($Path) {
        '[\\/]WindowsApps[\\/]com\.litewarden\.app_[^\\/]+[\\/]litewarden\.exe$' { return 'MSIX' }
        '[\\/]debug[\\/]litewarden\.exe$' { return 'Dev' }
        '[\\/]release[\\/]litewarden\.exe$' { return 'Release' }
        default { return 'Unknown' }
    }
}

function Get-LiteWardenPath([int]$ProcessId) {
    # CIM may omit ExecutablePath for elevated processes. Request limited query access only.
    if (-not ('LiteWardenMonitor.Image' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
namespace LiteWardenMonitor {
    public static class Image {
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint rights, bool inherit, int id);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder buffer, ref int length);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        public static string Find(int id) {
            var handle = OpenProcess(0x1000, false, id);
            if (handle == IntPtr.Zero) return "";
            try {
                int length = 32768;
                var buffer = new StringBuilder(length);
                return QueryFullProcessImageName(handle, 0, buffer, ref length) ? buffer.ToString() : "";
            } finally { CloseHandle(handle); }
        }
    }
}
"@
    }
    [LiteWardenMonitor.Image]::Find($ProcessId)
}

function Measure-LiteWardenProcesses($Processes, [int]$Session, [hashtable]$Previous, [double]$Seconds) {
    $owners = @{}
    $groups = @{ All = @() }
    foreach ($p in $Processes) {
        if ($p.Name -ne 'litewarden.exe' -or $p.SessionId -ne $Session) { continue }
        $path = $p.ExecutablePath
        if (!$path) { $path = Get-LiteWardenPath $p.ProcessId }
        $kind = Get-LiteWardenKind $path
        $owners[$p.ProcessId] = $kind
        $groups[$kind] += @($p)
        $groups.All += $p
    }
    do {
        $count = $owners.Count
        foreach ($p in $Processes) {
            if ($p.Name -ne 'msedgewebview2.exe' -or $p.SessionId -ne $Session -or $owners.ContainsKey($p.ProcessId)) { continue }
            $kind = $owners[$p.ParentProcessId]
            if (!$kind) { continue }
            $parent = $groups[$kind].Where({ $_.ProcessId -eq $p.ParentProcessId },'First')[0]
            if ($p.CreationDate -lt $parent.CreationDate) { continue }
            $owners[$p.ProcessId] = $kind
            $groups[$kind] += $p
            $groups.All += $p
        }
    } while ($count -lt $owners.Count)

    $current = @{}
    $samples = @{}
    foreach ($kind in $groups.Keys) {
        $delta = 0.0
        $bytes = 0.0
        $matched = $false
        foreach ($p in $groups[$kind]) {
            $key = "$($p.ProcessId)-$($p.CreationDate.Ticks)"
            $bytes += $p.PrivatePageCount
            $current[$key] = ($p.KernelModeTime + $p.UserModeTime) / 1e7
            if ($Previous.ContainsKey($key)) {
                $matched = $true
                $delta += $current[$key] - $Previous[$key]
            }
        }
        $roots = @($groups[$kind] | Where-Object Name -eq 'litewarden.exe')
        $samples[$kind] = [ordered]@{
            rootIds = $roots.ProcessId -join ','
            processes = $groups[$kind].Count
            privateMiB = [math]::Round($bytes / 1MB,2)
            cpuPercent = if ($matched -and $Seconds -gt 0) { [math]::Round(100 * $delta / $Seconds / [Environment]::ProcessorCount,3) }
        }
    }
    @{ previous = $current; samples = $samples }
}

function Complete-LiteWardenDay([string]$OutputFile, [int]$IntervalSeconds) {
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
}

function Close-LiteWardenArchives([string]$Directory, [string]$Day, [int]$IntervalSeconds) {
    foreach ($file in Get-ChildItem -LiteralPath $Directory -Filter 'daily-*.csv' -File) {
        if ($file.Name -match '^daily-(\d{4}-\d{2}-\d{2})-(All|Dev|Release|MSIX|Unknown)\.csv$' -and
            $Matches[1] -lt $Day -and !(Test-Path -LiteralPath "$($file.FullName).summary.json")) {
            Complete-LiteWardenDay $file.FullName $IntervalSeconds
        }
    }
    Remove-LiteWardenExpiredSamples $Directory $Day
}
function Remove-LiteWardenExpiredSamples([string]$Directory,[string]$Day,[long]$Limit=32MB) {
    $cutoff = [datetime]::ParseExact($Day,'yyyy-MM-dd',$null).AddDays(-29).ToString('yyyy-MM-dd')
    $bytes = 0L
    foreach ($file in (Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name -Descending)) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        if ($file.Name -notmatch '^daily-(\d{4}-\d\d-\d\d)-(All|Dev|Release|MSIX|Unknown)\.csv(\.summary\.json)?$') {continue}
        $date = $Matches[1]
        if ($date -lt $Day -and ($date -lt $cutoff -or $bytes+$file.Length -gt $Limit)) {
            Remove-Item -LiteralPath $file.FullName -ErrorAction Continue
        } else { $bytes += $file.Length }
    }
}
