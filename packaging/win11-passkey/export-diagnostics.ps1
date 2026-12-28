# Standalone: run without arguments to create a local report on the desktop.
[CmdletBinding()]
param([switch]$Stdout, [string]$OutputFile)
$ErrorActionPreference = 'Stop'
function Get-Report {
    'LiteWarden diagnostics / UTC / last 30 days'
    $cutoff = [DateTime]::UtcNow.AddDays(-30)
    try {
        $pkg = Get-AppxPackage -Name com.litewarden.app | Select-Object -First 1
        if ($pkg) { "MSIX $([version]$pkg.Version)" }
    } catch { 'Package information unavailable' }
    "Windows build $([Environment]::OSVersion.Version.Build)"
    '--- Windows application faults (latest 20) ---'
    $query = "*[System[(EventID=1000 or EventID=1002) and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data='litewarden.exe']]"
    try {
        $events = @(Get-WinEvent -LogName Application -FilterXPath $query -MaxEvents 20 -ErrorAction Stop)
        foreach ($event in $events) {
            $values = @{}
            foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) {
                $values[$item.GetAttribute('Name')] = $item.InnerText
            }
            $module = $values.ModuleName
            if ($module -notin 'uiautomationcore.dll','litewarden.exe','ntdll.dll','kernelbase.dll','ucrtbase.dll','webview2loader.dll','combase.dll','msedge.dll','ole32.dll') { $module='other' }
            $version = $values.AppVersion
            if ($version -notmatch '^[0-9]{1,5}(\.[0-9]{1,5}){1,3}$') { $version='unknown' }
            $code = $values.ExceptionCode
            if ($code -notmatch '^[0-9A-Fa-f]{8}$') { $code='unknown' }
            $offset = $values.FaultingOffset
            if ($offset -notmatch '^[0-9A-Fa-f]{1,16}$') { $offset='unknown' }
            $date = $event.TimeCreated.ToUniversalTime().ToString('u')
            "$date event=$($event.Id) version=$version module=$module exception=$code offset=$offset"
        }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 'No matching events' }
        else { 'Windows event log unavailable' }
    }
    # Never copy arbitrary log lines. Validate the complete fixed event schema again.
    $dir = Join-Path $env:APPDATA 'com.litewarden.app\diagnostics'
    $pattern = '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z [0-9]{1,5}(\.[0-9]{1,5}){2} (Started|ExitUnconfirmed|CleanExit|UpdateExit|FrontendError|FocusProbe|SuggestionsShown|FillRequested|SyncRequested|VaultLocked|Panic( \+[0-9a-f]{1,8}){0,32})\z'
    foreach ($file in 'session.previous','session.log','session-dev.previous','session-dev.log') {
        $path = Join-Path $dir $file
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        "--- $file ---"
        try {
            $item = Get-Item -LiteralPath $path
            if ($item.Length -gt 32768 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            foreach ($line in (Get-Content -LiteralPath $path -Tail 100)) {
                if ($line -cmatch $pattern -and [datetimeoffset]$line.Substring(0,24) -gt $cutoff) { $line }
            }
        } catch { 'Session data unavailable' }
    }
}
$report = Get-Report
if ($Stdout) { $report; return }
if (!$OutputFile) {
    $OutputFile = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) ("LiteWarden-diagnostics-{0}.txt" -f (Get-Date -Format yyyyMMdd-HHmmss))
}
$report | Out-File -LiteralPath $OutputFile -Encoding utf8 -NoClobber
Write-Output "Saved: $OutputFile"
