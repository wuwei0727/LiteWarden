# 前台回归，仅在用户允许切换前台窗口时运行。先执行 cargo test -p litewarden --lib。
param([ValidateRange(1, 20)][int]$Rounds = 3, [switch]$CheckPopup)
$ErrorActionPreference = 'Stop'
$test = Get-ChildItem "$PSScriptRoot\..\..\target\debug\deps\litewarden_lib-*.exe" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$test -or !(& $test.FullName --list | Select-String 'inspect_browser_focus_worker: test')) {
    throw 'Build litewarden library tests first'
}
$session = "lw-focus-$([guid]::NewGuid().ToString('N'))"
$oldWindow = $env:LW_TEST_HWND
$oldField = $env:LW_TEST_FIELD
function Get-ChromeWindows {
    (slipwing desktop list-windows --app chrome | ConvertFrom-Json).data
}
$existing = @(Get-ChromeWindows | ForEach-Object { $_.id })
try {
    slipwing browser --session $session --headed open https://github.com/login | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot open isolated test session' }
    $deadline = [DateTime]::UtcNow.AddSeconds(4)
    do {
        $window = @(Get-ChromeWindows | Where-Object {
            $_.id -notin $existing -and $_.title -match 'GitHub' -and $_.is_focused
        })
        if ($window.Count -eq 1) { break }
        Start-Sleep -Milliseconds 120
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($window.Count -ne 1) { throw 'Isolated GitHub window is not foreground' }
    $env:LW_TEST_HWND = $window[0].id.Substring(2)
    for ($i = 1; $i -le $Rounds; $i++) {
        foreach ($field in 'username','password') {
            $selector = if ($field -eq 'username') { '#login_field' } else { '#password' }
            slipwing browser --session $session click $selector | Out-Null
            if ($LASTEXITCODE) { throw "Cannot focus $field" }
            $env:LW_TEST_FIELD = $field
            & $test.FullName inspect_browser_focus_worker --ignored --nocapture
            if ($LASTEXITCODE) { throw "Focus probe failed on round $i ($field)" }
            if ($CheckPopup) {
                # 探测控件成功不代表浮窗显示，只读窗口元数据，不采集账号。
                Start-Sleep -Milliseconds 800
                $popup = @((slipwing desktop list-windows --app litewarden | ConvertFrom-Json).data |
                    Where-Object { $_.title -eq 'LiteWarden 账号建议' -and $_.visible -and !$_.minimized })
                if ($popup.Count -ne 1) { throw "No visible popup on round $i ($field)" }
            }
        }
    }
} finally {
    $env:LW_TEST_HWND = $oldWindow
    $env:LW_TEST_FIELD = $oldField
    slipwing browser --session $session close | Out-Null
}
