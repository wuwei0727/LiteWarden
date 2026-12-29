param([switch]$Foreground,[ValidateSet("Chrome","Edge")][string]$Browser="Chrome")
$ErrorActionPreference="Stop"
if (!$Foreground){throw "Use -Foreground to run in an isolated browser window."}
$session="LW-Metadata-"+[guid]::NewGuid().ToString("N")
$profile=Join-Path $env:TEMP $session
$exe=if ($Browser -eq 'Edge') {"${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"} else {"$env:ProgramFiles\Google\Chrome\Application\chrome.exe"}
$bin=cargo test -p litewarden --lib --no-run --message-format=json | ForEach-Object { ConvertFrom-Json $_ } | Where-Object { $_.target.name -eq "litewarden_lib" -and $_.executable } | Select-Object -Last 1 -ExpandProperty executable
if ($LASTEXITCODE -or !$bin) {throw "Test build failed"}
$prev=$env:LW_TEST_HWND
$window=$null
New-Item -ItemType Directory -Path $profile | Out-Null
try {
    $page=Join-Path $profile "test.html"
    @"
<!doctype html><title>$session</title>
<style>input{display:block;width:260px;height:34px;margin:10px}</style>
<form>
<input type=email aria-label="Contact" id=a>
<input type=tel aria-label="Contact" id=b>
<input type=text name=user_name aria-label="ID" id=c>
<input type=password aria-label="Password" id=d>
<input type=text name=phone_confirm aria-label="Code" id=e>
<input type=email aria-label="Newsletter" id=f>
<input type=text name=username aria-label="Verification code" id=g>
<input type=tel name=otp maxlength=6 aria-label="Number" id=h>
<input type=email name=newsletter aria-label="Contact" id=i>
</form>
"@ | Set-Content -LiteralPath $page
    Start-Process -FilePath $exe -ArgumentList "--user-data-dir=`"$profile`" --no-first-run --no-default-browser-check --disable-sync --disable-background-networking `"$page`""
    for ($i=0;$i -lt 60;$i++){
        Start-Sleep -Milliseconds 200
        $window=Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) | Where-Object MainWindowTitle -like "$session*"
        if ($window){break}
    }
    if (!$window){throw "Cannot find isolated browser"}
    $env:LW_TEST_HWND=$window.MainWindowHandle.ToString()
    Start-Sleep -Milliseconds 2500
    $null=slipwing desktop focus-window --headed --title $session
    if ($LASTEXITCODE){throw "Cannot focus isolated window"}
    Start-Sleep -Milliseconds 300
    & $bin isolated_form_metadata --ignored --nocapture
    if ($LASTEXITCODE){throw "Field recognition failed"}
} finally {
    $env:LW_TEST_HWND=$prev
    if ($window -and !$window.HasExited -and $window.MainWindowTitle -like "$session*") {
        $null=$window.CloseMainWindow()
        if ($window.WaitForExit(5000) -and (Resolve-Path -LiteralPath $profile).Path -eq (Join-Path $env:TEMP $session)) {
            Remove-Item -LiteralPath $profile -Recurse -Force
        }
    }
}
