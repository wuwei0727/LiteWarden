param(
    [switch]$Foreground,
    [ValidateSet('Chrome','Edge','Firefox')][string]$Browser = 'Chrome'
)
$exe = switch ($Browser) {
    'Chrome' { "$env:ProgramFiles/Google/Chrome/Application/chrome.exe" }
    'Edge' { "${env:ProgramFiles(x86)}/Microsoft/Edge/Application/msedge.exe" }
    'Firefox' { "$env:ProgramFiles/Mozilla Firefox/firefox.exe" }
}
$processName = [IO.Path]::GetFileNameWithoutExtension($exe)
if (!(Test-Path -LiteralPath $exe)) { throw "Browser unavailable $Browser" }
# The default run checks fixtures only. -Foreground additionally runs Windows UIA.
$ErrorActionPreference = 'Stop'
$session = 'lw-' + [guid]::NewGuid().ToString('N')
function Invoke-FixtureBrowser {
    $result = & slipwing browser --session $session @args
    if ($LASTEXITCODE) { throw "Slipwing failed on $($args[0])" }
    $result
}
$profile = Join-Path $env:TEMP $session
$previousWindow = $env:LW_TEST_HWND
$previousUrl = $env:LW_TEST_URL
try {
    if ($Foreground) {
        Add-Type -AssemblyName UIAutomationClient
        $messages = cargo test -p litewarden --lib --no-run --message-format=json
        if ($LASTEXITCODE) { throw 'Test build failed' }
        $test = $messages | ForEach-Object { ConvertFrom-Json $_ } | Where-Object { $_.target.name -eq 'litewarden_lib' -and $_.executable } | Select-Object -Last 1 -ExpandProperty executable
        if (!$test) { throw 'Missing test executable' }
    }
    if ($Browser -eq 'Firefox') {
        $flags = @('--engine','firefox','--executable-path',$exe)
        if ($Foreground) { $flags += '--headed' }
        $null = Invoke-FixtureBrowser @flags open about:blank
    } elseif ($Foreground) {
        $null = Start-Process -FilePath $exe -ArgumentList "--user-data-dir=`"$profile`" --remote-debugging-port=0 --no-first-run --no-default-browser-check --disable-sync --disable-background-networking --force-renderer-accessibility about:blank"
        $portFile = Join-Path $profile DevToolsActivePort
        for ($i=0; $i -lt 80 -and !(Test-Path $portFile); $i++) { Start-Sleep -Milliseconds 100 }
        $null = Invoke-FixtureBrowser --pin-tab connect (Get-Content $portFile -First 1)
    } else {
        $null = Invoke-FixtureBrowser --executable-path $exe open about:blank
    }
    $agent = Invoke-FixtureBrowser eval 'navigator.userAgent'
    $marker = switch ($Browser) { 'Chrome' {'Chrome/'} 'Edge' {'Edg/'} 'Firefox' {'Firefox/'} }
    if ($agent -notlike "*$marker*") { throw "Unexpected browser $agent" }
    Write-Output "$Browser $agent"
    foreach ($site in 'lw-second.test','lw-regression.test') {
        $null = Invoke-FixtureBrowser network route "https://$site/**" --body '{}'
        foreach ($kind in 'login','frame','single','six') {
            $env:LW_TEST_URL = "https://$site/$kind"
            $null = Invoke-FixtureBrowser open $env:LW_TEST_URL
            $login = $kind -in 'login','frame'
            $script = @"
(async () => {
 const kind = '$kind';
 document.title = '$session';
 document.body.innerHTML = '';
 let doc = document;
 if (kind === 'frame') {
   const frame = document.createElement('iframe');
   frame.width = 600; frame.height = 300;
   document.body.append(frame);
   doc = frame.contentDocument;
 }
 await new Promise(r => setTimeout(r, 80));
 if (kind === 'login' || kind === 'frame') {
   doc.body.innerHTML = '<style>input{display:block;width:280px;height:36px;margin:10px}</style><form><div><input id=email aria-label=Username autocomplete=username></div><div><input type=password aria-label=Password id=pwd autocomplete=current-password></div></form><div>' + '<input>'.repeat(40) + '</div>';
   const update = () => document.title = 'LiteWardenPair:' + doc.querySelector('#email').value.length + ':' + doc.querySelector('#pwd').value.length + ':' + doc.activeElement.id + ':$session';
   doc.oninput = update;
   doc.querySelector('#pwd').focus(); update();
 } else {
   const n = kind === 'six' ? 6 : 1;
   doc.body.innerHTML = '<h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app</p>' + '<input autocomplete=one-time-code inputmode=numeric>'.repeat(n);
   doc.querySelectorAll('input').forEach(el => {
     el.setAttribute('aria-label','Authentication code from authenticator app');
     el.maxLength = 6/n; el.style.cssText = 'height:40px;margin:4px;width:' + 240/n + 'px';
   });
   doc.querySelector('input').focus();
 }
  if (doc.activeElement !== (doc.querySelector('#pwd') || doc.querySelector('input'))) throw Error('fixture focus failed');
 return doc.querySelectorAll('input').length;
})()
"@
            $count = Invoke-FixtureBrowser eval $script
            $expected = if ($login) {42} elseif ($kind -eq 'six') {6} else {1}
            if ([int]$count -ne $expected) { throw "Bad fixture $kind" }
            if (!$Foreground) { Write-Output "Fixture only $site $kind"; continue }
            Start-Sleep -Milliseconds 350
            $windows = @(Get-Process -Name $processName | Where-Object MainWindowTitle -Like "*$session*")
            if ($windows.Count -ne 1) { throw 'Cannot identify isolated window' }
            $env:LW_TEST_HWND = $windows[0].MainWindowHandle.ToString()
            $root = [Windows.Automation.AutomationElement]::FromHandle($windows[0].MainWindowHandle)
            $label = if ($login) {'Password'} else {'Authentication code from authenticator app'}
            $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,$label)
            $root.FindFirst([Windows.Automation.TreeScope]::Descendants,$condition).SetFocus()
            Start-Sleep -Milliseconds 200
            $case = if ($login) {'chrome_password_first'} else {'isolated_browser_form'}
            & $test $case --ignored
            if ($LASTEXITCODE) { throw "UIA failure $site $kind" }
            $values = Invoke-FixtureBrowser eval "Array.from((document.querySelector('iframe')?.contentDocument || document).querySelectorAll('input'),x=>x.value).filter(Boolean).join('|')"
            $wanted = if ($login) {'"demo@example.test|demo-test"'} elseif ($kind -eq 'six') {'"1|2|3|4|5|6"'} else {'"123456"'}
            if ($values -ne $wanted) { throw "Readback mismatch $site $kind" }
            Write-Output "Readback passed $site $kind"
        }
    }
} finally {
    $env:LW_TEST_HWND = $previousWindow
    $env:LW_TEST_URL = $previousUrl
    & slipwing browser --session $session close
    if ($Foreground) {
        Get-CimInstance Win32_Process -Filter "Name='$processName.exe'" | Where-Object { $_.CommandLine -like "*$profile*" } | ForEach-Object {
            $p = Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue
            if ($p -and $p.MainWindowHandle) { $null = $p.CloseMainWindow() }
        }
    }
}
