param(
    [switch]$Foreground,
    [switch]$Extended,
    [switch]$CrossOnly,
    [ValidateSet('horizontal','dialog','switch')][string]$LoginCase,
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
$fixtureServer = $null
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
    $pin = ''
    if ($Foreground -and ($Extended -or $CrossOnly)) {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=localhost", [Security.Cryptography.RSA]::Create(2048),
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $cert = $request.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-1),[DateTimeOffset]::Now.AddMinutes(5))
        $spki = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert).ExportSubjectPublicKeyInfo()
        $pin = '--ignore-certificate-errors-spki-list=' + [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData($spki))
    }
    $direct = $Foreground -and $CrossOnly -and $Browser -ne 'Firefox'
    if (!$direct) {
        if ($Browser -eq 'Firefox') {
            $flags = @('--engine','firefox','--executable-path',$exe)
            if ($Foreground) { $flags += '--headed' }
            if ($Extended -or $CrossOnly) { $flags += '--ignore-https-errors' }
            $null = Invoke-FixtureBrowser @flags open about:blank
        } elseif ($Foreground) {
            $null = Start-Process -FilePath $exe -ArgumentList "--user-data-dir=`"$profile`" --remote-debugging-port=0 --no-first-run --no-default-browser-check --disable-sync --disable-background-networking --force-renderer-accessibility $pin about:blank"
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
    }
    $sites = 'lw-second.test','lw-regression.test'
    $cases = 'enroll','reset-password','login','frame','single','six'
    if ($Extended -or $CrossOnly) {
        $sites = @('lw-regression.test')
        $cases = 'horizontal','dialog','switch','cross'
        if ($CrossOnly) { $cases = @('cross') }
    }
    if ($LoginCase) {
        $sites = @('lw-regression.test')
        $cases = @($LoginCase)
    }
    foreach ($site in $sites) {
        if (!$CrossOnly) { $null = Invoke-FixtureBrowser network route "https://$site/**" --body '{}' }
        foreach ($kind in $cases) {
            $env:LW_TEST_URL = "https://$site/$kind"
            if ($kind -ne 'cross') { $null = Invoke-FixtureBrowser open $env:LW_TEST_URL }
            if ($kind -eq 'cross') {
                if (!$Foreground) { continue }
                # A real loopback frame exposes both origins to UIA even with Chromium site isolation.
                $start = [Diagnostics.ProcessStartInfo]::new('node','-')
                $start.UseShellExecute = $false
                $start.RedirectStandardInput = $true
                $start.RedirectStandardOutput = $true
                $start.CreateNoWindow = $true
                $fixtureServer = [Diagnostics.Process]::Start($start)
                $fixtureServer.StandardInput.WriteLine(@"
const https = require('node:https');
const opts = {pfx: Buffer.from('$([Convert]::ToBase64String($cert.Export("Pfx")))','base64'),passphrase:''};
function serve(body, ready) {
  const server=https.createServer(opts,(req,res)=>{
    res.writeHead(200,{'Content-Type':'text/html'});
    res.end(body);
  });
  server.listen(0,'127.0.0.1',()=>ready('https://127.0.0.1:'+server.address().port));
}
serve('<input autofocus type=password aria-label=LWGuardField>', child =>
  serve('<title>LW-Frame-Guard-$session</title><iframe src="'+child+'"></iframe>', console.log));
setTimeout(()=>process.exit(),90000);
"@)
                $fixtureServer.StandardInput.Close()
                $cert.Dispose()
                $url = $fixtureServer.StandardOutput.ReadLine()
                if ($url -notmatch '^https://127[.]0[.]0[.]1:[0-9]+$') { throw 'Loopback fixture failed' }
                if ($direct) {
                    $null = Start-Process -FilePath $exe -ArgumentList "--user-data-dir=`"$profile`" --no-first-run --no-default-browser-check --disable-sync --disable-background-networking --force-renderer-accessibility $pin $url"
                } else {
                    $null = Invoke-FixtureBrowser open $url
                }
                for ($i = 0; $i -lt 125; $i++) {
                    Start-Sleep -Milliseconds 200
                    $windows = @(Get-Process -Name $processName | Where-Object MainWindowTitle -Like "*$session*")
                    if ($windows.Count -eq 1) { break }
                }
                if ($windows.Count -ne 1) { throw 'Cannot identify isolated window' }
                $env:LW_TEST_HWND = $windows[0].MainWindowHandle.ToString()
                $root = [Windows.Automation.AutomationElement]::FromHandle($windows[0].MainWindowHandle)
                $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,'LWGuardField')
                for ($i = 0; $i -lt 60; $i++) {
                    $field = $root.FindFirst([Windows.Automation.TreeScope]::Descendants,$condition)
                    if ($field) { break }
                    Start-Sleep -Milliseconds 200
                }
                if (!$field) { throw 'Missing cross-origin password field' }
                $field.SetFocus()
                Start-Sleep -Milliseconds 200
                & $test isolated_cross_origin_frame --ignored
                if ($LASTEXITCODE) { throw 'Cross-origin check failed' }
                Write-Output 'Cross-origin check passed'
                continue
            }
            $login = $kind -notin 'six','single'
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
 if (kind !== 'six' && kind !== 'single') {
   doc.body.innerHTML = '<style>input{display:block;width:280px;height:36px;margin:10px}</style><form><div><input id=email aria-label=Username autocomplete=username></div><div><input type=password aria-label=Password id=pwd autocomplete=current-password></div></form><div>' + '<input>'.repeat(40) + '</div>';
   if (kind === 'enroll') {
     const prefix = '$site' === 'lw-second.test' ? 'Signup-' : 'create_account_';
     if ('$site' === 'lw-regression.test') doc.querySelector('form').setAttribute('aria-label','Registration');
     doc.querySelector('#email').setAttribute('aria-label','Email address');
     doc.querySelector('#email').id = prefix + 'EmailField';
     doc.querySelector('#pwd').autocomplete = 'new-password';
     doc.querySelector('#pwd').id = prefix + 'PasswordField';
   } else if (kind === 'reset-password') {
     doc.querySelector('#email').setAttribute('aria-label','Reset code');
     doc.querySelector('#email').id = 'resetCode';
     doc.querySelector('#pwd').autocomplete = 'new-password';
     doc.querySelector('#pwd').setAttribute('aria-label','New password');
   }
   if (kind === 'horizontal') {
     const form = doc.querySelector('form');
     form.replaceChildren(...form.querySelectorAll('input'));
     form.querySelectorAll('input').forEach(el => el.style.display = 'inline-block');
     if (doc.querySelector('#email').offsetTop !== doc.querySelector('#pwd').offsetTop) throw Error('fields wrapped');
   }
   if (kind === 'dialog') {
     const form = doc.querySelector('form');
     const dialog = doc.createElement('div');
     dialog.setAttribute('role','dialog');
     dialog.innerHTML = form.innerHTML;
     form.replaceWith(dialog);
     doc.body.prepend(doc.body.lastElementChild.firstElementChild);
   }
   if (kind === 'switch') {
     const markup = doc.body.innerHTML;
     doc.body.innerHTML = '<input aria-label=Phone autofocus>';
     doc.querySelector('input').focus();
     await new Promise(r => setTimeout(r, 100));
     doc.body.innerHTML = markup;
   }
   const update = () => document.title = 'LiteWardenPair:' + doc.querySelector('#email').value.length + ':' + doc.querySelector('#pwd').value.length + ':' + doc.activeElement.id + ':$session';
   if (kind === 'enroll') {
     doc.querySelector('input').focus();
   } else if (kind === 'reset-password') {
     doc.querySelector('#pwd').focus();
   } else {
     doc.oninput = update;
     doc.querySelector('#pwd').focus(); update();
   }
 } else {
   const n = kind === 'six' ? 6 : 1;
   doc.body.innerHTML = '<h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app</p>' + '<input autocomplete=one-time-code inputmode=numeric>'.repeat(n);
   doc.querySelectorAll('input').forEach(el => {
     el.setAttribute('aria-label','Authentication code from authenticator app');
     el.maxLength = 6/n; el.style.cssText = 'height:40px;margin:4px;width:' + 240/n + 'px';
   });
   if ('$site' === 'lw-second.test') {
     doc.body.style.cssText = 'margin:80px auto;width:380px;text-align:center;font:18px Arial';
     doc.querySelector('h1').textContent = '查看你的身份验证器应用';
     doc.querySelector('p').innerHTML = '输入身份验证器应用中为你的账户生成的当前 <b>6</b> 位验证码。';
     doc.querySelector('input').insertAdjacentHTML('beforebegin','<div>验证码：</div>');
     doc.querySelectorAll('input').forEach((el,i) =>
       el.setAttribute('aria-label', n === 1 ? '验证码' : 'Digit ' + (i+1) + ' of 6'));
   }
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
            if ($kind -in 'enroll','reset-password') {
                $focusResult = slipwing desktop focus-window --headed --title $session
                if ($LASTEXITCODE) { Write-Output ($focusResult | ConvertFrom-Json).error.code }
                if ($LASTEXITCODE) { throw 'Cannot focus isolated registration window' }
            }
            $root = [Windows.Automation.AutomationElement]::FromHandle($windows[0].MainWindowHandle)
            $label = if ($kind -eq 'enroll') {'Email address'} elseif ($kind -eq 'reset-password') {'New password'}
                     elseif ($login) {'Password'} elseif ($site -ne 'lw-second.test') {'Authentication code from authenticator app'}
                     elseif ($kind -eq 'six') {'Digit 1 of 6'} else {'验证码'}
            $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,$label)
            $focused = $false
            for ($i = 0; $i -lt 20; $i++) {
                $field = $root.FindFirst([Windows.Automation.TreeScope]::Descendants,$condition)
                if ($field) { $field.SetFocus() }
                Start-Sleep -Milliseconds 200
                if ($field -and $field.Current.HasKeyboardFocus) { $focused = $true; break }
            }
            if (!$focused) { throw "Fixture input lost foreground focus: $kind" }
            if (!$login) {
                & $test "inspect_$(if ($kind -eq 'six') {'segmented'} else {'single'})_authenticator" --ignored
                if ($LASTEXITCODE) { throw "Authenticator prompt not recognized $site $kind" }
            }
            $case = if ($kind -in 'enroll','reset-password') {'isolated_signup_password'} elseif ($login) {'chrome_password_first'} else {'isolated_browser_form'}
            & $test $case --ignored
            if ($LASTEXITCODE) { throw "UIA failure $site $kind" }
            $values = Invoke-FixtureBrowser eval "Array.from((document.querySelector('iframe')?.contentDocument || document).querySelectorAll('input'),x=>x.value).filter(Boolean).join('|')"
            $wanted = if ($kind -eq 'reset-password') {'"demo-test"'} elseif ($login) {'"demo@example.test|demo-test"'} elseif ($kind -eq 'six') {'"1|2|3|4|5|6"'} else {'"123456"'}
            if ($values -ne $wanted) { throw "Readback mismatch $site $kind" }
            Write-Output "Readback passed $site $kind"
        }
    }
} finally {
    if ($fixtureServer -and !$fixtureServer.HasExited) { $fixtureServer.Kill() }
    $env:LW_TEST_HWND = $previousWindow
    $env:LW_TEST_URL = $previousUrl
    if (!$direct) { & slipwing browser --session $session close }
    if ($Foreground) {
        Get-CimInstance Win32_Process -Filter "Name='$processName.exe'" | Where-Object { $_.CommandLine -like "*$profile*" } | ForEach-Object {
            $p = Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue
            if ($p -and $p.MainWindowHandle) { $null = $p.CloseMainWindow() }
        }
    }
}
