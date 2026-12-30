# 仅独立前台 Chrome，临时证书和回环站点，不使用个人浏览器或真实账号。
param([ValidateSet('quick','unknown','known','repeat','password-quick','password-popup','six-quick','six-popup','six-picked')][string[]]$Cases=@('quick','unknown','known'))
$ErrorActionPreference = 'Stop'
$chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
$build = cargo test -p litewarden --lib --no-run --message-format=json
if ($LASTEXITCODE) { throw 'Test build failed' }
$test = $build | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.target.name -eq 'litewarden_lib' -and $_.executable } | Select-Object -Last 1 -ExpandProperty executable
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=localhost',[Security.Cryptography.RSA]::Create(2048),
    [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$cert = $request.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-1),[DateTimeOffset]::Now.AddMinutes(5))
$spki = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert).ExportSubjectPublicKeyInfo()
$pin = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData($spki))
$info = [Diagnostics.ProcessStartInfo]::new('node','-')
if ($Cases -contains 'repeat') {
    if ($Cases.Count -ne 1) {throw 'Run repeat alone'}
    $info.Environment['LW_REPEAT']='1'
    while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() % 30 -gt 14) { Start-Sleep -Milliseconds 400 }
}
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.CreateNoWindow = $true
$server = [Diagnostics.Process]::Start($info)
$marker = "LW-Route-$([guid]::NewGuid().ToString('N'))"
try {
    $server.StandardInput.WriteLine(@"
const https = require('node:https');
const server=https.createServer({pfx:Buffer.from('$([Convert]::ToBase64String($cert.Export("Pfx")))','base64'),passphrase:''},(req,res)=>{
 const port=server.address().port;
 const start='<form><label>Login<input aria-label="Email" autofocus type=email autocomplete=username></label><button>Continue</button></form><script>const timer=setInterval(()=>{if(document.querySelector("input").value==="demo@example.test"){clearInterval(timer);setTimeout(()=>location.href="https://lw-dest.test:'+port+'/mail",800)}},200)</script>';
 const account=start.replace('https://lw-dest.test:'+port+'/mail','/password');
 const password='<p>demo@example.test</p><label>Password<input type=password autocomplete=current-password></label><script>setInterval(()=>{if(document.querySelector("input").value==="fixture")document.title="$marker-password-ok"},100)</script>';
 const both='<form><label>Login<input aria-label="Email" autofocus type=email autocomplete=username></label><label>Password<input type=password autocomplete=current-password></label><button type=button>Login</button></form><script>const timer=setInterval(()=>{const [u,p]=document.querySelectorAll("input");if(u.value==="demo@example.test"&&p.value==="fixture"){clearInterval(timer);setTimeout(()=>location.href="/six-code",600)}},100)</script>';
 const six='<script>document.title="$marker-six-code"</script><h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app</p><form style="display:flex;gap:6px">'+Array.from({length:6},(_,i)=>'<input '+(i?'':'autofocus')+' aria-label="Verification code digit '+(i+1)+'" inputmode=numeric maxlength=1 style="width:40px">').join('')+'</form><script>setInterval(()=>{if(Array.from(document.querySelectorAll("input")).every(e=>/^[0-9]$/.test(e.value)))document.title="$marker-6"},80)</script>';
 const mail='<script>document.title="$marker-mail"</script><h1>Check your inbox</h1><p>We sent a code to demo@example.test</p><input autofocus aria-label="Verification code" autocomplete="one-time-code"><script>setTimeout(()=>{if(!document.querySelector("input").value)location.href="/challenge"},5200)</script>';
 const repeat=process.env.LW_REPEAT==="1" ? '<script>const input=document.querySelector("input");const poll=setInterval(()=>{if(input.value.length===6){clearInterval(poll);setTimeout(()=>input.value="",500)}},20)</script>':'';
 const mfa='<h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app</p><input autofocus aria-label="Authentication code from authenticator app" autocomplete="one-time-code" inputmode=numeric maxlength=6><script>setInterval(()=>document.title="$marker-"+document.querySelector("input").value.length,100)</script>';
 if(req.url==='/split'){res.writeHead(302,{Location:'/?state='+'x'.repeat(3519)});res.end();return}
 res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'});
 res.end('<title>$marker</title><style>body{margin:60px}input{display:block;height:40px;width:320px}</style>'+(req.url==='/six'?both:req.url==='/six-code'?six:req.url.startsWith('/?state=')?account:req.url==='/password'?password:req.url==='/'?start:req.url==='/mail'?mail:mfa+repeat));
});
server.listen(0,'127.0.0.1',()=>console.log(server.address().port));
setTimeout(()=>process.exit(),90000);
"@)
    $server.StandardInput.Close()
    $env:LW_TEST_PORT = $server.StandardOutput.ReadLine()
    if ($env:LW_TEST_PORT -notmatch '^[0-9]+$') { throw 'HTTPS fixture failed' }
    $env:LW_FLOW_SITE = 'route'
    foreach ($case in $Cases) {
        $env:LW_STOP_AT = $case
        $tempRoot = (Resolve-Path -LiteralPath $env:TEMP).Path
        $profile = Join-Path $tempRoot "$marker-$case"
        if (Test-Path -LiteralPath $profile) { throw 'Test profile already exists' }
        $argsList = "--user-data-dir=`"$profile`" --no-first-run --no-default-browser-check --disable-sync --disable-background-networking --force-renderer-accessibility --no-proxy-server --host-resolver-rules=`"MAP lw-source.test 127.0.0.1, MAP lw-dest.test 127.0.0.1`" --ignore-certificate-errors-spki-list=$pin https://lw-source.test:$env:LW_TEST_PORT/"
        if ($case -like 'password-*') { $argsList += 'split' }
        if ($case -like 'six-*') { $argsList += 'six' }
        $proc = Start-Process -FilePath $chrome -ArgumentList $argsList -WindowStyle Normal -PassThru
        try {
            for ($i=0; $i -lt 70; $i++) {
                Start-Sleep -Milliseconds 150
                $proc.Refresh()
                if ($proc.MainWindowTitle -like "$marker*") { break }
            }
            if ($proc.MainWindowTitle -notlike "$marker*") { throw 'Isolated window not ready' }
            $env:LW_TEST_HWND = $proc.MainWindowHandle.ToString()
            Add-Type -AssemblyName UIAutomationClient
            Start-Sleep -Milliseconds 450
            $null = slipwing desktop focus-window --title $marker --headed
            if ($LASTEXITCODE) {
                Start-Sleep -Milliseconds 600
                slipwing desktop focus-window --title $marker --headed
            }
            if ($LASTEXITCODE) { throw "Cannot activate isolated Chrome" }
            $root = [Windows.Automation.AutomationElement]::FromHandle($proc.MainWindowHandle)
            $cond = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,'Email')
            for ($j=0;$j -lt 12;$j++) {
                $edit = $root.FindFirst([Windows.Automation.TreeScope]::Descendants,$cond)
                if ($edit) {
                    $edit.SetFocus()
                    Start-Sleep -Milliseconds 200
                    if ($edit.Current.HasKeyboardFocus) { break }
                }
                Start-Sleep -Milliseconds 200
            }
            if (!$edit -or !$edit.Current.HasKeyboardFocus) { throw 'Isolated Chrome email field not focused' }
            & $test browser_split_login --ignored --nocapture
            if ($LASTEXITCODE) {
                $proc.Refresh()
                $phase = if ($proc.MainWindowTitle -like "$marker-mail*") {"mail"} elseif ($proc.MainWindowTitle -like "$marker-*") {"challenge"} else {"start"}
                if ($proc.MainWindowTitle -like "$marker-six-code*") { $phase = "six-code" }
                throw "Failed $case ($phase)"
            }
            Start-Sleep -Milliseconds 500
            $proc.Refresh()
            if ($case -like 'password-*') {
                if ($proc.MainWindowTitle -notlike "$marker-password-ok*") { throw "Password readback failed $case" }
                Write-Output "Passed $case, verified both inputs"
                continue
            }
            $expected = if ($case -ne 'unknown') {6} else {0}
            if ($proc.MainWindowTitle -notlike "$marker-$expected*") {throw "Readback failed $case"}
            Write-Output "Passed $case, read back $expected digits"
        } finally {
            if (!$proc.HasExited) { $null = $proc.CloseMainWindow(); $null = $proc.WaitForExit(3000) }
            if ($proc.HasExited -and (Test-Path -LiteralPath $profile)) {
                $path = (Resolve-Path -LiteralPath $profile).Path
                if ($path -eq $profile -and (Split-Path -Parent $path) -eq $tempRoot -and
                    !(Get-Item -LiteralPath $path).LinkType) {
                    Remove-Item -LiteralPath $path -Recurse -Force
                }
            }
        }
    }
} finally {
    if (!$server.HasExited) { $server.Kill() }
    $cert.Dispose()
}
