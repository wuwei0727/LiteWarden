# 需前台授权。先执行 cargo test -p litewarden --lib。仅使用虚构数据，不提交表单。
param([ValidateRange(1, 5)][int]$Rounds = 1, [switch]$SignupOnly, [switch]$RegionOnly, [switch]$OtpOnly)
$ErrorActionPreference = 'Stop'
$session = "lw-forms-$([guid]::NewGuid().ToString('N'))"
$test = Get-ChildItem "$PSScriptRoot\..\..\target\debug\deps\litewarden_lib-*.exe" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$test -or !(& $test.FullName --list | Select-String 'isolated_browser_form: test')) {
    throw 'Build litewarden library tests first'
}
function Invoke-FormBrowser {
    $result = slipwing browser --session $session @args
    if ($LASTEXITCODE) { throw "Browser command failed: $($args[0])" }
    $result
}
function Get-FormWindows {
    (slipwing desktop list-windows --app chrome | ConvertFrom-Json).data
}
$before = @(Get-FormWindows | ForEach-Object { $_.id })
$oldHwnd = $env:LW_TEST_HWND
$oldUrl = $env:LW_TEST_URL
$forms = @{
    signup = '<h1>Create account</h1><label>Email <input id=focus type=email></label><br><label>Username <input></label><br><label>New password <input type=password autocomplete=new-password></label><br><label>Confirm password <input type=password autocomplete=new-password></label>'
    region = '<label>Zip <input id=focus></label><br><label>Country <select><option value="">Select country</option><option>Canada</option><option>France</option></select></label><label>Province <select><option>Select state</option><option>Ontario</option></select></label><label>City <select><option>Select city</option><option>Toronto</option></select></label>'
    'changepassword-old' = '<label>Current password <input type=password id=focus autocomplete=current-password></label>'
    'changepassword-new' = '<label>New password <input type=password id=focus autocomplete=new-password></label><br><label>Confirm new password <input type=password autocomplete=new-password></label>'
    single = '<h1>Two-factor authentication</h1><label>Authenticator code <input id=focus autocomplete=one-time-code></label>'
    six = '<h1>Two-factor authentication</h1><p>Enter the code from your authenticator app</p>' +
        ((1..6 | ForEach-Object { "<input id=d$_ style='width:40px;height:40px' aria-label='Digit $_ of 6' maxlength=1 inputmode=numeric>" }) -join ' ')
    change = '<h1>Change password</h1><label>Current password <input type=password autocomplete=current-password value=KeepMe></label><br><label>New password <input id=focus type=password autocomplete=new-password></label><br><label>Confirm new password <input type=password autocomplete=new-password></label>'
}
$forms['signup-name'] = $forms.signup.Replace('id=focus type=email', 'type=email').Replace('Username <input>', 'Username <input id=focus>')
try {
    if ($OtpOnly) {
        Invoke-FormBrowser --headed open about:blank | Out-Null
        foreach ($site in 'lw-regression.test','lw-second.test') {
            Invoke-FormBrowser network route "https://$site/*" --body '{}' | Out-Null
        }
        Invoke-FormBrowser open https://lw-regression.test/single | Out-Null
        Invoke-FormBrowser eval "document.title='$session';true" | Out-Null
        Start-Sleep -Milliseconds 300
        $window = @(Get-FormWindows | Where-Object { $_.id -notin $before -and $_.title -like "*$session*" })
        if ($window.Count -ne 1) { throw 'Cannot identify isolated Chrome' }
        if (!$window[0].is_focused) { slipwing desktop focus-window --headed --window-id $window[0].id | Out-Null }
        $env:LW_TEST_HWND = $window[0].id.Substring(2)
        foreach ($round in 1..$Rounds) {
            foreach ($case in 'single','six') {
                foreach ($site in 'lw-regression.test','lw-second.test') {
                    $env:LW_TEST_URL = "https://$site/$case"
                    Invoke-FormBrowser open $env:LW_TEST_URL | Out-Null
                    if ((Invoke-FormBrowser get url) -ne $env:LW_TEST_URL) { throw 'Unexpected origin' }
                    $html = "<form aria-label='Test form'>$($forms[$case])</form>" | ConvertTo-Json -Compress
                    Invoke-FormBrowser eval "document.body.innerHTML=$html;document.querySelector('input').focus();true" | Out-Null
                    Start-Sleep -Milliseconds 400
                    & $test.FullName isolated_browser_form --ignored --nocapture
                    if ($LASTEXITCODE) { throw "Failed: $site $case" }
                    $expected = if ($case -eq 'six') { '1|2|3|4|5|6' } else { '123456' }
                    if ((Invoke-FormBrowser eval "Array.from(document.querySelectorAll('input'),e=>e.value).join('|')==='$expected'") -ne 'true') {
                        throw "Incorrect value: $site $case"
                    }
                    Write-Output "PASS $round $site $case"
                }
            }
        }
        return
    }
    $profile = 'https://rsolomakhin.github.io/autofill/'
    Invoke-FormBrowser --headed open $profile | Out-Null
    $window = @(Get-FormWindows | Where-Object { $_.id -notin $before -and $_.title -match 'Autofill Smoke Test' })
    if ($window.Count -ne 1) { throw 'Cannot identify isolated Chrome' }
    if (!$SignupOnly -and !$window[0].is_focused) { slipwing desktop focus-window --headed --window-id $window[0].id | Out-Null }
    $env:LW_TEST_HWND = $window[0].id.Substring(2)
    Invoke-FormBrowser network route 'https://lw-regression.test/*' --body '{}' | Out-Null
    foreach ($round in 1..$Rounds) {
        foreach ($case in 'signup','signup-name','profile','single','six','change','changepassword-old','changepassword-new','region') {
            if ($RegionOnly -and $case -ne 'region') { continue }
            if ($SignupOnly -and $case -notlike 'signup*') { continue }
            if ($case -eq 'profile') {
                if ($round -gt 1) { continue }
                Invoke-FormBrowser open $profile | Out-Null
                if ((Invoke-FormBrowser get url) -ne $profile) { throw 'Unexpected profile origin' }
                $env:LW_TEST_URL = $profile
                Invoke-FormBrowser fill '#form1 input[name=company]' KeepMe | Out-Null
                $selector = '#form1 input[name=city]'
                $check = "(()=>{const f=document.forms[0].elements;return f.city.value==='Testville'&&f.zip.value==='12345'&&f.company.value==='KeepMe'&&f.namedItem('name').value==='Example'&&!f.email.value&&!f.address.value})()"
            } else {
                $env:LW_TEST_URL = "https://lw-regression.test/$case"
                Invoke-FormBrowser open $env:LW_TEST_URL | Out-Null
                if ((Invoke-FormBrowser get url) -ne $env:LW_TEST_URL) { throw 'Unexpected origin' }
                $html = "<form aria-label='Test form'>$($forms[$case])</form>" | ConvertTo-Json -Compress
                Invoke-FormBrowser eval "document.body.innerHTML=$html;document.title='LW form';true" | Out-Null
                if ($case -like 'signup*') {
                    # 模拟输入后出现校验提示，整张表单向下重排。
                    Invoke-FormBrowser eval "document.forms[0].addEventListener('input',()=>document.forms[0].style.paddingTop='48px',{once:true});true" | Out-Null
                }
                $selector = if ($case -eq 'six') { '#d1' } else { '#focus' }
                $check = if ($case -like 'signup*') {
                    "Array.from(document.querySelectorAll('input'),e=>e.value).join('|')==='test@example.org|Fox123|Fixture-Only-42!|Fixture-Only-42!'"
                } elseif ($case -eq 'region') {
                    "Array.from(document.querySelectorAll('input,select'), e=>e.value).join('|')==='12345|Canada|Ontario|Toronto'"
                } elseif ($case -eq 'changepassword-old') {
                    "document.querySelector('input').value==='Test-Old-Only'"
                } elseif ($case -eq 'changepassword-new') {
                    "Array.from(document.querySelectorAll('input'),e=>e.value).join('|')==='Fixture-Only-42!|Fixture-Only-42!'"
                } elseif ($case -eq 'change') {
                    "Array.from(document.querySelectorAll('input'),e=>e.value).join('|')==='KeepMe|Fixture-Only-42!|Fixture-Only-42!'"
                } else { "Array.from(document.querySelectorAll('input'),e=>e.value).join('')==='123456'" }
            }
            Invoke-FormBrowser click $selector | Out-Null
            if ($SignupOnly -and $round -eq 1 -and $case -eq 'signup') {
                slipwing desktop focus-window --headed --window-id $window[0].id
                if ($LASTEXITCODE) { throw 'Cannot focus isolated Chrome' }
            }
            Start-Sleep -Milliseconds 500
            & $test.FullName isolated_browser_form --ignored --nocapture
            if ($LASTEXITCODE -and $case -like 'signup*') {
                Invoke-FormBrowser eval "Array.from(document.querySelectorAll('input'),e=>[e.value.length,document.activeElement===e])"
                throw "Failed: $case"
            }
            if ($LASTEXITCODE -or (Invoke-FormBrowser eval $check) -ne 'true') { throw "Failed: $case" }
            Write-Output "PASS $round $case"
        }
    }
} finally {
    $env:LW_TEST_HWND = $oldHwnd
    $env:LW_TEST_URL = $oldUrl
    slipwing browser --session $session close | Out-Null
}
