# Exercise the embedded MSIX updater with isolated package and launch commands.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw "$PSScriptRoot/../src-tauri/src/lib.rs"
$template = [regex]::Match($source, '(?s)let ps_script = r#"(.*?)"#').Groups[1].Value
$install = [regex]::Match($source, '"(Add-AppxPackage -Path \$pkgPath [^"]+)"').Groups[1].Value
if (!$template -or !$install) { throw 'Updater template missing' }
function Add-AppxPackage($Path, [switch]$ForceApplicationShutdown) {
    if ($scenario -eq 'deployment-error') { throw 'simulated deployment failure' }
    $state.Version = '2.0.0.0'
}
function Get-AppxPackage($Name) { return $state }
function Start-Process($FilePath, $ArgumentList) {
    if ($FilePath -eq 'explorer.exe' -and $ArgumentList -eq 'shell:AppsFolder\fixture!LiteWardenApp') {
        $state.Launched = $state.Version
    }
}
foreach ($scenario in 'deployment-error', 'tampered', 'success') {
    $fail = $scenario -ne 'success'
    $state = [pscustomobject]@{Version='1.0.0.0'; PackageFamilyName='fixture'; Launched=''}
    $file = [IO.Path]::GetTempFileName()
    $trace = [IO.Path]::GetTempFileName()
    try {
        $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($scenario -eq 'tampered') { Set-Content -LiteralPath $file -Value 'modified' }
        $code = $template.Replace('__DIGEST__',$digest).Replace('__LOG__',$trace.Replace("'","''")).Replace('__PATH__',$file.Replace("'","''")).Replace('__PID__','2147483647').Replace('__NAME__','fixture.msix').Replace('__INSTALL__',$install)
        & ([scriptblock]::Create($code))
        $expected = if ($fail) {'1.0.0.0'} else {'2.0.0.0'}
        if ($state.Launched -ne $expected -or (Test-Path -LiteralPath $file) -ne $fail) { throw "Unexpected result for $expected" }
        Write-Output "Simulated relaunch passed $scenario $expected"
    } finally {
        Remove-Item -LiteralPath $trace,$file -Force -ErrorAction SilentlyContinue
    }
}
