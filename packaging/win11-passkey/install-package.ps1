# Runs elevated, either embedded in Setup or invoked by build-msix.ps1.
# Inputs are passed as data, never as executable fragments.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Send-SetupStage([string]$Stage) {
    if ($FromSetup) { [Console]::WriteLine("LW_STAGE=$Stage") }
}
Send-SetupStage 'verify'
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($CertificateBase64))
if ($cert.Subject -ne 'CN=LiteWarden SelfSigned' -or $cert.Issuer -ne $cert.Subject -or $cert.HasPrivateKey) { throw 'Unexpected package certificate' }
if ((Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash -ne $ExpectedHash) { throw 'MSIX hash mismatch' }
$thumb = $cert.Thumbprint
$people = "Cert:\LocalMachine\TrustedPeople\$thumb"
$root = "Cert:\LocalMachine\Root\$thumb"
$alreadyTrusted = Test-Path -LiteralPath $people
function Assert-LiteWardenSignature([string]$File) {
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $thumb) {
        throw "Invalid signature or unexpected signer: $File ($($sig.Status))"
    }
}
function Add-LiteWardenTrust([string]$Name) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($Name, 'LocalMachine')
    try { $store.Open('ReadWrite'); $store.Add($cert) } finally { $store.Close() }
}
function Get-LiteWardenPackage {
    Get-AppxPackage -Name 'com.litewarden.app' | Where-Object Publisher -eq $cert.Subject | Select-Object -First 1
}
function Wait-LiteWardenPackage([version]$Version) {
    for ($i = 0; $i -lt 21; $i++) {
        if ($i) { Start-Sleep -Milliseconds 250 }
        $pkg = Get-LiteWardenPackage
        if ($pkg -and $pkg.Status -eq 'Ok' -and [version]$pkg.Version -eq $Version) { return $pkg }
    }
    throw "Installed package verification failed (expected $Version, found $($pkg.Version), status $($pkg.Status))"
}
$deployed = $false
try {
    if (!$alreadyTrusted) { Add-LiteWardenTrust 'TrustedPeople' }
    if (!(Test-Path -LiteralPath $people)) { throw 'TrustedPeople import failed' }
    Assert-LiteWardenSignature $PackagePath
    if ($SetupPath) { Assert-LiteWardenSignature $SetupPath }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($PackagePath)
    try {
        $manifest = [xml]::new()
        $manifest.XmlResolver = $null
        $manifest.Load($zip.GetEntry('AppxManifest.xml').Open())
        $identity = $manifest.Package.Identity
        if ($identity.Name -ne 'com.litewarden.app' -or $identity.Publisher -ne $cert.Subject) { throw 'Unexpected MSIX identity' }
        $version = [version]$identity.Version
    } finally { $zip.Dispose() }
    # Standalone Setup only. The build script still needs task repair and migration.
    if ($FromSetup) {
        Send-SetupStage 'check'
        $current = Get-LiteWardenPackage
        if ($current -and $current.Status -eq 'Ok' -and [version]$current.Version -eq $version) {
            Assert-LiteWardenSignature (Join-Path $current.InstallLocation 'litewarden.exe')
            exit 10 # Verified same version, skip forced shutdown and deployment.
        }
    }
    Send-SetupStage 'deploy'
    Add-AppxPackage -Path $PackagePath -ForceApplicationShutdown -ErrorAction Stop
    $deployed = $true
    Send-SetupStage 'validate'
    $pkg = Wait-LiteWardenPackage $version
    $exe = Join-Path $pkg.InstallLocation 'litewarden.exe'
    Assert-LiteWardenSignature $exe
    if ((Test-Path -LiteralPath $root) -and !(Get-Item -LiteralPath $root).HasPrivateKey) {
        Remove-Item -LiteralPath $root -Force
        try {
            if (Test-Path -LiteralPath $root) { throw 'Root migration failed' }
            Assert-LiteWardenSignature $PackagePath
            Assert-LiteWardenSignature $exe
            if ($SetupPath) { Assert-LiteWardenSignature $SetupPath }
        } catch {
            Add-LiteWardenTrust 'Root'
            throw
        }
    }
} catch {
    if (!$deployed -and !$alreadyTrusted -and (Test-Path -LiteralPath $people)) {
        Remove-Item -LiteralPath $people -Force
    }
    throw
}
# Repair only existing LiteWarden production tasks; never create an elevation grant.
Send-SetupStage 'tasks'
$existingTasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -in 'LiteWardenAdminLaunch','LiteWardenAdminAutostart' }
foreach ($task in $existingTasks) {
    $name = $task.TaskName
    if ($task.Actions.Count -ne 1 -or [IO.Path]::GetFileName($task.Actions[0].Execute) -ne 'litewarden.exe') { continue }
    $arg = if ($name -eq 'LiteWardenAdminLaunch') { '--relaunch' } else { '--minimized' }
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arg
    Set-ScheduledTask -TaskName $name -TaskPath '\' -Action $action | Out-Null
}

# Windows PowerShell -EncodedCommand reports the last command's $? as its exit
# status. A missing optional task must not turn a successful install into failure.
Write-Output 'LiteWarden installation verified'
