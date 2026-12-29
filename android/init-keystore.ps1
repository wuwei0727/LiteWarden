param(
    [string]$Password = "LiteWardenRelease2026!"
)

$ErrorActionPreference = "Stop"
$Keytool = "E:\File\Android Studio\jbr\bin\keytool.exe"
$KeystorePath = Join-Path $PSScriptRoot "litewarden-release.jks"
$PropsPath = Join-Path $PSScriptRoot "keystore.properties"

if (Test-Path $KeystorePath) {
    Write-Host "Keystore already exists: $KeystorePath"
    exit 0
}

& $Keytool -genkeypair -v `
    -keystore $KeystorePath `
    -alias litewarden `
    -keyalg RSA `
    -keysize 2048 `
    -validity 10000 `
    -storepass $Password `
    -keypass $Password `
    -dname "CN=LiteWarden, OU=Mobile, O=LiteWarden, L=Local, ST=Local, C=CN"

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

@(
    "storeFile=litewarden-release.jks"
    "storePassword=$Password"
    "keyAlias=litewarden"
    "keyPassword=$Password"
) | Set-Content -Path $PropsPath -Encoding UTF8

Write-Host "Generated fixed Release Keystore and keystore.properties (ignored by git)."
Write-Host "Note: Switching from debug signing to release signing requires uninstalling the old debug-signed APK once."
