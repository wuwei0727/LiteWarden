param(
    [switch]$Release = $false,
    [switch]$Install = $false
)

$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot

try {
    $env:JAVA_HOME = "E:\File\Android Studio\jbr"
    $env:ANDROID_HOME = "C:\Users\Admin\AppData\Local\Android\Sdk"

    $GradleBat = Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-9.3.1-bin" -Filter "gradle.bat" -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $GradleBat) {
        $GradleCmd = Get-Command gradle -ErrorAction SilentlyContinue
        if ($GradleCmd) {
            $GradleBat = $GradleCmd.Source
        } else {
            throw "未找到 Gradle 9.3.1，请确认已安装或缓存。"
        }
    }

    $Task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
    Write-Host "Running $Task via $GradleBat ..."
    & $GradleBat $Task --no-daemon
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $ApkPath = if ($Release) {
        Join-Path $PSScriptRoot "app\build\outputs\apk\release\app-release.apk"
    } else {
        Join-Path $PSScriptRoot "app\build\outputs\apk\debug\app-debug.apk"
    }
    Write-Host "Build succeeded: $ApkPath"

    if ($Install -and (Test-Path $ApkPath)) {
        & "$env:ANDROID_HOME\platform-tools\adb.exe" install -r $ApkPath
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}
finally {
    Pop-Location
}
