param(
    [switch]$Release = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $env:ANDROID_HOME = "C:\Users\Admin\AppData\Local\Android\Sdk"
    $env:ANDROID_NDK_HOME = "C:\Users\Admin\AppData\Local\Android\Sdk\ndk\27.1.12297006"
    # Android NDK ld.lld 在 Windows 下对含非 ASCII 字符的 target 路径支持不佳，使用纯英文缓存目录
    $AndroidTargetDir = Join-Path $env:LOCALAPPDATA "litewarden-android-target"
    $env:CARGO_TARGET_DIR = $AndroidTargetDir

    $JniLibsDir = Join-Path $PSScriptRoot "app\src\main\jniLibs"
    $KotlinOutDir = Join-Path $PSScriptRoot "app\src\main\java"

    $ProfileArgs = @()
    $ProfileDir = "debug"
    if ($Release) {
        $ProfileArgs += "--release"
        $ProfileDir = "release"
    }

    Write-Host "Building litewarden-ffi for Android (arm64-v8a, x86_64) [$ProfileDir]..."
    & cargo ndk -t arm64-v8a -t x86_64 -o $JniLibsDir build -p litewarden-ffi @ProfileArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $SoPath = Join-Path $AndroidTargetDir "aarch64-linux-android\$ProfileDir\liblitewarden_ffi.so"
    Write-Host "Generating Kotlin UniFFI bindings from $SoPath..."
    & cargo run -p litewarden-ffi --bin uniffi-bindgen -- generate --library $SoPath --language kotlin --out-dir $KotlinOutDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Done! Native libraries and Kotlin bindings are up to date."
}
finally {
    Pop-Location
}
