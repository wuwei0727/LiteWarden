$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  LiteWarden 卸载与证书清理工具" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 0. 先结束正在运行或后台残留的 LiteWarden 进程
Get-Process -Name "litewarden" -ErrorAction SilentlyContinue | ForEach-Object {
  try {
    $_.Kill()
    $_.WaitForExit(3000) | Out-Null
  } catch {}
}
schtasks.exe /Delete /TN "LiteWardenAdminLaunch" /F 2>$null | Out-Null
schtasks.exe /Delete /TN "LiteWardenAdminAutostart" /F 2>$null | Out-Null

# 1. 卸载 MSIX / 稀疏包程序
$pkgs = Get-AppxPackage -Name "com.litewarden.app" -ErrorAction SilentlyContinue
if ($pkgs) {
  foreach ($pkg in $pkgs) {
    Write-Host "[1/3] 正在卸载程序包: $($pkg.PackageFullName) ..." -ForegroundColor Yellow
    Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue
  }
} else {
  Write-Host "[1/3] 未检测到已安装的 LiteWarden 程序包。" -ForegroundColor Gray
}

# 2. 移除当前用户个人证书
$myCerts = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like "CN=LiteWarden*" }
if ($myCerts) {
  foreach ($c in $myCerts) {
    Write-Host "[2/3] 正在移除个人证书: $($c.Subject) ($($c.Thumbprint))" -ForegroundColor Yellow
    Remove-Item $c.PSPath -Force -ErrorAction SilentlyContinue
  }
} else {
  Write-Host "[2/3] CurrentUser\My 中未检测到 LiteWarden 证书。" -ForegroundColor Gray
}

# 3. 提权移除本机受信任的根证书（使用 certutil -delstore Root 按指纹精确删除）
$rootCerts = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like "CN=LiteWarden*" }
if ($rootCerts) {
  Write-Host "[3/3] 正在请求管理员权限以移除受信任根证书..." -ForegroundColor Yellow
  $lines = $rootCerts | ForEach-Object { "certutil.exe -delstore Root $($_.Thumbprint)" }
  $elevatedScript = "`$ErrorActionPreference='Stop'; " + ($lines -join "; ")
  $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($elevatedScript))
  $proc = Start-Process powershell -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -eq 0) {
    Write-Host "[3/3] 已成功移除 LocalMachine\Root 中的 LiteWarden 证书。" -ForegroundColor Green
  } else {
    Write-Host "[3/3] 移除根证书未完成（退出码: $($proc.ExitCode)）。" -ForegroundColor Red
  }
} else {
  Write-Host "[3/3] LocalMachine\Root 中未检测到 LiteWarden 证书。" -ForegroundColor Gray
}

# 4. 结果核验
$leftPkg = Get-AppxPackage -Name "com.litewarden.app" -ErrorAction SilentlyContinue
$leftMy = (Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "CN=LiteWarden*" } | Measure-Object).Count
$leftRoot = (Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "CN=LiteWarden*" } | Measure-Object).Count

Write-Host ""
if (-not $leftPkg -and $leftMy -eq 0 -and $leftRoot -eq 0) {
  Write-Host "清理完成！所有 LiteWarden 程序包与自签名证书均已移除。" -ForegroundColor Green
} else {
  Write-Host "仍有残留（程序包=$($null -ne $leftPkg), 个人证书=$leftMy, 根证书=$leftRoot），请确认 UAC 授权后重试。" -ForegroundColor Red
}
