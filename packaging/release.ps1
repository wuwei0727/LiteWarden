<#
.SYNOPSIS
  LiteWarden 一键发版：改版本号 → 测试 → 打包 MSIX → 提交推送 → 打标签 → 发布 GitHub Release

.EXAMPLE
  .\packaging\release.ps1 -Version 0.1.4 -NotesFile .\notes.md
  .\packaging\release.ps1 -Version 0.1.4 -Notes "修复若干问题"
#>
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$Notes,
  [string]$NotesFile,
  [switch]$SkipTests,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")
$Repo = "wuwei0727/LiteWarden"
$Tag = "v$Version"
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Step([string]$msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Invoke-Checked([string]$label, [scriptblock]$block) {
  & $block
  if ($LASTEXITCODE -ne 0) { throw "$label 失败（退出码 $LASTEXITCODE）" }
}
function Set-FileVersion([string]$relPath, [string]$pattern, [string]$replacement) {
  $path = Join-Path $RepoRoot $relPath
  $raw = [System.IO.File]::ReadAllText($path, $Utf8NoBom)
  $regex = [regex]::new($pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)
  if (-not $regex.IsMatch($raw)) { throw "在 $relPath 中找不到版本号字段" }
  $updated = $regex.Replace($raw, $replacement, 1)
  [System.IO.File]::WriteAllText($path, $updated, $Utf8NoBom)
  Write-Host "  已更新 $relPath"
}

# 0. 前置校验
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "版本号格式应为 x.y.z，例如 0.1.4" }
if (-not $Notes -and -not $NotesFile) { throw "请通过 -Notes 或 -NotesFile 提供发布说明" }
if ($NotesFile -and -not (Test-Path $NotesFile)) { throw "找不到发布说明文件: $NotesFile" }

Push-Location $RepoRoot
try {
  Step "检查环境"
  Invoke-Checked "gh 登录状态检查" { gh auth status *> $null }
  $branch = (git branch --show-current).Trim()
  if ($branch -ne "main") { throw "当前分支为 $branch，请切换到 main 后再发版" }
  git fetch --tags --quiet
  if (git tag --list $Tag) { throw "标签 $Tag 已存在，请换一个版本号" }

  $pending = git status --porcelain
  if ($pending) {
    Write-Host "  以下未提交改动将一并包含在本次发版提交中：" -ForegroundColor Yellow
    $pending | ForEach-Object { Write-Host "    $_" }
  }

  Step "更新版本号为 $Version"
  Set-FileVersion "Cargo.toml" '^version = "\d+\.\d+\.\d+"' "version = `"$Version`""
  Set-FileVersion "package.json" '"version":\s*"\d+\.\d+\.\d+"' "`"version`": `"$Version`""
  Set-FileVersion "src-tauri\tauri.conf.json" '"version":\s*"\d+\.\d+\.\d+"' "`"version`": `"$Version`""

  if (-not $SkipTests) {
    Step "运行测试与检查"
    Invoke-Checked "cargo test" { cargo test --workspace }
    Invoke-Checked "tsc" { pnpm exec tsc --noEmit }
    Invoke-Checked "cargo check" { cargo check --workspace }
    Invoke-Checked "拼音搜索和最近使用排序" { node "$RepoRoot/tests/vault-search.cjs" }
    Invoke-Checked "MSIX 更新恢复" { & "$RepoRoot/packaging/test-update-recovery.ps1" }
    if (Get-Command slipwing -ErrorAction SilentlyContinue) {
      Invoke-Checked "独立浏览器表单" { & "$RepoRoot/tests/browser-forms.ps1" }
      Invoke-Checked "密码库批量操作与快捷键" { node "$RepoRoot/tests/vault-actions.cjs" }
      Invoke-Checked "快捷窗口键盘操作" { node "$RepoRoot/tests/quick-access.cjs" }
      Invoke-Checked "保存浮窗确认" { node "$RepoRoot/tests/login-save.cjs" }
    } else {
      Write-Warning "未安装 Slipwing，已跳过浏览器回归。"
    }
  }

  Step "打包 MSIX 与安装器"
  & (Join-Path $RepoRoot "packaging\win11-passkey\build-msix.ps1") -Build
  $OutDir = Join-Path $RepoRoot "packaging\win11-passkey\out"
  $Assets = @(
    (Join-Path $OutDir "LiteWarden_Setup.exe"),
    (Join-Path $OutDir "LiteWarden_${Version}_x64.msix"),
    (Join-Path $OutDir "LiteWardenSelfSigned.cer"),
    (Join-Path $OutDir "SHA256SUMS.txt")
  )
  foreach ($a in $Assets) { if (-not (Test-Path $a)) { throw "缺少发布附件: $a" } }

  if ($DryRun) {
    Write-Host "`n[DryRun] 已完成版本号更新、测试与打包，跳过提交、推送与发布。" -ForegroundColor Yellow
    return
  }

  Step "提交并推送"
  Invoke-Checked "git add" { git add -A }
  Invoke-Checked "git commit" { git commit -m "chore: release $Tag" }
  Invoke-Checked "git push" { git push }
  Invoke-Checked "git tag" { git tag $Tag }
  Invoke-Checked "git push tag" { git push origin $Tag }

  Step "发布 GitHub Release $Tag"
  $NotesPath = $NotesFile
  if (-not $NotesPath) {
    $NotesPath = Join-Path ([System.IO.Path]::GetTempPath()) "litewarden-release-notes.md"
    [System.IO.File]::WriteAllText($NotesPath, $Notes, $Utf8NoBom)
  }
  Invoke-Checked "gh release create" {
    gh release create $Tag @Assets -R $Repo --title "LiteWarden $Tag" --notes-file $NotesPath
  }

  Write-Host "`n发布完成: https://github.com/$Repo/releases/tag/$Tag" -ForegroundColor Green
} finally {
  Pop-Location
}
