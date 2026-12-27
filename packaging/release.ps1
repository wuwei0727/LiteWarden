<#
.SYNOPSIS
  LiteWarden 一键发版：改版本号 → 测试 → 推送版本提交与标签 → GitHub Actions 自动签名和发布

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

if ($NotesFile -and -not (Test-Path $NotesFile)) { throw "找不到发布说明文件: $NotesFile" }

Push-Location $RepoRoot
try {
  Step "检查环境"

  $branch = (git branch --show-current).Trim()
  if ($branch -ne "main") { throw "当前分支为 $branch，请切换到 main 后再发版" }
  git fetch --tags --quiet
  if (git tag --list $Tag) { throw "标签 $Tag 已存在，请换一个版本号" }

  if (git status --porcelain --untracked-files=no) { throw "请先提交或暂存到其他位置，发版仅提交版本文件。" }
  if ((git rev-parse HEAD) -ne (git rev-parse origin/main)) { throw "请先同步 main" }
  if ($DryRun) {
    Write-Host "[DryRun] $Tag 将触发 GitHub Actions 自动签名和发布，本次不写入版本或推送。"
    return
  }

  Step "更新版本号为 $Version"
  Set-FileVersion "Cargo.toml" '^version = "\d+\.\d+\.\d+"' "version = `"$Version`""
  Set-FileVersion "package.json" '"version":\s*"\d+\.\d+\.\d+"' "`"version`": `"$Version`""
  Set-FileVersion "src-tauri\tauri.conf.json" '"version":\s*"\d+\.\d+\.\d+"' "`"version`": `"$Version`""

  Invoke-Checked "更新 Cargo.lock" { cargo metadata --format-version 1 | Out-Null }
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

  Step "仅提交版本文件，推送后由 GitHub Actions 发布"
  Invoke-Checked "git add" { git add -- Cargo.toml Cargo.lock package.json src-tauri/tauri.conf.json }
  Invoke-Checked "git commit" { git commit -m "chore: release $Tag" }
  if ($NotesFile) {
    Invoke-Checked "git tag" { git tag -a $Tag -F $NotesFile }
  } elseif ($Notes) {
    Invoke-Checked "git tag" { git tag -a $Tag -m $Notes }
  } else {
    Invoke-Checked "git tag" { git tag $Tag }
  }
  Invoke-Checked "git push" { git push --atomic origin main "refs/tags/$Tag" }
  Write-Host "已提交 $Tag，查看构建进度 https://github.com/$Repo/actions/workflows/windows-installer.yml"
} finally {
  Pop-Location
}
