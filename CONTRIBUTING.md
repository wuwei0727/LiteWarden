# 参与 LiteWarden 开发

提交问题时请说明系统版本、应用版本、复现步骤与期望结果。请使用虚构数据复现，勿上传密码库、令牌、验证码、私钥或未脱敏的截图。

## 本地开发与验证

Windows 开发环境需要 Git、Node.js、pnpm、Rust stable（MSVC）、Visual Studio C++ 生成工具、Windows SDK 和 WebView2。请在仓库根目录执行。

```powershell
pnpm install --frozen-lockfile

# 运行核心与桌面单元测试
cargo test -p litewarden-core
cargo test -p litewarden --lib

# 前端类型检查
pnpm exec tsc --noEmit

# Rust 工作区编译检查
cargo check --workspace

# 启动桌面开发模式
pnpm tauri dev

# 仅构建前端
pnpm build
```

## Windows 打包与安装（MSIX 唯一规范）

> 请勿直接执行 `pnpm tauri build` 安装 NSIS 版（会导致无 Passkey 身份且出现双份应用）。

```powershell
# 打包并原地升级安装到本机（生成单文件安装包 packaging/win11-passkey/out/LiteWarden_Setup.exe）
.\packaging\win11-passkey\build-msix.ps1 -Build -Install
```

## Windows 测试构建与正式发布

[Windows installer 工作流](.github/workflows/windows-installer.yml) 在推送到 main 时自动生成测试包。手动运行时请选择 main。测试包使用临时证书，保留 7 天，仅供隔离环境测试，不能用于正式升级。

正式发布使用与源码版本一致的 `vX.Y.Z` 标签。请先确保 main 已同步、工作区干净且发布工作流已合并。以下命令仅在确定正式发版时运行，版本号为示例。

```powershell
.\packaging\release.ps1 -Version 0.1.7 -Notes "改进安装和升级体验"
```

脚本运行检查，提交版本文件，并一次性推送 main 和版本标签。也可以提前提交版本文件，再推送相同版本的标签。工作流核对提交、版本和签名指纹后，自动发布 `LiteWarden_Setup.exe` 与 `SHA256SUMS.txt`。使用附注标签时读取标签说明，轻量标签使用自动发布说明。

- GitHub Actions 使用仓库密钥 `LITEWARDEN_PFX_BASE64` 和 `LITEWARDEN_PFX_PASSWORD`。仅正式版本标签的签名步骤读取它们，密钥缺失或指纹不匹配时停止发版。限制可推送标签和修改工作流的人员，切勿把密钥文件提交到仓库。
- Setup、MSIX 和包内程序共用同一签名证书。更换证书时需同步更新工作流的预期指纹和签名密钥，在独立 Windows 环境验证升级后再发布。
- 正式版保留原有管理员任务；调试版使用 LiteWardenDevAdminLaunch 和 LiteWardenDevAdminAutostart。更新旧开发版后再使用管理员启动，避免旧程序仍写入正式版任务。
