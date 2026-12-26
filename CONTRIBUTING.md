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
