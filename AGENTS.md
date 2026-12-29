# LiteWarden 开发与打包规范（新开会话必读）

## 1. Windows 打包与安装铁律（严禁踩坑）

- **唯一正确的打包与本地安装命令**：
  ```powershell
  .\packaging\win11-passkey\build-msix.ps1 -Build -Install
  ```
- **严禁直接执行 `pnpm tauri build`（或手动运行 `*-setup.exe` NSIS 安装包）**：
  - 本项目强依赖 **MSIX 包身份（Package Identity）** 来注册 Windows 11 系统级 Passkey（通行密钥）提供程序与高权限计划任务。
  - 直接运行 `pnpm tauri build` 会生成传统 NSIS 安装包（`LiteWarden_*_x64-setup.exe`），不仅会导致 Passkey 无法注册，还会与 MSIX 版并存导致电脑里出现**两个重复的 LiteWarden**。
- **构建脚本底层流程**：
  - `build-msix.ps1` 内部会调用 `pnpm tauri build --no-bundle` 仅编译可执行文件 `target\release\litewarden.exe`；
  - 自动递增 `packaging\win11-passkey\AppxManifest.xml` 的第 4 位小版本号；
  - 打包并签名生成 MSIX（`packaging\win11-passkey\out\LiteWarden_0.1.1_x64.msix`）以及对外分发的单文件安装器（`packaging\win11-passkey\out\LiteWarden_Setup.exe`）；
  - 传入 `-Install` 时优先通过 `Add-AppxPackage -ForceApplicationShutdown` 原地无损升级本地应用。
- **注意**：若当前电脑正以**管理员权限**运行着 LiteWarden，普通权限下的安装命令无法强制关闭管理员进程，需先在系统托盘退出旧进程后再执行安装。

## 2. Android 打包与下载链接

- 每次安卓打包后，回复中都要同时提供以下两个可点击的 APK 下载链接，局域网链接排在前面。
  - [局域网下载](http://192.168.110.232:18888/app-release.apk)（手机与电脑在同一局域网时优先使用）
  - [EasyTier 远程下载](http://10.126.126.1:18888/app-release.apk)（外出或局域网无法访问时使用，手机需加入电脑所在的 EasyTier 网络）
- 暂停提供和校验 Tailscale 下载链接，直到用户要求恢复。
- 在仓库根目录构建 Release APK。
  ```powershell
  .\android\build-apk.ps1 -Release
  ```
- 现有下载服务直接共享 `android\app\build\outputs\apk\release\` 目录。保留文件名 `app-release.apk`，新包构建成功后会自动更新固定链接对应的文件。
- 交付前分别从两个链接下载 APK，核对各自的 SHA-256 与本次本地构建产物一致。若链接不可用或校验不一致，检查本机 IP、18888 端口的下载服务和共享目录。若仍有链接不可用，在回复中标明该链接的状态。

## 3. 数据与配置存储路径

- 引导配置：`%APPDATA%\com.litewarden.app\bootstrap.json`（仅记录自定义数据目录）。
- 核心数据库：`vault.db`（默认位于 `%APPDATA%\com.litewarden.app\vault.db`，可在「设置与安全 → 数据存储位置」迁移至本机任意固定磁盘）。
- 密码库缓存、桌面自动填充规则、安全策略、热键、管理员运行开关等均保存在 `vault.db` 单文件内。

## 4. 提交前验证命令

```powershell
cargo test -p litewarden-core
pnpm exec tsc --noEmit
cargo check --workspace
```
