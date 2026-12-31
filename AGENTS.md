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

- 用户要求连接或操作已配对的 Android 真机时，先运行 `$phone = .\android\connect-phone.ps1`，后续命令用 `adb -s $phone` 指定已核对的设备。脚本失败时停止设备操作，先检查手机在线状态，无法发现新端口时再询问无线调试首页的地址，用 `.\android\connect-phone.ps1 -Endpoint IP:端口` 更新。不要索取配对码或扫描端口。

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

## 5. Windows 前台输入验收

- 默认使用 Slipwing。仅在用户明确授权前台键盘操作后，才对指定窗口进行输入。先确认目标输入框为空且已聚焦，用户操作键鼠或焦点变化时立即停止。
- LiteWarden 的窗口属于主进程，键盘焦点可能在 WebView2 子进程。若 Slipwing 返回 `not_delivered`，先确认输入框未变化。用 `GetForegroundWindow`、`GetGUIThreadInfo` 和 `GetAncestor(GA_ROOT)` 核对前台窗口、焦点控件和根窗口，核实 WebView2 的父进程确为当前 LiteWarden。每次重新获取窗口句柄和 PID。
- 已授权且以上核对通过时，可用 PowerShell 加载 `System.Windows.Forms`，通过 `[System.Windows.Forms.SendKeys]::SendWait(...)` 逐键模拟输入。数字 PIN 实测间隔 75 毫秒，每个字符前复核焦点。用安全输入通道接收 PIN，不写入命令行、文件、日志或剪贴板。仅在掩码数量正确且焦点未变时提交解锁，随后核对标题栏的“锁定”按钮。结果不明时不要重复提交。
- 桌面填充验收需区分真实应用与测试窗口。使用虚构数据，检查两栏实际变化，清理本次输入，不提交登录。工具报告已发送不能代替界面核验。
