# LiteWarden

轻量级跨平台 Bitwarden / Vaultwarden 第三方桌面客户端（纯 Rust 原生直连协议 + Tauri 2 + React）。

## 已实现核心功能

- **纯 Rust 共享核心（`crates/litewarden-core`）**：
  - 原生直连 Bitwarden 官方（美区/欧区）与自建 Vaultwarden，**零 `bw.exe` 依赖**。
  - 支持主密码（含 2FA 两步验证）与 API Key 登录；支持 PBKDF2-SHA256 / Argon2id 密钥派生、HKDF 扩展、AES-256-CBC + HMAC-SHA256（EncString Type 0/2）加解密与 MAC 校验、RSA-OAEP 组织共享条目解密。
  - 支持登录凭据、安全笔记、银行卡、身份信息等条目全生命周期管理（增删改、收藏、软删除回收站、恢复、永久删除）及文件夹管理。
  - 支持 TOTP（RFC 6238）与 Steam Guard 动态验证码、屏幕/剪贴板二维码识别录入、密码学安全随机密码与密码短语生成、DuckDuckGo 邮箱别名生成。
  - 支持 Bitwarden 加密 JSON 与 CSV 备份导出。
  - 本地 SQLite（`vault.db`）仅保存服务端密文，支持离线解锁；锁定时通过 `zeroize` 自动清零内存对称密钥。

- **安全与桌面深度集成（`src/` + `src-tauri/`）**：
  - **多方式解锁与安全策略**：主密码、PIN 码、Windows Hello 生物识别解锁；支持锁屏自动锁定、安全剪贴板（自动排除 Windows 剪贴板历史 `Win+V` 与云同步，到期核对哈希清空）。
  - **快捷填充与桌面自动输入**：支持全局热键呼出快捷填充悬浮窗，自动识别浏览器当前 URL 与桌面应用窗口，支持拖拽准星绑定 `litewarden://` 桌面规则与模拟键盘自动输入；支持一次性 UAC 计划任务提权以兼容高权限窗口。
  - **Windows 11 Passkey**：内置系统级通行密钥（Passkey）提供程序集成与元数据同步。
  - **自定义数据目录**：支持在设置中将 `vault.db` 迁移至本机任意固定磁盘目录，重装系统不丢失数据（引导路径记录于 `%APPDATA%\com.litewarden.app\bootstrap.json`）。

## 本地开发与验证

```powershell
# 运行核心单元测试
cargo test -p litewarden-core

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

