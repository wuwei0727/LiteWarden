# LiteWarden

轻量级跨平台 Bitwarden / Vaultwarden 第三方桌面客户端（纯 Rust 原生直连协议 + Tauri 2 + React）。

> **核心特色**：零 `bw.exe` 依赖 · 托盘驻留轻量内存 · 网页与桌面客户端全自动智能填充 · 管理员高权限填充与 Windows 11 系统级 Passkey 无感共存。

---

## 界面与实际使用展示

### 1. 主界面与快捷填充悬浮窗（深 / 浅色实时同步）
- **主界面三栏密码库**：左侧分类与分组、中间可拖拽调宽条目列表（柔和彩底头像 + `PK`/`2FA` 微标 + 悬停一键复制账号/密码）、右侧宽屏双栏紧凑详情（账号密码与 TOTP 并排、Passkey 与桌面规则并排、长 URI 自动折叠）。
- **快捷填充悬浮窗（`Ctrl + Alt + Space`）**：与主应用完全统一的卡片样式与主题配色，支持实时过滤、键盘上下键选择、回车一键填充以及弹窗内直接编辑/新建。

| 深色模式主界面 | 浅色模式主界面 |
| :---: | :---: |
| ![深色模式主界面](docs/assets/vault-main.png) | ![浅色模式主界面](docs/assets/vault-light.png) |

| 快捷填充悬浮窗 | 设置与安全（分组导航） |
| :---: | :---: |
| ![快捷填充悬浮窗](docs/assets/quick-access.png) | ![设置与安全](docs/assets/settings.png) |

### 2. 自动填充实战演示（网页 + 桌面客户端）
- **浏览器网页**：自动识别当前激活标签页 URL，按主机/端口精确匹配，并采用纯 Unicode 注入（支持全字符且不受输入法干扰）。
- **桌面客户端 / 游戏启动器**：支持「拖拽准星识窗」绑定 `litewarden://` 桌面规则；智能自动切换硬件扫描码模式，自动临时保护 `CapsLock` 与中文输入法状态，并在切回前台后精确还原自绘子控件焦点。
- **高权限兼容**：开启「管理员运行（一次性 UAC 授权，开机免弹窗）」后，可向以管理员身份运行的软件直接执行自动输入。

![自动填充演示](docs/assets/autofill-demo.gif)

### 3. Windows 11 系统级 Passkey（通行密钥）
- 注册为 Windows 11 原生 Passkey 提供程序（`IPluginAuthenticator`），直接在浏览器或系统安全中心创建、验证并加密同步到 Bitwarden / Vaultwarden 云端。
- **权限隔离桥接**：即便主程序开启了「管理员运行」，浏览器请求 Passkey 时仍会由系统按需拉起无 WebView2 的轻量普通权限 COM 代理（~3–5 MB），通过严格限制当前用户 SID 的安全命名管道转发完成创建与签名，私钥不出主进程。

---

## 已实现核心功能

- **纯 Rust 共享核心（`crates/litewarden-core`）**：
  - 原生直连 Bitwarden 官方（美区/欧区）与自建 Vaultwarden，**零 `bw.exe` 依赖**。
  - 支持主密码（含 2FA 两步验证）与 API Key 登录；支持 PBKDF2-SHA256 / Argon2id 密钥派生、HKDF 扩展、AES-256-CBC + HMAC-SHA256（EncString Type 0/2）加解密与 MAC 校验、RSA-OAEP 组织共享条目解密。
  - 支持登录凭据、安全笔记、银行卡、身份信息等条目全生命周期管理（增删改、收藏、软删除回收站、恢复、永久删除）及文件夹管理。
  - 支持 TOTP（RFC 6238）与 Steam Guard 动态验证码、屏幕/剪贴板二维码识别录入、密码学安全随机密码/密码短语/PIN 生成、DuckDuckGo `@duck.com` 转发邮箱生成（支持编辑器内嵌弹窗直调）。
  - 支持 Bitwarden 加密 JSON 与 CSV 备份导出。
  - 本地 SQLite（`vault.db`）仅保存服务端密文，支持离线解锁；锁定时通过 `zeroize` 自动清零内存对称密钥。

- **安全、性能与桌面深度集成（`src/` + `src-tauri/`）**：
  - **多方式解锁与安全策略**：主密码、PIN 码、Windows Hello 生物识别解锁；支持锁屏自动锁定、安全剪贴板（自动排除 Windows 剪贴板历史 `Win+V` 与云同步，到期核对哈希清空）。
  - **轻量驻留与内存优化**：前端重型模块按需懒加载、双窗口资源解耦；隐藏至系统托盘后自动启用 WebView2 后台效率模式（EcoQoS）并回收进程树空闲工作集。
  - **自定义数据目录**：支持在设置中将 `vault.db` 迁移至本机任意固定磁盘目录，重装系统不丢失数据（引导路径记录于 `%APPDATA%\com.litewarden.app\bootstrap.json`）。

---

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

