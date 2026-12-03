# LiteWarden

轻量级跨平台 Bitwarden / Vaultwarden 第三方客户端（纯 Rust 原生直连协议 + Tauri 2 双端统一 UI）。

## 当前进度（阶段 0：只读安全闭环已完成）

- **纯 Rust 共享核心（`crates/litewarden-core`）**：
  - 原生直连 Bitwarden 官方（美区/欧区）与自建 Vaultwarden，**零 `bw.exe` 依赖**。
  - 完整支持 PBKDF2-SHA256 / Argon2id 密钥派生、HKDF 扩展、AES-256-CBC + HMAC-SHA256（EncString Type 0/2）加解密与 MAC 校验、RSA-OAEP 组织共享条目只读解密。
  - 支持 TOTP（RFC 6238）与 Steam Guard 动态验证码、密码学安全随机密码生成、通行密钥（`fido2Credentials`）元数据解析与 `litewarden://` 桌面规则解析。
  - 本地 SQLite 仅保存服务端密文，支持离线解锁；锁定时通过 `zeroize` 自动清零内存对称密钥。
- **Tauri 2 + React 响应式界面（`src/` + `src-tauri/`）**：
  - 登录与 2FA 两步验证流、本地离线解锁页、三栏桌面 / 单栏手机自适应密码库、实时 TOTP 倒计时、密码生成器、三态主题（跟随系统/浅色/深色）。
  - Windows 安全剪贴板：复制密码与验证码自动排除 Windows 剪贴板历史（Win+V）与云同步，30 秒后核对哈希自动清空。

## 本地运行与测试

```powershell
# 运行 Rust 核心单元测试
cargo test --workspace

# 启动桌面开发模式
pnpm tauri dev

# 仅构建前端
pnpm build
```
