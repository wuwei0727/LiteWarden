<p align="center">
  <img src="src-tauri/icons/icon.png" width="84" alt="LiteWarden">
</p>
<h1 align="center">LiteWarden</h1>
<p align="center">Windows 上的 Bitwarden 与 Vaultwarden 第三方客户端</p>
<p align="center">不用安装浏览器扩展，在登录框旁选择账号，也能为桌面应用填入密码。</p>

<p align="center">
  <a href="https://github.com/wuwei0727/LiteWarden/releases/latest"><img src="https://img.shields.io/github/v/release/wuwei0727/LiteWarden?label=Release&amp;color=2563eb" alt="最新版本"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-2563eb" alt="GPL-3.0-only"></a>
  <a href="https://github.com/wuwei0727/LiteWarden/actions/workflows/ci.yml"><img src="https://github.com/wuwei0727/LiteWarden/actions/workflows/ci.yml/badge.svg" alt="构建状态"></a>
</p>

<p align="center">
  <a href="https://github.com/wuwei0727/LiteWarden/releases/latest/download/LiteWarden_Setup.exe"><strong>下载 Windows x64 安装包</strong></a> ·
  <a href="https://github.com/wuwei0727/LiteWarden/releases">更新历史</a> ·
  <a href="docs/demos.md">观看演示</a> ·
  <a href="docs/features.md">使用指南</a>
</p>

[![点选登录框旁的账号建议，填入邮箱与密码](docs/assets/autofill-demo.gif)](docs/assets/autofill.mp4)

> 演示使用开发版界面和虚构账号，登录页与填入动作由本地环境模拟。可下载版本的功能以 [Releases](https://github.com/wuwei0727/LiteWarden/releases/latest) 为准。

## 快速开始

1. **安装**　在 Windows 11 x64（系统版本 22621 或更高）上运行 [LiteWarden_Setup.exe](https://github.com/wuwei0727/LiteWarden/releases/latest/download/LiteWarden_Setup.exe)。
2. **登录**　选择 Bitwarden 美区、欧区或自建 Vaultwarden，登录后同步密码库。
3. **填充**　打开已保存网址的 HTTPS 登录页，点进账号框。核对网站与账号后点选建议，确认无误再提交。

没有看到建议？先检查密码库是否已解锁、条目网址是否匹配。按 **Ctrl + Alt + Space** 可以呼出快捷窗口。跨域嵌入页可能被拦截，请直接打开可信登录页。

## 日常使用

| 登录与解锁 | 整理密码库 |
| --- | --- |
| 在浏览器里点选账号，或为桌面应用绑定填充规则 | 用名称、拼音或首字母搜索条目 |
| 用 Windows Hello、PIN 或主密码解锁 | 批量移动、收藏，逐组核对疑似重复项 |
| 管理 TOTP 动态码和 Windows 11 通行密钥 | 管理登录账号、安全笔记、银行卡与身份信息 |

[![LiteWarden 三栏密码库，左侧选择分组，中间查找条目，右侧查看登录详情](docs/assets/vault-light.png)](docs/demos.md)

[搜索与快捷键](docs/assets/search.mp4) · [批量分组](docs/assets/move.mp4) · [清理重复项](docs/assets/cleanup.mp4)

## 参与项目

LiteWarden 使用 Rust、Tauri 2 和 React，直接连接服务端，无需安装 Bitwarden CLI。

[本地开发与构建](CONTRIBUTING.md) · [反馈使用问题](https://github.com/wuwei0727/LiteWarden/issues)

反馈时请用虚构数据复现。不要公开密码库、验证码、令牌或含个人信息的截图。

## 许可证

LiteWarden 当前源码采用 [GNU GPL 第 3 版](LICENSE)（GPL-3.0-only）。此前依 MIT 许可发布的版本保留原授权。第三方组件和数据遵循各自的许可条款。
