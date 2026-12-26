<p align="center">
  <img src="src-tauri/icons/icon.png" width="84" alt="LiteWarden">
</p>
<h1 align="center">LiteWarden</h1>
<p align="center">Windows 上的 Bitwarden 与 Vaultwarden 第三方客户端</p>
<p align="center">免浏览器扩展的网页填充 · 全局快捷窗口 · Windows 11 通行密钥</p>

<p align="center">
  <a href="https://github.com/wuwei0727/LiteWarden/releases/latest"><img src="https://img.shields.io/github/v/release/wuwei0727/LiteWarden?label=Release&amp;color=2563eb" alt="最新版本"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-2563eb" alt="GPL-3.0-only"></a>
  <a href="https://github.com/wuwei0727/LiteWarden/actions/workflows/ci.yml"><img src="https://github.com/wuwei0727/LiteWarden/actions/workflows/ci.yml/badge.svg" alt="构建状态"></a>
</p>

<p align="center">
  <a href="https://github.com/wuwei0727/LiteWarden/releases/latest/download/LiteWarden_Setup.exe"><strong>下载 Windows x64 安装包</strong></a> ·
  <a href="https://github.com/wuwei0727/LiteWarden/releases">更新历史</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#登录演示">观看演示</a> ·
  <a href="docs/features.md">使用指南</a> ·
  <a href="https://github.com/wuwei0727/LiteWarden/issues/new/choose">反馈问题</a>
</p>

## 登录演示

[网页自动填充](docs/assets/autofill.mp4) · [Ctrl + Alt + Space 快捷窗口](docs/assets/quick-fill.mp4) · [通行密钥登录](docs/assets/passkey.mp4)

### 点击账号，一次填入用户名和密码

在已保存的 HTTPS 网站点进登录框。确认建议中的网站和账号，点一下即可填入配对的两个输入框，最后由你确认登录。

[![点选账号，邮箱和密码同时填入，登录按钮保持未点击](docs/assets/autofill-demo.gif)](docs/assets/autofill.mp4)

### Ctrl + Alt + Space，直接在目标应用旁找账号

点进目标输入框，按 **Ctrl + Alt + Space**。先核对窗口顶部的应用名，再输入拼音首字母搜索账号。演示中输入 **xhsj** 找到「星河设计」，点「标准填充」后窗口收起，账号和密码回填到原来的应用。

[![快捷窗口从呼出、搜索到标准填充的全过程](docs/assets/quick-fill.gif)](docs/assets/quick-fill.mp4)

### 通行密钥，无需输入密码

在密码库中选择「通行密钥」，核对网站与账号，点「验证签名」可在本机自检。登录支持通行密钥的网站时，选择「使用通行密钥登录」，按系统提示完成验证。日常登录无需先做自检。

[![查看通行密钥并测试签名，然后在本地测试站点完成无密码登录](docs/assets/passkey.gif)](docs/assets/passkey.mp4)

> 点击动图可打开 MP4。[完整演示与操作说明](docs/demos.md)使用开发版界面和虚构账号。网页、系统热键与跨窗口回填由本地环境模拟。通行密钥由 LiteWarden 核心签名，测试站点验签，未展示 Windows Hello 或系统选择器。发布版功能以 [Releases](https://github.com/wuwei0727/LiteWarden/releases/latest) 为准。

## 界面预览

**密码库** · 左侧切换分组，中间搜索条目，右侧查看登录详情、关联网址和桌面填充规则。点击截图可查看原图。

[![浅色密码库的三栏布局](docs/assets/vault-light.png)](docs/assets/vault-light.png)

| 安全中心 | 拼音搜索与右键菜单 |
| :---: | :---: |
| [![密码强度分布、弱密码与重复使用情况](docs/assets/security-center.png)](docs/assets/security-center.png) | [![输入 ydbj 找到云端笔记，右键查看复制和收藏操作](docs/assets/search.png)](docs/assets/search.png) |
| 查看密码强度，找出弱密码和重复使用的密码 | 输入首字母定位账号，右键复制或收藏 |

## 快速开始

1. **安装**　在 Windows 11 x64（系统版本 22621 或更高）上运行 [LiteWarden_Setup.exe](https://github.com/wuwei0727/LiteWarden/releases/latest/download/LiteWarden_Setup.exe)。
2. **登录**　选择 Bitwarden 美区、欧区或自建 Vaultwarden，登录后同步密码库。
3. **填充**　打开已保存网址的 HTTPS 登录页，点进账号框。核对网站与账号后点选建议，确认无误再提交。

没有看到建议？先检查密码库是否已解锁、条目网址是否匹配。按 **Ctrl + Alt + Space** 可以呼出快捷窗口。跨域嵌入页可能被拦截，请直接打开可信登录页。

## 帮助与反馈

先[搜索已有问题](https://github.com/wuwei0727/LiteWarden/issues?q=is%3Aissue)，相同问题可以直接补充复现环境。

| 你遇到的情况 | 选择表单 |
| --- | --- |
| 安装失败、同步报错、某个浏览器无法填充 | [报告故障](https://github.com/wuwei0727/LiteWarden/issues/new?template=01-bug.yml) |
| 想了解如何配置或使用某项功能 | [使用咨询](https://github.com/wuwei0727/LiteWarden/issues/new?template=02-question.yml) |
| 希望支持新的使用场景或改进操作 | [功能建议](https://github.com/wuwei0727/LiteWarden/issues/new?template=03-feature.yml) |

在 **设置与安全 → 关于与卸载** 查看应用版本。按 **Win + R**，输入 `winver`，可查看 Windows 版本和 OS 内部版本号。

> [!WARNING]
> Issue 对所有人公开。请用虚构账号复现，遮挡截图中的邮箱、网址和个人信息。不要上传密码库、完整日志、验证码、二维码或令牌，也不要公开可利用的漏洞细节。

## 参与项目

LiteWarden 使用 Rust、Tauri 2 和 React，直接连接服务端，无需安装 Bitwarden CLI。

[本地开发与构建](CONTRIBUTING.md) · [查看待处理问题](https://github.com/wuwei0727/LiteWarden/issues)

## 许可证

LiteWarden 当前源码采用 [GNU GPL 第 3 版](LICENSE)（GPL-3.0-only）。此前依 MIT 许可发布的版本保留原授权。第三方组件和数据遵循各自的许可条款。
