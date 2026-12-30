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
  <a href="#安全与隐私">安全与隐私</a> ·
  <a href="docs/features.md">使用指南</a> ·
  <a href="https://github.com/wuwei0727/LiteWarden/issues/new/choose">反馈问题</a>
</p>

> [!IMPORTANT]
> **在 Windows 上注册、修改或重置密码时，建议从 LiteWarden 浮窗填入新密码。** 可以直接用建议密码，也可以点「自定义密码」输入自己的密码再填充。等网站提示成功后，回到「待保存草稿」核对账号，点「确认保存」或「确认更新」。
>
> LiteWarden 不会读回网页密码框。直接在网页里输入、粘贴或改动密码，草稿可能没有密码，或仍是改动前填入的版本。**看到保存提醒不代表密码已保存。** 已经改完了？请在密码库中编辑原登录条目，补入最终生效的新密码。[查看操作步骤和补救方法](docs/features.md#注册和修改密码)

## 登录演示

[网页自动填充](docs/assets/autofill.mp4) · [Ctrl + Alt + Space 快捷窗口](docs/assets/quick-fill.mp4) · [通行密钥登录](docs/assets/passkey.mp4)

### 点击账号，一次填入用户名和密码

在已保存的 HTTPS 网站点进登录框。确认建议中的网站和账号，点一下即可填入配对的两个输入框，最后由你确认登录。

遇到分步登录，点选账号后按网站提示进入下一步。LiteWarden 会核对当前窗口、网站和账号，在符合条件时续填密码和验证器动态码。注册或改密后，可从「待保存草稿」找回已在本机加密暂存的信息。[查看续填条件与草稿清理方式](docs/features.md#分步登录与动态码)

[![点选账号，邮箱和密码同时填入，登录按钮保持未点击](docs/assets/autofill-demo.gif)](docs/assets/autofill.mp4)

### Ctrl + Alt + Space，直接在目标应用旁找账号

点进目标输入框，按 **Ctrl + Alt + Space**。先核对窗口顶部的应用名，再输入拼音首字母搜索账号。演示中输入 **xhsj** 找到「星河设计」，点「填充」（旧版演示中为「标准填充」）后窗口收起，账号和密码回填到原来的应用。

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

## 可以保存哪些资料？

Windows 和安卓支持登录、卡片、身份、数据库和笔记。数据库条目可单独保存服务器、端口、用户名、密码和连接选项。内置字段的标题固定，点「添加其他字段」可自行命名。[查看条目类型与同步方式](docs/features.md#条目类型与自定义字段)

## 快速开始

1. **安装**　在 Windows 11 x64（系统版本 22621 或更高）上运行 [LiteWarden_Setup.exe](https://github.com/wuwei0727/LiteWarden/releases/latest/download/LiteWarden_Setup.exe)。
2. **登录**　选择 Bitwarden 美区、欧区或自建 Vaultwarden，登录后同步密码库。
3. **填充**　打开已保存网址的 HTTPS 登录页，点进账号框。核对网站与账号后点选建议，确认无误再提交。

没有看到建议？先检查密码库是否已解锁、条目网址是否匹配。按 **Ctrl + Alt + Space** 可以呼出快捷窗口。跨域嵌入页可能被拦截，请直接打开可信登录页。

## 安全与隐私

**开发者能看到我的密码吗？** 按当前源码，LiteWarden 直接连接你选择的 Bitwarden 或 Vaultwarden 服务器，登录和同步不经过开发者的服务器。主密码在本机处理，登录时不发送主密码明文。条目中的密码在本机加密后再同步。

- **登录前核对地址。** 邮箱登录会发送邮箱和密码验证值。API Key 登录会发送 Client ID 和 Client Secret。请信任并核对接收凭据的服务器，使用 HTTPS 并保持证书校验开启。
- **哪些功能还会联网？** 密码泄露检查需要手动确认。手动检查、使用 DuckDuckGo 邮箱别名或检查更新时，会分别连接对应服务。导出诊断报告只在本机生成文件。
- **填充前核对网站。** 密码填入后，目标网页或应用就能读取它。明文导出文件也包含可直接读取的密码。

在 **设置与安全 → 关于与更新 → 安全与隐私** 查看当前服务器，分别控制泄露检查、邮箱别名和更新请求，也可以查看或清空最近 100 条本机联网记录。[查看数据流向、源码入口与自查步骤](PRIVACY.md)

### 如何核对安装包？

从同一个 [Release](https://github.com/wuwei0727/LiteWarden/releases) 下载安装包和 `SHA256SUMS.txt`，在下载目录打开 PowerShell，运行 `Get-FileHash .\LiteWarden_Setup.exe -Algorithm SHA256`。将结果与清单中同名文件的 64 位十六进制摘要逐位核对，大小写不限。若不一致，请勿运行。旧版可能没有清单。

应用内更新只下载 `LiteWarden_Setup.exe`，并核对 GitHub 发布附件的 SHA-256，缺失或不一致时停止自动安装。校验可以发现文件差异，无法独立证明发布者身份。安装器使用自签名证书，首次运行时 Windows 可能显示未知发布者。请先核实下载来源。

新版安装器会申请管理员权限，将内嵌的公开签名证书添加到本机的「受信任人」。从旧版升级时，在新安装验证成功后才清理根证书库中相同指纹的证书。请勿手动导入根证书。应用内卸载会保留个人签名私钥，直接从 Windows 卸载可能保留信任记录。

## 帮助与反馈

**发现安全漏洞？** 请通过 [GitHub 私密漏洞报告](https://github.com/wuwei0727/LiteWarden/security/advisories/new) 联系维护者，说明受影响的版本、复现步骤和可能的影响。请用虚构数据举例，避免在公开 Issue 中披露漏洞细节。

普通故障和使用问题可以先[搜索已有问题](https://github.com/wuwei0727/LiteWarden/issues?q=is%3Aissue)，相同问题可以直接补充复现环境。

| 你遇到的情况 | 选择表单 |
| --- | --- |
| 安装失败、同步报错、某个浏览器无法填充 | [报告故障](https://github.com/wuwei0727/LiteWarden/issues/new?template=01-bug.yml) |
| 想了解如何配置或使用某项功能 | [使用咨询](https://github.com/wuwei0727/LiteWarden/issues/new?template=02-question.yml) |
| 希望支持新的使用场景或改进操作 | [功能建议](https://github.com/wuwei0727/LiteWarden/issues/new?template=03-feature.yml) |

在 **设置与安全 → 关于与更新** 查看应用版本。按 **Win + R**，输入 `winver`，可查看 Windows 版本和 OS 内部版本号。

> [!WARNING]
> Issue 对所有人公开。请遮挡截图中的邮箱、网址和个人信息。即使通过私密渠道反馈，也不要上传真实密码库、完整日志、验证码、二维码或令牌。

## 参与项目

LiteWarden 使用 Rust、Tauri 2 和 React，直接连接服务端，无需安装 Bitwarden CLI。

[本地开发与构建](CONTRIBUTING.md) · [查看待处理问题](https://github.com/wuwei0727/LiteWarden/issues)

## 许可证

LiteWarden 当前源码采用 [GNU GPL 第 3 版](LICENSE)（GPL-3.0-only）。此前依 MIT 许可发布的版本保留原授权。第三方组件和数据遵循各自的许可条款。
