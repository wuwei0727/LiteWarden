# Windows 0.1.6.140

2026-12-26 · [操作演示](../demos.md)

- 浏览器支持同一行从左到右的账号和密码框。配对会区分弹窗与背景表单，写入前复核页面、文档链和焦点。
- 跨域、跨端口或来源不明的嵌入层会阻止填充。按住回车选中建议后，在释放前拦截重复按键。
- 密码库增加批量分组、收藏与取消收藏、重复项核对、右键菜单和自定义列表快捷键。

## 验证范围

Rust 核心 31 项、桌面 198 项通过。桌面常规测试另有 20 项默认跳过。TypeScript、工作区检查、密码库操作、搜索、快捷窗口、保存提示和更新恢复模拟通过。

Chrome、Edge、Firefox 的独立窗口分别验证横向登录、弹窗、动态切换和跨域拦截。前三项使用虚构字段回读，第四项从嵌入页密码框读取 UI Automation 文档链，确认两个来源不同且被拒绝。Firefox 使用本机不同端口的临时 HTTPS 页面。未向真实网站提交数据，也未向正式密码库批量写入。

在空闲的 Windows 桌面上安装好 Slipwing 与对应浏览器后，可按需运行下列测试。前台测试会占用键盘焦点，运行时不要切换窗口。

~~~powershell
node tests/vault-actions.cjs
foreach ($browser in 'Chrome','Edge','Firefox') {
    .\tests\browser-forms.ps1 -Extended -Foreground -Browser $browser
}
~~~
