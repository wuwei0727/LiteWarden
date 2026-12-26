# Windows 本机稳定性监控

在 PowerShell 7 中从仓库根目录执行。仅为当前 Windows 用户安装，独立于 MSIX 和应用进程。

~~~powershell
./packaging/install-monitor.ps1
./packaging/monitor-status.ps1
(./packaging/monitor-status.ps1).versions | ConvertTo-Json
~~~

登录后启动，任务计划程序每分钟尝试启动一次，已运行时忽略。锁屏后继续，睡眠、关机、注销期间不采样。进程退出后下一次触发会重试，系统繁忙时可能延迟。状态超过两个采样间隔未更新会标记 stalled。进程仍存活但挂起时，重新运行安装命令可以重启任务。

监控仅读取当前会话的 litewarden.exe 及其 WebView2 后代的进程信息。Dev 对应 debug 目录，Release 对应 release 目录，MSIX 对应 LiteWarden 的 WindowsApps 包目录，其他路径或无读取权限时归入 Unknown。单独启动的 Vite、Node 和浏览器不包含在内。按进程路径分类，不记录路径、窗口标题、账号或按键。

数据写入 %LOCALAPPDATA%\LiteWarden-Monitor，监控脚本也复制到此目录。按本地日期生成 daily-YYYY-MM-DD-All.csv 及各版本的独立 CSV。All 每分钟一行，分版本文件仅在对应版本运行时记录。新一天首次采样或重新登录时，为以往未汇总的文件生成 .summary.json。历史文件不自动删除。

- privateMiB 为进程树私有内存之和。cpuPercent 按逻辑处理器总数归一化，只计算前后两次都存在的进程。首次采样无 CPU 基线。
- 使用 All 文件区分无应用和采样中断。分版本文件中的间隔可能只是该版本未运行。应用短暂退出、更新和手动关闭均可能导致 PID 变化，不能单独据此认定崩溃。
- 只运行一次限时监控仍可使用 ./packaging/monitor-litewarden.ps1 -OutputFile <新文件路径> -DurationSeconds 86400。
- 执行 ./packaging/install-monitor.ps1 -Uninstall 停止并注销当前用户的任务，保留本地文件。
- 执行 ./tests/monitor.ps1 进行隔离回归测试。
