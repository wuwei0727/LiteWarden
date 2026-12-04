using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed class SetupForm : Form
{
    private readonly Label _titleLabel;
    private readonly Label _statusLabel;
    private readonly ProgressBar _progressBar;

    public SetupForm()
    {
        Text = "LiteWarden 安装程序";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(420, 148);
        BackColor = Color.FromArgb(15, 23, 42);
        ForeColor = Color.FromArgb(241, 245, 249);
        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch
        {
            // 忽略图标提取异常
        }

        _titleLabel = new Label
        {
            Text = "正在安装 LiteWarden（全功能版）",
            Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold),
            AutoSize = false,
            Bounds = new Rectangle(24, 20, 372, 26),
            ForeColor = Color.White
        };

        _statusLabel = new Label
        {
            Text = "正在准备安装资源，请稍候...",
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular),
            AutoSize = false,
            Bounds = new Rectangle(24, 54, 372, 24),
            ForeColor = Color.FromArgb(148, 163, 184)
        };

        _progressBar = new ProgressBar
        {
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 28,
            Bounds = new Rectangle(24, 92, 372, 20)
        };

        Controls.Add(_titleLabel);
        Controls.Add(_statusLabel);
        Controls.Add(_progressBar);

        Shown += async (_, __) => await RunInstallAsync();
    }

    private void SetStatus(string text)
    {
        if (InvokeRequired)
        {
            BeginInvoke(new Action<string>(SetStatus), text);
            return;
        }
        _statusLabel.Text = text;
    }

    private async Task RunInstallAsync()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "LiteWardenSetup_" + Guid.NewGuid().ToString("N"));
        try
        {
            await Task.Run(() =>
            {
                Directory.CreateDirectory(tempDir);
                string cerPath = Path.Combine(tempDir, "LiteWardenSelfSigned.cer");
                string msixPath = Path.Combine(tempDir, "LiteWarden.msix");

                SetStatus("正在释放证书与安装包...");
                ExtractResource("LiteWarden.cer", cerPath);
                ExtractResource("LiteWarden.msix", msixPath);

                SetStatus("正在检查并配置安装证书...");
                if (!IsCertTrustedInLocalRoot(cerPath))
                {
                    SetStatus("正在导入安装证书到受信任的根证书颁发机构...");
                    RunAndCheck(
                        "certutil.exe",
                        "-addstore Root \"" + cerPath + "\"",
                        "导入安装证书失败"
                    );
                }

                SetStatus("正在安装 LiteWarden 主程序（支持 Win11 通行密钥）...");
                string errLogPath = Path.Combine(tempDir, "install-error.txt");
                string psScript = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
                    "try { Add-AppxPackage -ForceApplicationShutdown -ForceUpdateFromAnyVersion -Path '" + msixPath.Replace("'", "''") + "' } " +
                    "catch { $_.Exception.Message | Out-File -FilePath '" + errLogPath.Replace("'", "''") + "' -Encoding utf8; exit 1 }";
                string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(psScript));
                RunAndCheck(
                    "powershell.exe",
                    "-NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                    "安装 LiteWarden MSIX 失败",
                    errLogPath
                );

                // 若此前已授权免 UAC 管理员启动计划任务，顺手把任务路径更新为新版安装位置
                string syncTaskScript = "$ErrorActionPreference='SilentlyContinue'; " +
                    "$p = Get-AppxPackage -Name 'com.litewarden.app' | Select-Object -First 1; " +
                    "if ($p) { $newExe = Join-Path $p.InstallLocation 'litewarden.exe'; " +
                    "foreach ($tn in @('LiteWardenAdminLaunch','LiteWardenAdminAutostart')) { " +
                    "$xmlOut = schtasks.exe /Query /TN $tn /XML 2>$null; " +
                    "if ($LASTEXITCODE -eq 0 -and $xmlOut) { " +
                    "$xmlStr = ($xmlOut -join \"`r`n\") -replace '<Command>.*?</Command>', ('<Command>' + [Security.SecurityElement]::Escape($newExe) + '</Command>'); " +
                    "$tmpXml = Join-Path $env:TEMP ($tn + '_upd.xml'); " +
                    "[IO.File]::WriteAllText($tmpXml, $xmlStr, [Text.Encoding]::Unicode); " +
                    "schtasks.exe /Create /TN $tn /XML $tmpXml /F | Out-Null; " +
                    "Remove-Item $tmpXml -Force -ErrorAction SilentlyContinue } } }";
                string syncEncoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(syncTaskScript));
                try
                {
                    using (var syncProc = Process.Start(new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -EncodedCommand " + syncEncoded,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }))
                    {
                        if (syncProc != null) syncProc.WaitForExit(8000);
                    }
                }
                catch { }

                SetStatus("安装完成！");
            });

            Hide();
            MessageBox.Show(
                "LiteWarden 安装完成！\n\n已自动完成证书信任与全功能安装（支持 Win11 通行密钥）。\n点击“确定”后将为您启动应用。",
                "LiteWarden 安装程序",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information
            );

            string launchScript = "$p = Get-AppxPackage -Name 'com.litewarden.app' | Select-Object -First 1; " +
                "if ($p) { Start-Process 'explorer.exe' -ArgumentList ('shell:AppsFolder\\' + $p.PackageFamilyName + '!LiteWardenApp') }";
            string launchEncoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(launchScript));
            Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -EncodedCommand " + launchEncoded,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Close();
        }
        catch (Exception ex)
        {
            Hide();
            MessageBox.Show(
                "安装过程中发生错误：\n\n" + ex.Message,
                "LiteWarden 安装失败",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            Environment.ExitCode = 1;
            Close();
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, true);
                }
            }
            catch
            {
                // 忽略临时文件清理异常
            }
        }
    }

    private static bool IsCertTrustedInLocalRoot(string cerPath)
    {
        try
        {
            using (var cert = new X509Certificate2(cerPath))
            using (var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine))
            {
                store.Open(OpenFlags.ReadOnly);
                var matches = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
                return matches.Count > 0;
            }
        }
        catch
        {
            return false;
        }
    }

    private static void ExtractResource(string resourceName, string destinationPath)
    {
        Assembly asm = Assembly.GetExecutingAssembly();
        using (Stream stream = asm.GetManifestResourceStream(resourceName))
        {
            if (stream == null)
            {
                throw new InvalidOperationException("缺少内嵌安装资源：" + resourceName);
            }
            using (FileStream fs = File.Create(destinationPath))
            {
                stream.CopyTo(fs);
            }
        }
    }

    private static void RunAndCheck(string fileName, string arguments, string errorTitle, string errLogPath = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using (Process proc = Process.Start(psi))
        {
            if (proc == null)
            {
                throw new InvalidOperationException(errorTitle + "：无法启动 " + fileName);
            }
            if (!proc.WaitForExit(60000))
            {
                try { proc.Kill(); } catch { }
                throw new InvalidOperationException(errorTitle + "：执行超时（超过 60 秒）");
            }
            if (proc.ExitCode != 0)
            {
                string detail = "";
                if (!string.IsNullOrEmpty(errLogPath) && File.Exists(errLogPath))
                {
                    detail = File.ReadAllText(errLogPath, Encoding.UTF8);
                }
                throw new InvalidOperationException(
                    errorTitle + "（退出码 " + proc.ExitCode + "）" +
                    (string.IsNullOrWhiteSpace(detail) ? "" : "：\n" + detail.Trim())
                );
            }
        }
    }
}

internal static class SetupProgram
{
    [STAThread]
    private static void Main()
    {
        // 自动清理可能卡在后台的同名旧版安装器进程
        try
        {
            int selfId = Process.GetCurrentProcess().Id;
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id != selfId && (
                            (p.ProcessName.StartsWith("LiteWarden", StringComparison.OrdinalIgnoreCase) && p.ProcessName.IndexOf("Setup", StringComparison.OrdinalIgnoreCase) >= 0)
                            || p.ProcessName.Equals("litewarden", StringComparison.OrdinalIgnoreCase)))
                    {
                        p.Kill();
                        p.WaitForExit(3000);
                    }
                }
                catch
                {
                    // 忽略单个进程清理异常
                }
            }
        }
        catch
        {
            // 忽略枚举异常
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new SetupForm());
    }
}
