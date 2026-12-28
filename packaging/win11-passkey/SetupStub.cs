using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed class SetupForm : Form
{
    private readonly Label _titleLabel;
    private readonly Label _statusLabel;
    private readonly ProgressBar _progressBar;
    private readonly Label _elapsedLabel;
    private readonly Label _hintLabel;
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();
    private bool _repeated;

    public SetupForm()
    {
        Text = "LiteWarden 安装程序";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(440, 156);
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
            Text = "正在安装 LiteWarden",
            Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold),
            AutoSize = false,
            Bounds = new Rectangle(24, 18, 280, 26),
            ForeColor = Color.White
        };

        _statusLabel = new Label
        {
            Text = "正在准备安装文件…",
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular),
            AutoSize = false,
            Bounds = new Rectangle(24, 53, 392, 24),
            ForeColor = Color.FromArgb(203, 213, 225)
        };

        _progressBar = new ProgressBar
        {
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 28,
            Bounds = new Rectangle(24, 84, 392, 9)
        };

        _elapsedLabel = new Label
        {
            Bounds = new Rectangle(304, 18, 112, 26),
            TextAlign = ContentAlignment.MiddleRight,
            ForeColor = Color.FromArgb(148, 163, 184)
        };
        _hintLabel = new Label
        {
            Text = "安装期间无需重复打开安装包。",
            Bounds = new Rectangle(24, 108, 392, 28),
            Font = new Font("Microsoft YaHei UI", 9f),
            ForeColor = Color.FromArgb(148, 163, 184)
        };
        Controls.Add(_elapsedLabel);
        Controls.Add(_hintLabel);
        Controls.Add(_titleLabel);
        Controls.Add(_statusLabel);
        Controls.Add(_progressBar);

        ControlBox = false;
        Shown += async (_, __) => await RunInstallAsync();
    }

    public void RefreshElapsed(bool repeated)
    {
        if (!_elapsed.IsRunning) return;
        _elapsedLabel.Text = "已用 " + (int)_elapsed.Elapsed.TotalSeconds + " 秒";
        _repeated |= repeated;
        if (_repeated)
            _hintLabel.Text = "正在继续原来的安装，无需再次打开。";
        else if (_elapsed.Elapsed.TotalSeconds >= 15)
            _hintLabel.Text = "此步骤可能需要一些时间，请保持窗口打开。";
    }

    private void OnStage(object sender, DataReceivedEventArgs args)
    {
        string text;
        switch (args.Data)
        {
            case "LW_STAGE=verify": text = "正在校验安装包和数字签名…"; break;
            case "LW_STAGE=check": text = "正在检查已安装的版本…"; break;
            case "LW_STAGE=deploy": text = "Windows 正在安装应用…"; break;
            case "LW_STAGE=validate": text = "正在核对安装结果和程序签名…"; break;
            case "LW_STAGE=tasks": text = "正在检查启动任务，安装即将完成…"; break;
            default: return;
        }
        BeginInvoke(new Action(() => { if (_elapsed.IsRunning) _statusLabel.Text = text; }));
    }

    private void Finish(string title)
    {
        RefreshElapsed(false);
        _elapsed.Stop();
        _titleLabel.Text = title;
        _progressBar.Hide();
        _hintLabel.Hide();
    }

    private async Task RunInstallAsync()
    {
        bool launching = false;
        string tempDir = Path.Combine(Path.GetTempPath(), "LiteWardenSetup_" + Guid.NewGuid().ToString("N"));
        try
        {
            bool alreadyInstalled = await Task.Run(() =>
            {
                Directory.CreateDirectory(tempDir);
                string msixPath = Path.Combine(tempDir, "LiteWarden.msix");
                string errLogPath = Path.Combine(tempDir, "install-error.txt");
                string script;
                using (var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Install.ps1")))
                    script = reader.ReadToEnd();
                string cert;
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LiteWarden.cer"))
                using (var buffer = new MemoryStream())
                {
                    stream.CopyTo(buffer);
                    cert = Convert.ToBase64String(buffer.ToArray());
                }
                string hash;
                using (var sha = SHA256.Create())
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LiteWarden.msix"))
                    hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
                ExtractResource("LiteWarden.msix", msixPath);
                string psScript = "$FromSetup=$true;$CertificateBase64='" + cert + "';$ExpectedHash='" + hash +
                    "';$PackagePath='" + msixPath.Replace("'", "''") +
                    "';$SetupPath='" + Application.ExecutablePath.Replace("'", "''") +
                    "';try {\n" + script + "\nexit 0 } catch { $_.Exception.Message | Out-File -LiteralPath '" +
                    errLogPath.Replace("'", "''") + "' -Encoding utf8; exit 1 }";
                string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(psScript));
                BeginInvoke(new Action(() => _statusLabel.Text = "正在启动 Windows 安装检查…"));
                return RunAndCheck(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                    "-NoProfile -NonInteractive -InputFormat None -EncodedCommand " + encoded,
                    "安装 LiteWarden MSIX 失败", errLogPath);
            });

            if (Array.IndexOf(Environment.GetCommandLineArgs(), "--update") >= 0)
            {
                Close();
                return;
            }
            Finish(alreadyInstalled ? "已安装相同版本" : "安装完成");
            _statusLabel.Text = "点击“确定”启动 LiteWarden。";
            MessageBox.Show(this,
                (alreadyInstalled ? "已安装相同版本的 LiteWarden，无需重复安装。" : "LiteWarden 安装完成！") +
                "\n\n点击“确定”启动应用。",
                "LiteWarden 安装程序",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information
            );

            launching = true;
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
            string stage = launching ? "启动应用" : _statusLabel.Text.TrimEnd('…');
            string title = launching ? "已安装，但无法启动应用" : "安装失败";
            Finish(title);
            _statusLabel.Text = "出错时的步骤：" + stage;
            MessageBox.Show(this,
                "出错时的步骤：" + stage + "\n\n" + ex.Message,
                "LiteWarden " + title,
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

    private bool RunAndCheck(string fileName, string arguments, string errorTitle, string errLogPath = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        // A parent PowerShell 7 session may supply incompatible modules to Windows PowerShell.
        psi.EnvironmentVariables["PSModulePath"] = Path.Combine(Path.GetDirectoryName(fileName), "Modules");
        using (Process proc = Process.Start(psi))
        {
            if (proc == null)
            {
                throw new InvalidOperationException(errorTitle + "：无法启动 " + fileName);
            }
            proc.OutputDataReceived += OnStage;
            proc.BeginOutputReadLine();
            if (!proc.WaitForExit(180000))
            {
                try { proc.Kill(); } catch { }
                throw new InvalidOperationException(errorTitle + "：执行超时（超过 180 秒）");
            }
            proc.WaitForExit(); // Drain pending stage callbacks before showing the result.
            if (proc.ExitCode == 10) return true; // Verified existing installation.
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
            return false;
        }
    }
}

internal static class SetupProgram
{
    [DllImport("user32.dll")]
    private static extern IntPtr GetLastActivePopup(IntPtr window);
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr window);

    [STAThread]
    private static void Main()
    {
        const string key = @"Local\LiteWarden.Setup.";
        using (var signal = new EventWaitHandle(false, EventResetMode.AutoReset, key + "Activate"))
        using (var gate = new Mutex(false, key + "Install"))
        {
            bool acquired;
            try { acquired = gate.WaitOne(0); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired)
            {
                signal.Set();
                // The unattended updater must not report a deployment it did not perform.
                if (Array.IndexOf(Environment.GetCommandLineArgs(), "--update") >= 0)
                    Environment.ExitCode = 1618;
                return;
            }
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using (var form = new SetupForm())
                using (var timer = new System.Windows.Forms.Timer { Interval = 200 })
                {
                    timer.Tick += delegate {
                        bool repeated = signal.WaitOne(0);
                        form.RefreshElapsed(repeated);
                        if (repeated) SetForegroundWindow(GetLastActivePopup(form.Handle));
                    };
                    timer.Start();
                    Application.Run(form);
                }
            }
            finally { gate.ReleaseMutex(); }
        }
    }
}
