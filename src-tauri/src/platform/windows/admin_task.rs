use std::os::windows::process::CommandExt;

use base64::Engine;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, w};

use super::autostart;
use super::window_probe::is_current_process_elevated;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const TASK_LAUNCH_NAME: &str = "LiteWardenAdminLaunch";
pub const TASK_AUTOSTART_NAME: &str = "LiteWardenAdminAutostart";

fn to_utf16_base64(script: &str) -> String {
    let mut utf16 = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(&utf16)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 检查免 UAC 管理员启动计划任务是否已安装授权
pub fn is_admin_task_installed() -> bool {
    std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", TASK_LAUNCH_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// 尝试通过已授权的高权限计划任务免 UAC 拉起管理员实例
pub fn try_run_admin_launch_task() -> bool {
    std::process::Command::new("schtasks.exe")
        .args(["/Run", "/TN", TASK_LAUNCH_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn run_ps_encoded(script: &str, elevate_with_uac: bool) -> Result<(), String> {
    let encoded = to_utf16_base64(script);
    if !elevate_with_uac {
        let out = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行系统权限配置命令失败: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "配置管理员启动任务失败".into()
            } else {
                format!("配置管理员启动任务失败: {err}")
            });
        }
        return Ok(());
    }

    let args = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"
    );
    let args_wide = to_wide_null(&args);
    let ret = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("runas"),
            w!("powershell.exe"),
            PCWSTR(args_wide.as_ptr()),
            None,
            SW_HIDE,
        )
    };
    if (ret.0 as isize) <= 32 {
        return Err("已取消管理员授权，或系统阻止了提权请求".into());
    }

    // 轮询等待任务出现在计划任务中（最多 8 秒），保证前端状态准确
    for _ in 0..40 {
        if is_admin_task_installed() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    if is_admin_task_installed() {
        Ok(())
    } else {
        Err("管理员授权未完成，请确认 UAC 弹窗后重试".into())
    }
}

fn build_install_script(exe_path: &str, autostart_minimized: bool) -> String {
    let escaped_exe = exe_path.replace('\'', "''");
    let autostart_block = if autostart_minimized {
        format!(
            r#"
$autoAction = New-ScheduledTaskAction -Execute '{exe}' -Argument '--minimized'
$autoTrigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
Register-ScheduledTask -TaskName '{auto_name}' -Action $autoAction -Trigger $autoTrigger -Principal $principal -Settings $settings -Force | Out-Null
"#,
            exe = escaped_exe,
            auto_name = TASK_AUTOSTART_NAME
        )
    } else {
        format!(
            r#"
Unregister-ScheduledTask -TaskName '{auto_name}' -Confirm:$false -ErrorAction SilentlyContinue
"#,
            auto_name = TASK_AUTOSTART_NAME
        )
    };

    format!(
        r#"
$ErrorActionPreference = 'Stop'
$userId = if ($env:USERDOMAIN) {{ "$env:USERDOMAIN\$env:USERNAME" }} else {{ $env:USERNAME }}
$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances Parallel
$launchAction = New-ScheduledTaskAction -Execute '{exe}' -Argument '--relaunch'
Register-ScheduledTask -TaskName '{launch_name}' -Action $launchAction -Principal $principal -Settings $settings -Force | Out-Null
{autostart_block}
"#,
        exe = escaped_exe,
        launch_name = TASK_LAUNCH_NAME,
        autostart_block = autostart_block
    )
}

/// 注册高权限计划任务（授权一次后，以后开机自启和重启都免 UAC）
pub fn install_admin_tasks(autostart_minimized: bool) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("无法获取当前程序路径: {e}"))?
        .to_string_lossy()
        .to_string();
    let script = build_install_script(&exe_path, autostart_minimized);
    let elevated = is_current_process_elevated();
    run_ps_encoded(&script, !elevated)?;

    // 若启用了高权限开机自启，则清理传统 HKCU Run 注册表项，防止登录时重复启动两次
    if autostart_minimized {
        let _ = autostart::set_autostart_enabled(false);
    }
    Ok(())
}

/// 移除高权限计划任务，恢复普通权限启动
pub fn remove_admin_tasks(restore_normal_autostart: bool) -> Result<(), String> {
    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
Unregister-ScheduledTask -TaskName '{launch_name}' -Confirm:$false
Unregister-ScheduledTask -TaskName '{auto_name}' -Confirm:$false
"#,
        launch_name = TASK_LAUNCH_NAME,
        auto_name = TASK_AUTOSTART_NAME
    );

    let encoded = to_utf16_base64(&script);
    if is_current_process_elevated() {
        let _ = run_ps_encoded(&script, false);
    } else if is_admin_task_installed() {
        let args = format!(
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"
        );
        let args_wide = to_wide_null(&args);
        let ret = unsafe {
            ShellExecuteW(
                HWND::default(),
                w!("runas"),
                w!("powershell.exe"),
                PCWSTR(args_wide.as_ptr()),
                None,
                SW_HIDE,
            )
        };
        if (ret.0 as isize) <= 32 {
            return Err("取消了管理员授权，无法移除系统计划任务".into());
        }
        for _ in 0..30 {
            if !is_admin_task_installed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    if restore_normal_autostart {
        let _ = autostart::set_autostart_enabled(true);
    }
    Ok(())
}

/// 当前进程已是管理员时，若检测到计划任务存在，后台静默同步最新可执行文件路径（适配 MSIX 升级换目录）
pub fn sync_admin_task_exe_if_elevated(autostart_minimized: bool) {
    if !is_current_process_elevated() {
        return;
    }
    std::thread::spawn(move || {
        if !is_admin_task_installed() {
            return;
        }
        if let Ok(exe_path) = std::env::current_exe() {
            let exe_str = exe_path.to_string_lossy().to_string();
            let script = build_install_script(&exe_str, autostart_minimized);
            let _ = run_ps_encoded(&script, false);
        }
    });
}
