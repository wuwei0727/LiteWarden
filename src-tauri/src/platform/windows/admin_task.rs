use std::os::windows::process::CommandExt;
use std::path::PathBuf;

use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, w};

use super::autostart;
use super::window_probe::is_current_process_elevated;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const TASK_LAUNCH_NAME: &str = if cfg!(debug_assertions) {
    "LiteWardenDevAdminLaunch"
} else { "LiteWardenAdminLaunch" };
pub const TASK_AUTOSTART_NAME: &str = if cfg!(debug_assertions) {
    "LiteWardenDevAdminAutostart"
} else { "LiteWardenAdminAutostart" };

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn build_task_xml(exe_path: &str, args: &str, on_logon: bool) -> String {
    let triggers = if on_logon {
        "  <Triggers>\r\n    <LogonTrigger>\r\n      <Enabled>true</Enabled>\r\n    </LogonTrigger>\r\n  </Triggers>\r\n"
    } else {
        ""
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
{triggers}\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <Enabled>true</Enabled>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{cmd}</Command>\r\n\
      <Arguments>{args}</Arguments>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n",
        triggers = triggers,
        cmd = escape_xml(exe_path),
        args = escape_xml(args),
    )
}

fn write_utf16_xml(path: &PathBuf, xml: &str) -> Result<(), String> {
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(path, bytes).map_err(|e| format!("写入计划任务配置失败: {e}"))
}

fn run_schtasks(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 schtasks.exe 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(if detail.is_empty() {
            format!("schtasks 退出码 {:?}", out.status.code())
        } else {
            detail
        });
    }
    Ok(())
}

fn run_elevated_cmd(cmd_line: &str) -> Result<(), String> {
    let full_args = format!("/c {cmd_line}");
    let args_wide = to_wide_null(&full_args);
    let ret = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("runas"),
            w!("cmd.exe"),
            PCWSTR(args_wide.as_ptr()),
            None,
            SW_HIDE,
        )
    };
    if (ret.0 as isize) <= 32 {
        return Err("已取消管理员授权，或系统阻止了提权请求".into());
    }
    Ok(())
}

/// 读取计划任务当前配置的 <Command> 路径，校验是否指向当前可执行文件（避免 MSIX 升级后残留旧版失效路径）
fn query_task_command_path(task_name: &str) -> Option<String> {
    let out = std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let xml = String::from_utf8_lossy(&out.stdout);
    let start = xml.find("<Command>")? + "<Command>".len();
    let end = xml[start..].find("</Command>")?;
    let raw = xml[start..start + end].trim().trim_matches('"');
    Some(unescape_xml(raw))
}

/// 检查免 UAC 管理员启动计划任务是否已安装且指向当前正在运行的可执行文件
pub fn is_admin_task_installed() -> bool {
    let Some(task_cmd) = query_task_command_path(TASK_LAUNCH_NAME) else {
        return false;
    };
    let Ok(cur_exe) = std::env::current_exe() else {
        return false;
    };
    let cur_str = cur_exe.to_string_lossy();
    task_cmd.eq_ignore_ascii_case(&cur_str) && std::path::Path::new(&task_cmd).exists()
}

/// 检查高权限计划任务是否已存在但仍指向旧版本路径（例如刚升级 MSIX 版本后）
pub fn has_stale_admin_task() -> bool {
    query_task_command_path(TASK_LAUNCH_NAME).is_some() && !is_admin_task_installed()
}

/// 尝试通过已授权的高权限计划任务免 UAC 拉起管理员实例（先校验路径有效且启动后无立即失败）
pub fn try_run_admin_launch_task() -> bool {
    if !is_admin_task_installed() {
        return false;
    }
    let ok = std::process::Command::new("schtasks.exe")
        .args(["/Run", "/TN", TASK_LAUNCH_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if !ok {
        return false;
    }

    // 短暂确认没有立刻因“找不到文件 (0x80070002 / -2147024894)”或“拒绝访问”失败
    std::thread::sleep(std::time::Duration::from_millis(250));
    if let Ok(out) = std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", TASK_LAUNCH_NAME, "/V", "/FO", "LIST"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("-2147024894") || text.contains("-2147024891") {
                return false;
            }
        }
    }
    true
}

/// 注册高权限计划任务（授权一次后，以后开机自启和重启都免 UAC）
pub fn install_admin_tasks(autostart_minimized: bool) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("无法获取当前程序路径: {e}"))?
        .to_string_lossy()
        .to_string();

    let temp_dir = std::env::temp_dir();
    let suffix = uuid::Uuid::new_v4();
    let launch_xml_path = temp_dir.join(format!("{TASK_LAUNCH_NAME}-{suffix}.xml"));
    let auto_xml_path = temp_dir.join(format!("{TASK_AUTOSTART_NAME}-{suffix}.xml"));

    write_utf16_xml(&launch_xml_path, &build_task_xml(&exe_path, "--relaunch", false))?;
    if autostart_minimized {
        write_utf16_xml(&auto_xml_path, &build_task_xml(&exe_path, "--minimized", true))?;
    }

    let elevated = is_current_process_elevated();
    let res: Result<(), String> = if elevated {
        run_schtasks(&[
            "/Create",
            "/TN",
            TASK_LAUNCH_NAME,
            "/XML",
            &launch_xml_path.to_string_lossy(),
            "/F",
        ])?;
        if autostart_minimized {
            run_schtasks(&[
                "/Create",
                "/TN",
                TASK_AUTOSTART_NAME,
                "/XML",
                &auto_xml_path.to_string_lossy(),
                "/F",
            ])?;
        } else {
            let _ = run_schtasks(&["/Delete", "/TN", TASK_AUTOSTART_NAME, "/F"]);
        }
        Ok(())
    } else {
        let mut cmd = format!(
            "schtasks.exe /Create /TN \"{TASK_LAUNCH_NAME}\" /XML \"{}\" /F",
            launch_xml_path.display()
        );
        if autostart_minimized {
            cmd.push_str(&format!(
                " && schtasks.exe /Create /TN \"{TASK_AUTOSTART_NAME}\" /XML \"{}\" /F",
                auto_xml_path.display()
            ));
        } else {
            cmd.push_str(&format!(
                " & schtasks.exe /Delete /TN \"{TASK_AUTOSTART_NAME}\" /F >nul 2>&1"
            ));
        }
        run_elevated_cmd(&cmd)?;
        for _ in 0..40 {
            if is_admin_task_installed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        if is_admin_task_installed() {
            Ok(())
        } else {
            Err("管理员授权未完成，请确认 UAC 弹窗后重试".into())
        }
    };

    let _ = std::fs::remove_file(&launch_xml_path);
    let _ = std::fs::remove_file(&auto_xml_path);
    res?;

    if autostart_minimized {
        let _ = autostart::set_autostart_enabled(false);
    }
    Ok(())
}

/// 移除高权限计划任务，恢复普通权限启动
pub fn remove_admin_tasks(restore_normal_autostart: bool) -> Result<(), String> {
    if is_current_process_elevated() {
        let _ = run_schtasks(&["/Delete", "/TN", TASK_LAUNCH_NAME, "/F"]);
        let _ = run_schtasks(&["/Delete", "/TN", TASK_AUTOSTART_NAME, "/F"]);
    } else if query_task_command_path(TASK_LAUNCH_NAME).is_some() {
        let cmd = format!(
            "schtasks.exe /Delete /TN \"{TASK_LAUNCH_NAME}\" /F & schtasks.exe /Delete /TN \"{TASK_AUTOSTART_NAME}\" /F >nul 2>&1"
        );
        run_elevated_cmd(&cmd)?;
        for _ in 0..30 {
            if query_task_command_path(TASK_LAUNCH_NAME).is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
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
        if query_task_command_path(TASK_LAUNCH_NAME).is_none() {
            return;
        }
        if !is_admin_task_installed() {
            let _ = install_admin_tasks(autostart_minimized);
        }
    });
}
