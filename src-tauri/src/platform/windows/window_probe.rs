use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use litewarden_core::matcher::{TargetWindowInfo, is_browser_executable};
use windows::Win32::Foundation::{BOOL, CloseHandle, HANDLE, HWND, LPARAM, POINT};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows::Win32::System::Threading::{
    AttachThreadInput, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenProcess,
    OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    QueryFullProcessImageNameW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, SetFocus, VK_ESCAPE, VK_LBUTTON};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumChildWindows, GA_ROOT, GUITHREADINFO, GetAncestor, GetCursorPos,
    GetForegroundWindow, GetGUIThreadInfo, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow,
    SW_RESTORE, SW_SHOWNORMAL, SetForegroundWindow, ShowWindow,
    WindowFromPoint,
};
use windows::core::{PCWSTR, PWSTR, w};

use super::{browser_url, pe_meta};

pub(super) fn get_window_title(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = GetWindowTextW(hwnd, &mut buf);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
            .trim()
            .to_string()
    }
}

pub(super) fn query_process_image(pid: u32) -> Option<(String, String)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(handle);

        if !ok || size == 0 {
            return None;
        }
        let full_path = String::from_utf16_lossy(&buf[..size as usize]);
        let exe_name = Path::new(&full_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&full_path)
            .to_string();
        Some((exe_name, full_path))
    }
}

pub(super) fn is_token_elevated(process_handle: HANDLE) -> Option<bool> {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(process_handle, TOKEN_QUERY, &mut token).is_err() {
            return None;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if ok {
            Some(elevation.TokenIsElevated != 0)
        } else {
            None
        }
    }
}

pub fn is_current_process_elevated() -> bool {
    unsafe { is_token_elevated(GetCurrentProcess()).unwrap_or(false) }
}

pub(super) fn is_target_elevated_above_self(target_pid: u32) -> bool {
    if is_current_process_elevated() {
        return false;
    }
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, target_pid) {
            Ok(handle) => {
                let elevated = is_token_elevated(handle).unwrap_or(false);
                let _ = CloseHandle(handle);
                elevated
            }
            // 连受限查询都被拒，通常说明目标进程属于提权或受保护进程（UIPI 会拦截 SendInput）
            Err(_) => true,
        }
    }
}

struct UwpSearchCtx {
    host_pid: u32,
    real_pid: Option<u32>,
}

unsafe extern "system" fn enum_uwp_child(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = unsafe { &mut *(lparam.0 as *mut UwpSearchCtx) };
    let mut child_pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut child_pid));
    }
    if child_pid != 0 && child_pid != ctx.host_pid {
        ctx.real_pid = Some(child_pid);
        return BOOL(0); // 找到真实 UWP 宿主进程，提前停止枚举
    }
    BOOL(1)
}

fn unwrap_uwp_pid(hwnd: HWND, host_pid: u32) -> u32 {
    let mut ctx = UwpSearchCtx {
        host_pid,
        real_pid: None,
    };
    unsafe {
        let _ = EnumChildWindows(
            hwnd,
            Some(enum_uwp_child),
            LPARAM(&mut ctx as *mut UwpSearchCtx as isize),
        );
    }
    ctx.real_pid.unwrap_or(host_pid)
}

pub fn inspect_hwnd(hwnd: HWND) -> Option<TargetWindowInfo> {
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    let self_pid = unsafe { GetCurrentProcessId() };
    if pid == 0 || pid == self_pid {
        return None;
    }

    let title = get_window_title(hwnd);
    let (mut exe_name, mut exe_path) = match query_process_image(pid) {
        Some((name, path)) => (name, Some(path)),
        None => (String::new(), None),
    };

    // UWP 应用解包：把 ApplicationFrameHost.exe 还原为真实的 UWP 进程
    let mut effective_pid = pid;
    if exe_name.eq_ignore_ascii_case("ApplicationFrameHost.exe") {
        let real_pid = unwrap_uwp_pid(hwnd, pid);
        if real_pid != pid {
            effective_pid = real_pid;
            if let Some((real_name, real_path)) = query_process_image(real_pid) {
                exe_name = real_name;
                exe_path = Some(real_path);
            }
        }
    }

    let is_elevated = is_target_elevated_above_self(effective_pid);

    let file_meta = exe_path
        .as_deref()
        .map(pe_meta::get_app_file_meta)
        .unwrap_or_default();

    let (is_browser, current_browser_url) = if is_browser_executable(&exe_name) {
        (true, browser_url::read_browser_url(hwnd))
    } else if !is_elevated && super::browser_popup::chromium_window(hwnd) {
        match browser_url::with_automation(|uia| super::browser_popup::chromium_site(uia, hwnd)) {
            Some(site) => (true, site),
            None => (false, None),
        }
    } else {
        (false, None)
    };

    Some(TargetWindowInfo {
        hwnd: hwnd.0 as isize,
        pid: effective_pid,
        exe_name,
        exe_path,
        title,
        is_elevated,
        is_browser,
        product_name: file_meta.product_name,
        file_description: file_meta.file_description,
        browser_url: current_browser_url,
        app_icon_data_url: file_meta.icon_data_url,
    })
}

/// 探测鼠标指针当前所在顶层窗口（用于拖拽准星识窗）
pub fn probe_window_at_cursor() -> Option<TargetWindowInfo> {
    unsafe {
        let mut pt = POINT::default();
        if GetCursorPos(&mut pt).is_err() {
            return None;
        }
        let child = WindowFromPoint(pt);
        if child.0.is_null() {
            return None;
        }
        let root = GetAncestor(child, GA_ROOT);
        inspect_hwnd(if root.0.is_null() { child } else { root })
    }
}

/// 原生 Win32 跨窗口拖拽识窗：等待用户在任意屏幕/浏览器/桌面窗口上松开鼠标左键后，立即探测指针下方窗口
pub fn wait_for_drag_probe_window() -> Option<TargetWindowInfo> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        unsafe {
            if (GetAsyncKeyState(VK_ESCAPE.0 as i32) as u16 & 0x8000) != 0 {
                return None;
            }
            let lbutton_down = (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000) != 0;
            if !lbutton_down {
                return probe_window_at_cursor();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    None
}

/// 快捷窗不与外部程序共享输入队列，避免阻塞本进程的消息循环。
pub fn request_foreground(raw: isize) {
    if raw != 0 {
        unsafe { let _ = SetForegroundWindow(HWND(raw as _)); }
    }
}

/// 恢复或拉起目标窗口焦点（借助 AttachThreadInput 绕过 Windows 前台锁限制）
pub fn restore_foreground_window(hwnd_raw: isize) -> bool {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return false;
    }
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        if SetForegroundWindow(hwnd).as_bool() {
            return true;
        }

        let fg = GetForegroundWindow();
        let fg_tid = if fg.0.is_null() {
            0
        } else {
            GetWindowThreadProcessId(fg, None)
        };
        let target_tid = GetWindowThreadProcessId(hwnd, None);
        let cur_tid = GetCurrentThreadId();

        let attached_fg = fg_tid != 0 && fg_tid != cur_tid
            && AttachThreadInput(cur_tid, fg_tid, true).as_bool();
        let attached_target = target_tid != 0 && target_tid != cur_tid && target_tid != fg_tid
            && AttachThreadInput(cur_tid, target_tid, true).as_bool();

        let _ = BringWindowToTop(hwnd);
        let ok = SetForegroundWindow(hwnd).as_bool();

        if attached_target {
            let _ = AttachThreadInput(cur_tid, target_tid, false);
        }
        if attached_fg {
            let _ = AttachThreadInput(cur_tid, fg_tid, false);
        }
        ok
    }
}

/// 捕获目标窗口线程当前真正聚焦的子控件句柄
pub fn capture_focus_hwnd(root_hwnd_raw: isize) -> Option<isize> {
    if root_hwnd_raw == 0 {
        return None;
    }
    unsafe {
        let root = HWND(root_hwnd_raw as *mut _);
        let tid = GetWindowThreadProcessId(root, None);
        if tid == 0 {
            return None;
        }
        let mut gui = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(tid, &mut gui).is_ok() && !gui.hwndFocus.0.is_null() {
            Some(gui.hwndFocus.0 as isize)
        } else {
            None
        }
    }
}

/// 若目标窗口内存在独立子控件焦点（如内嵌 WebView / 子编辑框），切回前台后精确还原其焦点
pub fn restore_focus_control(root_hwnd_raw: isize, focus_hwnd_raw: isize) {
    if focus_hwnd_raw == 0 || focus_hwnd_raw == root_hwnd_raw {
        return;
    }
    unsafe {
        let root = HWND(root_hwnd_raw as *mut _);
        let focus = HWND(focus_hwnd_raw as *mut _);
        if !IsWindow(focus).as_bool() {
            return;
        }
        let target_tid = GetWindowThreadProcessId(root, None);
        let cur_tid = GetCurrentThreadId();
        let attached = target_tid != 0
            && target_tid != cur_tid
            && AttachThreadInput(cur_tid, target_tid, true).as_bool();
        let _ = SetFocus(focus);
        if attached {
            let _ = AttachThreadInput(cur_tid, target_tid, false);
        }
    }
}

/// 回收当前进程及所有 WebView2 子进程树的空闲物理内存工作集（用于隐藏到托盘后大幅降低常驻内存）
pub fn trim_process_tree_memory() {
    unsafe {
        let root_pid = GetCurrentProcessId();
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            let _ = EmptyWorkingSet(GetCurrentProcess());
            return;
        };

        let mut relations: Vec<(u32, u32)> = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                relations.push((entry.th32ProcessID, entry.th32ParentProcessID));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);

        // BFS 收集当前进程及所有后代 WebView2（GPU / Renderer / Network 等）进程 PID
        let mut targets = vec![root_pid];
        let mut idx = 0;
        while idx < targets.len() {
            let parent = targets[idx];
            idx += 1;
            for &(pid, ppid) in &relations {
                if ppid == parent && !targets.contains(&pid) {
                    targets.push(pid);
                }
            }
        }

        for pid in targets {
            if pid == root_pid {
                let _ = EmptyWorkingSet(GetCurrentProcess());
            } else if let Ok(handle) =
                OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            {
                let _ = EmptyWorkingSet(handle);
                let _ = CloseHandle(handle);
            }
        }
    }
}

/// 复核当前前台窗口是否仍是最初抓取的目标窗口（防填充串窗）
pub fn verify_foreground_matches(expected: &TargetWindowInfo) -> bool {
    let current_hwnd = unsafe { GetForegroundWindow() };
    if current_hwnd.0 as isize != expected.hwnd {
        return false;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(current_hwnd, Some(&mut pid));
    }
    if pid == expected.pid {
        return true;
    }
    // UWP 顶层句柄归属 ApplicationFrameHost，允许解包后的 PID 一致
    unwrap_uwp_pid(current_hwnd, pid) == expected.pid
}

/// 通过 Windows UAC（ShellExecuteW "runas"）以管理员身份重新启动当前程序
pub fn relaunch_as_administrator() -> Result<(), String> {
    if is_current_process_elevated() {
        return Ok(());
    }

    let exe_path = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let exe_wide: Vec<u16> = OsStr::new(&exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_wide: Option<Vec<u16>> = exe_path.parent().map(|p| {
        OsStr::new(p)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_wide.as_ptr()),
            w!("--relaunch"),
            dir_wide
                .as_ref()
                .map(|d| PCWSTR(d.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            SW_SHOWNORMAL,
        )
    };

    if (ret.0 as isize) <= 32 {
        return Err("已取消或未能获得管理员权限授权".into());
    }
    Ok(())
}

/// 使用系统默认浏览器安全打开 http/https 链接（严格限制协议，不执行任意本地命令）
pub fn open_http_url_in_browser(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("网址不能为空".into());
    }
    let normalized = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if !trimmed.contains("://") && (trimmed.contains('.') || trimmed.starts_with("localhost")) {
        format!("https://{trimmed}")
    } else {
        return Err("仅支持使用浏览器打开 http:// 或 https:// 网页链接".into());
    };

    let wide: Vec<u16> = OsStr::new(&normalized)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(wide.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (ret.0 as isize) <= 32 {
        return Err("无法调用系统默认浏览器打开该链接".into());
    }
    Ok(())
}

#[test]
#[ignore = "只读核对 LW_TEST_HWND 对应浏览器窗口及当前站点"]
fn inspect_browser_site() {
    let hwnd = std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap();
    let info = inspect_hwnd(HWND(hwnd as _)).unwrap();
    assert!(info.is_browser);
    let site = tauri::Url::parse(info.browser_url.as_deref().unwrap()).unwrap();
    assert!(site.host_str() == Some(std::env::var("LW_TEST_HOST").unwrap().as_str()));
}
