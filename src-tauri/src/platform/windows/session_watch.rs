use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, FindWindowW, GetMessageW, MSG, PostMessageW, RegisterClassW,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
};
use windows::core::w;

const WTS_SESSION_LOCK: usize = 0x7;
const PBT_APMSUSPEND: usize = 0x4;
const WM_WAKE_MAIN: u32 = WM_APP + 10;

static LOCK_CALLBACK: OnceLock<Arc<dyn Fn(&'static str) + Send + Sync>> = OnceLock::new();
static WAKE_CALLBACK: OnceLock<Arc<dyn Fn() + Send + Sync>> = OnceLock::new();
static INSTANCE_MUTEX_RAW: OnceLock<isize> = OnceLock::new();

/// 获取单实例互斥锁；若已有运行实例则向其发送唤醒消息并返回 false。
/// 当由“以管理员身份重启”传入 `--relaunch` 时，会短暂等待旧进程退出后再接管。
pub fn acquire_single_instance_or_wake(wait_for_relaunch: bool) -> bool {
    let max_attempts = if wait_for_relaunch { 30 } else { 1 };
    for attempt in 0..max_attempts {
        unsafe {
            if let Ok(handle) = CreateMutexW(None, true, w!("Local\\LiteWarden_SingleInstance_v1"))
            {
                let already_exists = GetLastError() == ERROR_ALREADY_EXISTS;
                if !already_exists {
                    let _ = INSTANCE_MUTEX_RAW.set(handle.0 as isize);
                    return true;
                }
                let _ = CloseHandle(handle);
            }
        }
        if attempt + 1 < max_attempts {
            thread::sleep(Duration::from_millis(100));
        }
    }

    // 已有实例运行：通过隐藏监听窗口唤醒其主界面
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("LiteWardenSessionWatcher"), None) {
            if !hwnd.0.is_null() {
                let _ = PostMessageW(hwnd, WM_WAKE_MAIN, WPARAM(0), LPARAM(0));
            }
        }
    }
    false
}

unsafe extern "system" fn session_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE if wparam.0 == WTS_SESSION_LOCK => {
            if let Some(cb) = LOCK_CALLBACK.get() {
                cb("system_lock");
            }
        }
        WM_POWERBROADCAST if wparam.0 == PBT_APMSUSPEND => {
            if let Some(cb) = LOCK_CALLBACK.get() {
                cb("system_sleep");
            }
        }
        WM_WAKE_MAIN => {
            if let Some(cb) = WAKE_CALLBACK.get() {
                cb();
            }
        }
        _ => {}
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// 启动后台隐藏窗口线程，监听 Windows 锁屏（Win+L）、系统睡眠/休眠与单实例唤醒消息
pub fn start_session_lock_watcher<F, W>(on_lock: F, on_wake: W)
where
    F: Fn(&'static str) + Send + Sync + 'static,
    W: Fn() + Send + Sync + 'static,
{
    let _ = LOCK_CALLBACK.set(Arc::new(on_lock));
    let _ = WAKE_CALLBACK.set(Arc::new(on_wake));
    thread::spawn(|| unsafe {
        let hmodule = GetModuleHandleW(None).unwrap_or_default();
        let hinstance = HINSTANCE(hmodule.0);
        let class_name = w!("LiteWardenSessionWatcher");

        let wc = WNDCLASSW {
            lpfnWndProc: Some(session_wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            w!("LiteWardenSessionWatcher"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            hinstance,
            None,
        ) else {
            return;
        };

        let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            // 消息在 session_wnd_proc 中直接处理
        }

        let _ = WTSUnRegisterSessionNotification(hwnd);
    });
}
