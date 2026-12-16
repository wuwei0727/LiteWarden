use std::sync::{Mutex, MutexGuard};
use tauri::Manager;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Dwm::{
    DWMWA_CLOAK, DWMWA_CLOAKED, DwmFlush, DwmGetWindowAttribute, DwmSetWindowAttribute,
};
use windows::Win32::UI::WindowsAndMessaging::{IsIconic, IsWindowVisible};

static CAPTURE: Mutex<()> = Mutex::new(());

fn is_cloaked(hwnd: HWND) -> windows::core::Result<bool> {
    let mut flags = 0u32;
    unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            std::ptr::from_mut(&mut flags).cast(),
            size_of::<u32>() as u32,
        )?;
    }
    Ok(flags != 0)
}

fn cloak(hwnd: HWND, hidden: bool) -> windows::core::Result<()> {
    let value = i32::from(hidden);
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK,
            std::ptr::from_ref(&value).cast(),
            size_of::<i32>() as u32,
        )
    }
}

// 仅临时改变桌面合成，不触发浮窗失焦关闭，也不重新打开编辑器或抢焦点。
pub(super) struct CaptureWindows {
    changed: Vec<HWND>,
    _lock: MutexGuard<'static, ()>,
}

impl Drop for CaptureWindows {
    fn drop(&mut self) {
        for &hwnd in self.changed.iter().rev() {
            if cloak(hwnd, false).is_err() {
                crate::diag_log::warn("qr-scan", "恢复截屏前的窗口显示状态失败");
            }
        }
    }
}

fn hide_windows(windows: impl IntoIterator<Item = HWND>) -> Result<CaptureWindows, String> {
    let mut guard = CaptureWindows {
        changed: Vec::new(),
        _lock: CAPTURE.try_lock().map_err(|_| "正在截屏，请稍后重试")?,
    };
    for hwnd in windows {
        if !unsafe { IsWindowVisible(hwnd).as_bool() } || unsafe { IsIconic(hwnd).as_bool() } {
            continue;
        }
        if is_cloaked(hwnd).map_err(|_| "无法检查截屏前的窗口状态")? {
            continue;
        }
        cloak(hwnd, true).map_err(|_| "无法临时隐藏窗口，请使用选图识别")?;
        guard.changed.push(hwnd);
    }
    if !guard.changed.is_empty() {
        unsafe { DwmFlush() }.map_err(|_| "无法刷新桌面，请重试截屏识别")?;
    }
    Ok(guard)
}

pub(super) fn hide_for_capture(app: &tauri::AppHandle) -> Result<CaptureWindows, String> {
    let windows = app
        .webview_windows()
        .into_values()
        .map(|w| {
            w.hwnd()
                .map(|h| HWND(h.0))
                .map_err(|_| "无法读取截屏前的窗口状态")
        })
        .collect::<Result<Vec<_>, _>>()?;
    hide_windows(windows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::*;
    use windows::core::w;

    // 只创建测试进程自己的屏幕外窗口，不激活、不截取桌面。
    struct TestWindow(HWND);

    impl TestWindow {
        fn new(style: WINDOW_STYLE) -> Self {
            let hwnd = unsafe {
                CreateWindowExW(
                    WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                    w!("STATIC"),
                    w!(""),
                    WS_POPUP | style,
                    -30000,
                    -30000,
                    64,
                    64,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
            };
            Self(hwnd)
        }
    }

    impl Drop for TestWindow {
        fn drop(&mut self) {
            unsafe {
                let _ = DestroyWindow(self.0);
            }
        }
    }

    #[test]
    #[ignore = "需要 Windows 桌面合成器"]
    fn capture_restores_only_its_own_changes_even_on_error() {
        let main = TestWindow::new(WINDOW_STYLE(0));
        let quick = TestWindow::new(WS_VISIBLE);
        let other = TestWindow::new(WS_VISIBLE);
        let minimized = TestWindow::new(WS_VISIBLE | WS_MINIMIZE);
        let windows = [main.0, quick.0, other.0, minimized.0];
        cloak(other.0, true).unwrap();
        assert!(!is_cloaked(quick.0).unwrap());
        let failed_capture = || -> Result<(), String> {
            let guard = hide_windows(windows)?;
            assert_eq!(guard.changed, vec![quick.0]);
            assert!(is_cloaked(quick.0).unwrap());
            assert!(hide_windows(windows).is_err());
            Err("模拟截图失败".into())
        };
        assert_eq!(failed_capture().unwrap_err(), "模拟截图失败");
        assert!(!is_cloaked(quick.0).unwrap());
        assert!(is_cloaked(other.0).unwrap());
        assert!(!unsafe { IsWindowVisible(main.0).as_bool() });
        assert!(unsafe { IsIconic(minimized.0).as_bool() });
        assert_ne!(
            unsafe { GetWindowLongW(quick.0, GWL_EXSTYLE) } as u32 & WS_EX_TOPMOST.0,
            0
        );
        cloak(other.0, false).unwrap();
        let guard = hide_windows(windows).unwrap();
        assert_eq!(guard.changed, vec![quick.0, other.0]);
        assert!(is_cloaked(quick.0).unwrap() && is_cloaked(other.0).unwrap());
        drop(guard);
        assert!(!is_cloaked(quick.0).unwrap() && !is_cloaked(other.0).unwrap());
        assert!(!unsafe { IsWindowVisible(main.0).as_bool() });
    }
}
