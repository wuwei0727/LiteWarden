use crate::{
    diag_log,
    platform::windows::{browser_popup, window_probe},
    state::AppState,
};
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager};
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    },
};

fn foreground() -> isize {
    unsafe { GetForegroundWindow().0 as isize }
}

fn pid(hwnd: isize) -> u32 {
    let mut id = 0;
    unsafe {
        GetWindowThreadProcessId(HWND(hwnd as _), Some(&mut id));
    }
    id
}

fn should_close(
    visible: bool,
    minimized: bool,
    window: isize,
    pressed: isize,
    current: isize,
) -> bool {
    visible && !minimized && window != 0 && window == pressed && window == current
}

// 在热键线程只保存前台窗口标识，窗口元数据和浏览器 UIA 查询放到工作线程。
pub fn trigger(app: &AppHandle) {
    let start = Instant::now();
    let pressed = foreground();
    let handle = app.clone();
    if app.run_on_main_thread(move || {
        let Some(qa) = handle.get_webview_window("quick-access") else {return};
        let Ok(qa_hwnd) = qa.hwnd() else {return};
        let hwnd = HWND(qa_hwnd.0);
        let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
        let minimized = unsafe { IsIconic(hwnd).as_bool() };
        let current = foreground();
        let state = handle.state::<AppState>();
        let close = should_close(visible, minimized, hwnd.0 as isize, pressed, current);
        let queued = start.elapsed().as_millis();
        if close {
            let hidden = qa.hide().is_ok();
            if hidden && let Some(target) = state.get_captured_target() {
                window_probe::restore_foreground_window(target.hwnd);
            }
            diag_log::info("quick-access", &format!("快捷浮窗位于前台，收起={hidden} 排队={queued}ms"));
            return;
        }
        let source = browser_popup::dismiss_for_quick_access(&handle, pressed);
        let process = pid(source);
        let focus = window_probe::capture_focus_hwnd(source).unwrap_or(0);
        let generation = state.begin_capture();
        state.touch_activity();
        crate::present_quick_access_window(&handle, &qa, &state);
        let front = foreground() == hwnd.0 as isize;
        let shown = unsafe { IsWindowVisible(hwnd).as_bool() };
        let elapsed = start.elapsed().as_millis();
        diag_log::info("quick-access", &format!("#{generation} 呼出 原可见={visible} 最小化={minimized} 排队={queued}ms 已显示={shown} 前台={front} 耗时={elapsed}ms"));
        tauri::async_runtime::spawn(async move {
            let target = tokio::task::spawn_blocking(move || {
                if process == 0 || pid(source) != process { return None; }
                let result = window_probe::inspect_hwnd(HWND(source as _))?;
                (pid(source) == process).then_some(result)
            }).await.unwrap_or_default();
            let found = target.is_some();
            let browser = target.as_ref().is_some_and(|t| t.is_browser);
            let url = target.as_ref().is_some_and(|t| t.browser_url.is_some());
            let accepted = handle.state::<AppState>().finish_capture(generation, target, focus);
            if accepted {
                let _ = qa.emit_to("quick-access", "quick-access-target-changed", ());
            }
            diag_log::info("quick-access", &format!("#{generation} 目标识别={found} 浏览器={browser} 网址已读取={url} 结果采用={accepted} 总耗时={}ms", start.elapsed().as_millis()));
        });
    }).is_err() {
        diag_log::warn("quick-access", "快捷键请求未能投递至主线程");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_only_closes_the_visible_foreground_panel() {
        assert!(should_close(true, false, 1, 1, 1));
        assert!(!should_close(true, false, 1, 2, 2));
        assert!(!should_close(true, false, 1, 2, 1));
        assert!(!should_close(true, false, 1, 1, 2));
        assert!(!should_close(false, false, 1, 1, 1));
        assert!(!should_close(true, true, 1, 1, 1));
    }
}
