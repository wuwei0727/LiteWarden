use tauri::{AppHandle, Emitter, Manager};
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    },
};

use crate::{
    diag_log,
    platform::windows::{browser_popup, window_probe},
    state::AppState,
};
use litewarden_core::matcher::TargetWindowInfo;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

static DISPLAY: Semaphore = Semaphore::const_new(1);
static PROBES: Semaphore = Semaphore::const_new(2);
static PHASE: Mutex<&'static str> = Mutex::new("其他主线程任务");

pub fn phase(name: &'static str) {
    *PHASE.lock().unwrap_or_else(|e| e.into_inner()) = name;
}

struct DisplayPhase;
impl Drop for DisplayPhase {
    fn drop(&mut self) {
        phase("其他主线程任务");
    }
}

// 单独线程监测消息循环。上一个探针没有返回前不再投递。
pub fn monitor(app: AppHandle) {
    let _ = std::thread::Builder::new()
        .name("ui-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let (tx, rx) = mpsc::sync_channel(1);
                let start = Instant::now();
                if app
                    .run_on_main_thread(move || {
                        let _ = tx.send(());
                    })
                    .is_err()
                {
                    break;
                }
                match rx.recv_timeout(Duration::from_millis(1500)) {
                    Ok(()) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let stage = *PHASE.lock().unwrap_or_else(|e| e.into_inner());
                        diag_log::warn(
                            "ui-watch",
                            &format!("主线程超过1500ms未响应，阶段={stage}"),
                        );
                        if rx.recv().is_err() {
                            break;
                        }
                        diag_log::info(
                            "ui-watch",
                            &format!("主线程已恢复，等待={}ms", start.elapsed().as_millis()),
                        );
                    }
                }
            }
        });
}

// 超时只取消等待，底层 COM 调用退出前仍占用许可，防止慢查询堆积。
async fn bounded_probe<T: Send + 'static>(
    slots: &'static Semaphore,
    timeout: Duration,
    task: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    let permit = slots.try_acquire().map_err(|_| "识别任务已满")?;
    let job = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        task()
    });
    tokio::time::timeout(timeout, job)
        .await
        .map_err(|_| "目标识别超时")?
        .map_err(|_| "目标识别线程异常")
}

pub(crate) async fn inspect(source: isize, process: u32) -> Result<Option<TargetWindowInfo>, &'static str> {
    if process == 0 || process == std::process::id() {
        return Ok(None);
    }
    bounded_probe(&PROBES, Duration::from_millis(1500), move || {
        if pid(source) != process {
            return None;
        }
        let target = window_probe::inspect_hwnd(HWND(source as _))?;
        (pid(source) == process).then_some(target)
    })
    .await
}

pub async fn follow_target() -> Option<TargetWindowInfo> {
    let source = foreground();
    inspect(source, pid(source)).await.ok().flatten()
}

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
    let Ok(permit) = DISPLAY.try_acquire() else {
        diag_log::debug("quick-access", "已合并排队或显示中的重复快捷键");
        return;
    };
    let start = Instant::now();
    let pressed = foreground();
    let handle = app.clone();
    if app
        .run_on_main_thread(move || {
            let _permit = permit;
            display(handle, start, pressed);
        })
        .is_err()
    {
        diag_log::warn("quick-access", "快捷键请求未能投递至主线程");
    }
}

fn display(handle: AppHandle, start: Instant, pressed: isize) {
    let _phase = DisplayPhase;
    phase("快捷窗状态");
    if start.elapsed() > Duration::from_secs(2) && foreground() != pressed {
        diag_log::warn("quick-access", "前台已变化，丢弃过期呼出");
        return;
    }
    let Some(qa) = handle.get_webview_window("quick-access") else {
        return;
    };
    let Ok(qa_hwnd) = qa.hwnd() else { return };
    let hwnd = HWND(qa_hwnd.0);
    let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
    let minimized = unsafe { IsIconic(hwnd).as_bool() };
    let current = foreground();
    let state = handle.state::<AppState>();
    let close = should_close(visible, minimized, hwnd.0 as isize, pressed, current);
    let queued = start.elapsed().as_millis();
    if close {
        phase("收起快捷窗");
        let hidden = qa.hide().is_ok();
        if hidden && let Some(target) = state.get_captured_target() {
            window_probe::request_foreground(target.hwnd);
        }
        diag_log::info(
            "quick-access",
            &format!("快捷浮窗位于前台，收起={hidden} 排队={queued}ms"),
        );
        return;
    }
    phase("隐藏浏览器建议");
    let source = browser_popup::dismiss_for_quick_access(&handle, pressed);
    let dismissed = start.elapsed().as_millis();
    phase("捕获窗口标识");
    let process = pid(source);
    let focus = window_probe::capture_focus_hwnd(source).unwrap_or(0);
    let generation = state.begin_capture();
    state.touch_activity();
    let captured = start.elapsed().as_millis();
    let (show, focus_ms, notify) = crate::present_quick_access_window(&qa, &state);
    let front = foreground() == hwnd.0 as isize;
    let shown = unsafe { IsWindowVisible(hwnd).as_bool() };
    let elapsed = start.elapsed().as_millis();
    tauri::async_runtime::spawn(async move {
        diag_log::info(
            "quick-access",
            &format!(
                "#{generation} 呼出 原可见={visible} 最小化={minimized} 排队={queued}ms 隐藏建议={}ms 捕获={}ms 显示={show}ms 聚焦={focus_ms}ms 通知={notify}ms 已显示={shown} 前台={front} 耗时={elapsed}ms",
                dismissed - queued,
                captured - dismissed
            ),
        );
        let probe_start = Instant::now();
        let target = inspect(source, process).await.unwrap_or_else(|reason| {
            diag_log::warn(
                "quick-access",
                &format!("#{generation} {reason}，保留搜索，禁止填入"),
            );
            None
        });
        let probe_ms = probe_start.elapsed().as_millis();
        let found = target.is_some();
        let browser = target.as_ref().is_some_and(|t| t.is_browser);
        let url = target.as_ref().is_some_and(|t| t.browser_url.is_some());
        let accepted = handle
            .state::<AppState>()
            .finish_capture(generation, target, focus);
        if accepted {
            let _ = qa.emit_to("quick-access", "quick-access-target-changed", ());
        }
        diag_log::info(
            "quick-access",
            &format!(
                "#{generation} 识别耗时={probe_ms}ms 目标识别={found} 浏览器={browser} 网址已读取={url} 结果采用={accepted} 总耗时={}ms",
                start.elapsed().as_millis()
            ),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hung_probe_is_bounded_and_does_not_queue_more_work() {
        static SLOT: Semaphore = Semaphore::const_new(1);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (tx, rx) = mpsc::channel::<()>();
        runtime.block_on(async {
            let result = bounded_probe(&SLOT, Duration::from_millis(30), move || {
                rx.recv_timeout(Duration::from_secs(2))
            })
            .await;
            assert!(matches!(result, Err("目标识别超时")));
            assert_eq!(
                bounded_probe(&SLOT, Duration::from_secs(1), || 1).await,
                Err("识别任务已满")
            );
            tx.send(()).unwrap();
            drop(
                tokio::time::timeout(Duration::from_secs(1), SLOT.acquire())
                    .await
                    .unwrap()
                    .unwrap(),
            );
            assert_eq!(
                bounded_probe(&SLOT, Duration::from_secs(1), || 2).await,
                Ok(2)
            );
        });
    }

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
