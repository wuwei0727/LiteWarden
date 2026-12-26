//! 只在窗口状态发生变化时调节 WebView2。保留脚本和事件监听，不暂停 WebView。
use std::sync::atomic::{AtomicU64, Ordering};
use tauri::{Emitter, WebviewWindow};
use webview2_com::Microsoft::Web::WebView2::Win32::{
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW as LOW,
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL as NORMAL, ICoreWebView2_19,
};
use wv_core::Interface;

// 替换发送端立即唤醒旧任务，避免快速切窗时每次隐藏都持有窗口直到超时。
pub struct IdleTask(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>);
impl IdleTask {
    pub const fn new() -> Self {
        Self(std::sync::Mutex::new(None))
    }
    pub fn replace(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }
    pub fn cancel(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}
fn idle_task(label: &str) -> &'static IdleTask {
    static TASKS: [IdleTask; 4] = [const { IdleTask::new() }; 4];
    &TASKS[match label {
        "main" => 0,
        "quick-access" => 1,
        "autofill-popup" => 2,
        "login-save" => 3,
        _ => unreachable!(),
    }]
}

static MAIN: AtomicU64 = AtomicU64::new(0);
static QUICK: AtomicU64 = AtomicU64::new(0);
static SUGGESTIONS: AtomicU64 = AtomicU64::new(0);
static SAVE: AtomicU64 = AtomicU64::new(0);

fn revision(label: &str) -> &'static AtomicU64 {
    match label {
        "main" => &MAIN,
        "quick-access" => &QUICK,
        "autofill-popup" => &SUGGESTIONS,
        "login-save" => &SAVE,
        _ => unreachable!(),
    }
}

fn current(counter: &AtomicU64, ticket: u64) -> bool {
    counter.load(Ordering::Acquire) == ticket
}

fn apply(window: &WebviewWindow, ticket: u64, idle: bool) {
    let counter = revision(window.label());
    let label = window.label().to_owned();
    let w = window.clone();
    let _ = window.with_webview(move |view| {
        if !current(counter, ticket) {
            return;
        }
        // 在 UI 线程最终核对 HWND。建议窗和保存窗通过 Win32 直接显示。
        if idle {
            let Ok(hwnd) = w.hwnd() else { return };
            use windows::Win32::{
                Foundation::HWND,
                UI::WindowsAndMessaging::{IsIconic, IsWindowVisible},
            };
            let hwnd = HWND(hwnd.0);
            if unsafe { IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() } {
                return;
            }
            if label == "quick-access" && !unsafe { IsWindowVisible(hwnd).as_bool() } {
                let _ = w.emit_to("quick-access", "quick-access-idle", ());
            }
        }
        unsafe {
            let Ok(core) = view.controller().CoreWebView2() else {
                return;
            };
            let Ok(memory) = core.cast::<ICoreWebView2_19>() else {
                return;
            };
            let target = if idle { LOW } else { NORMAL };
            let mut current = NORMAL;
            if memory.MemoryUsageTargetLevel(&mut current).is_ok() && current == target {
                return;
            }
            if memory.SetMemoryUsageTargetLevel(target).is_ok() {
                crate::diag_log::debug("webview-memory", &format!("{label} idle={idle}"));
            }
        }
    });
}

pub fn wake(window: &WebviewWindow) {
    idle_task(window.label()).cancel();
    let ticket = revision(window.label()).fetch_add(1, Ordering::AcqRel) + 1;
    apply(window, ticket, false);
}

fn idle_delay(label: &str) -> std::time::Duration {
    std::time::Duration::from_secs(match label {
        "quick-access" | "login-save" => 4,
        "autofill-popup" => 6,
        _ => 12,
    })
}

#[test]
fn release_hidden_transient_windows_before_main() {
    for label in ["quick-access", "login-save", "autofill-popup"] {
        assert!(idle_delay(label) < idle_delay("main"));
    }
}

pub fn defer(window: &WebviewWindow) {
    let delay = idle_delay(window.label());
    let cancel = idle_task(window.label()).replace();
    let counter = revision(window.label());
    let ticket = counter.fetch_add(1, Ordering::AcqRel) + 1;
    let w = window.clone();
    tauri::async_runtime::spawn(async move {
        if tokio::time::timeout(delay, cancel).await.is_ok() { return; }
        if current(counter, ticket) {
            apply(&w, ticket, true);
        }
    });
}

#[test]
fn reopening_cancels_only_its_own_idle_work() {
    let labels = ["main", "quick-access", "autofill-popup", "login-save"];
    for (i, label) in labels.iter().enumerate() {
        for other in &labels[..i] {
            assert!(!std::ptr::eq(revision(label), revision(other)));
        }
    }
    let clock = AtomicU64::new(0);
    let hidden = clock.fetch_add(1, Ordering::AcqRel) + 1;
    assert!(current(&clock, hidden));
    let visible = clock.fetch_add(1, Ordering::AcqRel) + 1;
    assert!(!current(&clock, hidden));
    assert!(current(&clock, visible));
}

#[test]
fn repeated_idle_scheduling_releases_previous_waiter() {
    use tokio::sync::oneshot::error::TryRecvError;
    let task = IdleTask::new();
    let mut previous = task.replace();
    for _ in 0..10_000 {
        let mut current = task.replace();
        assert_eq!(previous.try_recv(), Err(TryRecvError::Closed));
        assert_eq!(current.try_recv(), Err(TryRecvError::Empty));
        previous = current;
    }
    task.cancel();
    assert_eq!(previous.try_recv(), Err(TryRecvError::Closed));
}
