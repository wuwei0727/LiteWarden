use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::core::Interface;
use windows::Win32::UI::Accessibility::{CUIAutomation8, IUIAutomation, IUIAutomation2};

// 为每个 UIA 工作线程创建独立客户端，限制单次连接和跨进程调用等待。
pub(super) fn automation() -> windows::core::Result<IUIAutomation> {
    unsafe {
        let client: IUIAutomation2 = CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)?;
        client.SetConnectionTimeout(800)?;
        client.SetTransactionTimeout(800)?;
        client.cast()
    }
}

// 仅使用浏览器原生地址栏。OAuth 查询参数可能很长，不传给快捷窗或存入条目。
fn location(raw: &str) -> Option<String> {
    let raw = raw.trim().split(['?', '#']).next()?;
    if raw.is_empty() || raw.contains(char::is_whitespace) || raw.contains('\\') {
        return None;
    }
    let url = if raw.contains("://") {
        tauri::Url::parse(raw)
    } else {
        tauri::Url::parse(&format!("https://{raw}"))
    }.ok()?;
    (matches!(url.scheme(), "https" | "http") && url.host().is_some()
        && url.username().is_empty() && url.password().is_none())
        .then(|| url.to_string())
}

pub fn read_browser_url(hwnd: HWND) -> Option<String> {
    with_automation(|uia| {
        let bar = super::browser_popup::location_value(uia, hwnd)?;
        location(&bar)
    })
}

#[test]
fn long_login_redirects_keep_the_host_port_and_path_only() {
    let query = "x".repeat(5000);
    for prefix in ["", "https://"] {
        let raw = format!("{prefix}login.example.org:8443/sign-in?state={query}#next");
        assert_eq!(location(&raw).as_deref(), Some("https://login.example.org:8443/sign-in"));
    }
    for bad in ["", "chrome://settings", "file:///login", "https://user@example.org", "search words"] {
        assert!(location(bad).is_none());
    }
}

pub(super) fn with_automation<T>(probe: impl FnOnce(&IUIAutomation) -> Option<T>) -> Option<T> {
    unsafe {
        let need_uninit = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let result = automation().ok().as_ref().and_then(probe);
        if need_uninit {
            CoUninitialize();
        }
        result
    }
}
