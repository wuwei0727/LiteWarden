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

// 原生地址栏和独立登录窗口共用同一脱敏规则，不向快捷窗传递 OAuth 参数。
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
        let raw = super::browser_popup::location_value(uia, hwnd)?;
        location(&raw)
    })
}

// 文档提供完整网址，不接受地址栏常见的 www 或协议省略。
pub(super) fn same_login_page(expected: &str, page: &tauri::Url) -> bool {
    page.scheme() == "https" && location(page.as_str()).as_deref() == Some(expected)
}

#[test]
fn standalone_login_stays_on_the_captured_https_page() {
    let expected = "https://login.example.org/authorize";
    let matches = |raw| same_login_page(expected, &tauri::Url::parse(raw).unwrap());
    assert!(matches("https://login.example.org/authorize?state=example#redirect"));
    assert!(!matches("https://login.example.org/other"));
    assert!(!matches("https://www.login.example.org/authorize"));
    assert!(!matches("https://login.example.org:8443/authorize"));
    assert!(!matches("https://login.example.org@other.test/authorize"));
    assert!(!matches("http://login.example.org/authorize"));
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
