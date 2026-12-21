use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::core::{Interface, VARIANT};
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation, IUIAutomation2, IUIAutomationValuePattern, TreeScope_Descendants,
    UIA_ControlTypePropertyId, UIA_EditControlTypeId, UIA_ValuePatternId,
};

// 为每个 UIA 工作线程创建独立客户端，限制单次连接和跨进程调用等待。
pub(super) fn automation() -> windows::core::Result<IUIAutomation> {
    unsafe {
        let client: IUIAutomation2 = CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)?;
        client.SetConnectionTimeout(800)?;
        client.SetTransactionTimeout(800)?;
        client.cast()
    }
}

fn looks_like_browser_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.contains(char::is_whitespace) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("chrome://")
        || lower.starts_with("edge://")
        || lower.starts_with("about:")
        || lower.starts_with("file://")
    {
        return None;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if lower.starts_with("localhost") || trimmed.contains('.') {
        // 排除明显不是域名的纯中文或标点串
        let host_part = trimmed.split('/').next().unwrap_or(trimmed);
        if host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        {
            return Some(format!("https://{trimmed}"));
        }
    }
    None
}

fn is_address_bar_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("address")
        || lower.contains("地址")
        || lower.contains("url")
        || lower.contains("location")
        || lower.contains("搜索栏")
}

/// 通过 Windows UI Automation 免扩展只读获取主流浏览器（Chrome/Edge/Firefox/Brave 等）当前标签页 URL
pub fn read_browser_url(hwnd: HWND) -> Option<String> {
    if hwnd.0.is_null() {
        return None;
    }

    unsafe {
        let co_hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let need_uninit = co_hr.is_ok();

        let result = (|| -> Option<String> {
            let uia = automation().ok()?;
            let root = uia.ElementFromHandle(hwnd).ok()?;
            let cond = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_EditControlTypeId.0),
                )
                .ok()?;

            let edits = root.FindAll(TreeScope_Descendants, &cond).ok()?;
            let count = edits.Length().ok()?.min(24);

            let mut fallback_url: Option<String> = None;

            for i in 0..count {
                let Ok(elem) = edits.GetElement(i) else {
                    continue;
                };
                let Ok(pattern) =
                    elem.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                else {
                    continue;
                };
                let Ok(val_bstr) = pattern.CurrentValue() else {
                    continue;
                };
                let val_str = val_bstr.to_string();
                let Some(normalized) = looks_like_browser_url(&val_str) else {
                    continue;
                };

                let name = elem
                    .CurrentName()
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                if is_address_bar_name(&name) {
                    return Some(normalized);
                }

                if fallback_url.is_none()
                    && (val_str.starts_with("http://") || val_str.starts_with("https://"))
                {
                    fallback_url = Some(normalized);
                }
            }

            fallback_url
        })();

        if need_uninit {
            CoUninitialize();
        }
        result
    }
}
