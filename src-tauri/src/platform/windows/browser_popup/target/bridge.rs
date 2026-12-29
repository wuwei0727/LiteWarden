//! Chromium 的原生 UIA 不可用时，从 MSAA 独立定位，再交回同一套文档、地址栏和写入校验。
use super::*;
use windows::Win32::UI::WindowsAndMessaging::OBJID_CLIENT;
use windows::core::{IUnknown, Interface};

fn client(hwnd: HWND) -> Option<IAccessible> {
    if !browser_surface(hwnd) || unsafe { GetForegroundWindow() } != hwnd {
        return None;
    }
    unsafe {
        let mut ptr = std::ptr::null_mut();
        AccessibleObjectFromWindow(hwnd, OBJID_CLIENT.0 as u32, &IAccessible::IID, &mut ptr)
            .ok()?;
        (!ptr.is_null()).then(|| IAccessible::from_raw(ptr))
    }
}

pub(super) fn root(uia: &IUIAutomation, hwnd: HWND) -> Option<IUIAutomationElement> {
    unsafe {
        let root = uia.ElementFromIAccessible(&client(hwnd)?, 0).ok()?;
        (root.CurrentNativeWindowHandle().ok()? == hwnd).then_some(root)
    }
}

fn child(acc: &IAccessible) -> Option<IAccessible> {
    unsafe {
        let variant = acc.accFocus().ok()?;
        let value = &variant.as_raw().Anonymous.Anonymous;
        // VT_DISPATCH，引用仅在 variant 生存期内借用，QueryInterface 获取独立所有权。
        if value.vt != 9 {
            return None;
        }
        IUnknown::from_raw_borrowed(&value.Anonymous.pdispVal)?
            .cast()
            .ok()
    }
}

pub(in crate::platform::windows::browser_popup) fn focused(
    uia: &IUIAutomation,
) -> windows::core::Result<IUIAutomationElement> {
    unsafe {
        let hwnd = GetForegroundWindow();
        let native = uia.GetFocusedElement();
        if native.as_ref().is_ok_and(|e| {
            e.CurrentControlType()
                .is_ok_and(|t| t != UIA_PaneControlTypeId)
        }) {
            return native;
        }
        let fallback = || {
            let mut acc = client(hwnd)?;
            for _ in 0..6 {
                probe::check().ok()?;
                acc = child(&acc)?;
                let e = uia.ElementFromIAccessible(&acc, 0).ok()?;
                if e.CurrentControlType().ok()? == UIA_EditControlTypeId
                    && e.CurrentHasKeyboardFocus().ok()?.as_bool()
                    && GetForegroundWindow() == hwnd
                {
                    return Some(e);
                }
            }
            None
        };
        fallback().map(Ok).unwrap_or(native)
    }
}

// UIA 点击命中不可用时直接向窗口请求 MSAA 对象，仍须通过实际焦点和文档校验。
pub(in crate::platform::windows::browser_popup) fn at_point(
    uia: &IUIAutomation,
    hwnd: HWND,
    p: windows::Win32::Foundation::POINT,
) -> Option<IUIAutomationElement> {
    use windows::Win32::UI::WindowsAndMessaging::{GA_ROOT, GetAncestor, WindowFromPoint};
    unsafe {
        if !browser_surface(hwnd)
            || GetForegroundWindow() != hwnd
            || GetAncestor(WindowFromPoint(p), GA_ROOT) != hwnd
        {
            return None;
        }
        let mut obj = None;
        let mut child = VARIANT::default();
        AccessibleObjectFromPoint(p, &mut obj, &mut child).ok()?;
        let acc = obj?;
        if i32::try_from(&child).ok()? != 0
            || u32::try_from(&acc.get_accRole(&child).ok()?).ok()? != ROLE_SYSTEM_TEXT
        {
            return None;
        }
        let field = uia.ElementFromIAccessible(&acc, 0).ok()?;
        (field.CurrentControlType().ok()? == UIA_EditControlTypeId
            && field.CurrentHasKeyboardFocus().ok()?.as_bool()
            && GetForegroundWindow() == hwnd)
            .then_some(field)
    }
}
