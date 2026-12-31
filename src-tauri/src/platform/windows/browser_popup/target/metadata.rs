//! Chromium 的辅助属性只参与分类，不能授权写入或代替页面来源验证。
use super::*;
use std::ffi::c_void;
use windows::Win32::{
    Foundation::POINT,
    System::Com::IServiceProvider,
    UI::HiDpi::{
        DPI_AWARENESS_CONTEXT, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        SetThreadDpiAwarenessContext,
    },
    UI::WindowsAndMessaging::{GA_ROOT, GetAncestor, STATE_SYSTEM_FOCUSED, WindowFromPoint},
};
use windows::core::{HRESULT, IUnknown_Vtbl, Interface};

struct DpiScope(DPI_AWARENESS_CONTEXT);
impl Drop for DpiScope {
    fn drop(&mut self) {
        unsafe {
            let _ = SetThreadDpiAwarenessContext(self.0);
        }
    }
}

// LinuxA11y/IAccessible2 Accessible2.idl: IAccessible 后第 18 个方法是 attributes。
// Chromium third_party/isimpledom/ISimpleDOMNode.idl: nodeInfo 后是 attributes。
windows_core::imp::define_interface!(Ia2, Ia2Vtable, 0xe89f726e_c4f4_4c19_bb19_b647d7fa8478);
#[repr(C)]
pub struct Ia2Vtable {
    base: IAccessible_Vtbl,
    preceding: [usize; 17],
    attributes: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
}
windows_core::imp::define_interface!(DomNode, DomVtable, 0x1814ceeb_49e2_407f_af99_fa755a7d2607);
#[repr(C)]
pub struct DomVtable {
    base: IUnknown_Vtbl,
    node_info: usize,
    attributes: unsafe extern "system" fn(
        *mut c_void,
        u16,
        *mut BSTR,
        *mut i16,
        *mut BSTR,
        *mut u16,
    ) -> HRESULT,
}

fn service<T: Interface>(provider: &IServiceProvider) -> Option<T> {
    unsafe {
        provider
            .QueryService(&IAccessible::IID)
            .or_else(|_| provider.QueryService(&T::IID))
            .ok()
    }
}

fn ia_type(provider: &IServiceProvider) -> Option<(String, Option<&'static str>)> {
    let obj = service::<Ia2>(provider)?;
    let mut data = BSTR::new();
    unsafe {
        (obj.vtable().attributes)(obj.as_raw(), &mut data)
            .ok()
            .ok()?
    }
    let data = data.to_string();
    // IA2 使用反斜杠转义属性值中的分号，不能把值中的片段解析成独立属性。
    let attr = |name: &str| {
        data.match_indices(';')
            .filter(|(i, _)| data[..*i].bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0)
            .map(|(i, _)| i + 1)
            .chain(std::iter::once(0))
            .find_map(|i| data[i..].strip_prefix(name)?.split(';').next())
    };
    if attr("tag:")? != "input" {
        return None;
    }
    let role = attr("autocomplete:").and_then(autocomplete_role);
    Some((attr("text-input-type:")?.to_ascii_lowercase(), role))
}

// 只解释 HTML 字段用途，不把 autocomplete=list/both 等 ARIA 行为当成登录信息。
pub(super) fn autocomplete_role(value: &str) -> Option<&'static str> {
    let mut tokens = value.split_ascii_whitespace().rev();
    let last = tokens.next()?;
    let token = if last.eq_ignore_ascii_case("webauthn") { tokens.next()? } else { last };
    ["username", "email", "tel", "one-time-code", "current-password", "new-password"]
        .into_iter().find(|s| token.eq_ignore_ascii_case(s))
}

// DOM 批量接口由浏览器分配 BSTR。只使用字段用途信息，不传出原始属性。
fn with_dom_attributes<T>(
    provider: &IServiceProvider,
    inspect: impl FnOnce(&dyn Fn(&str) -> Option<String>) -> Option<T>,
) -> Option<T> {
    let obj = service::<DomNode>(provider)?;
    const N: usize = 32;
    let mut keys: [BSTR; N] = std::array::from_fn(|_| BSTR::new());
    let mut values: [BSTR; N] = std::array::from_fn(|_| BSTR::new());
    let mut namespaces = [0i16; N];
    let mut count = 0;
    unsafe {
        (obj.vtable().attributes)(
            obj.as_raw(),
            N as u16,
            keys.as_mut_ptr(),
            namespaces.as_mut_ptr(),
            values.as_mut_ptr(),
            &mut count,
        )
        .ok()
        .ok()?;
    }
    let get = |key: &str| {
        keys.get(..count as usize)?
            .iter()
            .position(|k| k == key)
            .map(|i| values[i].to_string().to_ascii_lowercase())
    };
    inspect(&get)
}

fn dom_role(provider: &IServiceProvider, input_type: &str) -> Option<&'static str> {
    with_dom_attributes(provider, |get| field_role(input_type, get))
}

fn field_role(input_type: &str, get: &dyn Fn(&str) -> Option<String>) -> Option<&'static str> {
    if let Some(role) = get("autocomplete").as_deref().and_then(autocomplete_role) {
        return Some(role);
    }
    let name = get("name").unwrap_or_default();
    if get("type").is_some_and(|t| t != input_type)
        || unrelated_input(&name)
        || ["code", "otp", "password", "captcha", "pin", "confirm"]
            .iter()
            .any(|s| name.contains(s))
        || get("autocomplete")
            .is_some_and(|v| v.contains("one-time-code") || v.contains("password"))
        || get("maxlength")
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|n| n <= 8 && input_type == "tel")
    {
        return None;
    }
    match input_type {
        "tel" => Some("phone"),
        "email" => Some("email"),
        "text" => name_role(&name),
        _ => None,
    }
}

// 仅用于诊断。一次性验证码也可能来自短信或邮件，不能据此自动写入。
fn code_shape(
    input_type: &str, purpose: Option<&str>, count: usize,
    get: &dyn Fn(&str) -> Option<String>,
) -> &'static str {
    let autocomplete = get("autocomplete");
    let role = autocomplete.as_deref().and_then(autocomplete_role);
    let name = get("name").unwrap_or_default();
    if get("type").is_some_and(|t| t != input_type)
        || [role, purpose].into_iter().flatten().any(|v| v != "one-time-code")
        || otp::hint(&format!("{name} verification code")) == otp::Hint::Excluded
        || unrelated_input(&name)
    {
        return "用途冲突";
    }
    let length = get("maxlength").and_then(|n| n.parse::<usize>().ok());
    let numeric = input_type == "number" || get("inputmode").as_deref() == Some("numeric");
    let shape = numeric && matches!((count, length), (1, Some(6 | 8)) | (6, Some(1)));
    match (purpose.or(role) == Some("one-time-code"), shape) {
        (true, true) => "一次性验证码及数字结构",
        (true, false) => "仅一次性验证码标记",
        (false, true) => "仅数字结构",
        _ => "证据不足",
    }
}

// 不依赖屏幕坐标或当前键盘焦点，只查询该控件自身的辅助接口。
pub(super) fn code_diagnostic(field: &IUIAutomationElement, count: usize) -> Option<&'static str> {
    probe::check().ok()?;
    unsafe {
        if field.CurrentControlType().ok()? != UIA_EditControlTypeId
            || field.CurrentIsPassword().ok()?.as_bool() || field.CurrentIsOffscreen().ok()?.as_bool()
        { return None; }
        let legacy = legacy_pattern(field)?;
        if legacy.CurrentChildId().ok()? != 0 || legacy.CurrentState().ok()? & STATE_SYSTEM_PROTECTED != 0 {
            return None;
        }
        let provider = legacy.GetIAccessible().ok()?.cast::<IServiceProvider>().ok()?;
        let (kind, purpose) = ia_type(&provider)?;
        if !matches!(kind.as_str(), "text" | "tel" | "number") { return None; }
        probe::check().ok()?;
        with_dom_attributes(&provider, |get| Some(code_shape(&kind, purpose, count, get)))
            .or_else(|| purpose.map(|_| code_shape(&kind, purpose, count, &|_| None)))
    }
}

fn name_role(name: &str) -> Option<&'static str> {
    match name.replace(['-', '_'], "").as_str() {
        "email" | "emailaddress" => Some("email"),
        "tel" | "phone" | "phonenumber" | "mobile" => Some("phone"),
        "username" | "userid" | "loginname" => Some("username"),
        _ => None,
    }
}

pub(super) fn supplement(e: &IUIAutomationElement, hint: &str) -> Option<&'static str> {
    probe::check().ok()?;
    unsafe {
        if e.CurrentControlType().ok()? != UIA_EditControlTypeId
            || !e.CurrentHasKeyboardFocus().ok()?.as_bool()
            || e.CurrentIsOffscreen().ok()?.as_bool()
            || !(e
                .CurrentFrameworkId()
                .is_ok_and(|v| v.to_string().eq_ignore_ascii_case("chrome"))
                || browser_surface(GetForegroundWindow()))
        {
            return None;
        }
        let old = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if old.0.is_null() {
            return None;
        }
        let _dpi = DpiScope(old);
        let rect = e.CurrentBoundingRectangle().ok()?;
        if rect.right <= rect.left || rect.bottom <= rect.top {
            return None;
        }
        let pt = POINT {
            x: rect.left.midpoint(rect.right),
            y: rect.top.midpoint(rect.bottom),
        };
        let hwnd = GetForegroundWindow();
        if hwnd.is_invalid() || GetAncestor(WindowFromPoint(pt), GA_ROOT) != hwnd {
            return None;
        }
        let mut acc = None;
        let mut child = VARIANT::default();
        AccessibleObjectFromPoint(pt, &mut acc, &mut child).ok()?;
        let acc = acc?;
        let protected = protected_field(e);
        if i32::try_from(&child).ok()? != 0
            || u32::try_from(&acc.get_accRole(&child).ok()?).ok()? != ROLE_SYSTEM_TEXT
            || u32::try_from(&acc.get_accState(&child).ok()?).ok()?
                & (STATE_SYSTEM_PROTECTED | STATE_SYSTEM_FOCUSED)
                != (STATE_SYSTEM_FOCUSED | if protected { STATE_SYSTEM_PROTECTED } else { 0 })
            || acc.get_accName(&child).ok()? != e.CurrentName().ok()?
        {
            return None;
        }
        let (mut x, mut y, mut width, mut height) = (0, 0, 0, 0);
        acc.accLocation(&mut x, &mut y, &mut width, &mut height, &child)
            .ok()?;
        if (x, y, width, height)
            != (
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
            )
        {
            return None;
        }
        let provider = acc.cast::<IServiceProvider>().ok()?;
        let (input_type, purpose) = ia_type(&provider)?;
        // 受保护控件只查 IA2 类型，永远不枚举其 DOM 属性。
        let role = match (protected, input_type.as_str(), purpose) {
            (true, "password", Some(role @ ("new-password" | "current-password"))) => role,
            (false, "search", _) => "search",
            (false, "text" | "email" | "tel" | "number", Some(role)) => role,
            (false, t @ ("text" | "email" | "tel" | "number"), None) => dom_role(&provider, t)?,
            _ => return None,
        };
        if !matches!(role, "new-password" | "current-password" | "one-time-code" | "search")
            && (unrelated_input(hint) || registration::reset_code(hint)
                || otp::hint(hint) != otp::Hint::Other || otp::possible_digit(e, hint)
                || Kind::detect(&e.CurrentName().ok()?.to_string()).is_some()
                || ["password", "密码", "密碼", "confirm", "code", "pin"].iter().any(|s| hint.contains(s)))
        { return None; }
        (GetForegroundWindow() == hwnd
            && e.CurrentHasKeyboardFocus().ok()?.as_bool()
            && e.CurrentBoundingRectangle().ok()? == rect)
            .then_some(role)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_diagnostic_separates_structure_from_delivery_method() {
        let inspect = |count, length: &str, name: &str, purpose| {
            code_shape("text", purpose, count, &|key| match key {
                "inputmode" => Some("numeric".into()),
                "maxlength" => Some(length.into()),
                "name" => Some(name.into()),
                "autocomplete" => Some("section-login one-time-code".into()),
                _ => None,
            })
        };
        assert_eq!(inspect(1, "6", "field", None), "一次性验证码及数字结构");
        assert_eq!(inspect(6, "1", "digit", None), "一次性验证码及数字结构");
        assert_eq!(inspect(1, "1", "digit", None), "仅一次性验证码标记");
        assert_eq!(inspect(1, "6", "field", Some("username")), "用途冲突");
        for name in ["sms_code", "emailCode", "payment", "recovery_code"] {
            assert_eq!(inspect(1, "6", name, None), "用途冲突");
        }
        assert_eq!(code_shape("number", None, 1, &|k| (k == "maxlength").then(|| "6".into())), "仅数字结构");
    }

    #[test]
    #[ignore = "仅在指定的独立浏览器前台窗口测试公开 HTTPS 表单，不写入或提交"]
    fn public_form_fields() {
        use windows::Win32::System::Com::*;
        let pid: u32 = std::env::var("LW_PUBLIC_PID").unwrap().parse().unwrap();
        let origin = std::env::var("LW_PUBLIC_ORIGIN").unwrap();
        let expected = std::env::var("LW_PUBLIC_FIELDS").unwrap();
        assert!(origin.starts_with("https://"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia = crate::platform::windows::browser_url::automation().unwrap();
            let (hwnd, actual) = Target::browser_window(&uia).expect("browser foreground");
            assert_eq!(pid, actual);
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let docs = controls(&uia, &root, UIA_DocumentControlTypeId).unwrap();
            let doc = docs.iter().find(|d| d.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
                && document_url(d).is_some_and(|u| u.origin().ascii_serialization() == origin))
                .expect("expected document");
            let fields = controls(&uia, doc, UIA_EditControlTypeId).unwrap();
            let mut seen = Vec::new();
            for e in fields {
                assert_eq!(GetForegroundWindow(), hwnd);
                if e.CurrentIsOffscreen().unwrap().as_bool() || !e.CurrentIsEnabled().unwrap().as_bool()
                    || !e.CurrentIsKeyboardFocusable().unwrap().as_bool() { continue; }
                assert!(document_url(doc).is_some_and(|u| u.origin().ascii_serialization() == origin));
                e.SetFocus().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(250));
                assert!(e.CurrentHasKeyboardFocus().unwrap().as_bool());
                let start = std::time::Instant::now();
                let result = Target::capture(&uia, hwnd, pid, &mut Default::default(),
                    std::iter::empty(), [], None);
                let elapsed = start.elapsed().as_millis();
                match result {
                    Ok(t) => {
                        assert_eq!(t.input_page.origin().ascii_serialization(), origin);
                        t.validate_source().unwrap();
                        let role = if t.registration.is_some() { "Registration".to_string() }
                            else { format!("{:?}", t.kind) };
                        println!("field={role} capture={elapsed}ms pair={}", t.pair.is_some());
                        seen.push(role);
                    }
                    Err(reason) => println!("rejected={reason} capture={elapsed}ms"),
                }
            }
            for role in expected.split(',') {
                assert!(seen.iter().any(|s| s == role), "missing {role}");
            }
        }
    }

    #[test]
    fn only_explicit_account_names_are_accepted() {
        for (name, expected) in [
            ("user_name", "username"),
            ("email-address", "email"),
            ("tel", "phone"),
        ] {
            assert_eq!(name_role(name), Some(expected));
        }
        for name in [
            "password",
            "userCode",
            "sms_code",
            "user_name_search",
            "phone_confirm",
            "emailotp",
            "pin",
            "",
        ] {
            assert_eq!(name_role(name), None);
        }
    }

    #[test]
    #[ignore = "仅检查独立表单测试窗口的字段用途"]
    fn isolated_form_metadata() {
        use windows::Win32::System::Com::*;
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia = crate::platform::windows::browser_url::automation().unwrap();
            let hwnd = HWND(
                std::env::var("LW_TEST_HWND")
                    .unwrap()
                    .parse::<isize>()
                    .unwrap() as _,
            );
            assert_eq!(GetForegroundWindow(), hwnd);
            assert!(get_window_title(hwnd).starts_with("LW-Metadata-"));
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let cond = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_DocumentControlTypeId.0),
                )
                .unwrap();
            let doc = (0..30)
                .find_map(|_| {
                    assert_eq!(GetForegroundWindow(), hwnd);
                    let doc = root.FindFirst(TreeScope_Descendants, &cond).ok();
                    if doc.is_none() {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    doc
                })
                .expect("browser accessibility document not ready");
            let edits = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_EditControlTypeId.0),
                )
                .unwrap();
            let fields = doc.FindAll(TreeScope_Descendants, &edits).unwrap();
            let expected = [
                Some("email"),
                Some("phone"),
                Some("username"),
                None,
                None,
                None,
                None,
                None,
                None,
            ];
            assert_eq!(fields.Length().unwrap() as usize, expected.len());
            for (i, role) in expected.into_iter().enumerate() {
                let e = fields.GetElement(i as i32).unwrap();
                assert_eq!(GetForegroundWindow(), hwnd);
                e.SetFocus().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                assert!(e.CurrentHasKeyboardFocus().unwrap().as_bool());
                let hint = uia_hint(&e);
                let actual = supplement(&e, &hint);
                assert_eq!(GetForegroundWindow(), hwnd);
                println!(
                    "field {i}: {:?}, framework={}, base={:?}",
                    actual,
                    e.CurrentFrameworkId().unwrap(),
                    classify(false, &hint)
                );
                assert_eq!(actual, role);
                if role.is_some() {
                    assert_eq!(classify_focus(&e).resolved, Ok(Field::Username));
                } else {
                    assert_ne!(classify_focus(&e).resolved, Ok(Field::Username));
                }
            }
        }
    }
}
