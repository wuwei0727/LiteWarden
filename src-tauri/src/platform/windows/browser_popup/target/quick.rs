use super::*;
use crate::platform::windows::{autotype, browser_url};
use litewarden_core::matcher::{AutoTypeStep, TargetWindowInfo};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicIsize, Ordering},
};
use std::time::{Duration, Instant};
use windows::Win32::System::Com::*;
use windows::Win32::UI::Input::KeyboardAndMouse::VK_RETURN;
use windows::Win32::UI::WindowsAndMessaging::IsWindowVisible;

static WINDOW: AtomicIsize = AtomicIsize::new(0);
static BUSY: AtomicBool = AtomicBool::new(false);
static UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

pub(crate) fn opening(hwnd: isize) {
    WINDOW.store(hwnd, Ordering::Release);
    *UNTIL.lock().unwrap() = Some(Instant::now() + Duration::from_millis(350));
}

pub(crate) fn suppressed() -> bool {
    let hwnd = WINDOW.load(Ordering::Acquire);
    BUSY.load(Ordering::Acquire)
        || UNTIL
            .lock()
            .unwrap()
            .is_some_and(|end| Instant::now() < end)
        || (hwnd != 0 && unsafe { IsWindowVisible(HWND(hwnd as _)).as_bool() })
}

pub(crate) struct Filling;
pub(crate) fn begin() -> Result<Filling, String> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err("正在填充，请稍候".into());
    }
    Ok(Filling)
}
impl Drop for Filling {
    fn drop(&mut self) {
        *UNTIL.lock().unwrap() = Some(Instant::now() + Duration::from_millis(600));
        BUSY.store(false, Ordering::Release);
    }
}

type Element = IUIAutomationElement;
struct Login<'a> {
    account: Option<&'a str>,
    password: Option<&'a str>,
    submit: bool,
}

fn login<'a>(steps: &'a [AutoTypeStep], template: &str) -> Option<Login<'a>> {
    let upper = template.to_ascii_uppercase();
    let submit = upper.ends_with("{ENTER}");
    let mut values = steps.iter().filter_map(|step| match step {
        AutoTypeStep::Text(s) => Some(s.as_str()),
        _ => None,
    });
    let (account, password) = match upper.strip_suffix("{ENTER}").unwrap_or(&upper) {
        "{USERNAME}" => (values.next(), None),
        "{PASSWORD}" => (None, values.next()),
        "{USERNAME}{TAB}{PASSWORD}" => {
            let tab = steps.iter().position(|s| matches!(s, AutoTypeStep::Tab))?;
            let account = steps[..tab]
                .iter()
                .any(|s| matches!(s, AutoTypeStep::Text(_)))
                .then(|| values.next())
                .flatten();
            (account, values.next())
        }
        _ => return None,
    };
    Some(Login {
        account,
        password,
        submit,
    })
}

fn edits(uia: &IUIAutomation, root: &Element, web: bool) -> Option<Vec<Element>> {
    unsafe {
        let condition = uia
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_EditControlTypeId.0),
            )
            .ok()?;
        let list = root.FindAll(TreeScope_Descendants, &condition).ok()?;
        let count = list.Length().ok()?;
        if count > 64 {
            return None;
        }
        let mut result = Vec::new();
        for i in 0..count {
            let edit = list.GetElement(i).ok()?;
            if edit.CurrentIsOffscreen().ok()?.as_bool() || !edit.CurrentIsEnabled().ok()?.as_bool()
            {
                continue;
            }
            let rect = edit.CurrentBoundingRectangle().ok()?;
            if rect.right <= rect.left || rect.bottom <= rect.top {
                continue;
            }
            if web && documents(uia, root, &edit).is_none() {
                continue;
            }
            result.push(edit);
        }
        Some(result)
    }
}

fn choose(uia: &IUIAutomation, fields: &[Element], wanted: Field) -> Option<Element> {
    let mut candidates = fields.iter().filter(|e| {
        field_kind(e) == Ok(wanted) && protected_field(e) == (wanted == Field::Password)
    });
    let first = candidates.next()?;
    if candidates.next().is_none() {
        return Some(first.clone());
    }
    let focus = unsafe { uia.GetFocusedElement().ok()? };
    fields
        .iter()
        .find(|e| same(uia, e, &focus) && field_kind(e) == Ok(wanted))
        .cloned()
}

fn check(stop: &dyn Fn() -> bool) -> Result<(), &'static str> {
    if stop() {
        Err("操作被打断或目标窗口已变化")
    } else {
        Ok(())
    }
}

fn browser(
    uia: &IUIAutomation,
    info: &TargetWindowInfo,
    fields: &[Element],
    login: &Login,
    clear: bool,
    stop: &dyn Fn() -> bool,
) -> Result<(), &'static str> {
    let hwnd = HWND(info.hwnd as _);
    let expected = info.browser_url.as_deref().ok_or("无法确认原网页地址")?;
    let root = unsafe { uia.ElementFromHandle(hwnd) }.map_err(|_| "浏览器已关闭")?;
    let pass = fields.iter().any(protected_field);
    let kind = if login.password.is_some() && (pass || login.account.is_none()) {
        Field::Password
    } else {
        Field::Username
    };
    let edit = choose(uia, fields, kind).ok_or("请先点选要填充的登录框，再呼出快捷填充")?;
    let docs = documents(uia, &root, &edit).ok_or("无法确认表单来源")?;
    let page = docs
        .last()
        .and_then(document_url)
        .ok_or("未确认 HTTPS 登录页")?;
    if !address_matches(&page, expected)
        || docs
            .first()
            .and_then(document_url)
            .is_none_or(|d| d.origin() != page.origin())
    {
        return Err("网页已变化或登录框跨域，请使用输入框旁的建议");
    }
    check(stop)?;
    unsafe { edit.SetFocus() }.map_err(|_| "无法定位登录框")?;
    for _ in 0..8 {
        check(stop)?;
        if unsafe { uia.GetFocusedElement() }.is_ok_and(|focus| same(uia, &focus, &edit)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let mut t = Target::capture(uia, hwnd, info.pid, &mut Default::default(), &[])?;
    if t.kind != kind
        || !same(uia, &edit, &t.field)
        || t.page != page
        || t.registration.is_some()
        || t.input_page.origin() != page.origin()
        || t.signup_account(uia).is_some()
    {
        return Err("页面变化或不是普通登录表单");
    }
    let mut written = None;
    if let Some(name) = login.account {
        if kind == Field::Password {
            let form = t.form_edits(uia).ok_or("无法核对表单")?;
            if form.len() > 1 {
                t.pair_username(uia)?;
                let current = t.paired_username.as_deref().ok_or("无法核对账号")?;
                if !clear && !current.is_empty() && current != name {
                    return Err("已有账号，请先清空或启用填充前清空");
                }
                written = Some(name);
            } else if fields.iter().any(|e| field_kind(e) == Ok(Field::Username)) {
                return Err("无法确认账号框和密码框属于同一表单");
            }
        } else if !clear && !Target::account_value(&edit)?.is_empty() {
            return Err("账号框已有内容，请先清空");
        }
        if kind == Field::Username || written.is_some() {
            let input = t.checked_input(uia, Field::Username)?;
            check(stop)?;
            input.write(name).ok_or("写入账号失败")?;
        }
    }
    if kind == Field::Password {
        let value = login.password.ok_or("缺少密码")?;
        let input = t.checked_login_input(uia, kind, written)?;
        check(stop)?;
        if clear {
            input.write(value).ok_or("写入密码失败")?;
        } else {
            input.write_empty_password(value)?;
        }
    }
    if login.submit {
        check(stop)?;
        if written.is_some() {
            t.validate_focus(uia, written)?;
            unsafe { edit.SetFocus() }.map_err(|_| "已填充，未能定位提交控件")?;
        }
        t.validate(uia)?;
        check(stop)?;
        if !autotype::tap_vk(VK_RETURN, false, 18) {
            return Err("提交失败");
        }
    }
    Ok(())
}

// 仅在写入前允许回退。写入后无论成功与否都不重复模拟键入。
fn desktop(
    uia: &IUIAutomation,
    fields: &[Element],
    login: &Login,
    stop: &dyn Fn() -> bool,
) -> Result<bool, &'static str> {
    let [name, pass] = fields else {
        return Ok(false);
    };
    if field_kind(name) != Ok(Field::Username)
        || protected_field(name)
        || field_kind(pass) != Ok(Field::Password)
        || !protected_field(pass)
    {
        return Ok(false);
    }
    let (Some(account), Some(password)) = (
        WritableInput::for_element(name),
        WritableInput::for_element(pass),
    ) else {
        return Ok(false);
    };
    for (input, element, value) in [
        (&account, name, login.account),
        (&password, pass, login.password),
    ] {
        let Some(value) = value else { continue };
        let secret = same(uia, element, pass);
        let expected = if secret {
            Field::Password
        } else {
            Field::Username
        };
        if field_kind(element) != Ok(expected) || protected_field(element) != secret {
            return Err("控件类型已变化");
        }
        check(stop)?;
        input.write(value).ok_or("桌面控件拒绝写入")?;
    }
    if login.submit {
        let last = if login.password.is_some() { pass } else { name };
        check(stop)?;
        unsafe { last.SetFocus() }.map_err(|_| "已填充，未能定位提交控件")?;
        check(stop)?;
        if !unsafe { uia.GetFocusedElement() }.is_ok_and(|e| same(uia, &e, last))
            || !autotype::tap_vk(VK_RETURN, false, 18)
        {
            return Err("已填充，提交未完成");
        }
    }
    Ok(true)
}

pub(crate) fn fill(
    info: &TargetWindowInfo,
    steps: &[AutoTypeStep],
    template: &str,
    clear: bool,
    stop: &dyn Fn() -> bool,
) -> Result<bool, String> {
    let Some(plan) = login(steps, template) else {
        return Ok(false);
    };
    if plan.account.is_none() && plan.password.is_none() {
        return Err("条目缺少登录信息".into());
    }
    if !info.is_browser && !clear {
        return Ok(false);
    }
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let result = (|| -> Result<bool, &'static str> {
        let hwnd = HWND(info.hwnd as _);
        let Some((uia, fields)) = browser_url::automation().ok().and_then(|uia| {
            let root = unsafe { uia.ElementFromHandle(hwnd) }.ok()?;
            let fields = edits(&uia, &root, info.is_browser)?;
            Some((uia, fields))
        }) else {
            return if info.is_browser {
                Err("无法识别浏览器表单")
            } else {
                Ok(false)
            };
        };
        if info.is_browser {
            browser(&uia, info, &fields, &plan, clear, stop)?;
            Ok(true)
        } else {
            desktop(&uia, &fields, &plan, stop)
        }
    })();
    if com.is_ok() {
        unsafe { CoUninitialize() }
    }
    result.map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use AutoTypeStep::*;

    #[test]
    fn standard_modes_never_mix_up_fields() {
        let steps = [
            ClearField,
            Text("name".into()),
            Tab,
            ClearField,
            Text("secret".into()),
            Enter,
        ];
        let template = "{USERNAME}{TAB}{PASSWORD}";
        let plan = login(&steps, &format!("{template}{{ENTER}}")).unwrap();
        assert_eq!(
            (plan.account, plan.password, plan.submit),
            (Some("name"), Some("secret"), true)
        );
        let only = login(&steps[2..], template).unwrap();
        assert_eq!((only.account, only.password), (None, Some("secret")));
        assert_eq!(login(&steps[..3], template).unwrap().password, None);
        assert!(login(&steps, "{USERNAME}{TAB}{TAB}{PASSWORD}").is_none());
        assert!(login(&steps, "{TOTP}").is_none());
    }

    #[test]
    fn guard_blocks_overlap_and_followup_focus() {
        let guard = begin().unwrap();
        assert!(suppressed());
        assert!(begin().is_err());
        drop(guard);
        assert!(suppressed());
    }

    #[test]
    #[ignore = "独立 Chrome 打开 tests/fixtures/password-first.html#quick，设置 LW_TEST_HWND"]
    fn quick_controls_without_click() {
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        assert!(get_window_title(hwnd).starts_with("LiteWardenPair:0:0:forgot"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia = browser_url::automation().unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let fields = edits(&uia, &root, true).unwrap();
            assert_eq!(fields.len(), 2);
            let pwd = choose(&uia, &fields, Field::Password).unwrap();
            assert!(same(&uia, &pwd, &fields[1]));
            let login = Login {
                account: Some("demo@example.test"),
                password: Some("demo-test"),
                submit: false,
            };
            assert!(!desktop(&uia, &fields[..1], &login, &|| false).unwrap());
            assert!(desktop(&uia, &fields, &login, &|| true).is_err());
            assert!(desktop(&uia, &fields, &login, &|| false).unwrap());
            std::thread::sleep(Duration::from_millis(450));
            assert!(get_window_title(hwnd).starts_with("LiteWardenPair:17:9:"));
        }
    }
}
