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

// 钉住的快捷窗可长期显示。只在它占用前台、切换窗口或写入期间暂停建议。
fn pause_suggestions(quick: isize, foreground: isize, busy: bool, cooling: bool) -> bool {
    busy || cooling || (quick != 0 && quick == foreground)
}

pub(crate) fn suppressed() -> bool {
    pause_suggestions(
        WINDOW.load(Ordering::Acquire),
        unsafe { GetForegroundWindow() }.0 as isize,
        BUSY.load(Ordering::Acquire),
        UNTIL.lock().unwrap().is_some_and(|end| Instant::now() < end),
    )
}

pub(crate) fn refocus_after_blur() {
    if !suppressed() {
        super::super::post(super::super::Message::Focus);
    }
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
pub(crate) struct Login<'a> {
    pub(crate) account: Option<&'a str>,
    pub(crate) password: Option<&'a str>,
    pub(crate) submit: bool,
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

pub(crate) fn edits(uia: &IUIAutomation, root: &Element, web: bool) -> Option<Vec<Element>> {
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
            if web && (!edit.CurrentIsKeyboardFocusable().ok()?.as_bool() || documents(uia, root, &edit).is_none()) {
                continue;
            }
            result.push(edit);
        }
        Some(result)
    }
}

fn password_class(class: &str) -> bool {
    class.split_whitespace().any(|token| {
        matches!(
            token.to_ascii_lowercase().replace('_', "-").as_str(),
            "password-input"
                | "password-edit"
                | "password-field"
                | "passwordinput"
                | "passwordedit"
                | "passwordfield"
                | "pwd-input"
                | "pwd-edit"
        )
    })
}

pub(crate) fn custom_password(e: &Element) -> bool {
    unsafe {
        e.CurrentControlType().ok() == Some(UIA_GroupControlTypeId)
            && e.CurrentIsKeyboardFocusable().is_ok_and(|v| v.as_bool())
            && e.CurrentIsEnabled().is_ok_and(|v| v.as_bool())
            && e.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
            && e.CurrentClassName()
                .is_ok_and(|c| password_class(&c.to_string()))
    }
}

fn custom_pair(name: &Element, pass: &Element) -> bool {
    if !custom_password(pass) || field_kind(name) != Ok(Field::Username) || protected_field(name) {
        return false;
    }
    unsafe {
        let (Ok(a), Ok(b)) = (
            name.CurrentBoundingRectangle(),
            pass.CurrentBoundingRectangle(),
        ) else {
            return false;
        };
        let height = a.bottom - a.top;
        height > 0
            && b.bottom > b.top
            && a.bottom <= b.top
            && b.top - a.bottom <= height * 3
            && a.left.abs_diff(b.left) <= height as u32
            && a.right.abs_diff(b.right) <= height as u32
            && name
                .CurrentProcessId()
                .is_ok_and(|p| pass.CurrentProcessId().ok() == Some(p))
    }
}

const NO_EDITS: &str = "未找到编辑框";
const MISSING_ACCOUNT: &str = "检测到自定义密码框，未找到账号框";
pub(crate) fn desktop_fields(
    uia: &IUIAutomation,
    root: &Element,
) -> Result<Vec<Element>, &'static str> {
    let mut found = edits(uia, root, false).ok_or("无法枚举桌面编辑框")?;
    // A search box or OTP field can coexist with a login form. Require a unique pair.
    if found.len() >= 2 {
        let accounts: Vec<_> = found
            .iter()
            .filter(|e| !protected_field(e) && field_kind(e) == Ok(Field::Username))
            .collect();
        let secrets: Vec<_> = found.iter().filter(|e| protected_field(e)).collect();
        if let ([account], [secret]) = (accounts.as_slice(), secrets.as_slice())
            && field_kind(secret) == Ok(Field::Password)
            && let (Ok(a), Ok(b)) = unsafe {
                (
                    account.CurrentBoundingRectangle(),
                    secret.CurrentBoundingRectangle(),
                )
            }
            && a.bottom <= b.top
            && b.top - a.bottom <= (a.bottom - a.top) * 5
            && a.left.max(b.left) < a.right.min(b.right)
            && unsafe {
                account
                    .CurrentProcessId()
                    .ok()
                    .is_some_and(|id| secret.CurrentProcessId().ok() == Some(id))
            }
        {
            return Ok(vec![(*account).clone(), (*secret).clone()]);
        }
    }
    if found.len() <= 1 {
        unsafe {
            let group = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_GroupControlTypeId.0),
                )
                .map_err(|_| "无法查询组合控件")?;
            let focusable = uia
                .CreatePropertyCondition(UIA_IsKeyboardFocusablePropertyId, &VARIANT::from(true))
                .map_err(|_| "无法查询可聚焦控件")?;
            let cond = uia
                .CreateAndCondition(&group, &focusable)
                .map_err(|_| "组合控件查询失败")?;
            let groups = root
                .FindAll(TreeScope_Descendants, &cond)
                .map_err(|_| "组合控件枚举失败")?;
            let count = groups.Length().map_err(|_| "组合控件数量不可读")?;
            if count > 64 {
                return Err("可聚焦组合控件过多");
            }
            for i in 0..count {
                let e = groups.GetElement(i).map_err(|_| "组合控件已变化")?;
                if custom_password(&e) {
                    if found.is_empty() {
                        return Err(MISSING_ACCOUNT);
                    }
                    if found.len() != 1 || !custom_pair(&found[0], &e) {
                        return Err("自定义密码框配对不明确");
                    }
                    found.push(e);
                }
            }
        }
    }
    crate::diag_log::debug(
        "desktop-popup",
        &format!(
            "标准编辑框={} 自定义密码框={}",
            found.len() - usize::from(found.last().is_some_and(custom_password)),
            found.last().is_some_and(custom_password)
        ),
    );
    Ok(found)
}

// 只缓存控件位置，不跨线程保存 UIA 对象或任何表单值。
#[derive(Clone, Copy)]
struct PairHint {
    at: Instant,
    hwnd: isize,
    pid: u32,
    bounds: RECT,
    fields: [RECT; 2],
}
static LAST_PAIR: Mutex<Option<PairHint>> = Mutex::new(None);

pub(crate) fn owner_of_edit(edit: &Element) -> Option<HWND> {
    use windows::Win32::UI::WindowsAndMessaging::{GW_OWNER, GetWindow};
    unsafe {
        if edit.CurrentControlType().ok()? != UIA_EditControlTypeId {
            return None;
        }
        let hwnd = edit.CurrentNativeWindowHandle().ok()?;
        if hwnd.0.is_null() {
            return None;
        }
        let owner = GetWindow(hwnd, GW_OWNER).ok()?;
        let mut pid = 0;
        GetWindowThreadProcessId(owner, Some(&mut pid));
        (pid != 0
            && pid == edit.CurrentProcessId().ok()? as u32
            && IsWindowVisible(owner).as_bool())
        .then_some(owner)
    }
}

fn belongs_to(uia: &IUIAutomation, field: &Element, root: &Element) -> bool {
    unsafe {
        let Ok(walker) = uia.RawViewWalker() else {
            return false;
        };
        let mut node = field.clone();
        for _ in 0..32 {
            let Ok(parent) = walker.GetParentElement(&node) else {
                return false;
            };
            if same(uia, &parent, root) {
                return true;
            }
            node = parent;
        }
    }
    false
}

// 原生密码编辑窗口的 UIA IsPassword 可能缺失，同时核对 Win32 类型及样式。
pub(crate) fn native_password(edit: &Element) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        ES_PASSWORD, GWL_STYLE, GetClassNameW, GetWindowLongW,
    };
    unsafe {
        let Ok(hwnd) = edit.CurrentNativeWindowHandle() else {
            return false;
        };
        let mut class = [0u16; 32];
        let n = GetClassNameW(hwnd, &mut class);
        n == 4
            && String::from_utf16_lossy(&class[..4]).eq_ignore_ascii_case("Edit")
            && GetWindowLongW(hwnd, GWL_STYLE) & ES_PASSWORD != 0
    }
}

pub(crate) fn password_focus(uia: &IUIAutomation, pass: &Element, focus: &Element) -> bool {
    if same(uia, pass, focus) {
        return true;
    }
    if !custom_password(pass) || !(protected_field(focus) || native_password(focus)) {
        return false;
    }
    if belongs_to(uia, focus, pass) {
        return true;
    }
    let Some(owner) = owner_of_edit(focus) else {
        return false;
    };
    unsafe {
        focus.CurrentNativeWindowHandle().ok() == Some(GetForegroundWindow())
            && uia
                .ElementFromHandle(owner)
                .is_ok_and(|root| belongs_to(uia, pass, &root))
    }
}

impl PairHint {
    fn matches(&self, hwnd: isize, pid: u32, bounds: RECT) -> bool {
        self.hwnd == hwnd
            && self.pid == pid
            && self.bounds == bounds
            && self.at.elapsed() < Duration::from_secs(12)
    }
    fn recover(&self, uia: &IUIAutomation, root: &Element) -> Option<Vec<Element>> {
        use windows::Win32::Foundation::POINT;
        let mut fields = Vec::new();
        unsafe {
            for r in self.fields {
                let point = POINT {
                    x: r.left + (r.right - r.left) / 2,
                    y: r.top + (r.bottom - r.top) / 2,
                };
                let e = uia.ElementFromPoint(point).ok()?;
                if e.CurrentBoundingRectangle().ok()? != r || !belongs_to(uia, &e, root) {
                    return None;
                }
                fields.push(e);
            }
        }
        custom_pair(&fields[0], &fields[1]).then_some(fields)
    }
}

pub(crate) fn locate_desktop(
    uia: &IUIAutomation,
    info: &TargetWindowInfo,
    stop: &dyn Fn() -> bool,
) -> Result<Vec<Element>, &'static str> {
    let hwnd = HWND(info.hwnd as _);
    let mut last = "未识别到桌面登录控件";
    for delay in [0, 45, 90] {
        if delay != 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        check(stop)?;
        let Ok(current) = (unsafe { uia.ElementFromHandle(hwnd) }) else {
            continue;
        };
        let owner = owner_of_edit(&current);
        if owner.is_some() && !(protected_field(&current) || native_password(&current)) {
            return Err("独立编辑窗口没有密码保护");
        }
        let top = owner.unwrap_or(hwnd);
        let root = if owner.is_some() {
            crate::diag_log::debug("desktop-popup", "独立编辑窗口，复核同进程所属窗口");
            unsafe { uia.ElementFromHandle(top) }.map_err(|_| "无法读取所属窗口")?
        } else {
            current
        };
        let bounds = unsafe { root.CurrentBoundingRectangle() }.map_err(|_| "窗口位置不可读")?;
        if web_focus(uia, &root) { return Err("网页不能使用桌面绑定"); }
        let result = desktop_fields(uia, &root);
        if result.as_ref().is_ok_and(|fields| fields.iter().any(|e| web_field(uia, &root, e))) {
            return Err("网页输入框不能使用桌面绑定");
        }
        match result {
            Ok(fields) if fields.len() >= 2 => {
                if let [name, pass] = fields.as_slice()
                    && custom_pair(name, pass)
                {
                    if let (Ok(a), Ok(b)) = unsafe {
                        (
                            name.CurrentBoundingRectangle(),
                            pass.CurrentBoundingRectangle(),
                        )
                    } {
                        *LAST_PAIR.lock().unwrap() = Some(PairHint {
                            at: Instant::now(),
                            hwnd: top.0 as isize,
                            pid: info.pid,
                            bounds,
                            fields: [a, b],
                        });
                    }
                } else if owner.is_some() {
                    return Err("所属窗口未确认自定义登录框");
                }
                return Ok(fields);
            }
            Err(MISSING_ACCOUNT) => last = MISSING_ACCOUNT,
            Err(reason) => return Err(reason),
            Ok(fields) => {
                last = if fields.is_empty() {
                    NO_EDITS
                } else {
                    "只找到单个编辑框"
                };
                if delay == 90 && owner.is_none() && fields.len() == 1 {
                    return Ok(fields);
                }
            }
        }
        let hint = *LAST_PAIR.lock().unwrap();
        if let Some(h) = hint
            && h.matches(top.0 as isize, info.pid, bounds)
            && let Some(fields) = h.recover(uia, &root)
        {
            crate::diag_log::debug("desktop-popup", "同窗口控件位置已重新核验");
            if fields.iter().any(|e| web_field(uia, &root, e)) {
                return Err("网页输入框不能使用桌面绑定");
            }
            return Ok(fields);
        }
        crate::diag_log::debug("desktop-popup", &format!("定位等待={delay}ms 原因={last}"));
    }
    Err(last)
}

fn prepare_mixed(
    name: &Element,
    pass: &Element,
    login: &Login,
    clear: bool,
    stop: &dyn Fn() -> bool,
    uia: &IUIAutomation,
) -> Result<(), &'static str> {
    if !custom_pair(name, pass) {
        return Err("自定义登录控件已变化");
    }
    if let Some(account) = login.account {
        let current = Target::account_value(name)?;
        if !clear && !current.is_empty() && current != account {
            return Err("账号框已有其他内容");
        }
        check(stop)?;
        if current != account {
            WritableInput::for_element(name)
                .and_then(|e| e.write(account))
                .ok_or("账号框拒绝直接写入")?;
            // Chromium may acknowledge SetValue before publishing its UIA value.
            for _ in 0..12 {
                check(stop)?;
                if Target::account_value(name)? == account {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if Target::account_value(name)? != account {
            return Err("账号写入未生效，未输入密码");
        }
        crate::diag_log::debug("desktop-popup", "账号框直接写入已核对");
    }
    if login.password.is_some() {
        check(stop)?;
        if !custom_pair(name, pass) {
            return Err("账号写入后控件已变化");
        }
        // SetValue 可能把焦点从独立的密码编辑窗口移回账号框。
        if !unsafe { uia.GetFocusedElement() }.is_ok_and(|e| password_focus(uia, pass, &e)) {
            crate::diag_log::debug("desktop-popup", "账号核对后重新定位密码框");
            unsafe { pass.SetFocus() }.map_err(|_| "自定义密码框拒绝聚焦")?;
        }
    }
    Ok(())
}

// 组合控件获得 UIA 焦点并不代表操作系统已经把输入路由到密码框。
fn focused_editor(hwnd: HWND) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{GUITHREADINFO, GetGUIThreadInfo};
    let mut gui = GUITHREADINFO {
        cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    unsafe { GetGUIThreadInfo(0, &mut gui).is_ok() && gui.hwndFocus == hwnd }
}

fn editor_length(hwnd: HWND) -> Option<usize> {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_GETTEXTLENGTH,
    };
    let mut len = 0;
    let result = unsafe {
        SendMessageTimeoutW(
            hwnd,
            WM_GETTEXTLENGTH,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG,
            100,
            Some(&mut len),
        )
    };
    (result.0 != 0).then_some(len)
}

// 原生编辑器可能只是输入代理。登录界面仍提示输入密码时，不能据代理长度判定成功。
fn password_prompt(uia: &IUIAutomation, group: &Element) -> Option<bool> {
    unsafe {
        let text = uia
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_TextControlTypeId.0),
            )
            .ok()?;
        let labels = group.FindAll(TreeScope_Children, &text).ok()?;
        let count = labels.Length().ok()?;
        if count > 12 {
            return None;
        }
        for i in 0..count {
            let label = labels.GetElement(i).ok()?;
            if label.CurrentIsOffscreen().ok()?.as_bool() {
                continue;
            }
            let hint = label.CurrentName().ok()?.to_string().to_ascii_lowercase();
            if (hint.contains("输入") && hint.contains("密码"))
                || (hint.contains("enter") && hint.contains("password"))
            {
                return Some(true);
            }
        }
        Some(false)
    }
}

fn write_editor(
    edit: &Element,
    password: &str,
    clear: bool,
    valid: &dyn Fn() -> bool,
) -> Result<(), &'static str> {
    let hwnd = unsafe { edit.CurrentNativeWindowHandle() }.map_err(|_| "密码控件无窗口")?;
    if hwnd.0.is_null() || !(native_password(edit) || protected_field(edit)) || !valid() {
        return Err("未确认受保护的密码控件");
    }
    let input = WritableInput::for_element(edit);
    if !clear && editor_length(hwnd) != Some(0) {
        return Err("无法确认密码框为空");
    }
    if password.is_empty() || password.chars().any(char::is_control) || !valid() {
        return Err("密码或目标无效");
    }
    if let Some(input) = input {
        input.write(password).ok_or("受保护的密码控件拒绝写入")?;
    } else if native_password(edit) && valid() {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTEXT,
        };
        let text = zeroize::Zeroizing::new(password.encode_utf16().chain([0]).collect::<Vec<_>>());
        let mut accepted = 0;
        let res = unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_SETTEXT,
                WPARAM(0),
                LPARAM(text.as_ptr() as isize),
                SMTO_ABORTIFHUNG,
                250,
                Some(&mut accepted),
            )
        };
        if res.0 == 0 || accepted == 0 {
            return Err("原生编辑器拒绝写入，未模拟键入");
        }
    } else {
        return Err("密码控件不支持直接写入，未模拟键入");
    }
    let expected = password.encode_utf16().count();
    for _ in 0..6 {
        std::thread::sleep(Duration::from_millis(30));
        if !valid() {
            return Err("写入后焦点变化，未确认结果");
        }
        if editor_length(hwnd) == Some(expected) {
            return Ok(());
        }
    }
    Err("无法核实密码写入结果，未重试或提交")
}

pub(crate) fn mixed(
    info: &TargetWindowInfo,
    uia: &IUIAutomation,
    name: &Element,
    pass: &Element,
    login: &Login,
    clear: bool,
    stop: &dyn Fn() -> bool,
) -> Result<bool, &'static str> {
    use crate::platform::windows::window_probe::{get_window_title, verify_foreground_matches};
    if !verify_foreground_matches(info) {
        return Err("开始填充前窗口已变化");
    }
    let initial = HWND(info.hwnd as _);
    let element = unsafe { uia.ElementFromHandle(initial) }.map_err(|_| "原窗口不可用")?;
    let owner = owner_of_edit(&element).unwrap_or(initial);
    let root = unsafe { uia.ElementFromHandle(owner) }.map_err(|_| "登录窗口不可用")?;
    if !belongs_to(uia, name, &root) || !belongs_to(uia, pass, &root) {
        return Err("控件不属于原登录窗口");
    }
    let title = get_window_title(owner);
    let stopped = || {
        if stop() || get_window_title(owner) != title {
            return true;
        }
        let current = unsafe { GetForegroundWindow() };
        let mut pid = 0;
        unsafe {
            GetWindowThreadProcessId(current, Some(&mut pid));
        }
        if pid != info.pid {
            return true;
        }
        if current == owner {
            return false;
        }
        !unsafe { uia.ElementFromHandle(current) }.is_ok_and(|e| {
            owner_of_edit(&e) == Some(owner) && (native_password(&e) || protected_field(&e))
        })
    };
    let stop = &stopped;
    // 独立编辑器激活期间直接写入后台账号框，客户端可能丢弃变更。
    // 先将输入焦点交还给配对账号框，再按正常的键盘导航顺序进入密码框。
    if let (Some(account), Some(_)) = (login.account, login.password)
        && (initial == owner || Target::account_value(name)? != account)
    {
        check(stop)?;
        unsafe { name.SetFocus() }.map_err(|_| "无法聚焦账号框")?;
        let account_focused = || unsafe {
            GetForegroundWindow() == owner
                && uia.GetFocusedElement().is_ok_and(|e| same(uia, &e, name))
        };
        for _ in 0..15 {
            if account_focused() {
                break;
            }
            check(stop)?;
            std::thread::sleep(Duration::from_millis(20));
        }
        if !account_focused() {
            return Err("无法确认配对账号框焦点");
        }
        let first = Login {
            account: Some(account),
            password: None,
            submit: false,
        };
        prepare_mixed(name, pass, &first, clear, stop, uia)?;
        check(stop)?;
        if !custom_pair(name, pass)
            || !account_focused()
            || !autotype::tap_vk(
                windows::Win32::UI::Input::KeyboardAndMouse::VK_TAB,
                false,
                18,
            )
        {
            return Err("账号框变化，未能导航到密码框");
        }
        crate::diag_log::debug("desktop-popup", "已从配对账号框导航，等待核对密码编辑器");
    } else {
        prepare_mixed(name, pass, login, clear, stop, uia)?;
    }
    if let Some(password) = login.password {
        let editor = || {
            if stop() || !custom_password(pass) {
                return None;
            }
            let e = unsafe { uia.GetFocusedElement() }.ok()?;
            let hwnd = unsafe { e.CurrentNativeWindowHandle() }.ok()?;
            if hwnd.0.is_null()
                || !focused_editor(hwnd)
                || !password_focus(uia, pass, &e)
                || !(protected_field(&e) || native_password(&e))
                || (initial != owner && hwnd != initial)
            {
                return None;
            }
            Some(e)
        };
        // 通过控件自己的激活动作打开原生编辑器，不把焦点组当作输入框。
        if editor().is_none()
            && !stop()
            && unsafe { uia.GetFocusedElement() }.is_ok_and(|f| same(uia, &f, pass))
        {
            if let Ok(action) = unsafe {
                pass.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            } {
                let _ = unsafe { action.Invoke() };
            }
        }
        let mut target = None;
        for _ in 0..12 {
            check(stop)?;
            if let Some(e) = editor() {
                target = Some(e);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let edit = target.ok_or("未确认原生密码编辑器焦点，未发送密码")?;
        let focused = || editor().is_some_and(|e| same(uia, &edit, &e));
        if let Some(account) = login.account
            && Target::account_value(name)? != account
        {
            return Err("聚焦后账号发生变化");
        }
        if native_password(&edit) && owner_of_edit(&edit) == Some(owner) {
            let hwnd =
                unsafe { edit.CurrentNativeWindowHandle() }.map_err(|_| "密码编辑器已关闭")?;
            let exact =
                || focused() && unsafe { GetForegroundWindow() } == hwnd && focused_editor(hwnd);
            autotype::type_native_password(hwnd.0 as isize, password, clear, exact)?;
            crate::diag_log::info(
                "desktop-popup",
                "独立密码编辑器已接收按键请求，未验证客户端结果，不自动提交",
            );
            return Ok(true);
        }
        write_editor(&edit, password, clear, &focused)?;
        for _ in 0..6 {
            check(stop)?;
            if password_prompt(uia, pass) == Some(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if password_prompt(uia, pass) != Some(false) {
            return Err("原生编辑器长度匹配，但登录界面仍提示输入密码或不可读，已停止提交");
        }
        crate::diag_log::info("desktop-popup", "原生编辑器长度匹配，未发现空密码提示");
        if login.submit && (!focused() || !autotype::tap_vk(VK_RETURN, false, 18)) {
            return Err("未能提交");
        }
    }
    Ok(true)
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

pub(crate) struct Selection<'a> {
    pub id: &'a str,
    pub session: uuid::Uuid,
    pub bound: bool,
    pub visual: bool,
    pub shown_site: Option<&'a str>,
}

fn browser(
    selection: &Selection,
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
    let pass = fields.iter().any(|e| protected_field(e) && field_kind(e) == Ok(Field::Password));
    let kind = if login.password.is_some() && (pass || login.account.is_none()) {
        Field::Password
    } else {
        Field::Username
    };
    let edit = choose(uia, fields, kind).ok_or("请先点选要填充的登录框，再呼出快捷填充")?;
    let docs = documents(uia, &root, &edit).ok_or("无法确认表单来源")?;
    let (page, _) = document_pair(&docs).ok_or("拒绝跨域或来源不明的嵌入登录页")?;
    let source = web_source(uia, &root, &docs, &page).ok_or("无法核实当前网页来源")?;
    let document_only = unsafe { source.CurrentControlType() }.map_err(|_| "无法确认网页来源")?
        == UIA_DocumentControlTypeId;
    let matches = if !document_only {
        address_matches(&page, expected)
    } else if is_browser_executable(&info.exe_name) {
        browser_url::same_login_page(expected, &page)
    } else {
        expected == page.as_str()
    };
    if !matches {
        return Err("网页已变化，请重新选择");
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
    let mut t = Target::capture(uia, hwnd, info.pid, &mut Default::default(), std::iter::empty(), None, None)?;
    if t.kind != kind
        || !same(uia, &edit, &t.field)
        || (document_only && !same(uia, &source, &t.bar))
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
    // 只交接条目引用，密码和动态码不进入消息队列。
    if kind == Field::Password || (login.password.is_some() && t.single_page()) {
        use super::super::{Message, post, totp::QuickStep};
        post(Message::QuickStep(QuickStep {
            id: selection.id.to_owned(),
            username: login.account.map(str::to_owned),
            session: selection.session,
            shown_site: t.single_page().then(|| selection.shown_site.map(str::to_owned)).flatten(),
            window: info.hwnd,
            page,
            first: kind,
        }));
    }
    Ok(())
}

// 仅在写入前允许回退。写入后无论成功与否都不重复模拟键入。
pub(crate) fn desktop(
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
    selection: Selection,
    cancelled: &dyn Fn() -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<bool, String> {
    let Some(plan) = login(steps, template) else {
        return Ok(false);
    };
    if plan.account.is_none() && plan.password.is_none() {
        return Err("条目缺少登录信息".into());
    }
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let result = (|| -> Result<bool, &'static str> {
        let hwnd = HWND(info.hwnd as _);
        let Ok(uia) = browser_url::automation() else {
            return if info.is_browser || selection.bound || plan.password.is_some() {
                Err("控件定位服务不可用")
            } else {
                Ok(false)
            };
        };
        if info.is_browser {
            let root = unsafe { uia.ElementFromHandle(hwnd) }.map_err(|_| "无法访问目标窗口")?;
            let fields = edits(&uia, &root, true).ok_or("无法识别浏览器表单")?;
            browser(
                &selection,
                &uia,
                info,
                &fields,
                &plan,
                clear,
                stop,
            )?;
            Ok(true)
        } else {
            let fields = match locate_desktop(&uia, info, stop) {
                Err(NO_EDITS) if selection.visual && !plan.submit && clear => {
                    check(stop)?;
                    let (Some(name), Some(password)) = (plan.account, plan.password) else {
                        return Err("视觉定位仅支持完整登录");
                    };
                    let hwnd = super::super::visual::login_surface(hwnd);
                    let mut surface = info.clone();
                    surface.hwnd = hwnd.0 as isize;
                    surface.title = crate::platform::windows::window_probe::get_window_title(hwnd);
                    let root = unsafe { uia.ElementFromHandle(hwnd) }.map_err(|_| "窗口已变化")?;
                    if !allows_visual(&uia, &root) { return Err("无法在网页中使用视觉填充"); }
                    let form = super::super::visual::Form::detect(&surface, None, None, None)
                        .ok_or("未定位到账号和密码框，请让登录窗口完整可见后重试")?;
                    form.fill(&surface, name, password, cancelled)?;
                    return Ok(true);
                }
                other => other?,
            };
            if let [name, pass] = fields.as_slice()
                && custom_password(pass)
            {
                if !selection.bound {
                    return Err("自定义密码框需要先绑定桌面应用规则");
                }
                return mixed(info, &uia, name, pass, &plan, clear, cancelled);
            }
            if plan.account.is_some() && plan.password.is_some() {
                if !clear {
                    return Err("请启用填充前清空原文本，或分别填入账号和密码");
                }
                return desktop(&uia, &fields, &plan, stop)?
                    .then_some(true)
                    .ok_or("无法安全配对账号和密码，已停止模拟键入");
            }
            if !clear {
                return Ok(false);
            }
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
    fn pinned_window_only_blocks_while_active_or_filling() {
        assert!(!pause_suggestions(0, 0, false, false));
        assert!(pause_suggestions(1, 1, false, false));
        assert!(!pause_suggestions(1, 2, false, false));
        assert!(pause_suggestions(1, 2, true, false));
        assert!(pause_suggestions(1, 2, false, true));
    }

    #[test]
    fn hints_expire_and_never_follow_a_different_window() {
        let bounds = RECT::default();
        let mut hint = PairHint {
            at: Instant::now(),
            hwnd: 1,
            pid: 2,
            bounds,
            fields: [bounds; 2],
        };
        assert!(hint.matches(1, 2, bounds));
        assert!(!hint.matches(2, 2, bounds));
        assert!(!hint.matches(1, 3, bounds));
        assert!(!hint.matches(1, 2, RECT { left: 1, ..bounds }));
        hint.at -= Duration::from_secs(13);
        assert!(!hint.matches(1, 2, bounds));
    }

    #[test]
    #[ignore = "仅读取 LW_TEST_HWND 对应窗口的登录控件类型和配对结果"]
    fn inspect_mixed_pair() {
        let hwnd = HWND(
            std::env::var("LW_TEST_HWND")
                .unwrap()
                .parse::<isize>()
                .unwrap() as _,
        );
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        }
        let uia = browser_url::automation().unwrap();
        let info = crate::platform::windows::window_probe::inspect_hwnd(hwnd).unwrap();
        let root = unsafe { uia.ElementFromHandle(hwnd) }.unwrap();
        let pair = desktop_fields(&uia, &root).unwrap();
        for field in &pair {
            if let Some(docs) = documents(&uia, &root, field) {
                for doc in docs {
                    eprintln!("framework={} scheme={:?}",
                        renderer(&doc), raw_document_url(&doc).map(|url| url.scheme().to_owned()));
                }
            }
            assert!(!web_field(&uia, &root, field));
        }
        let fields = locate_desktop(&uia, &info, &|| false).unwrap();
        assert_eq!(fields.len(), 2);
        assert!(custom_pair(&fields[0], &fields[1]));
        if std::env::var_os("LW_EXPECT_EMPTY_PROMPT").is_some() {
            assert_eq!(password_prompt(&uia, &fields[1]), Some(true));
        }
    }

    #[test]
    #[ignore = "独立 Chrome 打开 tests/fixtures/mixed-login.html，设置 LW_TEST_HWND"]
    fn mixed_login_focus() {
        let hwnd = HWND(
            std::env::var("LW_TEST_HWND")
                .unwrap()
                .parse::<isize>()
                .unwrap() as _,
        );
        assert!(get_window_title(hwnd).starts_with("LWCustom:0:account"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        }
        let uia = browser_url::automation().unwrap();
        let root = unsafe { uia.ElementFromHandle(hwnd) }.unwrap();
        let doc = unsafe {
            let cond = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_DocumentControlTypeId.0),
                )
                .unwrap();
            root.FindFirst(TreeScope_Descendants, &cond).unwrap()
        };
        let fields = desktop_fields(&uia, &doc).unwrap();
        assert_eq!(fields.len(), 2);
        let login = Login {
            account: Some("demo"),
            password: Some("demo-test"),
            submit: false,
        };
        assert!(prepare_mixed(&fields[0], &fields[1], &login, true, &|| true, &uia).is_err());
        unsafe { fields[1].SetFocus() }.unwrap();
        std::thread::sleep(Duration::from_millis(350));
        assert!(get_window_title(hwnd).starts_with("LWCustom:0:secret"));
        prepare_mixed(&fields[0], &fields[1], &login, true, &|| false, &uia).unwrap();
        std::thread::sleep(Duration::from_millis(550));
        assert!(get_window_title(hwnd).starts_with("LWCustom:4:secret"));
    }

    #[test]
    #[ignore = "仅限隔离的 LiteWardenDesktopTest 窗口"]
    fn verified_native_editor() {
        let hwnd = HWND(
            std::env::var("LW_TEST_HWND")
                .unwrap()
                .parse::<isize>()
                .unwrap() as _,
        );
        assert_eq!(get_window_title(hwnd), "LiteWardenDesktopTest:0:0");
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        }
        let uia = browser_url::automation().unwrap();
        let root = unsafe { uia.ElementFromHandle(hwnd) }.unwrap();
        let fields = edits(&uia, &root, false).unwrap();
        assert_eq!(fields.len(), 2);
        assert!(write_editor(&fields[0], "demo", true, &|| true).is_err());
        assert!(write_editor(&fields[1], "demo", true, &|| false).is_err());
        write_editor(&fields[1], "demo-test", false, &|| true).unwrap();
        assert!(write_editor(&fields[1], "demo", false, &|| true).is_err());
        assert_eq!(get_window_title(hwnd), "LiteWardenDesktopTest:0:9");
        write_editor(&fields[1], "demo", true, &|| true).unwrap();
        assert_eq!(get_window_title(hwnd), "LiteWardenDesktopTest:0:4");
    }

    #[test]
    fn custom_password_requires_an_input_class() {
        assert!(password_class("login-input password-input"));
        assert!(password_class("PasswordEdit"));
        assert!(!password_class("forgot-password password-input-toggle"));
        assert!(!password_class("password password-label"));
    }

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
    #[ignore = "只读检查 LW_TEST_HWND 中无地址栏的账号页，LW_TEST_HOST 指定预期站点"]
    fn standalone_username_source() {
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let host = std::env::var("LW_TEST_HOST").unwrap();
        let expected = browser_url::read_browser_url(hwnd).expect("未识别快捷填充网址");
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia = browser_url::automation().unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            assert!(scan_native_bar(&uia, &root).expect("地址栏探测失败").is_none());
            let fields = edits(&uia, &root, true).unwrap();
            let field = choose(&uia, &fields, Field::Username).expect("未定位账号框");
            let docs = documents(&uia, &root, &field).unwrap();
            let (page, _) = document_pair(&docs).expect("未核实账号框来源");
            assert!(page.host_str() == Some(host.as_str()));
            assert!(browser_url::same_login_page(&expected, &page));
            let source = web_source(&uia, &root, &docs, &page).unwrap();
            assert!(same(&uia, &source, docs.last().unwrap()));
            let other = Url::parse("https://unrelated.invalid/").unwrap();
            assert!(web_source(&uia, &root, &docs, &other).is_none());
        }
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
