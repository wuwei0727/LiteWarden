pub(crate) mod quick;
mod otp;
use super::identity::Kind;
mod registration;

use super::super::window_probe::{
    get_window_title, is_target_elevated_above_self, query_process_image,
};
use super::layout::Layout;
use litewarden_core::{
    matcher::{PopupPortMatch, browser_popup_match, popup_title_score, strip_browser_title_suffix},
    models::VaultCipher,
};
use tauri::Url;
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::UI::Accessibility::*;
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetWindowThreadProcessId, STATE_SYSTEM_PROTECTED, STATE_SYSTEM_READONLY,
};
use windows::core::{BSTR, PCWSTR, VARIANT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
    Identity(Kind),
    Username,
    Password,
    Totp,
}

fn email_hint(hint: &str) -> bool {
    ["email", "e-mail", "邮箱", "电子邮件", "邮件地址"]
        .iter()
        .any(|word| hint.contains(word))
}

fn classify(password: bool, hint: &str) -> Option<Field> {
    let hint = hint.to_lowercase();
    let contains = |list: &[&str]| list.iter().any(|s| hint.contains(s));
    // “forgotPassword” 中间也含 otp，不能按任意子串排除。
    if hint
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| matches!(word, "otp" | "otpcode" | "totp"))
        || contains(&[
            "search",
            "搜索",
            "查询",
            "confirm",
            "repeat",
            "retype",
            "register",
            "sign up",
            "new password",
            "new-password",
            "newpassword",
            "create password",
            "验证码",
            "one-time-code",
            "one time password",
            "new_password",
            "sign-up",
            "signup",
            "password reset",
            "reset-password",
            "设置密码",
            "确认",
            "注册",
            "新密码",
            "重复",
            "再次输入",
            "security code",
            "pin code",
        ])
    {
        return None;
    }
    if password {
        return Some(Field::Password);
    }
    // 第三方账号常用“产品简称 + 号”，不依赖具体服务名称。
    let account_number = hint.match_indices('号').any(|(i, _)| {
        let part = &hint[..i];
        let prefix = part
            .trim_end()
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphabetic())
            .count();
        (2..=12).contains(&prefix)
    });
    (account_number
        || email_hint(&hint)
        || contains(&[
            "username",
            "user name",
            "user-name",
            "user_name",
            "userid",
            "user id",
            "login",
            "phone",
            "mobile",
            "account",
            "用户号",
            "会员号",
            "登录号",
            "用户名",
            "账号",
            "帐号",
            "账户",
            "手机号",
            "登录名",
        ]))
    .then_some(Field::Username)
}

fn legacy_pattern(element: &IUIAutomationElement) -> Option<IUIAutomationLegacyIAccessiblePattern> {
    unsafe {
        element
            .GetCurrentPatternAs(UIA_LegacyIAccessiblePatternId)
            .ok()
    }
}

pub(super) fn protected_field(element: &IUIAutomationElement) -> bool {
    unsafe {
        element.CurrentIsPassword().is_ok_and(|v| v.as_bool())
            || legacy_pattern(element)
                .and_then(|p| p.CurrentState().ok())
                .is_some_and(|state| state & STATE_SYSTEM_PROTECTED != 0)
    }
}

pub(super) enum WritableInput {
    Value(IUIAutomationValuePattern),
    Legacy(IUIAutomationLegacyIAccessiblePattern),
}

impl WritableInput {
    fn for_element(element: &IUIAutomationElement) -> Option<Self> {
        unsafe {
            if let Some(pattern) = value_pattern(element)
                && let Ok(read_only) = pattern.CurrentIsReadOnly()
            {
                return (!read_only.as_bool()).then_some(Self::Value(pattern));
            }
            let pattern = legacy_pattern(element)?;
            let state = pattern.CurrentState().ok()?;
            (state & STATE_SYSTEM_PROTECTED != 0 && state & STATE_SYSTEM_READONLY == 0)
                .then_some(Self::Legacy(pattern))
        }
    }

    // Chromium 的 TextPattern 会把标签算进空框。只判断受保护控件的值是否为空，
    // 不转换或记录内容。不能确认空值时保留手动填充。
    pub fn write_empty_password(&self, password: &str) -> Result<(), &'static str> {
        let Self::Value(pattern) = self else {
            return Err("密码框不支持空值检查");
        };
        let empty = unsafe { pattern.CurrentValue() }
            .map_err(|_| "密码框空值检查不可用")?
            .is_empty();
        if !empty {
            return Err("密码框已有内容");
        }
        self.write(password).ok_or("浏览器拒绝写入密码")
    }

    pub fn write(&self, value: &str) -> Option<()> {
        let text = BSTR::from(value);
        unsafe {
            match self {
                Self::Value(p) => p.SetValue(&text).ok(),
                Self::Legacy(p) => p.SetValue(PCWSTR(text.as_ptr())).ok(),
            }
        }
    }
}

fn identity_kind(element: &IUIAutomationElement) -> Option<Kind> {
    if protected_field(element) {
        return None;
    }
    let hint = input_hint(element);
    if otp::hint(&hint) != otp::Hint::Other
        || [
            "search",
            "otp",
            "captcha",
            "password",
            "验证码",
            "密码",
            "搜索",
            "确认",
            "confirm",
        ]
        .iter()
        .any(|w| hint.contains(w))
    {
        return None;
    }
    unsafe {
        let name = element.CurrentName().unwrap_or_default().to_string();
        if !name.trim().is_empty() {
            return Kind::detect(&name);
        }
        let label = element
            .CurrentLabeledBy()
            .and_then(|l| l.CurrentName())
            .unwrap_or_default()
            .to_string();
        if !label.trim().is_empty() {
            return Kind::detect(&label);
        }
        Kind::detect(&element.CurrentAutomationId().ok()?.to_string())
    }
}

pub(super) fn field_kind(element: &IUIAutomationElement) -> Result<Field, &'static str> {
    unsafe {
        if element.CurrentControlType().ok() != Some(UIA_EditControlTypeId) {
            return Err("焦点不是标准编辑框");
        }
        if !element.CurrentIsEnabled().is_ok_and(|v| v.as_bool())
            || !element.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
            || !element
                .CurrentIsKeyboardFocusable()
                .is_ok_and(|v| v.as_bool())
        {
            return Err("输入框不可见、禁用或无法聚焦");
        }
        WritableInput::for_element(element).ok_or("输入框只读或不支持写入")?;
        let hint = input_hint(element);
        if let Some(k) = identity_kind(element) {
            return Ok(match k {
                Kind::Email | Kind::Phone => Field::Username,
                _ => Field::Identity(k),
            });
        }
        match otp::hint(&hint) {
            otp::Hint::Authenticator | otp::Hint::Manual | otp::Hint::Digit
                if !protected_field(element) =>
            {
                Ok(Field::Totp)
            }
            otp::Hint::Other
                if !protected_field(element)
                    && classify(false, &hint).is_none()
                    && otp::anonymous(element) =>
            {
                Ok(Field::Totp)
            }
            otp::Hint::Other => {
                classify(protected_field(element), &hint).ok_or("未识别为登录账号或密码框")
            }
            _ => Err("短信、邮箱、受保护或其他非动态码字段"),
        }
    }
}

// 只取字段用途，不把其他 ARIA 属性拼入识别文本。
fn semantic_hint(properties: &str) -> &str {
    properties
        .split(';')
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            if !matches!(key, "autocomplete" | "type" | "inputtype" | "inputmode") {
                return None;
            }
            match value.split_whitespace().last()? {
                v @ ("email" | "username" | "new-password" | "current-password"
                | "one-time-code" | "search") => Some(v),
                _ => None,
            }
        })
        .unwrap_or_default()
}

fn input_hint(element: &IUIAutomationElement) -> String {
    unsafe {
        format!(
            "{} {} {} {} {} {} {}",
            element
                .CurrentLabeledBy()
                .and_then(|label| label.CurrentName())
                .unwrap_or_default(),
            element.CurrentLocalizedControlType().unwrap_or_default(),
            semantic_hint(
                &element
                    .CurrentAriaProperties()
                    .unwrap_or_default()
                    .to_string()
                    .to_ascii_lowercase()
            ),
            element.CurrentName().unwrap_or_default(),
            element.CurrentAutomationId().unwrap_or_default(),
            element.CurrentHelpText().unwrap_or_default(),
            element.CurrentAriaRole().unwrap_or_default()
        )
        .to_lowercase()
    }
}

pub(super) fn value_pattern(element: &IUIAutomationElement) -> Option<IUIAutomationValuePattern> {
    unsafe { element.GetCurrentPatternAs(UIA_ValuePatternId).ok() }
}

pub(super) fn same(uia: &IUIAutomation, a: &IUIAutomationElement, b: &IUIAutomationElement) -> bool {
    unsafe { uia.CompareElements(a, b).is_ok_and(|v| v.as_bool()) }
}

// Chromium 可能将 iframe 容器和其内部网页分别暴露为 Document。
// 从输入框向上收集，首尾必须是可验证的实际文档，不能用外层地址代替内层地址。
fn documents(
    uia: &IUIAutomation,
    root: &IUIAutomationElement,
    field: &IUIAutomationElement,
) -> Option<Vec<IUIAutomationElement>> {
    unsafe {
        let walker = uia.RawViewWalker().ok()?;
        let mut node = field.clone();
        let mut docs = Vec::new();
        for _ in 0..64 {
            node = walker.GetParentElement(&node).ok()?;
            if same(uia, &node, root) {
                return (!docs.is_empty()).then_some(docs);
            }
            if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                docs.push(node.clone());
            }
        }
        None
    }
}

fn document_pair(docs: &[IUIAutomationElement]) -> Option<(Url, Url)> {
    let page = document_url(docs.last()?)?;
    let input = if docs.len() == 1 {
        page.clone()
    } else {
        document_url(docs.first()?)?
    };
    Some((page, input))
}

// 同一接收页的同端口条目优先，再考虑其他端口和外层网页。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Match {
    Direct,
    OtherPort,
    OuterPage,
    OuterOtherPort,
    Smart(std::cmp::Reverse<u32>),
    Manual,
}

impl Match {
    pub fn other_port(self) -> bool {
        matches!(self, Self::OtherPort | Self::OuterOtherPort)
    }
}

fn match_site(
    page: &Url,
    input: &Url,
    matches: impl Fn(&Url) -> Option<PopupPortMatch>,
) -> Option<Match> {
    let rank = |port, outer| match (port, outer) {
        (PopupPortMatch::Same, false) => Match::Direct,
        (PopupPortMatch::Different, false) => Match::OtherPort,
        (PopupPortMatch::Same, true) => Match::OuterPage,
        (PopupPortMatch::Different, true) => Match::OuterOtherPort,
    };
    let direct = matches(input).map(|port| rank(port, false));
    if page == input
        || direct == Some(Match::Direct)
        || (direct.is_some() && page.origin() != input.origin())
    {
        return direct;
    }
    let outer = matches(page).map(|port| rank(port, page.origin() != input.origin()));
    direct.into_iter().chain(outer).min()
}

fn document_url(doc: &IUIAutomationElement) -> Option<Url> {
    unsafe {
        let raw = value_pattern(doc)
            .and_then(|p| p.CurrentValue().ok())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                doc.GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
                    UIA_LegacyIAccessiblePatternId,
                )
                .ok()?
                .CurrentValue()
                .ok()
            })?;
        let url = Url::parse(&raw.to_string()).ok()?;
        (url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none())
        .then_some(url)
    }
}

// 地址栏有时省略协议和 www。HTTPS 必须由顶层文档独立证明，不能靠补全推断。
pub(super) fn address_matches(page: &Url, address: &str) -> bool {
    let address = address.trim();
    let full = if address.starts_with("https://") || address.starts_with("http://") {
        address.to_owned()
    } else {
        format!("https://{address}")
    };
    let Ok(bar) = Url::parse(&full) else {
        return false;
    };
    bar.scheme() == "https"
        && page.scheme() == "https"
        && bar.username().is_empty()
        && bar.password().is_none()
        && bar.port() == page.port()
        && (bar.host() == page.host()
            || page.host_str().and_then(|h| h.strip_prefix("www.")) == bar.host_str())
}

// 仅查找 Chromium 原生工具栏，绝不把网页内的编辑框当作地址栏。
pub(super) fn address_bar(uia: &IUIAutomation, root: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    let input = native_bar(uia, root)?;
    (!unsafe { input.CurrentHasKeyboardFocus().ok()? }.as_bool()).then_some(input)
}

// Electron 也使用同一窗口类，必须再确认网页文档外的原生地址栏。
pub(in crate::platform::windows) fn chromium_window(hwnd: HWND) -> bool {
    let mut class = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, &mut class) };
    n > 0 && String::from_utf16_lossy(&class[..n as usize]).starts_with("Chrome_WidgetWin_")
}

// 外层 None 表示未发现地址栏。来源未核实时仍按浏览器处理，禁止退回桌面键入。
pub(in crate::platform::windows) fn chromium_site(
    uia: &IUIAutomation,
    hwnd: HWND,
) -> Option<Option<String>> {
    unsafe {
        let root = uia.ElementFromHandle(hwnd).ok()?;
        let bar = native_bar(uia, &root)?;
        let site = (|| {
            if bar.CurrentHasKeyboardFocus().ok()?.as_bool() {
                return None;
            }
            let address = value_pattern(&bar)?.CurrentValue().ok()?.to_string();
            let cond = uia.CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_DocumentControlTypeId.0),
            ).ok()?;
            let doc = root.FindFirst(TreeScope_Descendants, &cond).ok()?;
            if doc.CurrentIsOffscreen().ok()?.as_bool() {
                return None;
            }
            let page = document_url(&doc)?;
            address_matches(&page, &address).then(|| page.to_string())
        })();
        Some(site)
    }
}

fn native_bar(uia: &IUIAutomation, root: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    unsafe {
        let toolbar = uia
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_ToolBarControlTypeId.0),
            )
            .ok()?;
        let edit = uia
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_EditControlTypeId.0),
            )
            .ok()?;
        let bars = root.FindAll(TreeScope_Descendants, &toolbar).ok()?;
        let walker = uia.RawViewWalker().ok()?;
        for i in 0..bars.Length().ok()?.min(12) {
            let bar = bars.GetElement(i).ok()?;
            let mut node = bar.clone();
            for _ in 0..20 {
                node = walker.GetParentElement(&node).ok()?;
                if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                    break;
                }
                if same(uia, &node, root) {
                    if let Ok(input) = bar.FindFirst(TreeScope_Descendants, &edit) {
                        let class = input.CurrentClassName().ok()?.to_string();
                        let name = input.CurrentName().ok()?.to_string().to_lowercase();
                        if (class == "OmniboxViewViews"
                            || name.contains("address and search")
                            || name.contains("地址和搜索")
                            || name.contains("地址栏"))
                            && !input.CurrentIsOffscreen().ok()?.as_bool()
                        {
                            return Some(input);
                        }
                    }
                    break;
                }
            }
        }
        None
    }
}

#[derive(Clone)]
pub(super) struct Target {
    pub hwnd: HWND,
    pub page: Url,
    pub input_page: Url,
    pub kind: Field,
    pub rect: RECT,
    root: IUIAutomationElement,
    docs: Vec<IUIAutomationElement>,
    bar: IUIAutomationElement,
    field: IUIAutomationElement,
    pub registration: Option<registration::Registration>,
    pub codes: Option<otp::Codes>,
    pair: Option<IUIAutomationElement>,
    pub paired_username: Option<String>,
}

// 只保留刚写入的控件引用，不读取密码框内容，也不保留候选账号或网址。
pub(super) struct FilledInputs {
    hwnd: HWND,
    first: IUIAutomationElement,
    password: Option<IUIAutomationElement>,
}

impl FilledInputs {
    pub fn desktop(hwnd: isize, fields: &[IUIAutomationElement]) -> Option<Self> {
        let [account,password] = fields else { return None };
        Some(Self { hwnd: HWND(hwnd as _), first: account.clone(), password: Some(password.clone()) })
    }

    pub fn has_focus(&self, uia: &IUIAutomation) -> bool {
        unsafe {
            GetForegroundWindow() == self.hwnd
                && uia
                    .GetFocusedElement()
                    .is_ok_and(|focus| self.contains(uia, &focus))
        }
    }

    fn contains(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> bool {
        same(uia, &self.first, input) || self.password.as_ref().is_some_and(|p| same(uia, p, input))
    }
}

impl Target {
    pub fn into_filled_inputs(self, both: bool) -> FilledInputs {
        FilledInputs {
            hwnd: self.hwnd,
            first: self.field,
            password: if both { self.pair } else { None },
        }
    }

    pub fn title_hint(&self) -> String {
        strip_browser_title_suffix(&get_window_title(self.hwnd)).to_ascii_lowercase()
    }

    pub fn match_kind(&self, cipher: &VaultCipher, title: &str) -> Option<Match> {
        match_site(&self.page, &self.input_page, |url| {
            browser_popup_match(cipher, url)
        })
        .or_else(|| {
            popup_title_score(cipher, title).map(|score| Match::Smart(std::cmp::Reverse(score)))
        })
    }

    pub fn browser_window(uia: &IUIAutomation) -> Option<(HWND, u32)> {
        unsafe {
            let hwnd = GetForegroundWindow();
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let (exe, _) = query_process_image(pid)?;
            if !matches!(exe.to_ascii_lowercase().as_str(), "chrome.exe" | "msedge.exe") {
                if pid == std::process::id() || !chromium_window(hwnd) {
                    return None;
                }
                let root = uia.ElementFromHandle(hwnd).ok()?;
                native_bar(uia, &root)?;
            }
            Some((hwnd, pid))
        }
    }

    pub fn capture<'a>(
        uia: &IUIAutomation,
        hwnd: HWND,
        pid: u32,
        trace: &mut super::Attempt,
        mut previous: impl Iterator<Item = &'a Target>,
    ) -> Result<Self, &'static str> {
        if is_target_elevated_above_self(pid) {
            return Err("浏览器权限高于 LiteWarden");
        }
        unsafe {
            let field = uia.GetFocusedElement().map_err(|_| "无法读取焦点控件")?;

            // 详细排错时也尝试定位未识别控件所在文档，绝不读取输入值。
            let usual_kind = field_kind(&field);
            let kind = usual_kind
                .or_else(|error| {
                    if (protected_field(&field) || registration::revealed_candidate(&field))
                        && otp::hint(&input_hint(&field)) == otp::Hint::Other
                        && registration::eligible(&field)
                    {
                        Ok(Field::Password)
                    } else {
                        Err(error)
                    }
                })
                .inspect_err(|_| {
                    if crate::diag_log::is_verbose()
                        && let Ok(root) = uia.ElementFromHandle(hwnd)
                        && let Some(docs) = documents(uia, &root, &field)
                        && let Some(page) = docs.last().and_then(document_url)
                    {
                        trace.record_site(&page, docs.first().and_then(document_url).as_ref());
                    }
                })?;
            trace.kind = Some(kind);
            let root = uia
                .ElementFromHandle(hwnd)
                .map_err(|_| "无法读取浏览器窗口")?;
            let docs = documents(uia, &root, &field).ok_or("登录框未关联到前台浏览器文档")?;
            let page = docs
                .last()
                .and_then(document_url)
                .ok_or("无法确认外层页面 HTTPS 来源")?;
            let input_page = if docs.len() == 1 {
                page.clone()
            } else {
                docs.first().and_then(document_url).ok_or_else(|| {
                    trace.record_site(&page, None);
                    "无法确认嵌入页 HTTPS 来源"
                })?
            };
            trace.record_site(&page, Some(&input_page));
            let bar = address_bar(uia, &root).ok_or("未识别到浏览器地址栏")?;
            let rect = field
                .CurrentBoundingRectangle()
                .map_err(|_| "无法读取输入框位置")?;
            if rect.right <= rect.left || rect.bottom <= rect.top {
                return Err("输入框位置无效");
            }
            let mut target = Self {
                hwnd,
                page,
                input_page,
                kind,
                rect,
                root,
                docs,
                bar,
                field,
                registration: None,
                codes: None,
                pair: None,
                paired_username: None,
            };
            if kind == Field::Totp {
                target.codes = Some(
                    target
                        .code_fields(uia)
                        .ok_or("验证码框非空、分格不明确或验证方式不支持")?,
                );
            } else if kind == Field::Username {
                match target.find_pair(uia) {
                    Ok(pair) => target.pair = Some(pair),
                    Err(reason) => trace.pair_reason = Some(reason),
                }
                if let Some(k @ (Kind::Email | Kind::Phone)) = identity_kind(&target.field)
                    && target.profile_contact(uia, k)
                {
                    target.kind = Field::Identity(k);
                    target.pair = None;
                }
            } else if kind == Field::Password {
                target.registration = previous
                    .find(|old| target.same_registration_field(uia, old))
                    .and_then(|old| old.registration.clone());
                target.registration = target.detect_registration(uia)?;
                if target.registration.is_none() {
                    usual_kind?;
                }
            }
            trace.kind = Some(target.kind);
            target.refresh_display_rect(uia)?;
            Ok(target)
        }
    }

    fn same_documents(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> bool {
        documents(uia, &self.root, input).is_some_and(|chain| {
            chain.len() == self.docs.len()
                && chain.iter().zip(&self.docs).all(|(a, b)| same(uia, a, b))
        })
    }

    // 仅为浮窗定位批量读取几何信息。登录表单的按钮和链接可能在 Edit 边界之外。
    // 模态对话框背后的按钮仍可能出现在 UIA 树中，只收集当前对话框里的控件。
    fn enclosing_dialog(&self, uia: &IUIAutomation) -> Option<IUIAutomationElement> {
        unsafe {
            let walker = uia.RawViewWalker().ok()?;
            let mut node = self.field.clone();
            for _ in 0..64 {
                node = walker.GetParentElement(&node).ok()?;
                let kind = node.CurrentControlType().ok()?;
                if kind == UIA_DocumentControlTypeId {
                    break;
                }
                let role = node.CurrentAriaRole().unwrap_or_default().to_string();
                if kind == UIA_WindowControlTypeId
                    || role.eq_ignore_ascii_case("dialog")
                    || role.eq_ignore_ascii_case("alertdialog")
                {
                    return Some(node);
                }
            }
            None
        }
    }

    pub fn layout(&self, uia: &IUIAutomation) -> Layout {
        let content = unsafe {
            self.docs
                .last()
                .and_then(|d| d.CurrentBoundingRectangle().ok())
                .filter(|r| r.left < r.right && r.top < r.bottom)
        };
        let dialog = self.enclosing_dialog(uia);
        let scope = dialog.as_ref().unwrap_or(&self.docs[0]);
        let mut layout = Layout::new(
            self.rect,
            content,
            Self::layout_controls(uia, scope).unwrap_or_default(),
        );
        // 外层控件只参与避让，不能作为内层表单的成员。
        if dialog.is_none() && self.docs.len() > 1
            && let Some(outer) = self.docs.last()
            && let Ok(controls) = Self::layout_controls(uia, outer)
        {
            layout.avoid(controls);
        }
        layout
    }

    fn layout_controls(
        uia: &IUIAutomation,
        doc: &IUIAutomationElement,
    ) -> windows::core::Result<Vec<RECT>> {
        unsafe {
            let condition = |kind: UIA_CONTROLTYPE_ID| {
                uia.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(kind.0))
            };
            let mut controls = condition(UIA_EditControlTypeId)?;
            for kind in [
                UIA_ButtonControlTypeId,
                UIA_HyperlinkControlTypeId,
                UIA_CheckBoxControlTypeId,
                UIA_RadioButtonControlTypeId,
                UIA_ComboBoxControlTypeId,
            ] {
                controls = uia.CreateOrCondition(&controls, &condition(kind)?)?;
            }
            let cache = uia.CreateCacheRequest()?;
            cache.AddProperty(UIA_BoundingRectanglePropertyId)?;
            let items = doc.FindAllBuildCache(TreeScope_Descendants, &controls, &cache)?;
            Ok((0..items.Length()?.min(512))
                .filter_map(|i| items.GetElement(i).ok()?.CachedBoundingRectangle().ok())
                .collect())
        }
    }

    // 有些浏览器对 IsPassword 条件查询返回空结果，改为逐个核对可见编辑框。
    fn visible_edits(&self, uia: &IUIAutomation) -> Option<Vec<IUIAutomationElement>> {
        unsafe {
            let edit = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_EditControlTypeId.0),
                )
                .ok()?;
            let edits = self.docs[0].FindAll(TreeScope_Descendants, &edit).ok()?;
            let count = edits.Length().ok()?;
            if count > 32 {
                return None;
            }
            let mut visible = Vec::new();
            for i in 0..count {
                let input = edits.GetElement(i).ok()?;
                if input.CurrentIsOffscreen().ok()?.as_bool()
                    || !input.CurrentIsEnabled().ok()?.as_bool()
                {
                    continue;
                }
                let rect = input.CurrentBoundingRectangle().ok()?;
                if rect.right > rect.left && rect.bottom > rect.top {
                    visible.push(input);
                }
            }
            Some(visible)
        }
    }

    // 只配对同一文档、同一表单中紧随账号框的唯一密码框。
    pub fn pair_username(&mut self, uia: &IUIAutomation) -> Result<(), &'static str> {
        let account = self.find_pair(uia)?;
        self.paired_username = Some(Self::account_value(&account)?);
        self.pair = Some(account);
        Ok(())
    }

    fn account_value(input: &IUIAutomationElement) -> Result<String, &'static str> {
        if protected_field(input) || field_kind(input)? != Field::Username {
            return Err("未确认配对账号框");
        }
        value_pattern(input)
            .and_then(|pattern| unsafe { pattern.CurrentValue().ok() })
            .map(|value| value.to_string())
            .ok_or("账号框内容无法确认")
    }

    pub fn verify_account(&self, uia: &IUIAutomation, expected: &str) -> Result<(), &'static str> {
        let account = self.pair.as_ref().ok_or("缺少配对账号框")?;
        if !same(uia, account, &self.find_pair(uia)?) || Self::account_value(account)? != expected {
            return Err("配对账号框或账号内容已变化");
        }
        Ok(())
    }

    fn find_pair(&self, uia: &IUIAutomation) -> Result<IUIAutomationElement, &'static str> {
        let edits = self.form_edits(uia).ok_or("无法检查当前表单")?;
        let index = edits
            .iter()
            .position(|e| same(uia, e, &self.field))
            .ok_or("当前输入框不在可见表单中")?;
        let passwords: Vec<_> = edits
            .iter()
            .enumerate()
            .filter(|(_, e)| protected_field(e))
            .collect();
        let (pos, input) = match passwords.as_slice() {
            [] => return Err("未找到可见密码框"),
            [one] => *one,
            [_, _] => return Err("同一表单有两个密码框，可能是注册或改密"),
            _ => return Err("同一表单有三个或更多密码框，按修改密码处理"),
        };
        let reverse = self.kind == Field::Password;
        let account = pos.checked_sub(1).ok_or("密码框前没有账号框")?;
        if (reverse && pos != index) || (!reverse && account != index)
            || field_kind(&edits[account])? != Field::Username
        {
            return Err("密码框未紧随账号框");
        }
        if edits
            .iter()
            .enumerate()
            .any(|(i, e)| i != account && field_kind(e) == Ok(Field::Username))
        {
            return Err("同一表单含多个账号框");
        }
        self.check_login_pair(input)?;
        if field_kind(input)? != Field::Password {
            return Err("目标未识别为密码框");
        }
        let upper = unsafe { edits[account].CurrentBoundingRectangle() }
            .map_err(|_| "账号框位置不可读")?;
        let lower = unsafe { input.CurrentBoundingRectangle() }.map_err(|_| "密码框位置不可读")?;
        if lower.top < upper.bottom
            || lower.top - upper.bottom > 4 * (upper.bottom - upper.top)
            || lower.left >= upper.right
            || lower.right <= upper.left
        {
            return Err("账号和密码框位置不相邻");
        }
        Ok(if reverse {
            edits[account].clone()
        } else {
            input.clone()
        })
    }

    pub fn paired(&self) -> bool {
        self.pair.is_some()
    }

    // 不轮询输入内容。仅在原浏览器的同一来源检查路由或表单是否已离开。
    pub fn registration_left(&self) -> bool {
        unsafe {
            if GetForegroundWindow() != self.hwnd {
                return false;
            }
            let Some(address) = value_pattern(&self.bar).and_then(|p| p.CurrentValue().ok()) else {
                return false;
            };
            if !address_matches(&self.page, &address.to_string()) {
                return false;
            }
            if let Some((page, input)) = document_pair(&self.docs) {
                if page != self.page || input != self.input_page {
                    return true;
                }
            }
            self.field.CurrentControlType().is_err()
                || self
                    .field
                    .CurrentBoundingRectangle()
                    .is_ok_and(|r| r.right <= r.left || r.bottom <= r.top)
        }
    }

    pub fn current(&self, uia: &IUIAutomation) -> bool {
        self.validate(uia).is_ok()
    }

    // 页面动画可能在识别期间改变坐标。只跟随原文档、原焦点控件，不替换写入目标。
    pub(super) fn refresh_display_rect(&mut self, uia: &IUIAutomation) -> Result<(), &'static str> {
        if self.display_focus(uia)?.is_some() {
            return Err("输入焦点已变化");
        }
        self.sample_rect(uia)
    }

    pub(super) fn sample_rect(&mut self, uia: &IUIAutomation) -> Result<(), &'static str> {
        let rect = unsafe { self.field.CurrentBoundingRectangle() }
            .map_err(|_| "无法读取输入框位置")?;
        if rect.right <= rect.left || rect.bottom <= rect.top {
            return Err("输入框位置无效");
        }
        if rect != self.rect && !nearby_rect(self.rect, rect) {
            if !self.same_documents(uia, &self.field) {
                return Err("原文档已变化");
            }
            if !unsafe { self.field.CurrentIsOffscreen() }.is_ok_and(|v| !v.as_bool()) {
                return Err("输入框已移出可见区域");
            }
        }
        self.rect = rect;
        Ok(())
    }

    // 焦点转到浏览器候选列表时只允许保留显示，绝不能据此授权写入。
    pub fn display_focus(&self, uia: &IUIAutomation) -> Result<Option<i32>, &'static str> {
        unsafe {
            if GetForegroundWindow() != self.hwnd {
                return Err("已离开原浏览器窗口");
            }
            self.validate_source()?;
            let Ok(focus) = uia.GetFocusedElement() else {
                return Ok(Some(0));
            };
            if same(uia, &focus, &self.field) {
                return Ok(None);
            }
            let control = focus.CurrentControlType().unwrap_or_default();
            if control == UIA_EditControlTypeId {
                return Err("已切换到其他编辑框");
            }
            Ok(Some(control.0))
        }
    }

    // 仅响应用户明确点选。焦点落在其他编辑框、页面变化时不抢回焦点。
    pub fn restore_clicked_field(&self, uia: &IUIAutomation) -> Result<(), &'static str> {
        if self.display_focus(uia)?.is_none() {
            return Ok(());
        }
        if !self.same_documents(uia, &self.field)
            || field_kind(&self.field)? != self.kind
            || unsafe { GetForegroundWindow() } != self.hwnd
        {
            return Err("原登录框已变化");
        }
        unsafe { self.field.SetFocus() }.map_err(|_| "原登录框拒绝恢复焦点")?;
        for _ in 0..6 {
            if self.display_focus(uia)?.is_none() {
                return self.validate(uia);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Err("原登录框未恢复焦点")
    }

    pub fn validate(&self, uia: &IUIAutomation) -> Result<(), &'static str> {
        self.validate_focus(uia, None)
    }

    // 只有刚写入账号后的第二步可接受焦点移到同一对控件中的账号框。
    fn accepts_focus(
        &self,
        uia: &IUIAutomation,
        written_account: Option<&str>,
        read_focus: impl FnOnce() -> Result<IUIAutomationElement, &'static str>,
    ) -> Result<(), &'static str> {
        if let Some(expected) = written_account {
            self.verify_account(uia, expected)?;
        }
        let focus = read_focus()?;
        if same(uia, &focus, &self.field)
            || (written_account.is_some() && self.pair.as_ref().is_some_and(|p| same(uia, p, &focus)))
        {
            return Ok(());
        }
        Err("输入焦点已变化")
    }

    fn validate_focus(
        &self,
        uia: &IUIAutomation,
        written_account: Option<&str>,
    ) -> Result<(), &'static str> {
        self.accepts_focus(uia, written_account, || unsafe {
            if GetForegroundWindow() != self.hwnd {
                return Err("前台窗口已变化");
            }
            uia.GetFocusedElement().map_err(|_| "无法确认输入焦点")
        })?;
        self.validate_page()
    }

    fn validate_page(&self) -> Result<(), &'static str> {
        unsafe {
            if self.field.CurrentBoundingRectangle().ok() != Some(self.rect) {
                return Err("输入框位置已变化或不可读");
            }
        }
        self.validate_source()
    }

    pub fn single_page(&self) -> bool {
        self.docs.len() == 1
    }

    pub fn address_bar_handle(&self) -> IUIAutomationElement {
        self.bar.clone()
    }

    // 搜索窗口获得焦点后，网页可能重排或暂时不提供原控件的坐标。
    pub fn validate_source(&self) -> Result<(), &'static str> {
        unsafe {
            if !document_pair(&self.docs)
                .is_some_and(|(page, input)| page == self.page && input == self.input_page)
            {
                return Err("页面或嵌入页来源已变化或不可读");
            }
            let address = value_pattern(&self.bar)
                .and_then(|p| p.CurrentValue().ok())
                .ok_or("地址栏不可读")?;
            address_matches(&self.page, &address.to_string())
                .then_some(())
                .ok_or("地址栏与页面不一致")
        }
    }

    pub(super) fn masked_single_signup(&self) -> bool {
        self.registration.is_some() && !self.registration_pair() && !self.changing()
            && protected_field(&self.field)
    }

    pub fn search_field_rect(&self, uia: &IUIAutomation) -> Result<RECT, &'static str> {
        let rect =
            unsafe { self.field.CurrentBoundingRectangle() }.map_err(|_| "原控件坐标不可读")?;
        if !nearby_rect(self.rect, rect) {
            return Err("原控件位置变化过大");
        }
        if unsafe { GetForegroundWindow() } != self.hwnd
            || !unsafe { uia.GetFocusedElement() }.is_ok_and(|f| same(uia, &self.field, &f))
        {
            return Err("原输入框未恢复焦点");
        }
        if !self.same_documents(uia, &self.field) {
            return Err("原文档已变化");
        }
        if self.registration.is_some() {
            self.detect_registration(uia)?.ok_or("注册表单已变化")?;
        } else if field_kind(&self.field)? != self.kind {
            return Err("原文档或字段类型已变化");
        }
        self.validate_source()?;
        Ok(rect)
    }

    // 仅接受页面上可见的完整账号标识，不能用标题、相似域名或候选顺序推断。
    pub fn verify_password_step(
        &self,
        uia: &IUIAutomation,
        username: &str,
    ) -> Result<(), &'static str> {
        if self.kind != Field::Password
            || self.registration.is_some()
            || !protected_field(&self.field)
            || self.docs.len() != 1
            || !self
                .form_edits(uia)
                .is_some_and(|edits| edits.len() == 1 && same(uia, &edits[0], &self.field))
        {
            return Err("未确认唯一登录密码框");
        }
        unsafe {
            let condition = uia
                .CreatePropertyConditionEx(
                    UIA_NamePropertyId,
                    &VARIANT::from(username),
                    PropertyConditionFlags_IgnoreCase,
                )
                .map_err(|_| "账号标识查询失败")?;
            let label = self.docs[0]
                .FindFirst(TreeScope_Descendants, &condition)
                .map_err(|_| "页面未显示所选账号")?;
            if !label.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
                || !self.same_documents(uia, &label)
                || !label
                    .CurrentBoundingRectangle()
                    .is_ok_and(|r| r.right > r.left && r.bottom > r.top)
            {
                return Err("账号标识不可见");
            }
        }
        Ok(())
    }

    pub fn identity_input(&self, uia: &IUIAutomation, k: Kind) -> Option<WritableInput> {
        if self.kind != Field::Identity(k)
            || identity_kind(&self.field) != Some(k)
            || (matches!(k, Kind::Phone | Kind::Email) && !self.profile_contact(uia, k))
            || field_kind(&self.field).is_err()
            || !self.current(uia)
        {
            return None;
        }
        WritableInput::for_element(&self.field)
    }

    pub fn checked_input(
        &self,
        uia: &IUIAutomation,
        kind: Field,
    ) -> Result<WritableInput, &'static str> {
        self.checked_login_input(uia, kind, None)
    }

    pub fn checked_login_input(
        &self,
        uia: &IUIAutomation,
        kind: Field,
        written_account: Option<&str>,
    ) -> Result<WritableInput, &'static str> {
        if written_account.is_some() && (self.kind != Field::Password || kind != Field::Password) {
            return Err("不是同表单密码续填");
        }
        let input = if self.kind == kind {
            if kind == Field::Password
                && self
                    .detect_registration(uia)
                    .map_err(|_| "注册表单复核失败")?
                    .is_some()
            {
                return Err("已切换到注册表单");
            }
            &self.field
        } else {
            let pair = self.pair.as_ref().ok_or("缺少配对输入框")?;
            if self.kind == Field::Password {
                self.verify_account(uia, self.paired_username.as_deref().ok_or("账号框未配对")?)?;
            } else if !same(uia, pair, &self.find_pair(uia)?) {
                return Err("配对输入框已变化");
            }
            pair
        };
        let pattern = WritableInput::for_element(input).ok_or("控件只读或不支持写入")?;
        if !self.same_documents(uia, input) || field_kind(input)? != kind {
            return Err("文档或输入框类型已变化");
        }
        self.validate_focus(uia, written_account)?;
        Ok(pattern)
    }
}

fn nearby_rect(before: RECT, after: RECT) -> bool {
    let tolerance = before.bottom.abs_diff(before.top).clamp(4, 24);
    after.right > after.left
        && after.bottom > after.top
        && before.left.abs_diff(after.left) <= tolerance
        && before.top.abs_diff(after.top) <= tolerance
        && before.right.abs_diff(after.right) <= tolerance
        && before.bottom.abs_diff(after.bottom) <= tolerance
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_resume_allows_small_layout_shifts_only() {
        let original = RECT {
            left: -500,
            top: 40,
            right: -200,
            bottom: 80,
        };
        assert!(nearby_rect(original, original));
        assert!(nearby_rect(
            original,
            RECT {
                top: 43,
                bottom: 82,
                ..original
            }
        ));
        assert!(!nearby_rect(
            original,
            RECT {
                top: 85,
                bottom: 125,
                ..original
            }
        ));
        assert!(!nearby_rect(
            original,
            RECT {
                right: -100,
                ..original
            }
        ));
        assert!(!nearby_rect(original, RECT::default()));
    }

    #[test]
    #[ignore = "独立 Chrome 打开 tests/fixtures/password-first.html，设置 LW_TEST_HWND"]
    fn chrome_password_first() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        assert!(get_window_title(hwnd).starts_with("LiteWardenPair:0:0:pwd"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let filter = uia
                .CreatePropertyCondition(UIA_IsPasswordPropertyId, &VARIANT::from(true))
                .unwrap();
            let field = root.FindFirst(TreeScope_Descendants, &filter).unwrap();
            let page = Url::parse("https://example.test/login").unwrap();
            let mut target = Target {
                hwnd,
                page: page.clone(),
                input_page: page,
                kind: field_kind(&field).unwrap(),
                rect: field.CurrentBoundingRectangle().unwrap(),
                docs: documents(&uia, &root, &field).unwrap(),
                bar: address_bar(&uia, &root).unwrap(),
                root,
                field,
                registration: None,
                codes: None,
                pair: None,
                paired_username: None,
            };
            assert_eq!(target.kind, Field::Password);
            target.pair_username(&uia).unwrap();
            target.verify_account(&uia, "").unwrap();
            let account = WritableInput::for_element(target.pair.as_ref().unwrap()).unwrap();
            account.write("demo@example.test").unwrap();
            assert!(target.verify_account(&uia, "").is_err());
            let email = target.pair.as_ref().unwrap();
            let written = Some("demo@example.test");
            std::thread::sleep(std::time::Duration::from_millis(450));
            assert!(get_window_title(hwnd).starts_with("LiteWardenPair:17:0:email"));
            let account_focus = || Ok(email.clone());
            assert!(target.accepts_focus(&uia, None, account_focus).is_err());
            assert!(target.accepts_focus(&uia, Some("other"), account_focus).is_err());
            assert!(target.accepts_focus(&uia, written, || Ok(target.bar.clone())).is_err());
            target.accepts_focus(&uia, written, || Ok(target.field.clone())).unwrap();
            target.accepts_focus(&uia, written, account_focus).unwrap();
            let password = WritableInput::for_element(&target.field).unwrap();
            password.write("demo-test").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(450));
            assert!(get_window_title(hwnd).starts_with("LiteWardenPair:17:9:"));
        }
    }

    #[test]
    #[ignore = "在独立 Chrome 打开 tests/fixtures/password-step.html，设置 LW_TEST_HWND 为窗口十进制句柄"]
    fn isolated_chrome_password_probe() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        assert!(get_window_title(hwnd).starts_with("LiteWardenPasswordStep:0:13"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let by_name = |name: &str| {
                let filter = uia
                    .CreatePropertyCondition(UIA_NamePropertyId, &VARIANT::from(name))
                    .unwrap();
                let edit = root.FindFirst(TreeScope_Descendants, &filter).unwrap();
                assert!(protected_field(&edit));
                WritableInput::for_element(&edit).unwrap()
            };
            let empty = by_name("Password");
            let occupied = by_name("Occupied");
            assert_eq!(occupied.write_empty_password("reject"), Err("密码框已有内容"));
            empty.write_empty_password("demo-test").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(450));
            assert!(get_window_title(hwnd).starts_with("LiteWardenPasswordStep:9:13"));
            assert_eq!(empty.write_empty_password("reject"), Err("密码框已有内容"));
        }
    }

    // 仅操作测试线程自己的隐藏 EDIT，不使用系统前台、剪贴板或真实输入。
    #[test]
    #[ignore = "需要 Windows 桌面会话和 UI Automation"]
    fn protected_edit_accepts_direct_fill() {
        use windows::Win32::System::Com::*;
        use windows::Win32::UI::WindowsAndMessaging::*;
        use windows::core::w;

        unsafe {
            let edit = |style| {
                CreateWindowExW(
                    WS_EX_NOACTIVATE,
                    w!("EDIT"),
                    w!(""),
                    WS_POPUP | WINDOW_STYLE(style),
                    0,
                    0,
                    240,
                    40,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
            };
            let username = edit(0);
            let hwnd = edit(ES_PASSWORD as u32);
            let username_handle = username.0 as isize;
            let handle = hwnd.0 as isize;
            let worker = std::thread::spawn(move || {
                CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
                {
                    let uia: IUIAutomation =
                        CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
                    let input = uia.ElementFromHandle(HWND(handle as _)).unwrap();
                    assert!(protected_field(&input));
                    let first = uia.ElementFromHandle(HWND(username_handle as _)).unwrap();
                    let mut filled = FilledInputs {
                        hwnd: HWND(username_handle as _),
                        first: first.clone(),
                        password: None,
                    };
                    assert!(filled.contains(&uia, &first));
                    assert!(!filled.contains(&uia, &input));
                    WritableInput::for_element(&input)
                        .unwrap()
                        .write("demo-test")
                        .unwrap();
                    filled.password = Some(input);
                    let refocused = uia.ElementFromHandle(HWND(handle as _)).unwrap();
                    assert!(filled.contains(&uia, &refocused));
                }
                CoUninitialize();
            });
            let mut msg = MSG::default();
            while !worker.is_finished() {
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    DispatchMessageW(&msg);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let length = GetWindowTextLengthW(hwnd);
            DestroyWindow(hwnd).unwrap();
            DestroyWindow(username).unwrap();
            worker.join().unwrap();
            assert_eq!(length, 9);
        }
    }

    #[test]
    fn embedded_matches_follow_the_saved_destination_and_port() {
        let page = Url::parse("https://portal.example.org/login").unwrap();
        for raw in [
            "https://auth.example.net/form",
            "https://portal.example.org:8443/frame",
        ] {
            let input = Url::parse(raw).unwrap();
            assert_eq!(
                match_site(&page, &input, |url| (url == &input)
                    .then_some(PopupPortMatch::Same)),
                Some(Match::Direct)
            );
            assert_eq!(
                match_site(&page, &input, |url| (url == &page)
                    .then_some(PopupPortMatch::Same)),
                Some(Match::OuterPage)
            );
            assert_eq!(match_site(&page, &input, |_| None), None);
        }
        let same = page.join("/embed").unwrap();
        assert_eq!(
            match_site(&page, &same, |url| (url == &page)
                .then_some(PopupPortMatch::Same)),
            Some(Match::Direct)
        );
    }

    #[test]
    fn same_port_precedes_favorite_on_different_port() {
        let page = Url::parse("https://portal.example.org/login").unwrap();
        let different = match_site(&page, &page, |_| Some(PopupPortMatch::Different)).unwrap();
        assert!(different.other_port());
        assert!((Match::Direct, true) < (different, false));
        let frame = page.join("/frame").unwrap();
        assert_eq!(
            match_site(&page, &frame, |u| Some(if u == &page {
                PopupPortMatch::Same
            } else {
                PopupPortMatch::Different
            })),
            Some(Match::Direct)
        );
    }

    #[test]
    fn title_suggestions_rank_after_all_url_matches() {
        let exact = Match::Smart(std::cmp::Reverse(480));
        let brand = Match::Smart(std::cmp::Reverse(320));
        assert!(Match::OuterOtherPort < exact);
        assert!(exact < brand);
    }

    #[test]
    fn rejects_ambiguous_fields() {
        assert_eq!(classify(false, "请输入ABC号"), Some(Field::Username));
        assert_eq!(classify(false, "搜索 ABC 号"), None);
        assert_eq!(classify(true, ""), Some(Field::Password));
        assert_eq!(
            classify(true, "Password forgotPassword"),
            Some(Field::Password)
        );
        assert_eq!(classify(true, "密码"), Some(Field::Password));
        assert_eq!(classify(true, "OTP"), None);
        assert_eq!(classify(false, "密码"), None);
        assert_eq!(classify(false, "Email or phone"), Some(Field::Username));
        assert_eq!(classify(false, "登录账号"), Some(Field::Username));
        for (password, label) in [
            (true, "确认新密码"),
            (true, "Confirm password"),
            (false, "Search account"),
            (false, "验证码"),
            (false, "Password"),
            (false, ""),
        ] {
            assert_eq!(classify(password, label), None);
        }
    }

    #[test]
    fn semantic_metadata_uses_only_explicit_field_purpose() {
        assert_eq!(
            semantic_hint("required=true;autocomplete=section-a email"),
            "email"
        );
        assert_eq!(semantic_hint("type=text;inputmode=email"), "email");
        assert_eq!(semantic_hint("autocomplete=list;description=email"), "");
        assert_eq!(semantic_hint("autocomplete=one-time-code"), "one-time-code");
    }

    #[test]
    fn requires_https_document_and_matching_omnibox() {
        let page = Url::parse("https://www.example.org/login").unwrap();
        assert!(address_matches(&page, "example.org/login"));
        for bar in [
            "example.org.evil.org",
            "example.org:8443",
            "http://example.org",
            "https://example.org@evil.org",
        ] {
            assert!(!address_matches(&page, bar));
        }
        assert!(!address_matches(
            &Url::parse("http://example.org").unwrap(),
            "example.org"
        ));
    }
}
