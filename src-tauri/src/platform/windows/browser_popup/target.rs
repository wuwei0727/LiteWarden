mod otp;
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
    GetForegroundWindow, GetWindowThreadProcessId, STATE_SYSTEM_PROTECTED, STATE_SYSTEM_READONLY,
};
use windows::core::{BSTR, PCWSTR, VARIANT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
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

fn protected_field(element: &IUIAutomationElement) -> bool {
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

fn field_kind(element: &IUIAutomationElement) -> Result<Field, &'static str> {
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

fn value_pattern(element: &IUIAutomationElement) -> Option<IUIAutomationValuePattern> {
    unsafe { element.GetCurrentPatternAs(UIA_ValuePatternId).ok() }
}

fn same(uia: &IUIAutomation, a: &IUIAutomationElement, b: &IUIAutomationElement) -> bool {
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
fn address_matches(page: &Url, address: &str) -> bool {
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
fn address_bar(uia: &IUIAutomation, root: &IUIAutomationElement) -> Option<IUIAutomationElement> {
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
                            && !input.CurrentHasKeyboardFocus().ok()?.as_bool()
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
}

// 只保留刚写入的控件引用，不读取密码框内容，也不保留候选账号或网址。
pub(super) struct FilledInputs {
    hwnd: HWND,
    first: IUIAutomationElement,
    password: Option<IUIAutomationElement>,
}

impl FilledInputs {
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

    pub fn browser_window() -> Option<(HWND, u32)> {
        unsafe {
            let hwnd = GetForegroundWindow();
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let (exe, _) = query_process_image(pid)?;
            matches!(
                exe.to_ascii_lowercase().as_str(),
                "chrome.exe" | "msedge.exe"
            )
            .then_some((hwnd, pid))
        }
    }

    pub fn capture(
        uia: &IUIAutomation,
        hwnd: HWND,
        pid: u32,
        trace: &mut super::Attempt,
        previous: &[(Target, String)],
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
            } else {
                target.registration = previous
                    .iter()
                    .rev()
                    .find(|(old, _)| target.same_registration_field(uia, old))
                    .and_then(|(old, _)| old.registration.clone());
                target.registration = target.detect_registration(uia)?;
                if target.registration.is_none() {
                    usual_kind?;
                }
            }
            target.validate(uia)?;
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
    pub fn layout(&self, uia: &IUIAutomation) -> Layout {
        let mut parents = Vec::new();
        let content = unsafe {
            if let Ok(walker) = uia.RawViewWalker() {
                let mut node = self.field.clone();
                for _ in 0..16 {
                    let Ok(parent) = walker.GetParentElement(&node) else {
                        break;
                    };
                    if parent.CurrentControlType().ok() == Some(UIA_DocumentControlTypeId) {
                        break;
                    }
                    if let Ok(rect) = parent.CurrentBoundingRectangle() {
                        let semantic = parent
                            .CurrentAriaRole()
                            .is_ok_and(|s| s.to_string().eq_ignore_ascii_case("form"));
                        parents.push((rect, semantic));
                    }
                    node = parent;
                }
            }
            self.docs
                .last()
                .and_then(|d| d.CurrentBoundingRectangle().ok())
                .filter(|r| r.left < r.right && r.top < r.bottom)
        };
        let mut layout = Layout::new(
            self.rect,
            content,
            &parents,
            Self::layout_controls(uia, &self.docs[0]).unwrap_or_default(),
        );
        // 外层控件只参与避让，不能作为内层表单的成员。
        if self.docs.len() > 1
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
    fn find_pair(&self, uia: &IUIAutomation) -> Result<IUIAutomationElement, &'static str> {
        let edits = self.form_edits(uia).ok_or("无法检查当前表单")?;
        let index = edits
            .iter()
            .position(|e| same(uia, e, &self.field))
            .ok_or("账号框不在可见表单中")?;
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
        if pos != index + 1 {
            return Err("密码框未紧随账号框");
        }
        if edits
            .iter()
            .enumerate()
            .any(|(i, e)| i != index && field_kind(e) == Ok(Field::Username))
        {
            return Err("同一表单含多个账号框");
        }
        self.check_login_pair(input)?;
        if field_kind(input)? != Field::Password {
            return Err("目标未识别为密码框");
        }
        let rect = unsafe { input.CurrentBoundingRectangle() }.map_err(|_| "密码框位置不可读")?;
        if rect.top < self.rect.bottom
            || rect.top - self.rect.bottom > 4 * (self.rect.bottom - self.rect.top)
            || rect.left >= self.rect.right
            || rect.right <= self.rect.left
        {
            return Err("账号和密码框位置不相邻");
        }
        Ok(input.clone())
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

    pub fn validate(&self, uia: &IUIAutomation) -> Result<(), &'static str> {
        unsafe {
            if GetForegroundWindow() != self.hwnd
                || !uia
                    .GetFocusedElement()
                    .is_ok_and(|f| same(uia, &f, &self.field))
            {
                return Err("窗口或输入焦点已变化");
            }
        }
        self.validate_page()
    }

    pub fn validate_page(&self) -> Result<(), &'static str> {
        unsafe {
            if self.field.CurrentBoundingRectangle().ok() != Some(self.rect) {
                return Err("输入框位置已变化或不可读");
            }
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

    pub fn checked_input(&self, uia: &IUIAutomation, kind: Field) -> Option<WritableInput> {
        let input = if self.kind == kind {
            if kind == Field::Password && self.detect_registration(uia).ok()?.is_some() {
                return None;
            }
            &self.field
        } else {
            let pair = self.pair.as_ref()?;
            if !same(uia, pair, &self.find_pair(uia).ok()?) {
                return None;
            }
            pair
        };
        let pattern = WritableInput::for_element(input)?;
        if !self.same_documents(uia, input) || field_kind(input).ok()? != kind || !self.current(uia)
        {
            return None;
        }
        Some(pattern)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
