pub(crate) mod quick;
mod otp;
mod metadata;
pub(super) mod bridge;
use super::identity::Kind;
mod registration;
pub(super) const REVEAL_UNVERIFIED: &str = "明文登录框与原账号或密码框不一致";
pub(super) const DOCUMENT_PENDING: &str = "页面或嵌入页来源暂不可读";
const REVEAL_NEEDS_PAIR: &str = "明文密码框缺少原登录控件配对或明确注册信息";
#[path = "password_receipt.rs"]
mod receipt;
pub(super) use receipt::PasswordReceipt;

use super::super::window_probe::{
    get_window_title, is_target_elevated_above_self, query_process_image,
};
use super::layout::Layout;
use super::probe;
use litewarden_core::{
    matcher::{is_browser_executable, PopupPortMatch, browser_popup_match, popup_title_score, strip_browser_title_suffix},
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

// 有些浏览器只公开示例地址作为控件名称。只判断完整标签，不读取输入值。
fn semantic_label(label: &str) -> &str {
    let Some((local, domain)) = label.trim().split_once('@') else { return label };
    if !local.is_empty() && local.chars().all(|c| c.is_alphanumeric() || ".+-_".contains(c))
        && domain.contains('.') && domain.split('.').all(|part| {
            !part.is_empty() && !part.starts_with('-') && !part.ends_with('-')
                && part.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
    {
        "email"
    } else {
        label
    }
}

#[test]
fn standalone_address_labels_are_email_fields() {
    for label in ["name@example.com", "user+test@sub.example.org", " 名字@例子.测试 "] {
        assert_eq!(semantic_label(label), "email");
        assert_eq!(classify(false, semantic_label(label)), Some(Field::Username));
    }
    for label in ["@user", "user@host", "user@@a.test", "u@a..test", "OTP sent to a@b.test",
        "搜索 a@b.test", "Confirm password", "Phone Number"] {
        assert_eq!(semantic_label(label), label);
    }
}

fn email_hint(hint: &str) -> bool {
    ["email", "e-mail", "邮箱", "电子邮件", "邮件地址"]
        .iter()
        .any(|word| hint.contains(word))
}

// UIA 将标签、说明、自动化 ID 和 ARIA 角色拼在一起。先排除非登录用途，
// 避免邮箱、手机号等字样先被身份信息分支接管。
fn unrelated_input(hint: &str) -> bool {
    let lower = hint.to_ascii_lowercase();
    lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|word|
        matches!(word, "search" | "searchbox" | "filter" | "newsletter" | "subscribe" | "coupon" | "recipient"))
        || ["搜索", "查询", "筛选", "订阅", "收件人", "优惠码", "searchinput", "searchfield",
            "searchbox", "searchquery", "search by", "filter by", "mailing list"]
            .iter().any(|word| lower.contains(word))
}

#[test]
#[ignore = "只读检查指定浏览器窗口的多行编辑器，不切换焦点"]
fn visible_multiline_editors_are_not_logins() {
    use windows::Win32::System::Com::*;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia = super::super::browser_url::automation().unwrap();
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let root = uia.ElementFromHandle(hwnd).unwrap();
        let mut checked = 0;
        for doc in controls(&uia, &root, UIA_DocumentControlTypeId).unwrap() {
            if document_url(&doc).is_none_or(|url| url.origin().ascii_serialization() != std::env::var("LW_PUBLIC_ORIGIN").unwrap()) {
                continue;
            }
            for field in controls(&uia, &doc, UIA_EditControlTypeId).unwrap() {
                if field.CurrentIsOffscreen().unwrap().as_bool()
                    || !field.CurrentAriaProperties().unwrap().to_string().split(';').any(|p| p.trim() == "multiline=true") {
                    continue;
                }
                let kind = classify_focus(&field).resolved;
                println!("multiline field classification: {kind:?}");
                assert_eq!(kind, Err(MULTILINE));
                checked += 1;
            }
        }
        assert!(checked > 0, "no visible multiline editor");
    }
}

#[test]
fn search_and_subscription_fields_are_not_login_accounts() {
    for hint in ["Search by email", "手机号筛选", "收件人邮箱", "newsletter email",
        "account searchbox", "userNameFilter filter", "coupon code", "订阅邮箱"] {
        assert!(unrelated_input(hint));
    }
    for hint in ["Login email", "用户名或手机号", "researcher account", "new password", "OTP"] {
        assert!(!unrelated_input(hint));
    }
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

// 批量填写只接受明确的表单或对话框边界，不能把整页的编辑框拼在一起。
fn profile_scope(uia: &IUIAutomation, input: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    unsafe {
        let walker = uia.RawViewWalker().ok()?;
        let mut node = input.clone();
        for _ in 0..32 {
            probe::check().ok()?;
            node = walker.GetParentElement(&node).ok()?;
            if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                break;
            }
            let role = node.CurrentAriaRole().ok()?.to_string().to_ascii_lowercase();
            if matches!(role.as_str(), "form" | "dialog" | "alertdialog") {
                return Some(node);
            }
        }
        None
    }
}

fn region_combo(input: &IUIAutomationElement, kind: Kind) -> bool {
    matches!(kind, Kind::Country | Kind::State | Kind::City)
        && unsafe { input.CurrentControlType() }.ok() == Some(UIA_ComboBoxControlTypeId)
}

fn placeholder(value: &str) -> bool {
    matches!(value.trim().trim_matches('-').trim().to_ascii_lowercase().as_str(),
        "" | "select" | "select..." | "select country" | "select state" | "select city" |
        "select a country" | "请选择" | "请选择国家" | "请选择省份" | "请选择城市")
}

fn select_region(uia: &IUIAutomation, input: &IUIAutomationElement, value: &str, window: HWND) -> Option<()> {
    unsafe {
        if placeholder(value) { return None; }
        let condition = uia.CreatePropertyConditionEx(UIA_NamePropertyId, &VARIANT::from(value.trim()),
            PropertyConditionFlags_IgnoreCase).ok()?;
        struct Expanded(IUIAutomationExpandCollapsePattern);
        impl Drop for Expanded {
            fn drop(&mut self) { unsafe { let _ = self.0.Collapse(); } }
        }
        let mut items = input.FindAll(TreeScope_Descendants, &condition).ok()?;
        let mut _expanded = None;
        if items.Length().ok()? == 0 && GetForegroundWindow() == window {
            let combo = input.GetCurrentPatternAs::<IUIAutomationExpandCollapsePattern>(UIA_ExpandCollapsePatternId).ok()?;
            if combo.CurrentExpandCollapseState().ok()? != ExpandCollapseState_Collapsed { return None; }
            combo.Expand().ok()?;
            _expanded = Some(Expanded(combo));
            for _ in 0..6 {
                std::thread::sleep(std::time::Duration::from_millis(35));
                if GetForegroundWindow() != window { return None; }
                items = input.FindAll(TreeScope_Descendants, &condition).ok()?;
                if items.Length().ok()? > 0 { break; }
            }
        }
        if items.Length().ok()? != 1 { return None; }
        let item = items.GetElement(0).ok()?;
        let kind = item.CurrentControlType().ok()?;
        if (kind != UIA_ListItemControlTypeId && kind != UIA_MenuItemControlTypeId)
            || !item.CurrentIsEnabled().ok()?.as_bool() { return None; }
        let pattern = value_pattern(input)?;
        if !placeholder(&pattern.CurrentValue().ok()?.to_string()) || GetForegroundWindow() != window { return None; }
        item.GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId).ok()?.Select().ok()?;
        for _ in 0..6 {
            if pattern.CurrentValue().ok()?.to_string().trim().eq_ignore_ascii_case(value.trim()) { return Some(()); }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        None
    }
}

#[test]
fn regions_do_not_overwrite_selections() {
    assert!(placeholder("-- Select a country --"));
    assert!(placeholder("请选择省份"));
    assert!(!placeholder("Canada"));
    assert!(!placeholder("江苏省"));
}

fn empty_profile_field(input: &IUIAutomationElement, kind: Kind) -> bool {
    if region_combo(input, kind) {
        return identity_kind(input) == Some(kind)
            && value_pattern(input).and_then(|p| unsafe { p.CurrentValue().ok() })
                .is_some_and(|v| placeholder(&v.to_string()));
    }
    identity_kind(input) == Some(kind) && registration::eligible(input)
        && value_pattern(input).and_then(|p| unsafe { p.CurrentValue().ok() })
            .is_some_and(|v| v.is_empty())
}

pub(super) struct ProfilePlan {
    scope: IUIAutomationElement,
    fields: Vec<(Kind, IUIAutomationElement)>,
}

impl ProfilePlan {
    pub(super) fn labels(&self, profile: &litewarden_core::models::VaultIdentity) -> Vec<&'static str> {
        self.fields.iter().filter_map(|(kind, _)| {
            kind.value(profile).filter(|v| !v.contains('\0')).map(|_| kind.label())
        }).collect()
    }
}

// 仅在焦点已离开原输入框时调用。弹出列表不能授权恢复焦点或写入。
fn account_above(account: RECT, input: RECT) -> bool {
    let height = input.bottom - input.top;
    account.top < account.bottom && account.right > account.left
        && account.left < input.right && account.right > input.left
        && (0..=4 * height).contains(&(input.top - account.bottom))
}

fn verify_readonly_account(value: &str, username: &str) -> Result<(), &'static str> {
    if !username.trim().is_empty() && value.trim() == username.trim() {
        Ok(())
    } else {
        Err("页面显示的账号与所选账号不一致")
    }
}

#[test]
fn readonly_login_needs_a_nearby_matching_account() {
    let rect = |left, top| RECT { left, top, right: left + 150, bottom: top + 35 };
    let input = rect(30, 300);
    assert!(account_above(rect(30, 215), input));
    assert!(!account_above(rect(30, 30), input));
    assert!(!account_above(rect(230, 215), input));
    assert!(!account_above(rect(30, 350), input));
    assert!(verify_readonly_account("user", "user").is_ok());
    assert!(verify_readonly_account("user2", "user").is_err());
    assert!(verify_readonly_account("", "").is_err());
}

fn candidate_list(kind: UIA_CONTROLTYPE_ID) -> bool {
    [UIA_ListControlTypeId, UIA_ListItemControlTypeId, UIA_MenuItemControlTypeId, UIA_MenuControlTypeId].contains(&kind)
}

fn search_focus_allowed(
    kind: UIA_CONTROLTYPE_ID,
    restore: bool,
    in_document: impl FnOnce() -> bool,
) -> bool {
    if !restore {
        return kind != UIA_EditControlTypeId && kind != UIA_ComboBoxControlTypeId;
    }
    (kind == UIA_DocumentControlTypeId || kind == UIA_PaneControlTypeId) && in_document()
}

#[test]
fn showing_search_does_not_authorize_refocusing_or_switching_fields() {
    for kind in [UIA_ButtonControlTypeId, UIA_MenuItemControlTypeId, UIA_ListItemControlTypeId] {
        assert!(search_focus_allowed(kind, false, || false));
        assert!(!search_focus_allowed(kind, true, || true));
    }
    for kind in [UIA_EditControlTypeId, UIA_ComboBoxControlTypeId, UIA_ButtonControlTypeId] {
        assert!(!candidate_list(kind));
    }
    assert!(candidate_list(UIA_ListItemControlTypeId));
    assert!(candidate_list(UIA_MenuItemControlTypeId));
    assert!(!search_focus_allowed(UIA_ComboBoxControlTypeId, false, || true));
    assert!(!search_focus_allowed(UIA_EditControlTypeId, false, || true));
}

#[test]
fn search_only_recovers_from_the_original_page_surface() {
    for kind in [UIA_DocumentControlTypeId, UIA_PaneControlTypeId] {
        assert!(search_focus_allowed(kind, true, || true));
        assert!(!search_focus_allowed(kind, true, || false));
    }
    for kind in [UIA_EditControlTypeId, UIA_ButtonControlTypeId, UIA_ListItemControlTypeId] {
        assert!(!search_focus_allowed(kind, true, || true));
    }
}

fn identity_kind(element: &IUIAutomationElement) -> Option<Kind> {
    if protected_field(element) {
        return None;
    }
    identity_from_hint(element, &input_hint(element))
}

fn identity_from_hint(element: &IUIAutomationElement, hint: &str) -> Option<Kind> {
    if otp::hint(hint) != otp::Hint::Other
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
    if hint.ends_with(" phone") { return Some(Kind::Phone); }
    if hint.ends_with(" email") { return Some(Kind::Email); }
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

// 只在探测验证码时放宽控件类型。后续必须通过同文档、布局及验证器说明检查。
pub(super) fn probe_kind(e: &IUIAutomationElement) -> Result<Field, &'static str> {
    probe_with_kind(e, field_kind(e))
}

pub(super) struct Classification {
    pub usual: Result<Field, &'static str>,
    pub(super) resolved: Result<Field, &'static str>,
}

pub(super) fn classify_focus(field: &IUIAutomationElement) -> Classification {
    let usual_kind = probe_kind(field);
    let resolved = usual_kind
        .map(|kind| {
            if kind == Field::Username && registration::revealed_candidate(field) {
                Field::Password
            } else {
                kind
            }
        })
        .or_else(|error| {
            if !matches!(error, RESET_CODE | MULTILINE) && (protected_field(field) || registration::revealed_candidate(field))
                && {
                    let hint = input_hint(field);
                    otp::hint(&hint) == otp::Hint::Other || registration::signup_field(&hint, true)
                }
                && registration::eligible(field)
            {
                Ok(Field::Password)
            } else {
                Err(error)
            }
        });
    Classification { usual: usual_kind, resolved }
}

fn probe_with_kind(e: &IUIAutomationElement, result: Result<Field, &'static str>) -> Result<Field, &'static str> {
    if !matches!(result, Err("未识别为登录账号或密码框" | "焦点不是标准编辑框")) {
        return result;
    }
    unsafe {
        let custom = e.CurrentControlType().ok() != Some(UIA_EditControlTypeId);
        if custom && (!e.CurrentAriaRole().is_ok_and(|v| v.to_string().eq_ignore_ascii_case("textbox"))
            || !e.CurrentIsEnabled().is_ok_and(|v| v.as_bool())
            || !e.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
            || !e.CurrentIsKeyboardFocusable().is_ok_and(|v| v.as_bool())
            || WritableInput::for_element(e).is_none()) {
            return result;
        }
        if protected_field(e) || registration::revealed_candidate(e) { return result; }
        let label = input_hint(e);
        if registration::reset_code(&label) { return Err(RESET_CODE); }
        if unrelated_input(&label) { return result; }
        let Ok(rect) = e.CurrentBoundingRectangle() else { return result };
        if otp::wide_candidate(rect, &label)
            || (custom && matches!(otp::hint(&label), otp::Hint::Authenticator | otp::Hint::Manual)) {
            return Ok(Field::Totp);
        }
    }
    result
}

const MULTILINE: &str = "多行编辑框不参与登录填充";
const RESET_CODE: &str = "重置代码不参与自动填充";

pub(super) fn field_kind(element: &IUIAutomationElement) -> Result<Field, &'static str> {
    field_with_hint(element, None)
}

fn field_with_hint(element: &IUIAutomationElement, known: Option<String>) -> Result<Field, &'static str> {
    unsafe {
        let control = element.CurrentControlType().ok();
        let combo = control == Some(UIA_ComboBoxControlTypeId);
        if !combo && control != Some(UIA_EditControlTypeId) {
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
        let hint = known.unwrap_or_else(|| input_hint(element));
        if hint == MULTILINE { return Err(MULTILINE); }
        if registration::reset_code(&hint) {
            return Err(RESET_CODE);
        }
        if !protected_field(element) && unrelated_input(&hint) {
            return Err("搜索、筛选或非登录用途输入框");
        }
        // Chrome 将带 datalist 的账号框公开为组合框。排除普通下拉框和非账号字段。
        if combo {
            if !protected_field(element) && (classify(false, &hint) == Some(Field::Username)
                || registration::signup_field(&hint, false))
                && element.GetCurrentPatternAs::<IUIAutomationTextPattern>(UIA_TextPatternId).is_ok()
            {
                return Ok(Field::Username);
            }
            return Err("组合框不是可编辑账号框");
        }
        if !protected_field(element) && registration::signup_field(&hint, false) {
            return Ok(Field::Username);
        }
        if !protected_field(element) && let Some(k) = identity_from_hint(element, &hint) {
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
                    && otp::possible_digit(element, &hint) =>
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
    let mut fallback = "";
    for (key, value) in properties.split(';').filter_map(|part| part.trim().split_once('=')) {
        if key == "autocomplete" {
            if let Some(role) = metadata::autocomplete_role(value) { return role; }
        } else if matches!(key, "type" | "inputtype" | "inputmode")
            && matches!(value, "email" | "username" | "new-password" | "current-password" | "one-time-code" | "search")
        {
            fallback = value;
        }
    }
    fallback
}

fn input_hint(element: &IUIAutomationElement) -> String {
    let mut hint = uia_hint(element);
    if hint == MULTILINE { return hint; }
    if let Some(role) = metadata::supplement(element, &hint) {
        hint.push(' ');
        hint.push_str(if role == "tel" { "phone" } else { role });
    }
    hint
}

// 聊天、评论等编辑器的控件 ID 也可能带有 mobile 或 account。
// 先判定结构，避免把这些片段或输入提示当成账号、密码或动态码。
fn multiline_editor(properties: &str) -> bool {
    properties.split(';').filter_map(|p| p.split_once('=')).any(|(key, value)| {
        key.trim().eq_ignore_ascii_case("multiline") && value.trim().eq_ignore_ascii_case("true")
    })
}

fn uia_hint(element: &IUIAutomationElement) -> String {
    unsafe {
        let properties = element.CurrentAriaProperties().unwrap_or_default().to_string();
        if multiline_editor(&properties) { return MULTILINE.to_owned(); }
        let name = element.CurrentName().unwrap_or_default().to_string();
        let label = element.CurrentLabeledBy().and_then(|l| l.CurrentName()).unwrap_or_default().to_string();
        format!(
            "{} {} {} {} {} {} {}",
            semantic_label(&label),
            element.CurrentLocalizedControlType().unwrap_or_default(),
            semantic_hint(&properties.to_ascii_lowercase()),
            semantic_label(&name),
            element.CurrentAutomationId().unwrap_or_default(),
            semantic_label(&element.CurrentHelpText().unwrap_or_default().to_string()),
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

fn browser_dialog(uia: &IUIAutomation, root: &IUIAutomationElement, focus: &IUIAutomationElement) -> bool {
    unsafe {
        let Ok(walker) = uia.RawViewWalker() else { return false };
        let mut node = focus.clone();
        let mut child_window = false;
        for _ in 0..16 {
            if same(uia, &node, root) { return child_window; }
            let Ok(kind) = node.CurrentControlType() else { return false };
            if kind == UIA_DocumentControlTypeId { return false; }
            child_window |= kind == UIA_WindowControlTypeId;
            let Ok(parent) = walker.GetParentElement(&node) else { return false };
            node = parent;
        }
        false
    }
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
            probe::check().ok()?;
            node = walker.GetParentElement(&node).ok()?;
            if same(uia, &node, root) {
                strip_app_shell(&mut docs);
                return (!docs.is_empty()).then_some(docs);
            }
            if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                docs.push(node.clone());
            }
        }
        None
    }
}

// Electron 的 webview 可位于应用自定义协议文档中。仅剥离最外层应用外壳，
// 不查找“任意一个 HTTPS 祖先”，远程网页之间的完整来源链必须保留。
fn app_shell(url: &Url) -> bool {
    url.has_host() && url.username().is_empty() && url.password().is_none()
        && !matches!(url.scheme(), "http" | "https" | "ws" | "wss" | "ftp" | "file"
            | "blob" | "data" | "about" | "javascript" | "chrome" | "chrome-extension"
            | "moz-extension" | "edge" | "resource" | "view-source")
}

fn strip_app_shell(docs: &mut Vec<IUIAutomationElement>) {
    if docs.len() < 2 { return; }
    let outer = docs.last().unwrap();
    if !renderer(outer) || !raw_document_url(outer).is_some_and(|url| app_shell(&url)) {
        return;
    }
    let mut end = docs.len() - 1;
    let wrapper = &docs[end - 1];
    if end > 1 && raw_document_url(wrapper).is_none() {
        // Chromium 的无地址 webview 容器与内容文档重合，且自身没有 ValuePattern。
        let inner = &docs[end - 2];
        unsafe {
            if !renderer(wrapper) || value_pattern(wrapper).is_some()
                || !wrapper.CurrentBoundingRectangle().is_ok_and(|r| {
                    r.right > r.left && r.bottom > r.top && inner.CurrentBoundingRectangle().ok() == Some(r)
                }) { return; }
        }
        end -= 1;
    }
    if renderer(&docs[end - 1]) && document_url(&docs[end - 1]).is_some() {
        docs.truncate(end);
    }
}

#[test]
fn remote_documents_are_never_application_shells() {
    for raw in ["https://example.test/", "http://localhost/", "file:///app", "about:blank",
        "blob:https://example.test/uuid", "data:text/html,test", "chrome-extension://id/app"] {
        assert!(!app_shell(&Url::parse(raw).unwrap()));
    }
    assert!(app_shell(&Url::parse("custom-ui://app/main").unwrap()));
}

#[test]
#[ignore = "只读核对指定宿主窗口内的测试网页，不获取输入值"]
fn live_embedded_login() {
    use windows::Win32::System::Com::*;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let expected = std::env::var("LW_TEST_HOST").unwrap();
        let root = uia.ElementFromHandle(hwnd).unwrap();
        let cond = uia.CreatePropertyCondition(UIA_IsPasswordPropertyId, &VARIANT::from(true)).unwrap();
        let fields = root.FindAll(TreeScope_Descendants, &cond).unwrap();
        for i in 0..fields.Length().unwrap() {
            let field = fields.GetElement(i).unwrap();
            if field.CurrentIsOffscreen().unwrap().as_bool() { continue; }
            let Some(chain) = documents(&uia, &root, &field) else { continue };
            if !chain.first().and_then(document_url).is_some_and(|url| url.host_str() == Some(&expected)) { continue; }
            assert!(web_field(&uia, &root, &field));
            assert!(!allows_visual(&uia, &root));
            assert_eq!(field_kind(&field), Ok(Field::Password));
            assert!(verified_site(&uia, &root, &chain).is_some());
            let (page, _) = document_pair(&chain).expect("unverified document chain");
            assert!(web_source(&uia, &root, &chain, &page).is_some());
            assert!(web_source(&uia, &root, &chain, &Url::parse("https://unrelated.invalid/").unwrap()).is_none());
            return;
        }
        panic!("no visible password field for test host");
    }
}

#[test]
#[ignore = "只读检查指定窗口的注册表单，不读取输入内容"]
fn live_signup_fields() {
    use windows::Win32::System::Com::*;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let expected = std::env::var("LW_TEST_HOST").unwrap();
        let root = uia.ElementFromHandle(hwnd).unwrap();
        let cond = uia.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_EditControlTypeId.0)).unwrap();
        let fields = root.FindAll(TreeScope_Descendants, &cond).unwrap();
        let mut seen = (false, false);
        for i in 0..fields.Length().unwrap() {
            let field = fields.GetElement(i).unwrap();
            if field.CurrentIsOffscreen().unwrap().as_bool() { continue; }
            let Some(docs) = documents(&uia, &root, &field) else { continue };
            if !docs.first().and_then(document_url).is_some_and(|url| url.host_str() == Some(&expected)) { continue; }
            let (page, input_page) = checked_document_pair(&docs, false).unwrap();
            let bar = web_source(&uia, &root, &docs, &page).expect("unverified web source");
            let classification = classify_focus(&field);
            let kind = classification.resolved.unwrap();
            let mut target = Target {
                hwnd, root: root.clone(), page, input_page, kind, docs, bar,
                rect: field.CurrentBoundingRectangle().unwrap(), field,
                registration: None, codes: None, pair: None, paired_username: None, verified_pair: None,
            };
            if kind == Field::Username && identity_kind(&target.field) == Some(Kind::Phone) {
                assert!(target.profile_contact(&uia, Kind::Phone));
                target.kind = Field::Identity(Kind::Phone);
                assert_eq!(target.signup_account(&uia), Some("phone"));
                println!("registration phone");
                continue;
            }
            match kind {
                Field::Username => {
                    assert!(target.signup_account(&uia).is_some());
                    assert!(target.find_pair(&uia).is_err());
                    println!("registration account");
                    seen.0 = true;
                }
                Field::Password => {
                    assert!(target.find_pair(&uia).is_err());
                    assert!(target.detect_registration(&uia).unwrap().is_some());
                    println!("registration password");
                    seen.1 = true;
                }
                _ => {}
            }
        }
        assert_eq!(seen, (true, true));
    }
}

#[test]
#[ignore = "仅在隔离的本地注册和重置测试页面写入虚构数据"]
fn isolated_signup_password() {
    use windows::Win32::System::Com::*;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let pid = uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() as u32;
        let target = Target::capture(
            &uia, hwnd, pid, &mut Default::default(), std::iter::empty(), None, None,
        ).unwrap();
        assert_eq!(target.page, target.input_page);
        let target = match target.page.as_str() {
            "https://lw-second.test/enroll" => {
                assert_eq!(target.signup_account(&uia), Some("email"));
                assert!(target.pair.is_none());
                target.checked_input(&uia, Field::Username).unwrap().write("demo@example.test").unwrap();
                let edits = target.form_edits(&uia).unwrap();
                let password = edits.iter().find(|e| protected_field(e)).unwrap();
                assert!(target.same_documents(&uia, password));
                password.SetFocus().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                let next = Target::capture(
                    &uia, hwnd, pid, &mut Default::default(), std::iter::empty(), None, None,
                ).unwrap();
                assert_eq!(next.page, target.page);
                assert_eq!(next.input_page, target.input_page);
                next
            }
            "https://lw-regression.test/enroll" => {
                assert!(target.pair.is_none());
                assert_eq!(target.bundle_kind(&uia).as_deref(), Some("single"));
                target.start_bundle(&uia, "email", "demo@example.test", "").unwrap()
            }
            "https://lw-regression.test/reset-password" | "https://lw-second.test/reset-password" => target,
            _ => panic!("unexpected fixture"),
        };
        assert!(target.check_login_pair(&target.field).is_err());
        target.validate(&uia).unwrap();
        target.registration_input(&uia, false).unwrap().write("demo-test").unwrap();
    }
}

fn document_pair(docs: &[IUIAutomationElement]) -> Option<(Url, Url)> {
    checked_document_pair(docs, false).ok()
}

#[test]
#[ignore = "只读验证指定浏览器窗口中嵌入登录框的来源，不读取账号或密码"]
fn live_browser_login_picker() {
    use windows::Win32::System::Com::*;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let expected = std::env::var("LW_TEST_HOST").unwrap();
        let receiver = std::env::var("LW_TEST_RECEIVER").unwrap();
        let root = uia.ElementFromHandle(hwnd).unwrap();
        let cond = uia.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_EditControlTypeId.0)).unwrap();
        let fields = root.FindAll(TreeScope_Descendants, &cond).unwrap();
        let mut seen = Vec::new();
        for i in 0..fields.Length().unwrap() {
            let field = fields.GetElement(i).unwrap();
            let Some(chain) = documents(&uia, &root, &field) else { continue };
            if !chain.first().and_then(document_url).is_some_and(|url| url.host_str() == Some(&receiver)) { continue; }
            let mut chain = chain;
            normalize_login_chain(&uia, &mut chain);
            let (page, input) = checked_document_pair(&chain, true).expect("picker rejected frame");
            assert_eq!(page.host_str(), Some(expected.as_str()));
            assert_eq!(input.host_str(), Some(receiver.as_str()));
            assert!(document_pair(&chain).is_none());
            let kind = classify_focus(&field).resolved.expect("login field");
            let target = Target {
                hwnd, page, input_page: input, kind, rect: field.CurrentBoundingRectangle().unwrap(),
                root: root.clone(), docs: chain, bar: address_bar(&uia, &root).expect("browser address bar"),
                field, registration: None, codes: None, pair: None, paired_username: None, verified_pair: None,
            };
            target.validate_page().expect("verify address bar and document origins");
            assert!(target.same_documents(&uia, &target.field));
            if kind == Field::Password {
                assert!(target.detect_registration(&uia).unwrap().is_none());
            }
            let _ = target.layout(&uia);
            eprintln!("verified {kind:?} field, address bar, document identity and popup layout");
            seen.push(kind);
        }
        assert!(seen.contains(&Field::Username) && seen.contains(&Field::Password), "{seen:?}");
    }
}

// Chromium exposes the iframe element and its actual document as two UIA Documents.
// Only collapse a URL-less container with exactly one coextensive, verified document child.
fn normalize_login_chain(uia: &IUIAutomation, docs: &mut Vec<IUIAutomationElement>) {
    if docs.len() < 3 { return; }
    unsafe {
        let Ok(walker) = uia.RawViewWalker() else { return };
        for i in (1..docs.len() - 1).rev() {
            let wrapper = &docs[i];
            let inner = &docs[i - 1];
            if value_pattern(wrapper).is_some() || raw_document_url(wrapper).is_some() { continue; }
            let Ok(framework) = wrapper.CurrentFrameworkId() else { continue };
            if !matches!(framework.to_string().as_str(), "Chrome" | "Chromium" | "Edge")
                || !inner.CurrentFrameworkId().is_ok_and(|id| id == framework)
                || !wrapper.CurrentAriaRole().is_ok_and(|role| role.to_string() == "document")
                || !wrapper.CurrentBoundingRectangle().is_ok_and(|r| {
                    r.right > r.left && r.bottom > r.top && inner.CurrentBoundingRectangle().ok() == Some(r)
                })
                || !walker.GetFirstChildElement(wrapper).is_ok_and(|child| same(uia, &child, inner))
                || !walker.GetLastChildElement(wrapper).is_ok_and(|child| same(uia, &child, inner))
                || document_url(inner).is_none()
            { continue; }
            docs.remove(i);
        }
    }
}

fn checked_document_pair(docs: &[IUIAutomationElement], login_picker: bool) -> Result<(Url, Url), &'static str> {
    let outer = docs.last().ok_or(DOCUMENT_PENDING)?;
    let page = validate_document_url(raw_document_url(outer))?;
    let input = if docs.len() == 1 { page.clone() } else {
        validate_document_url(raw_document_url(&docs[0]))?
    };
    let parents = docs.iter().skip(1).take(docs.len().saturating_sub(2)).map(document_url);
    let allowed = if login_picker && page.origin() != input.origin() {
        login_frame_chain(&page, &input, parents)
    } else {
        trusted_frame_chain(&page, &input, parents)
    };
    allowed
        .then_some((page, input)).ok_or("拒绝跨域或来源不明的嵌入登录页")
}

fn trusted_frame_chain(page: &Url, input: &Url, mut parents: impl Iterator<Item = Option<Url>>) -> bool {
    page.scheme() == "https" && page.origin() == input.origin()
        && parents.all(|parent| parent.is_some_and(|url| url.origin() == page.origin()))
}

// 仅允许浏览器登录框显示同站候选，仍需用户点选。
fn login_frame_chain(page: &Url, input: &Url, mut parents: impl Iterator<Item = Option<Url>>) -> bool {
    fn site(url: &Url) -> Option<&str> {
        if url.scheme() != "https" || url.port().is_some() || !url.username().is_empty() || url.password().is_some() {
            return None;
        }
        let host = url.domain()?;
        if !psl::suffix(host.as_bytes())?.is_known() { return None; }
        psl::domain_str(host)
    }
    let Some(base) = site(page) else { return false };
    site(input) == Some(base) && parents.all(|parent| {
        parent.as_ref().and_then(site) == Some(base)
    })
}

#[test]
fn login_picker_only_accepts_verified_sibling_frames() {
    let url = |s| Url::parse(s).unwrap();
    let page = url("https://wx.mail.qq.com/login/loginpage");
    let input = url("https://graph.qq.com/connect/");
    assert!(login_frame_chain(&page, &input, std::iter::empty()));
    assert!(!trusted_frame_chain(&page, &input, std::iter::empty()));
    let page = url("https://portal.example.co.uk");
    let input = url("https://auth.example.co.uk");
    assert!(login_frame_chain(&page, &input, [Some(url("https://id.example.co.uk"))].into_iter()));
    assert!(!login_frame_chain(&page, &input, [None].into_iter()));
    for bad in ["https://evil.co.uk", "https://example.co.uk.evil.com", "http://auth.example.co.uk",
        "https://auth.example.co.uk:8443", "https://user@auth.example.co.uk", "https://127.0.0.1"] {
        assert!(!login_frame_chain(&page, &url(bad), std::iter::empty()));
        assert!(!login_frame_chain(&page, &input, [Some(url(bad))].into_iter()));
    }
    assert!(!login_frame_chain(&url("https://a.github.io"), &url("https://b.github.io"), std::iter::empty()));
}

fn adjacent_login_fields(a: RECT, p: RECT) -> bool {
    let h = (a.bottom - a.top).min(p.bottom - p.top);
    if h <= 0 || a.right <= a.left || p.right <= p.left { return false; }
    let vertical = p.top >= a.bottom && p.top - a.bottom <= 4 * (a.bottom - a.top)
        && p.left < a.right && p.right > a.left;
    let horizontal = p.left >= a.right && p.left - a.right <= 2 * h
        && a.bottom.min(p.bottom) - a.top.max(p.top) >= (h + 1) / 2;
    vertical || horizontal
}

#[test]
fn login_geometry_requires_order_and_alignment() {
    let field = |x, y| RECT { left:x, top:y, right:x+180, bottom:y+36 };
    for (x,y,ok) in [(0,48,true),(190,4,true),(180,0,true),(190,25,false),
        (300,0,false),(-190,0,false),(20,0,false),(0,300,false)] {
        assert_eq!(adjacent_login_fields(field(0,0), field(x,y)), ok);
    }
}

#[test]
fn all_frame_origins_must_be_known_and_equal() {
    let page = Url::parse("https://site.test/login").unwrap();
    let other = Url::parse("https://site.test:8443/login").unwrap();
    assert!(trusted_frame_chain(&page, &page, [Some(page.clone())].into_iter()));
    assert!(!trusted_frame_chain(&page, &other, std::iter::empty()));
    assert!(!trusted_frame_chain(&page, &page, [Some(other)].into_iter()));
    assert!(!trusted_frame_chain(&page, &page, [None].into_iter()));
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

// 短信、邮件等不允许自动续填的验证方式同样需要推迟保存。
fn verification_hint(label: &str) -> bool {
    let text = label.to_lowercase();
    let normalized: String = text.chars().filter(|c| c.is_alphanumeric()).collect();
    matches!(otp::hint(&text), otp::Hint::Authenticator | otp::Hint::Manual | otp::Hint::Digit)
        || ["smscode", "emailcode", "短信", "验证码", "校验码", "安全码", "认证码",
            "双因素", "两步验证", "二次验证", "身份验证", "多因素", "令牌", "口令",
            "twofactor", "twostep", "onetime", "multifactor", "authenticationcode",
            "securitycode", "verificationcode", "backupcode", "recoverycode"]
            .iter().any(|term| normalized.contains(term))
        || text.split(|c: char| !c.is_alphanumeric()).any(|part| matches!(part, "mfa" | "2fa" | "otp" | "totp"))
}

// 无输入框的验证页只阻止保存提醒，不据此授权写入。避免把设置页的通行密钥入口当作挑战。
fn challenge_prompt(label: &str) -> bool {
    let s: String = label.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    let has = |terms: &[&str]| terms.iter().any(|t| s.contains(t));
    (has(&["安全密钥", "通行密钥", "安全金钥", "passkey", "securitykey", "webauthn"])
        && has(&["验证", "插入", "触摸", "使用", "登录", "verify", "authenticate", "useyour", "insert", "touch", "signin", "challenge", "failed"]))
        || has(&["请扫码", "扫码登录", "扫描二维码", "扫描此二维码", "请在手机", "在手机上确认",
            "手机确认登录", "批准登录", "等待确认登录", "验证失败请重试", "验证您的身份",
            "使用安全金钥", "安全密钥验证失败", "等待手机确认", "请打开验证器",
            "useapasskey", "useasecuritykey", "verifyitsyou", "checkyourauthenticator",
            "scantheqrcode", "scanthisqrcode", "scanaqrcode", "checkyourphone",
            "approvethesignin", "approvethislogin", "verifyyouridentity", "confirmonyourphone"])
}

fn visible_text_matches(
    uia: &IUIAutomation, doc: &IUIAutomationElement, matches: impl Fn(&str) -> bool,
) -> windows::core::Result<bool> {
    unsafe {
        let text = uia.CreatePropertyCondition(UIA_ControlTypePropertyId,
            &VARIANT::from(UIA_TextControlTypeId.0))?;
        let cache = uia.CreateCacheRequest()?;
        cache.AddProperty(UIA_IsOffscreenPropertyId)?;
        cache.AddProperty(UIA_NamePropertyId)?;
        let items = doc.FindAllBuildCache(TreeScope_Descendants, &text, &cache)?;
        for i in 0..items.Length()?.min(64) {
            let item = items.GetElement(i)?;
            if !item.CachedIsOffscreen()?.as_bool() && matches(&item.CachedName()?.to_string()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// 单个验证码输入框有时没有可访问名称，只在其上方给出验证说明。
fn verification_label(uia: &IUIAutomation, doc: &IUIAutomationElement, input: RECT) -> bool {
    let probe = || -> windows::core::Result<bool> {
        unsafe {
            let text = uia.CreatePropertyCondition(UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_TextControlTypeId.0))?;
            let cache = uia.CreateCacheRequest()?;
            cache.AddProperty(UIA_BoundingRectanglePropertyId)?;
            let items = doc.FindAllBuildCache(TreeScope_Descendants, &text, &cache)?;
            for i in 0..items.Length()?.min(64) {
                let item = items.GetElement(i)?;
                let r = item.CachedBoundingRectangle()?;
                let gap = input.top - r.bottom;
                if gap >= 0 && gap <= 4 * (input.bottom - input.top)
                    && r.bottom > r.top && r.right > input.left && r.left < input.right
                    && verification_hint(&item.CurrentName()?.to_string())
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    };
    probe().unwrap_or(false)
}

fn document_edits(
    uia: &IUIAutomation, doc: &IUIAutomationElement,
) -> Option<Vec<IUIAutomationElement>> {
    controls(uia, doc, UIA_EditControlTypeId)
}

fn controls(uia: &IUIAutomation, doc: &IUIAutomationElement, kind: UIA_CONTROLTYPE_ID) -> Option<Vec<IUIAutomationElement>> {
    bounded_controls(uia, doc, Some(kind), 32, None)
}

// None 枚举登录表单的编辑框和组合框，单次查询保留 DOM 顺序。
fn bounded_controls(
    uia: &IUIAutomation, doc: &IUIAutomationElement, kind: Option<UIA_CONTROLTYPE_ID>,
    limit: i32, form: Option<&IUIAutomationElement>,
) -> Option<Vec<IUIAutomationElement>> {
    unsafe {
        let edit = uia
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(kind.unwrap_or(UIA_EditControlTypeId).0),
            )
            .ok()?;
        let edit = if kind.is_none() {
            let combo = uia.CreatePropertyCondition(
                UIA_ControlTypePropertyId, &VARIANT::from(UIA_ComboBoxControlTypeId.0),
            ).ok()?;
            uia.CreateOrCondition(&edit, &combo).ok()?
        } else { edit };
        let edits = doc.FindAll(TreeScope_Descendants, &edit).ok()?;
        let count = edits.Length().ok()?;
        if count > limit {
            // 仅在超出文档预算时缩小到明确的表单，读取错误不回退。
            probe::check().ok()?;
            return bounded_controls(uia, form?, kind, 32, None);
        }
        (0..count).map(|i| edits.GetElement(i).ok()).collect()
    }
}

fn raw_document_url(doc: &IUIAutomationElement) -> Option<Url> {
    unsafe {
        let raw = value_pattern(doc)
            .and_then(|p| p.CurrentValue().ok())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                let legacy = legacy_pattern(doc)?;
                if let Some(value) = legacy.CurrentValue().ok().filter(|v| !v.is_empty()) {
                    return Some(value);
                }
                // 只读同一文档自身的 MSAA 值。禁止用父文档、地址栏或上次登录的 URL 补全。
                if legacy.CurrentChildId().ok()? != 0 { return None; }
                let acc = legacy.GetIAccessible().ok()?;
                let this = VARIANT::from(0i32);
                if u32::try_from(&acc.get_accRole(&this).ok()?).ok()? != ROLE_SYSTEM_DOCUMENT {
                    return None;
                }
                acc.get_accValue(&this).ok()
            })?;
        Url::parse(&raw.to_string()).ok()
    }
}

fn document_url(doc: &IUIAutomationElement) -> Option<Url> {
    validate_document_url(raw_document_url(doc)).ok()
}

fn validate_document_url(raw: Option<Url>) -> Result<Url, &'static str> {
    let url = raw.ok_or(DOCUMENT_PENDING)?;
    if url.scheme() == "http" { return Err("登录页使用 HTTP"); }
    if url.scheme() != "https" || url.host().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err("无法读取页面来源");
    }
    Ok(url)
}

#[test]
fn document_source_diagnostics_keep_https_checks() {
    assert_eq!(validate_document_url(None).unwrap_err(), DOCUMENT_PENDING);
    assert_ne!(validate_document_url(Url::parse("about:blank").ok()).unwrap_err(), DOCUMENT_PENDING);
    assert_eq!(validate_document_url(Url::parse("http://example.test").ok()).unwrap_err(), "登录页使用 HTTP");
    assert!(validate_document_url(Url::parse("https://user@example.test").ok()).is_err());
    assert!(validate_document_url(Url::parse("https://example.test").ok()).is_ok());
}

// 只接受焦点祖先链，不能用第一个文档、窗口标题或网页中的地址输入框推断。
#[cfg(test)]
fn embedded_site(
    uia: &IUIAutomation, hwnd: HWND,
) -> Option<String> {
    unsafe {
        let root = uia.ElementFromHandle(hwnd).ok()?;
        let field = uia.GetFocusedElement().ok()?;
        let docs = documents(uia, &root, &field)?;
        verified_site(uia, &root, &docs)
    }
}

fn verified_site(
    uia: &IUIAutomation, root: &IUIAutomationElement, docs: &[IUIAutomationElement],
) -> Option<String> {
    let (page, _) = document_pair(docs)?;
    web_source(uia, root, docs, &page)?;
    Some(page.to_string())
}

fn embedded_source(doc: &IUIAutomationElement, page: &Url) -> Option<IUIAutomationElement> {
    unsafe {
        if doc.CurrentIsOffscreen().ok()?.as_bool() { return None; }
        let live = value_pattern(doc)?.CurrentValue().ok()?;
        (Url::parse(&live.to_string()).ok()? == *page).then(|| doc.clone())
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

pub(in crate::platform::windows) fn location_value(uia: &IUIAutomation, hwnd: HWND) -> Option<String> {
    let root = unsafe { uia.ElementFromHandle(hwnd) }.ok()?;
    if let Some(bar) = scan_native_bar(uia, &root)? {
        if unsafe { bar.CurrentHasKeyboardFocus() }.ok()?.as_bool() { return None; }
        return Some(unsafe { value_pattern(&bar)?.CurrentValue() }.ok()?.to_string());
    }
    // 快捷窗先显示再异步识别，此时系统焦点可能已离开原窗口。
    // 仅接受原窗口内指向同一个可见顶层文档的网页输入框。
    let mut source = None;
    for field in quick::edits(uia, &root, true)? {
        let docs = documents(uia, &root, &field)?;
        let doc = docs.last()?;
        if let Some(previous) = &source {
            if !same(uia, previous, doc) { return None; }
        } else {
            source = Some(doc.clone());
        }
    }
    let doc = source?;
    let page = document_url(&doc)?;
    document_source(&doc, &page)?;
    Some(page.to_string())
}

// Electron 也使用同一窗口类，必须再确认网页文档外的原生地址栏。
pub(super) fn browser_surface(hwnd: HWND) -> bool {
    let mut class = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, &mut class) };
    if n <= 0 { return false; }
    let name = String::from_utf16_lossy(&class[..n as usize]);
    name.starts_with("Chrome_WidgetWin_") || name == "MozillaWindowClass"
}

// 有网页但来源不明时返回 Some(None)，不能降级为桌面规则。
pub(in crate::platform::windows) fn web_site(
    uia: &IUIAutomation, hwnd: HWND,
) -> Option<Option<String>> {
    unsafe {
        let root = uia.ElementFromHandle(hwnd).ok()?;
        if let Ok(field) = uia.GetFocusedElement()
            && let Some(chain) = web_chain(uia, &root, &field) {
            return Some(verified_site(uia, &root, &chain));
        }
        if browser_surface(hwnd) && native_bar(uia, &root).is_some() {
            return Some(None);
        }
        None
    }
}

pub(super) fn web_focus(uia: &IUIAutomation, root: &IUIAutomationElement) -> bool {
    unsafe { uia.GetFocusedElement() }.is_ok_and(|field| web_field(uia, root, &field))
}

fn web_field(uia: &IUIAutomation, root: &IUIAutomationElement, field: &IUIAutomationElement) -> bool {
    web_chain(uia, root, field).is_some()
}

fn web_chain(
    uia: &IUIAutomation, root: &IUIAutomationElement, field: &IUIAutomationElement,
) -> Option<Vec<IUIAutomationElement>> {
    let docs = documents(uia, root, field)?;
    let outer = docs.last()?;
    // 桌面应用也会用 Chromium 绘制本地界面。只有单层、同进程、
    // 明确的应用协议文档才交还桌面识别；内嵌网页、未知来源仍按网页处理。
    if docs.len() == 1 && renderer(outer)
        && raw_document_url(outer).is_some_and(|url| app_shell(&url))
        && unsafe { root.CurrentProcessId() }.is_ok_and(|pid| pid > 0
            && unsafe { outer.CurrentProcessId() }.ok() == Some(pid)
            && unsafe { field.CurrentProcessId() }.ok() == Some(pid)
            && query_process_image(pid as u32).is_some_and(|(exe, _)| !is_browser_executable(&exe)))
        && native_bar(uia, root).is_none()
    {
        return None;
    }
    (docs.len() > 1 || renderer(outer)
        || raw_document_url(outer).is_some_and(|url| matches!(url.scheme(), "http" | "https")))
        .then_some(docs)
}

// 视觉识别没有可追踪的字段祖先链，窗口包含可见网页时不能改用图像定位。
pub(super) fn allows_visual(uia: &IUIAutomation, root: &IUIAutomationElement) -> bool {
    unsafe {
        let Ok(cond) = uia.CreatePropertyCondition(
            UIA_ControlTypePropertyId, &VARIANT::from(UIA_DocumentControlTypeId.0),
        ) else { return false };
        let Ok(docs) = root.FindAll(TreeScope_Descendants, &cond) else { return false };
        let Ok(count) = docs.Length() else { return false };
        count <= 32 && (0..count).all(|i| docs.GetElement(i).is_ok_and(|doc| {
            !renderer(&doc) || doc.CurrentIsOffscreen().is_ok_and(|v| v.as_bool())
        }))
    }
}

fn renderer(doc: &IUIAutomationElement) -> bool {
    unsafe { doc.CurrentFrameworkId() }.is_ok_and(|id| {
        matches!(id.to_string().as_str(), "Chrome" | "Chromium" | "Edge" | "Mozilla" | "Gecko")
    })
}

// bar 只能来自 native_bar 或 embedded_source；后者是文档，不能作为独立地址证据。
fn verified_location(bar: &IUIAutomationElement, page: &Url) -> bool {
    unsafe {
        bar.CurrentControlType().is_ok_and(|kind| kind == UIA_EditControlTypeId || kind == UIA_ComboBoxControlTypeId)
            && bar.CurrentHasKeyboardFocus().is_ok_and(|v| !v.as_bool())
            && bar.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
            && value_pattern(bar).and_then(|p| p.CurrentValue().ok())
                .is_some_and(|value| address_matches(page, &value.to_string()))
    }
}

fn web_source(
    uia: &IUIAutomation, root: &IUIAutomationElement, docs: &[IUIAutomationElement], page: &Url,
) -> Option<IUIAutomationElement> {
    if let Some(bar) = scan_native_bar(uia, root)? {
        return verified_location(&bar, page).then_some(bar);
    }
    document_source(docs.last()?, page)
}

fn document_source(doc: &IUIAutomationElement, page: &Url) -> Option<IUIAutomationElement> {
    if !renderer(doc) { return None; }
    embedded_source(doc, page)
}

fn address_control(class: &str, name: &str, id: &str) -> bool {
    class == "OmniboxViewViews"
        || id == "urlbar-input"
        || name.contains("address and search")
        || name.contains("search or enter address")
        || name.contains("搜索或输入地址")
        || name.contains("地址和搜索")
        || name.contains("地址栏")
}

#[test]
fn native_location_controls_exclude_a_plain_search_box() {
    assert!(address_control("OmniboxViewViews", "", ""));
    assert!(address_control("", "地址和搜索栏", ""));
    assert!(address_control("", "", "urlbar-input"));
    assert!(address_control("", "search or enter address", ""));
    assert!(!address_control("", "search", "searchbar"));
}

fn native_bar(uia: &IUIAutomation, root: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    scan_native_bar(uia, root).flatten()
}

// 外层 None 表示探测失败，只有完整查找后确认没有地址栏才允许使用文档。
fn scan_native_bar(uia: &IUIAutomation, root: &IUIAutomationElement) -> Option<Option<IUIAutomationElement>> {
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
        // Firefox exposes the location input as a ComboBox, unlike Chromium.
        let combo = uia.CreatePropertyCondition(
            UIA_ControlTypePropertyId, &VARIANT::from(UIA_ComboBoxControlTypeId.0),
        ).ok()?;
        let edit = uia.CreateOrCondition(&edit, &combo).ok()?;
        let bars = root.FindAll(TreeScope_Descendants, &toolbar).ok()?;
        let walker = uia.RawViewWalker().ok()?;
        let count = bars.Length().ok()?;
        for i in 0..count.min(12) {
            let bar = bars.GetElement(i).ok()?;
            let mut node = bar.clone();
            for depth in 0..20 {
                probe::check().ok()?;
                node = walker.GetParentElement(&node).ok()?;
                if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                    break;
                }
                if same(uia, &node, root) {
                    // Firefox 可在同一工具栏同时显示独立搜索框和地址栏。
                    let inputs = bar.FindAll(TreeScope_Descendants, &edit).ok()?;
                    let n = inputs.Length().ok()?;
                    for j in 0..n.min(6) {
                        probe::check().ok()?;
                        let input = inputs.GetElement(j).ok()?;
                        let class = input.CurrentClassName().ok()?.to_string();
                        let name = input.CurrentName().ok()?.to_string().to_lowercase();
                        let id = input.CurrentAutomationId().ok()?.to_string();
                        if input.CurrentControlType().ok()? == UIA_ComboBoxControlTypeId
                            && id != "urlbar-input" { continue; }
                        if !address_control(&class, &name, &id) {
                            continue;
                        }
                        // A toolbar can contain an embedded document. Never accept its controls.
                        let mut parent = input.clone();
                        for level in 0..16 {
                            probe::check().ok()?;
                            parent = walker.GetParentElement(&parent).ok()?;
                            if parent.CurrentControlType().ok()? == UIA_DocumentControlTypeId { break; }
                            if same(uia, &parent, &bar) {
                                return (!input.CurrentIsOffscreen().ok()?.as_bool()).then_some(Some(input));
                            }
                            if level == 15 { return None; }
                        }
                    }
                    if n > 6 { return None; }
                    break;
                }
                if depth == 19 { return None; }
            }
        }
        (count <= 12).then_some(None)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LoginStatus { Present, Replacement, Invalid, Verification, BrowserDialog, Pending, OtherOrigin, Gone }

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
    verified_pair: Option<(IUIAutomationElement, IUIAutomationElement)>,
}

// 只保留刚写入的控件引用，不读取密码框内容，也不保留候选账号或网址。
pub(super) struct FilledInputs {
    hwnd: HWND,
    first: IUIAutomationElement,
    password: Option<IUIAutomationElement>,
}

impl FilledInputs {
    pub fn has_focus(&self) -> bool {
        unsafe {
            GetForegroundWindow() == self.hwnd
                && std::iter::once(&self.first).chain(&self.password)
                    .any(|e|e.CurrentHasKeyboardFocus().is_ok_and(|v|v.as_bool()))
        }
    }

    pub fn still_in_window(&self) -> bool {
        unsafe { GetForegroundWindow() == self.hwnd }
    }

    pub fn is_current_input(&self, uia: &IUIAutomation) -> bool {
        self.still_in_window()
            && bridge::focused(uia).is_ok_and(|input| self.contains(uia, &input))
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
        Self::window_title_hint(self.hwnd)
    }

    pub(super) fn window_title_hint(hwnd: HWND) -> String {
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)); }
        if !query_process_image(pid).is_some_and(|(exe, _)| is_browser_executable(&exe)) {
            return String::new();
        }
        strip_browser_title_suffix(&get_window_title(hwnd)).to_ascii_lowercase()
    }

    pub(super) fn cross_origin_login(&self) -> bool {
        self.page.origin() != self.input_page.origin()
    }

    pub fn match_kind(&self, cipher: &VaultCipher, title: &str) -> Option<Match> {
        if self.cross_origin_login() {
            return super::search::embedded_match(cipher, &self.input_page);
        }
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
            if !is_browser_executable(&exe) {
                if pid == std::process::id() || is_target_elevated_above_self(pid) {
                    return None;
                }
                let root = uia.ElementFromHandle(hwnd).ok()?;
                if !web_focus(uia, &root) && !(browser_surface(hwnd) && native_bar(uia, &root).is_some())
                    && !bridge::root(uia, hwnd).is_some_and(|root| bridge::focused(uia).is_ok_and(|e| web_field(uia, &root, &e)))
                {
                    return None;
                }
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
        known_logins: impl IntoIterator<Item = &'a Target>,
        cached: Option<&Target>,
    ) -> Result<Self, &'static str> {
        trace.stage("焦点复核")?;
        unsafe {
            let (field, classification) = if let Some((field, kind)) = trace.focused.take() {
                if GetForegroundWindow()!=hwnd || !field.CurrentHasKeyboardFocus().is_ok_and(|v| v.as_bool()) {
                    return Err("输入焦点已变化");
                }
                (field, kind)
            } else {
                // 快捷窗直接调用，不经过异步识别。
                if is_target_elevated_above_self(pid) {
                    return Err("浏览器权限高于 LiteWarden");
                }
                let input = bridge::focused(uia).map_err(|_| "无法读取焦点控件")?;
                let kind = classify_focus(&input);
                (input, kind)
            };
            trace.stage("控件类型")?;
            let usual_kind = classification.usual;
            let kind = classification.resolved?;
            trace.stage("文档")?;
            trace.kind = Some(kind);
            let root = uia
                .ElementFromHandle(hwnd)
                .map_err(|_| "无法读取浏览器窗口")?;
            let (root, mut docs) = if let Some(docs) = documents(uia, &root, &field) {
                (root, docs)
            } else {
                let root = bridge::root(uia, hwnd).ok_or("登录框未关联到前台浏览器文档")?;
                let docs = documents(uia, &root, &field).ok_or("登录框未关联到前台浏览器文档")?;
                (root, docs)
            };
            let exe = query_process_image(pid).ok_or("无法确认窗口进程")?.0;
            let browser = is_browser_executable(&exe);
            let login_picker = browser && matches!(kind, Field::Username | Field::Password);
            if login_picker || kind == Field::Totp { normalize_login_chain(uia, &mut docs); }
            let (page, input_page) = checked_document_pair(&docs, login_picker)?;
            trace.record_site(&page, Some(&input_page));
            trace.stage("地址栏")?;
            // 只复用原生地址栏句柄；来源、地址值和表单仍按本次焦点重新校验。
            let same_document = cached.filter(|c| matches!(kind, Field::Username | Field::Password) && c.hwnd == hwnd && c.page == page
                && c.input_page == input_page && same(uia,&root,&c.root)
                && c.docs.len() == docs.len() && c.docs.iter().zip(&docs).all(|(a,b)|same(uia,a,b)));
            let bar = if browser {
                same_document.filter(|c| verified_location(&c.bar, &page))
                    .map(|c| c.bar.clone()).or_else(|| {
                        if let Some(bar) = scan_native_bar(uia, &root)? {
                            return verified_location(&bar, &page).then_some(bar);
                        }
                        // checked_document_pair 仅在跨源登录时允许同站子域，此例外需要原生地址栏。
                        if !login_picker || page.origin() != input_page.origin() { return None; }
                        document_source(docs.last()?, &page)
                    })
            } else {
                web_source(uia, &root, &docs, &page)
            }.ok_or("未核实浏览器地址或内嵌网页来源")?;
            trace.stage("表单")?;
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
                verified_pair: None,
            };
            if matches!(kind, Field::Username | Field::Password) {
                for old in known_logins {
                    target.remember_login_pair(uia, old);
                    if target.verified_pair.is_some() { break; }
                }
            }
            if kind == Field::Totp {
                probe::begin_code_stage()?;
                if let Err(reason) = otp::verify_code_document(target.docs.first().ok_or("缺少验证文档")?, &target.input_page) {
                    if reason == otp::INBOX {
                        // 非预设浏览器也可能有已核验的原生地址栏。排除仅以文档自身为来源的内嵌页面。
                        if verified_location(&target.bar, &target.page) {
                            trace.inbox = Some(target);
                        } else {
                            crate::diag_log::debug("browser-popup", "邮箱页未核实原生地址栏");
                        }
                    }
                    return Err(reason);
                }
                if !otp::empty(&target.field) {
                    return Err("动态码框已有内容或无法确认空值");
                }
                target.codes = target.code_fields(uia);
                if target.codes.is_none() {
                    if verified_location(&target.bar, &target.page) && target.inbox_prompt(uia) {
                        trace.inbox = Some(target);
                        return Err(otp::INBOX);
                    }
                    let r = target.rect;
                    return Err(if r.right - r.left > 2 * (r.bottom - r.top) {
                        "等待验证器说明加载"
                    } else {
                        "动态码分格尚未就绪"
                    });
                }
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
                target.registration = match same_document.and_then(|old| target.cached_group(uia, old)) {
                    Some(group) => {
                        trace.reused_group = true;
                        trace.stage("复用密码组")?;
                        Some(group)
                    }
                    None => match target.detect_registration(uia) {
                        Err(REVEAL_NEEDS_PAIR) if !target.cross_origin_login()
                            && target.find_pair(uia).err() == Some(REVEAL_UNVERIFIED) => {
                            // 仅提供提示定位。快捷填充等其他调用方仍然收到拒绝。
                            trace.blocked_login = Some(target);
                            return Err(REVEAL_NEEDS_PAIR);
                        }
                        result => result?,
                    },
                };
                if target.registration.is_none() && !target.verified_reveal(uia, &target.field) {
                    usual_kind?;
                }
            }
            if target.cross_origin_login() && (target.registration.is_some()
                || !matches!(target.kind, Field::Username | Field::Password)) {
                return Err("跨子域仅支持手动选择登录信息");
            }
            trace.kind = Some(target.kind);
            Ok(target)
        }
    }

    // 只继承此前在同一文档确认过的受保护密码框和配对账号，不按名称猜测普通文本框。
    fn remember_login_pair(&mut self, uia: &IUIAutomation, old: &Self) {
        if old.kind == Field::Password && old.registration.is_none()
            && old.verified_pair.is_some()
            && self.hwnd == old.hwnd && self.page == old.page && self.input_page == old.input_page
            && self.page.origin() == self.input_page.origin()
            && let Some(account) = &old.pair
            && same(uia, &self.field, if self.kind == Field::Username { account } else { &old.field })
            && old.same_documents(uia, &self.field)
        {
            self.verified_pair = Some((account.clone(), old.field.clone()));
        }
    }

    fn verified_reveal(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> bool {
        !protected_field(input) && registration::login_label(input)
            && registration::eligible(input) && otp::hint(&input_hint(input)) == otp::Hint::Other
            && self.check_login_pair(input).is_ok()
            && match &self.verified_pair {
                Some((_, password)) => same(uia, password, input),
                None => self.visible_login_controls(uia, input),
            }
    }

    fn checked_kind(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> Result<Field, &'static str> {
        if self.verified_reveal(uia, input) {
            if self.pair.is_some() || self.verified_pair.is_some() || self.kind != Field::Password {
                let fresh = self.find_pair(uia)?;
                if self.pair.as_ref().is_some_and(|old| !same(uia, old, &fresh)) {
                    return Err("登录表单已变化");
                }
            } else if !self.form_edits(uia).is_some_and(|edits| edits.len() == 1 && same(uia, input, &edits[0])) {
                return Err("登录表单已变化");
            }
            return Ok(Field::Password);
        }
        if self.kind == Field::Totp { return probe_kind(input); }
        field_kind(input)
    }

    pub(super) fn paired_password_focused(&self, uia: &IUIAutomation) -> bool {
        self.kind == Field::Username && self.registration.is_none()
            && unsafe { GetForegroundWindow() } == self.hwnd
            && self.validate_source().is_ok()
            && self.pair.as_ref().is_some_and(|password| {
                protected_field(password)
                    && bridge::focused(uia).is_ok_and(|f| same(uia, &f, password))
                    && self.same_documents(uia, password)
            })
    }

    fn same_documents(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> bool {
        documents(uia, &self.root, input).is_some_and(|mut chain| {
            if chain.len() > self.docs.len() && matches!(self.kind, Field::Username | Field::Password | Field::Totp) {
                normalize_login_chain(uia, &mut chain);
            }
            chain.len() == self.docs.len()
                && chain.iter().zip(&self.docs).all(|(a, b)| same(uia, a, b))
        })
    }

    // 仅为浮窗定位批量读取几何信息。登录表单的按钮和链接可能在 Edit 边界之外。
    // 模态对话框背后的按钮仍可能出现在 UIA 树中，只收集当前对话框里的控件。
    fn layout_scope(&self, uia: &IUIAutomation) -> Option<IUIAutomationElement> {
        unsafe {
            let walker = uia.RawViewWalker().ok()?;
            let mut node = self.field.clone();
            for _ in 0..64 {
                probe::check().ok()?;
                node = walker.GetParentElement(&node).ok()?;
                let kind = node.CurrentControlType().ok()?;
                if kind == UIA_DocumentControlTypeId {
                    break;
                }
                let role = node.CurrentAriaRole().unwrap_or_default().to_string();
                if kind == UIA_WindowControlTypeId
                    || (self.docs.len() == 1 && role.eq_ignore_ascii_case("form"))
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
        // 已确认的多格密码表单只需避开本组输入框，不遍历整页按钮和链接。
        if self.registration_pair() {
            return Layout::new(self.rect, content, self.password_rects());
        }
        let dialog = self.layout_scope(uia);
        let scope = dialog.as_ref().unwrap_or(&self.docs[0]);
        if probe::check().is_err() {
            return Layout::new(self.rect,content,Vec::new());
        }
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
    fn visible_edits(&self, uia: &IUIAutomation, form: Option<&IUIAutomationElement>) -> Option<Vec<IUIAutomationElement>> {
        unsafe {
            let mut visible = Vec::new();
            for input in bounded_controls(uia, &self.docs[0], None, 96, form)? {
                probe::check().ok()?;
                if input.CurrentControlType().ok()? == UIA_ComboBoxControlTypeId
                    && field_kind(&input) != Ok(Field::Username) { continue; }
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
        if protected_field(input) || registration::revealed_candidate(input) || field_kind(input)? != Field::Username {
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
            .filter(|(_, e)| protected_field(e) || registration::revealed_candidate(e))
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
            .any(|(i, e)| i != account && i != pos && field_kind(e) == Ok(Field::Username))
        {
            return Err("同一表单含多个账号框");
        }
        self.check_login_pair(input)?;
        if !protected_field(input) {
            if !self.verified_reveal(uia, input)
                || self.verified_pair.as_ref().is_some_and(|(a, _)| !same(uia, a, &edits[account]))
            {
                return Err(REVEAL_UNVERIFIED);
            }
        } else if field_kind(input)? != Field::Password {
            return Err("目标未识别为密码框");
        }
        let upper = unsafe { edits[account].CurrentBoundingRectangle() }
            .map_err(|_| "账号框位置不可读")?;
        let lower = unsafe { input.CurrentBoundingRectangle() }.map_err(|_| "密码框位置不可读")?;
        if !adjacent_login_fields(upper, lower) {
            return Err("账号和密码框位置不相邻");
        }
        Ok(if reverse {
            edits[account].clone()
        } else {
            input.clone()
        })
    }

    // 在第一次确认保护状态时记录控件，避免浮窗已打开后切换显隐丢失原配对。
    pub(super) fn remember_masked_pair(&mut self) {
        if self.verified_pair.is_none() && let Some(login) = self.login_pair()
            && let Some(account) = login.pair && protected_field(&login.field)
        {
            self.verified_pair = Some((account, login.field));
        }
    }

    pub(super) fn login_masked_again(&self, uia: &IUIAutomation) -> bool {
        match self.kind {
            Field::Password => protected_field(&self.field),
            Field::Username => self.find_pair(uia).is_ok_and(|p| protected_field(&p)),
            _ => false,
        }
    }

    pub fn paired(&self) -> bool {
        self.pair.is_some()
    }

    // 将从账号框、密码框识别到的同一组控件统一成以密码框为目标。
    pub(super) fn login_pair(&self) -> Option<Self> {
        if self.page.origin() != self.input_page.origin() || self.registration.is_some() {
            return None;
        }
        let pair = self.pair.as_ref()?;
        let mut login = self.clone();
        if self.kind == Field::Username {
            login.pair = Some(self.field.clone());
            login.field = pair.clone();
            login.kind = Field::Password;
        }
        (login.kind == Field::Password && (protected_field(&login.field)
            || registration::login_label(&login.field))).then_some(login)
    }

    pub(super) fn paired_account_field(&self) -> Option<IUIAutomationElement> {
        self.login_pair()?.pair
    }

    pub(super) fn login_account(&self) -> Option<String> {
        let value = Self::account_value(self.pair.as_ref()?).ok()?;
        Some(value.trim().to_owned())
    }

    pub(super) fn edited_account(&self, uia: &IUIAutomation, account: &IUIAutomationElement) -> Option<String> {
        if self.registration.is_some()
            || !self.single_page() || self.page.scheme() != "https"
            || self.input_page.origin() != self.page.origin()
            || unsafe { GetForegroundWindow() } != self.hwnd
            || unsafe { account.CurrentIsOffscreen().ok()?.as_bool() }
            || !self.same_documents(uia, account)
        { return None; }
        self.validate_source().ok()?;
        if self.pair.is_some() {
            let login = self.login_pair()?;
            if !same(uia, account, &login.find_pair(uia).ok()?) { return None; }
        } else if self.kind != Field::Username || !same(uia, account, &self.field) { return None; }
        Self::account_value(account).ok()
    }

    pub(super) fn same_login_layout(&self, uia: &IUIAutomation, old: &Self) -> bool {
        self.hwnd == old.hwnd && self.page == old.page && self.input_page == old.input_page
            && self.docs.len() == old.docs.len()
            && self.docs.iter().zip(&old.docs).all(|(a,b)| same(uia,a,b))
            && self.pair.as_ref().zip(old.pair.as_ref()).is_some_and(|(a,b)| {
                if self.kind == Field::Username {
                    same(uia, &self.field, b) && same(uia, a, &old.field)
                } else {
                    self.kind == Field::Password && same(uia, &self.field, &old.field) && same(uia, a, b)
                }
            })
    }

    pub(super) fn same_login(&self, uia: &IUIAutomation, other: &Self) -> bool {
        self.hwnd == other.hwnd && self.input_page.origin() == other.input_page.origin()
            && same(uia, &self.field, &other.field)
            && self.pair.as_ref().zip(other.pair.as_ref()).is_some_and(|(a,b)| same(uia, a, b))
    }

    pub(super) fn login_field(&self) -> &IUIAutomationElement {
        &self.field
    }

    // 仅切换同一登录组的显示。实际写入仍经 checked_login_input 重新枚举。
    pub(super) fn switched_login(&self, uia: &IUIAutomation) -> Option<Self> {
        if self.registration.is_some() || self.page.origin() != self.input_page.origin() {
            return None;
        }
        let mut next = self.clone();
        let other = next.pair.take()?;
        if !unsafe { other.CurrentHasKeyboardFocus().ok()? }.as_bool()
            || !self.same_documents(uia, &other) { return None; }
        next.pair = Some(std::mem::replace(&mut next.field, other));
        next.kind = match self.kind {
            Field::Password => Field::Username,
            Field::Username => Field::Password,
            _ => return None,
        };
        if next.checked_kind(uia, &next.field).ok()? != next.kind { return None; }
        let login = next.login_pair()?;
        if login.checked_kind(uia, &login.field).ok()? != Field::Password || field_kind(login.pair.as_ref()?).ok()? != Field::Username {
            return None;
        }
        if !same(uia, &login.find_pair(uia).ok()?, login.pair.as_ref()?) { return None; }
        login.check_login_pair(&login.field).ok()?;
        next.paired_username = if next.kind == Field::Password { Some(login.login_account()?) } else { None };
        next.refresh_display_rect(uia).ok()?;
        Some(next)
    }

    // 页面跳转后旧控件可能仍报告原来的坐标。以当前文档中的控件为准。
    pub(super) fn login_status(&self, uia: &IUIAutomation, edited: bool) -> LoginStatus {
        use LoginStatus::*;
        unsafe {
            if GetForegroundWindow() != self.hwnd {
                return Pending;
            }
            let Ok(root) = uia.ElementFromHandle(self.hwnd) else { return Pending };
            if !same(uia, &root, &self.root) {
                return OtherOrigin;
            }
            let address = |bar: &IUIAutomationElement| {
                if bar.CurrentHasKeyboardFocus().ok()?.as_bool() { return None; }
                value_pattern(bar)?.CurrentValue().ok().filter(|s| !s.is_empty())
            };
            let Some(bar) = address(&self.bar).or_else(|| address(&address_bar(uia, &root)?)) else {
                return Pending;
            };
            if !address_matches(&self.page, &bar.to_string()) {
                return OtherOrigin;
            }
            if !edited {
                return Pending;
            }
            let focus = bridge::focused(uia).ok();
            let mut chain = focus.as_ref()
                .and_then(|field| documents(uia, &root, field)).unwrap_or_default();
            // 浏览器原生提示可能遮住文档。只识别同一窗口内、网页文档之外的子窗口。
            if chain.is_empty() && focus.as_ref().is_some_and(|field| browser_dialog(uia, &root, field)) {
                return BrowserDialog;
            }
            if chain.len() > 1 {
                let Some(input) = chain.first().and_then(document_url) else { return Pending };
                if input.origin() != self.input_page.origin() { return OtherOrigin; }
            }
            let Some(doc) = chain.pop().or_else(|| {
                    let cond = uia.CreatePropertyCondition(UIA_ControlTypePropertyId,
                        &VARIANT::from(UIA_DocumentControlTypeId.0)).ok()?;
                    root.FindFirst(TreeScope_Descendants, &cond).ok()
                }) else { return Pending };
            if !doc.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool()) {
                return Pending;
            }
            let Some(page) = document_url(&doc) else { return Pending };
            if page.origin() != self.page.origin() {
                return OtherOrigin;
            }
            let Some(fields) = document_edits(uia, &doc) else { return Pending };
            // 这里仅判断是否仍处于验证步骤，不授权填码，也不读取输入值。
            let mut anonymous_digits = 0;
            let mut visible = 0;
            let mut candidate = None;
            let mut account_present = false;
            for field in fields {
                // 滚动出屏幕或提交中暂时禁用都不能当作登录成功。
                let Ok(rect) = field.CurrentBoundingRectangle() else { return Pending };
                if rect.right <= rect.left || rect.bottom <= rect.top { continue; }
                if (same(uia, &field, &self.field) || protected_field(&field))
                    && field.CurrentAriaProperties().is_ok_and(|props| props.to_string()
                        .split(';').any(|v| v.trim().eq_ignore_ascii_case("invalid=true")))
                {
                    return Invalid;
                }
                if same(uia, &field, &self.field) {
                    return Present;
                }
                visible += 1;
                candidate = Some(rect);
                if verification_hint(&input_hint(&field)) {
                    return Verification;
                }
                if otp::anonymous(&field) {
                    anonymous_digits += 1;
                }
                if protected_field(&field) || registration::revealed_candidate(&field) {
                    return Replacement;
                }
                account_present |= self.pair.as_ref().is_some_and(|a| same(uia, a, &field));
            }
            if anonymous_digits >= 4
                || (visible == 1 && candidate.is_some_and(|r| verification_label(uia, &doc, r)))
                || (visible > 0 && (
                verification_hint(&self.title_hint()) || verification_hint(page.path())
                || verification_hint(page.fragment().unwrap_or_default())
                || doc.CurrentName().is_ok_and(|name| verification_hint(&name.to_string()))
            )) {
                return Verification;
            }
            if (visible == 0 && (verification_hint(page.path())
                || verification_hint(page.fragment().unwrap_or_default())))
                || challenge_prompt(&self.title_hint()) || challenge_prompt(page.path())
                || challenge_prompt(page.fragment().unwrap_or_default())
                || doc.CurrentName().is_ok_and(|n| challenge_prompt(&n.to_string()))
            {
                return Verification;
            }
            match visible_text_matches(uia, &doc, challenge_prompt) {
                Ok(true) => return Verification,
                Err(_) => return Pending,
                Ok(false) => {}
            }
            if page == self.page && account_present {
                return Pending;
            }
            if GetForegroundWindow() != self.hwnd || document_url(&doc).as_ref() != Some(&page) {
                return Pending;
            }
            Gone
        }
    }

    // 后台检查只跨线程传递 UIA 敏捷引用，不传密码、草稿或解锁会话。
    pub(super) fn status_job(&self) -> Option<impl FnOnce(&IUIAutomation) -> LoginStatus + Send + 'static> {
        use windows::core::AgileReference;
        let field = AgileReference::new(&self.field).ok()?;
        let root = AgileReference::new(&self.root).ok()?;
        let bar = AgileReference::new(&self.bar).ok()?;
        let pair = AgileReference::new(self.pair.as_ref()?).ok()?;
        let hwnd = self.hwnd.0 as isize;
        let page = self.page.clone();
        let input_page = self.input_page.clone();
        Some(move |uia: &IUIAutomation| {
            let (Ok(field), Ok(root), Ok(bar), Ok(pair)) =
                (field.resolve(), root.resolve(), bar.resolve(), pair.resolve())
                else { return LoginStatus::Pending };
            let target = Self {
                hwnd: HWND(hwnd as _), page, input_page, field, root, bar, pair: Some(pair),
                kind: Field::Password, docs: vec![], rect: RECT::default(), registration: None,
                codes: None, paired_username: None, verified_pair: None,
            };
            target.login_status(uia, true)
        })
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
            if let Some((page, input)) = document_pair(&self.docs)
                && (page != self.page || input != self.input_page)
            {
                return true;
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
        if let Some(control) = self.display_focus(uia)? {
            if self.kind != Field::Username || self.registration.is_some()
                || !candidate_list(UIA_CONTROLTYPE_ID(control)) || !self.same_documents(uia, &self.field)
            {
                return Err("输入焦点已变化");
            }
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
            if self.field.CurrentHasKeyboardFocus().is_ok_and(|v| v.as_bool()) {
                return Ok(None);
            }
            let Ok(focus) = bridge::focused(uia) else {
                return if probe::scanning() { Err("输入焦点已变化") } else { Ok(Some(0)) };
            };
            if same(uia, &focus, &self.field) {
                return Ok(None);
            }
            let control = focus.CurrentControlType().unwrap_or_default();
            if probe::scanning() && !candidate_list(control) {
                return Err("输入焦点已变化");
            }
            if control == UIA_EditControlTypeId || control == UIA_ComboBoxControlTypeId {
                return Err("已切换到其他编辑框");
            }
            Ok(Some(control.0))
        }
    }

    // 点击展开可能早于失焦事件。只允许从原文档表面恢复，不依赖上次轮询的结果。
    pub(super) fn prepare_login_search(&self, uia: &IUIAutomation, restore: bool) -> Result<(), &'static str> {
        match self.validate(uia) {
            Err("输入焦点已变化") => {}
            other => return other,
        }
        self.validate_page()?;
        let focus = bridge::focused(uia).map_err(|_| "无法确认输入焦点")?;
        if same(uia, &focus, &self.field) {
            return self.validate(uia);
        }
        let kind = unsafe { focus.CurrentControlType() }.map_err(|_| "无法确认输入焦点")?;
        // 点击搜索时，浏览器菜单或 WebView 按钮也可能暂时获得焦点。
        // 只展示时核对原锚点，不将临时焦点当作恢复或写入目标。
        if !search_focus_allowed(kind, restore, || {
            self.docs.first().is_some_and(|doc| same(uia, &focus, doc))
                || self.same_documents(uia, &focus)
        }) {
            return Err("已离开原登录框");
        }
        crate::diag_log::debug("browser-popup", &format!(
            "搜索焦点复核 控件类型={} 恢复={restore}", kind.0
        ));
        // 展开只核对锚点，避免浏览器异步 SetFocus 抢走搜索框焦点。
        if restore {
            self.refocus_login(uia, &focus)
        } else if self.same_documents(uia, &self.field)
            && self.checked_kind(uia, &self.field)? == self.kind
            && unsafe { GetForegroundWindow() } == self.hwnd
        {
            self.validate_page()
        } else {
            Err("原登录框已变化")
        }
    }

    // 仅响应用户明确点选。焦点落在其他编辑框、页面变化时不抢回焦点。
    pub fn restore_clicked_field(&self, uia: &IUIAutomation) -> Result<(), &'static str> {
        match self.validate(uia) {
            Err("输入焦点已变化") => {}
            other => return other,
        }
        self.validate_page()?;
        let focus = bridge::focused(uia).map_err(|_| "无法确认输入焦点")?;
        let kind = unsafe { focus.CurrentControlType() }.map_err(|_| "无法确认焦点类型")?;
        crate::diag_log::debug("browser-popup", &format!("点选登录条目时复核焦点，控件类型={}", kind.0));
        if same(uia, &focus, &self.field) {
            return self.validate(uia);
        }
        if !candidate_list(kind) && !search_focus_allowed(kind, true, || {
            self.docs.first().is_some_and(|doc| same(uia, &focus, doc))
                || self.same_documents(uia, &focus)
        }) {
            return Err("已离开原登录框");
        }
        self.refocus_login(uia, &focus)
    }

    fn refocus_login(&self, uia: &IUIAutomation, expected: &IUIAutomationElement) -> Result<(), &'static str> {
        if !self.same_documents(uia, &self.field)
            || self.checked_kind(uia, &self.field)? != self.kind
            || unsafe { GetForegroundWindow() } != self.hwnd
        {
            return Err("原登录框已变化");
        }
        let current = bridge::focused(uia).map_err(|_| "无法确认输入焦点")?;
        if !same(uia, expected, &current) {
            return self.validate(uia);
        }
        unsafe { self.field.SetFocus() }.map_err(|_| "原登录框拒绝恢复焦点")?;
        for _ in 0..6 {
            match self.validate(uia) {
                Err("输入焦点已变化") => {}
                other => return other,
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
            bridge::focused(uia).map_err(|_| "无法确认输入焦点")
        })?;
        self.validate_page()?;
        if !self.same_documents(uia, &self.field) { return Err("输入框文档已切换"); }
        self.accepts_focus(uia, written_account, || unsafe {
            if GetForegroundWindow() != self.hwnd { return Err("前台窗口已变化"); }
            bridge::focused(uia).map_err(|_| "无法确认输入焦点")
        })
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
            let (page, input) = checked_document_pair(&self.docs, self.cross_origin_login())?;
            if page != self.page || input != self.input_page {
                return Err("页面或嵌入页来源已变化");
            }
            if self.bar.CurrentControlType().ok() == Some(UIA_DocumentControlTypeId)
                && !self.bar.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool()) {
                return Err("内嵌网页已隐藏");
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
            || !bridge::focused(uia).is_ok_and(|f| same(uia, &self.field, &f))
        {
            return Err("原输入框未恢复焦点");
        }
        if !self.same_documents(uia, &self.field) {
            return Err("原文档已变化");
        }
        if self.registration.is_some() {
            self.detect_registration(uia)?.ok_or("注册表单已变化")?;
        } else if self.checked_kind(uia, &self.field)? != self.kind {
            return Err("原文档或字段类型已变化");
        }
        self.validate_source()?;
        Ok(rect)
    }

    // 仅接受页面上可见的完整账号标识，不能用标题、相似域名或候选顺序推断。
    // 分步登录页常把已选账号放在表单外的只读框。仅接受同文档、紧靠上方且非密码的账号框。
    fn readonly_login(&self, uia: &IUIAutomation) -> Result<Option<(IUIAutomationElement, String)>, &'static str> {
        let mut found = None;
        for field in bounded_controls(uia, &self.docs[0], Some(UIA_EditControlTypeId), 96, None)
            .ok_or("无法核对分步账号")?
        {
            if same(uia, &field, &self.field) { continue; }
            unsafe {
                let Ok(rect) = field.CurrentBoundingRectangle() else { continue };
                if !account_above(rect, self.rect)
                    || !field.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
                    || protected_field(&field) || !self.same_documents(uia, &field)
                { continue; }
                let label = input_hint(&field);
                if classify(false, &label) != Some(Field::Username) || registration::revealed_candidate(&field) {
                    continue;
                }
                let pattern = value_pattern(&field).ok_or("账号框不可读")?;
                if !pattern.CurrentIsReadOnly().is_ok_and(|v| v.as_bool()) { continue; }
                let account = pattern.CurrentValue().map_err(|_| "只读账号不可读")?.to_string();
                if found.is_some() || account.trim().is_empty() { return Err("无法唯一确认只读账号"); }
                found = Some((field, account));
            }
        }
        Ok(found)
    }

    pub fn verify_password_step(
        &self,
        uia: &IUIAutomation,
        username: &str,
    ) -> Result<(), &'static str> {
        if self.kind != Field::Password
            || self.registration.is_some()
            || self.checked_kind(uia, &self.field)? != Field::Password
            || self.docs.len() != 1
        {
            return Err("未确认唯一登录密码框");
        }
        let readonly = self.readonly_login(uia)?;
        let mut edits = self.form_edits(uia).ok_or("无法检查当前表单")?;
        if let Some((field, _)) = &readonly {
            edits.retain(|e| !same(uia, e, field));
        }
        if edits.len() != 1 || !same(uia, &edits[0], &self.field) {
            return Err("未确认唯一登录密码框");
        }
        if let Some((_, value)) = readonly {
            return verify_readonly_account(&value, username);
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

    pub(super) fn profile_plan(&self, uia: &IUIAutomation) -> Option<ProfilePlan> {
        if !matches!(self.kind, Field::Identity(_)) || self.page.origin() != self.input_page.origin() {
            return None;
        }
        let scope = profile_scope(uia, &self.field)?;
        let mut inputs = self.form_edits(uia)?;
        for input in controls(uia, &scope, UIA_ComboBoxControlTypeId).unwrap_or_default() {
            probe::check().ok()?;
            if unsafe { input.CurrentIsEnabled().is_ok_and(|v| v.as_bool())
                && input.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool()) }
                && identity_kind(&input).is_some_and(|kind| region_combo(&input, kind))
                && self.same_documents(uia, &input) {
                inputs.push(input);
            }
        }
        let fields: Vec<_> = inputs.into_iter().filter_map(|input| {
            let kind = identity_kind(&input)?;
            same(uia, &scope, &profile_scope(uia, &input)?).then_some((kind, input))
        }).collect();
        let kinds: Vec<_> = fields.iter().map(|(kind, _)| *kind).collect();
        let fields: Vec<_> = fields.into_iter().filter(|(k, input)| {
            k.unique_in(&kinds) && empty_profile_field(input, *k)
        }).collect();
        (fields.len() >= 2).then_some(ProfilePlan { scope, fields })
    }

    pub(super) fn fill_profile(
        &self, uia: &IUIAutomation, plan: &ProfilePlan,
        profile: &litewarden_core::models::VaultIdentity, labels: &[&str],
    ) -> Result<(), &'static str> {
        let actual = self.profile_plan(uia).ok_or("身份表单已变化")?;
        if labels.len() < 2 || actual.labels(profile) != labels || !same(uia, &plan.scope, &actual.scope)
            || !plan.fields.iter().all(|(k, field)| actual.fields.iter().any(|(other, e)| {
                k == other && same(uia, field, e)
            }))
        {
            return Err("身份字段已变化，请重新选择");
        }
        let mut last = &self.field;
        for (kind, input) in &plan.fields {
            if !labels.contains(&kind.label()) { continue; }
            let value = kind.value(profile).ok_or("身份信息已变化")?;
            // 下拉列表关闭后，浏览器可能短暂将焦点留在选项上。等待原焦点恢复，不抢焦点。
            let mut focused = false;
            let attempts = if unsafe { last.CurrentControlType() }.ok() == Some(UIA_ComboBoxControlTypeId) { 8 } else { 1 };
            for i in 0..attempts {
                if i > 0 { std::thread::sleep(std::time::Duration::from_millis(30)); }
                if unsafe { GetForegroundWindow() } != self.hwnd { return Err("身份填充窗口已变化"); }
                if bridge::focused(uia).is_ok_and(|focus| same(uia, &self.field, &focus) || same(uia, last, &focus)) {
                    focused = true;
                    break;
                }
            }
            if !focused { return Err("身份填充焦点未恢复"); }
            if !self.same_documents(uia, input)
                || !profile_scope(uia, input).is_some_and(|scope| same(uia, &plan.scope, &scope))
                || !empty_profile_field(input, *kind)
            {
                return Err("身份表单或焦点已变化，停止后续填入");
            }
            self.validate_source()?;
            if region_combo(input, *kind) {
                select_region(uia, input, &value, self.hwnd).ok_or("未找到唯一可选地区，请手动选择")?;
            } else {
                WritableInput::for_element(input).and_then(|w| w.write(&value))
                    .ok_or("浏览器拒绝写入身份字段")?;
            }
            last = input;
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
        if !self.same_documents(uia, input) || self.checked_kind(uia, input)? != kind {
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
    #[test]
    fn challenge_without_edit_controls() {
        for label in ["通过安全密钥进行验证", "使用通行密钥登录", "请在手机上确认",
            "扫码登录", "Verify with your security key", "Use your passkey", "Scan this QR code",
            "Approve the sign-in", "/challenge/webauthn"] {
            assert!(super::challenge_prompt(label), "{label}");
        }
        for label in ["管理通行密钥", "Security key settings", "Add passkey", "手机号码", "Dashboard"] {
            assert!(!super::challenge_prompt(label), "{label}");
        }
    }

    #[test]
    fn save_waits_for_verification_without_authorizing_fill() {
        for hint in ["TOTP", "two-factor", "短信验证码", "手机校验码", "身份验证",
                     "email_code", "one-time-code", "Digit 3 of 6", "/mfa/verify"] {
            assert!(super::verification_hint(hint), "{hint}");
        }
        for hint in ["search", "主页", "dashboard", "forgot password"] {
            assert!(!super::verification_hint(hint), "{hint}");
        }
    }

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
    #[ignore = "独立前台 Chrome，实站仅检查控件，虚构域名才写入测试值"]
    fn chrome_login_visibility() {
        use windows::Win32::System::Com::*;
        let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
        let mode = std::env::var("LW_LOGIN_CASE").unwrap();
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            assert_eq!(GetForegroundWindow(), hwnd);
            assert!(get_window_title(hwnd).starts_with("LW-CF-83"));
            let uia = crate::platform::windows::browser_url::automation().unwrap();
            let pid = uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() as u32;
            let mut trace = Default::default();
            let captured = Target::capture(&uia, hwnd, pid, &mut trace, std::iter::empty(), None, None);
            if mode == "reject-step" {
                if let Ok(t) = captured {
                    assert!(t.verify_password_step(&uia, "fixture@example.test").is_err());
                }
                return;
            }
            if mode == "blocked" {
                assert!(captured.is_err());
                assert!(trace.blocked_login.is_some());
                return;
            }
            let mut t = captured.unwrap();
            if mode == "step" || mode == "password" {
                assert_eq!(t.kind, Field::Password);
                assert!(t.registration.is_none());
                if mode == "step" {
                    assert!(t.verify_password_step(&uia, "other@example.test").is_err());
                    t.verify_password_step(&uia, "fixture@example.test").unwrap();
                } else {
                    t.pair_username(&uia).unwrap();
                }
                let input = t.checked_input(&uia, Field::Password).unwrap();
                if t.page.as_str() == "https://lw-reveal.test/login" && t.input_page == t.page {
                    input.write("fixture-only").unwrap();
                }
                return;
            }
            assert_eq!(t.kind, Field::Username);
            if mode == "unverified" || mode == "reject" {
                assert!(!t.paired());
                if mode == "unverified" { assert_eq!(trace.pair_reason, Some(REVEAL_UNVERIFIED)); }
                assert!(t.checked_login_input(&uia, Field::Password, None).is_err());
                return;
            }
            assert!(t.paired());
            if matches!(mode.as_str(), "blur" | "switch") {
                for _ in 0..100 {
                    if t.validate(&uia).is_err() { break; }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                assert_eq!(t.validate(&uia), Err("输入焦点已变化"));
                if mode == "switch" {
                    assert!(t.restore_clicked_field(&uia).is_err());
                    return;
                }
                t.restore_clicked_field(&uia).unwrap();
            }
            t.remember_masked_pair();
            assert_eq!(t.verified_pair.is_some(), mode != "visible");
            if mode == "toggle" || mode == "replace" {
                for _ in 0..120 {
                    if !protected_field(t.pair.as_ref().unwrap()) { break; }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                assert!(!protected_field(t.pair.as_ref().unwrap()));
                if mode == "replace" {
                    assert!(t.checked_login_input(&uia, Field::Password, None).is_err());
                    return;
                }
            }
            t.checked_login_input(&uia, Field::Password, None).unwrap();
            if t.page.as_str() == "https://lw-reveal.test/login" && t.input_page == t.page {
                t.checked_login_input(&uia, Field::Username, None).unwrap().write("fixture-user").unwrap();
                t.checked_login_input(&uia, Field::Password, None).unwrap().write("fixture-only").unwrap();
            }
        }
    }

    #[test]
    #[ignore = "独立 Chrome LW-Reveal-83 登录页，设置 LW_TEST_HWND 后切换显示密码"]
    fn chrome_revealed_login() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        assert!(get_window_title(hwnd).starts_with("LW-Reveal-83"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let filter = uia
                .CreatePropertyCondition(UIA_IsPasswordPropertyId, &VARIANT::from(true))
                .unwrap();
            let field = root.FindFirst(TreeScope_Descendants, &filter).unwrap();
            let page = Url::parse("https://lw-reveal.test/login").unwrap();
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
                verified_pair: None,
            };
            assert_eq!(target.kind, Field::Password);
            target.pair_username(&uia).unwrap();
            let mut old = target.clone();
            old.remember_masked_pair();
            for _ in 0..200 {
                if !protected_field(&target.field) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(!protected_field(&target.field));
            assert!(target.detect_registration(&uia).is_err());
            target.remember_login_pair(&uia, &old);
            assert!(target.detect_registration(&uia).unwrap().is_none());
            let pid = target.root.CurrentProcessId().unwrap() as u32;
            let mut detected = Target::capture(
                &uia, hwnd, pid, &mut Default::default(), std::iter::empty(), Some(&old), None,
            ).unwrap();
            assert_eq!(detected.kind, Field::Password);
            detected.pair_username(&uia).unwrap();
            detected.refresh_display_rect(&uia).unwrap();
            assert!(detected.login_pair().is_some());
            assert_eq!(target.checked_kind(&uia, &target.field), Ok(Field::Password));
            let mut account = old.clone();
            account.field = old.pair.clone().unwrap();
            account.kind = Field::Username;
            account.pair = None;
            account.remember_login_pair(&uia, &old);
            assert!(same(&uia, &account.find_pair(&uia).unwrap(), &old.field));
            account.verified_pair = None;
            account.page.set_path("/other");
            account.remember_login_pair(&uia, &old);
            assert!(account.find_pair(&uia).is_err());
        }
    }

    #[test]
    #[ignore = "只读检查独立测试窗口中的跨域 iframe"]
    fn isolated_cross_origin_frame() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        assert!(get_window_title(hwnd).starts_with("LW-Frame-Guard-"));
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia = crate::platform::windows::browser_url::automation().unwrap();
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let cond = uia.CreatePropertyCondition(UIA_NamePropertyId, &VARIANT::from("LWGuardField")).unwrap();
            let field = (0..20).find_map(|_| {
                let found = root.FindFirst(TreeScope_Descendants, &cond).ok();
                if found.is_none() { std::thread::sleep(std::time::Duration::from_millis(100)); }
                found
            }).expect("missing child field");
            let docs = documents(&uia, &root, &field).expect("missing document chain");
            assert!(docs.len() >= 2, "iframe missing from document chain");
            let page = document_url(docs.last().unwrap()).unwrap();
            let child = document_url(docs.first().unwrap()).unwrap();
            assert_ne!(page.origin(), child.origin());
            assert!(document_pair(&docs).is_none());
            assert!(embedded_site(&uia, hwnd).is_none());
        }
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
            if let Ok(expected) = std::env::var("LW_TEST_URL")
                && expected.starts_with("https://lw-") && !expected.ends_with("/frame") {
                assert_eq!(embedded_site(&uia, hwnd).as_deref(), Some(expected.as_str()));
                let chain = documents(&uia, &root, &field).unwrap();
                let doc = chain.last().unwrap();
                assert!(embedded_source(doc, &Url::parse("https://unrelated.invalid/").unwrap()).is_none());
            }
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
                verified_pair: None,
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
                    assert_eq!(receipt::occupied(&first), None);
                    assert_ne!(receipt::occupied(&input), Some(true));
                    WritableInput::for_element(&input)
                        .unwrap()
                        .write("demo-test")
                        .unwrap();
                    // 原生受保护 EDIT 可能完全禁止查询，不能把未知当作空值。
                    assert_ne!(receipt::occupied(&input), Some(false));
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
    fn multiline_structure_takes_precedence_over_account_hints() {
        assert!(multiline_editor("autocomplete=username;multiline=true;required=false"));
        assert!(multiline_editor(" MULTILINE = True "));
        for props in ["", "multiline=false", "description=multiline=true", "autocomplete=tel"] {
            assert!(!multiline_editor(props));
        }
        assert_eq!(classify(false, "mobile"), Some(Field::Username));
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
        assert_eq!(semantic_hint("inputmode=email;autocomplete=section-a one-time-code"), "one-time-code");
        assert_eq!(semantic_hint("autocomplete=username webauthn"), "username");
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

#[test]
#[ignore = "需运行 tests/browser-forms.ps1，限定测试页面，仅写入虚构数据"]
fn isolated_browser_form() {
    use windows::Win32::System::Com::*;
    use litewarden_core::models::VaultIdentity;
    let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
    let hwnd = HWND(raw as _);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        assert_eq!(GetForegroundWindow(), hwnd);
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let pid = uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() as u32;
        let captured = Target::capture(
            &uia, hwnd, pid, &mut Default::default(), std::iter::empty(), None, None,
        );
        let expected = std::env::var("LW_TEST_URL").unwrap();
        if expected == "https://autofill.me/form/reset-password" {
            match std::env::var("LW_RESET_CASE").as_deref() {
                Ok("code") => return assert!(matches!(captured, Err(RESET_CODE))),
                Ok("ambiguous") => return assert!(matches!(captured, Err("重置页面只允许明确的新密码框和确认框"))),
                _ => {}
            }
        }
        let mut target = captured.unwrap();
        assert_eq!(target.docs.len(), 1);
        assert_eq!(target.page.as_str(), expected);
        if expected.starts_with("https://lw-") {
            // 在同一组虚构表单上单独测试无原生地址栏时的文档读取和换站保护。
            let doc = target.docs.last().unwrap();
            assert!(embedded_source(doc, &target.page).is_some());
            assert!(embedded_source(doc, &Url::parse("https://unrelated.invalid/").unwrap()).is_none());
            assert_eq!(embedded_site(&uia, hwnd).as_deref(), Some(expected.as_str()));
        }
        match expected.as_str() {
            // 仅测试入口允许这三张公开表单。应用识别逻辑不依赖域名。
            "https://www.python.org/accounts/signup/"
            | "https://dash.cloudflare.com/sign-up"
            | "https://practice.expandtesting.com/register" => {
                let (kind, first, second, paired) = match expected.as_str() {
                    "https://www.python.org/accounts/signup/" =>
                        ("email", "lw-form-test@example.org", "LwFixture8745", true),
                    "https://dash.cloudflare.com/sign-up" =>
                        ("email", "lw-form-test@example.org", "", false),
                    _ => ("name", "LwFixture8745", "", true),
                };
                assert_eq!(target.signup_account(&uia), Some(kind));
                target = target.start_bundle(&uia, kind, first, second).unwrap();
                assert_eq!(target.registration_pair(), paired);
                let value = "Fixture-Only-42!";
                target.registration_input(&uia, false).unwrap().write(value).unwrap();
                if paired {
                    target.complete_pair(&uia, value).unwrap();
                }
                return;
            }
            "https://lw-regression.test/signup" | "https://lw-regression.test/signup-name" => {
                let (kind, first, other, second) = if expected.ends_with("-name") {
                    ("name", "Fox123", "email", "test@example.org")
                } else {
                    ("email", "test@example.org", "name", "Fox123")
                };
                assert_eq!(target.bundle_kind(&uia).as_deref(), Some(other));
                target = target.start_bundle(&uia, kind, first, second).unwrap();
                assert_eq!(target.registration_accounts(&uia), ("test@example.org".into(), Some("Fox123".into())));
                let value = "Fixture-Only-42!";
                target.registration_input(&uia, false).unwrap().write(value).unwrap();
                target.complete_pair(&uia, value).unwrap();
                return;
            }
            "https://lw-regression.test/region" => {
                let profile = VaultIdentity { country: Some("Canada".into()), state: Some("Ontario".into()), city: Some("Toronto".into()), postal_code: Some("12345".into()), ..Default::default() };
                let plan = target.profile_plan(&uia).expect("no region plan");
                let labels = plan.labels(&profile);
                assert_eq!(labels.len(), 4);
                target.fill_profile(&uia, &plan, &profile, &labels).unwrap();
                return;
            }
            "https://lw-regression.test/create-account" => {
                assert_eq!(target.kind, Field::Username);
                let expected_kind = match std::env::var("LW_ACCOUNT_CASE").unwrap().as_str() {
                    "combined" => None,
                    "signup" => Some("email"),
                    _ => panic!("unknown account case"),
                };
                assert_eq!(target.signup_account(&uia), expected_kind);
                return;
            }
            "https://autofill.me/form/change-password" | "https://autofill.me/form/reset-password" => {
                assert!(target.changing() && !target.old_field(&uia));
                assert!(target.old_input(&uia).is_none());
                assert!(target.checked_login_input(&uia, Field::Password, None).is_err());
                assert!(target.checked_login_input(&uia, Field::Password, Some("demo")).is_err());
                if expected.ends_with("reset-password") {
                    assert_eq!(target.registration_accounts(&uia), (String::new(), None));
                }
                let value = "Fixture-Only-42!";
                target.registration_input(&uia, false).unwrap().write(value).unwrap();
                if target.registration_pair() {
                    target.complete_pair(&uia, value).unwrap();
                }
                return;
            }
            "https://lw-regression.test/changepassword-old" => {
                assert!(target.old_field(&uia));
                target.old_input(&uia).unwrap().write("Test-Old-Only").unwrap();
                return;
            }
            "https://lw-regression.test/change" | "https://lw-regression.test/changepassword-new" => {
                assert!(target.changing() && target.registration_pair() && !target.old_field(&uia));
                let value = "Fixture-Only-42!";
                target.registration_input(&uia, false).unwrap().write(value).unwrap();
                target.complete_pair(&uia, value).unwrap();
                return;
            }
            "https://lw-regression.test/single" | "https://lw-regression.test/six"
            | "https://lw-second.test/single" | "https://lw-second.test/six" => {
                assert_eq!(target.kind, Field::Totp);
                assert_eq!(target.code_count(), if expected.ends_with("/six") { 6 } else { 1 });
                target.write_code(&uia, "123456", true, 0,
                    std::time::Instant::now() + std::time::Duration::from_secs(5)).unwrap();
                return;
            }
            "https://rsolomakhin.github.io/autofill/" => {}
            _ => panic!("unexpected test page"),
        }
        assert_eq!(target.kind, Field::Identity(Kind::City));
        let profile = VaultIdentity {
            first_name: Some("Example".into()),
            city: Some("Testville".into()),
            company: Some("Example Company".into()),
            postal_code: Some("12345".into()),
            ..Default::default()
        };
        let plan = target.profile_plan(&uia).expect("no safe profile scope");
        let labels = plan.labels(&profile);
        assert!(labels.contains(&Kind::City.label()));
        assert!(labels.contains(&Kind::Zip.label()));
        assert!(!labels.contains(&Kind::Company.label()));
        target.fill_profile(&uia, &plan, &profile, &labels).unwrap();
    }
}
