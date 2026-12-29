use super::*;

#[derive(Clone)]
pub(in super::super) struct Registration {
    split_new: bool,
    reset: bool,
    old: Option<IUIAutomationElement>,
    first: IUIAutomationElement,
    confirm: Option<IUIAutomationElement>,
}

fn has(text: &str, words: &[&str]) -> bool {
    words.iter().any(|word| text.contains(word))
}

fn compact(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .collect()
}

fn signup(text: &str) -> bool {
    has(
        text,
        &[
            "register",
            "registration",
            "signup",
            "createaccount",
            "createanaccount",
            "createyouraccount",
            "注册",
            "註冊",
            "建立帳戶",
            "创建账户",
            "创建账号",
        ],
    )
}

pub(super) fn signup_field(text: &str, password: bool) -> bool {
    let hint = compact(text);
    signup(&hint) && !change(&hint) && !current(&hint) && !recovery(&hint)
        && !has(&hint, &["code", "pin", "驗證碼", "验证码", "動態碼", "动态码"])
        && otp::allows_registration(&hint)
        && if password {
            has(&hint, &["password", "密码", "密碼"]) || confirm(&hint)
        } else {
            // createAccount 是表单前缀，不能单凭其中的 account 就认定为账号框。
            let role = hint.replace("createanaccount", "").replace("createaccount", "")
                .replace("创建账号", "");
            !role.contains("密碼") && account_type(&role).is_some()
        }
}

// 只识别明确的共用入口，避免把注册页的“已有账号？登录”链接算成登录表单。
fn shared_entry(text: &str) -> bool {
    has(&compact(text), &[
        "登录或注册", "注册或登录", "登入或註冊", "註冊或登入",
        "loginorsignup", "signuporlogin", "signinorsignup", "signuporsignin",
        "loginorregister", "signinorregister", "registerorlogin", "registerorsignin",
        "signinorcreateanaccount", "loginorcreateanaccount",
    ])
}

fn change(text: &str) -> bool {
    has(
        text,
        &[
            "oldpassword",
            "changepassword",
            "resetpassword",
            "passwordreset",
            "recoverpassword",
            "旧密码",
            "原密码",
            "修改密码",
            "更改密码",
            "重置密码",
        ],
    )
}

fn current(text: &str) -> bool {
    has(text, &["currentpassword", "当前密码"])
}

fn recovery(text: &str) -> bool {
    has(text, &["forgotpassword", "passwordrecovery", "找回密码", "忘记密码"])
}

fn reset_page(context: &str) -> bool {
    recovery(context) || has(context, &["resetpassword", "passwordreset", "recoverpassword", "重置密码"])
}

pub(super) fn reset_code(hint: &str) -> bool {
    has(&compact(hint), &["resetcode", "resettoken", "recoverycode", "重置代码", "重置码", "恢复代码"])
}

// 重置页只允许生成新密码。账号、重置码、旧密码和角色不明的输入框都不能作为目标。
fn reset_fields(first: &str, second: Option<&str>) -> bool {
    let safe = |s: &str| !current(s) && !reset_code(s)
        && !has(s, &["oldpassword", "existingpassword", "原密码", "旧密码", "现有密码",
            "验证码", "verificationcode", "onetimecode", "otp"]);
    safe(first) && !confirm(first)
        && has(first, &["newpassword", "createpassword", "新密码", "设置密码"])
        && second.is_none_or(|s| safe(s) && confirm(s))
}

fn confirm(text: &str) -> bool {
    has(
        text,
        &[
            "confirm",
            "repeat",
            "retype",
            "passwordagain",
            "password2",
            "确认",
            "重复",
            "再次输入",
        ],
    )
}

// 只接受明确的旧密码 → 新密码 → 可选确认框。不从框的数量推断改密。
fn change_fields(labels: &[String]) -> bool {
    let [old, new, rest @ ..] = labels else {
        return false;
    };
    let is_old = |s: &str| current(s) || has(s, &["oldpassword", "原密码", "旧密码", "现有密码"]);
    let is_new = |s: &str| has(s, &["newpassword", "新密码"]);
    is_old(old)
        && !confirm(old)
        && !is_new(old)
        && is_new(new)
        && !confirm(new)
        && !is_old(new)
        && match rest {
            [] => true,
            [last] => !is_old(last) && (confirm(last) || is_new(last)),
            _ => false,
        }
}

fn registration_hint(context: &str, first: &str, second: Option<&str>) -> bool {
    if change(context)
        || recovery(context)
        || change(first)
        || current(first)
        || confirm(first)
        || second.is_some_and(|s| change(s) || current(s))
    {
        return false;
    }
    let explicit = signup(context) || signup(first);
    let new = has(
        first,
        &["newpassword", "createpassword", "设置密码", "新密码"],
    );
    match second {
        Some(other) => confirm(other) || (explicit && (new || first == other)),
        None => explicit || new,
    }
}

fn accept_registration(context: &str, first: &str, second: Option<&str>, known: bool) -> bool {
    registration_hint(context, first, second)
        || (known
            && !change(context)
            && !recovery(context)
            && !current(first)
            && !change(first)
            && !confirm(first)
            && !second.is_some_and(|s| change(s) || current(s)))
}

#[derive(Debug, PartialEq, Eq)]
enum Purpose {
    Login,
    Register,
}

// 账号配对、直接点击密码框和写入复核共用相同规则。不读取字段值。
fn split_change(context: &str, hint: &str, second: Option<&str>) -> Option<bool> {
    if !has(context, &["changepassword", "passwordchange", "updatepassword", "修改密码", "更改密码", "更新密码"])
        || recovery(context) || signup(context) || has(context, &["reset", "重置"]) {
        return None;
    }
    if second.is_none() && (current(hint) || has(hint, &["oldpassword", "旧密码", "原密码"]))
        && !has(hint, &["newpassword", "新密码"]) {
        return Some(false);
    }
    (has(hint, &["newpassword", "新密码"]) && !confirm(hint) && !current(hint)
        && !change(hint) && second.is_none_or(confirm)).then_some(true)
}

fn purpose(
    context: &str,
    first: &str,
    second: Option<&str>,
    account: bool,
    known: bool,
) -> Result<Purpose, &'static str> {
    if change(context) || recovery(context) {
        return Err("页面标题或地址指向修改、重置或找回密码");
    }
    if change(first) || second.is_some_and(change) {
        return Err("密码框标记为旧密码、修改或重置密码");
    }
    if confirm(first) {
        return Err("首个密码框为确认密码，无法确定原密码框");
    }
    if let Some(other) = second {
        if current(first) || current(other) {
            return Err("多个密码框包含当前密码，按修改密码处理");
        }
        if !accept_registration(context, first, Some(other), known) {
            return Err("两个密码框缺少明确的新密码或确认密码标记");
        }
        return Ok(Purpose::Register);
    }
    if has(
        first,
        &["newpassword", "createpassword", "设置密码", "新密码"],
    ) || signup(first)
    {
        if current(first) {
            return Err("当前密码和新密码标记冲突");
        }
        return Ok(Purpose::Register);
    }
    // 登录框的辅助名称可能附带“忘记密码”链接；不能由该链接推断整个表单是重置页。
    if recovery(first) && !account && !current(first) {
        return Err("含找回密码提示且缺少相邻账号框");
    }
    if current(first) {
        return Ok(Purpose::Login);
    }
    if accept_registration(context, first, None, known) {
        return Ok(Purpose::Register);
    }
    Ok(Purpose::Login)
}

// 显示密码后浏览器会移除保护标记，明文控件必须有明确的辅助名称。
#[derive(PartialEq, Eq)]
enum Label {
    Password,
    Current,
    Confirm,
    Existing,
    Other,
}

fn label(name: &str) -> Label {
    match compact(name).as_str() {
        "密码" | "新密码" | "设置密码" | "password" | "newpassword" | "createpassword" => {
            Label::Password
        }
        "确认" | "确认密码" | "确认新密码" | "重复密码" | "再次输入密码" | "confirm"
        | "confirmpassword" | "confirmnewpassword" | "repeatpassword" | "retypepassword" => {
            Label::Confirm
        }
        "当前密码" | "旧密码" | "原密码" | "现有密码" | "currentpassword" | "oldpassword" => {
            Label::Current
        }
        s if change(s) || current(s) => Label::Existing,
        _ => Label::Other,
    }
}

fn field_label(input: &IUIAutomationElement) -> Label {
    label(
        &unsafe { input.CurrentName() }
            .unwrap_or_default()
            .to_string(),
    )
}

pub(super) fn login_label(input: &IUIAutomationElement) -> bool {
    matches!(field_label(input), Label::Password | Label::Current)
}

pub(super) fn revealed_candidate(input: &IUIAutomationElement) -> bool {
    matches!(
        field_label(input),
        Label::Password | Label::Confirm | Label::Current
    )
}

// 单格还需在 detect_registration 中复核注册上下文，不能凭名称授权填充。
fn password_indices(fields: &[(bool, Label)]) -> Result<Vec<usize>, &'static str> {
    let indices: Vec<_> = fields
        .iter()
        .enumerate()
        .filter_map(|(i, (masked, label))| {
            (*masked || matches!(label, Label::Current | Label::Password | Label::Confirm))
                .then_some(i)
        })
        .collect();
    if let [i] = indices.as_slice()
        && fields[*i] == (false, Label::Password)
        && fields.iter().all(|(_, label)| *label != Label::Existing)
    {
        return Ok(indices);
    }
    if indices.iter().any(|&i| !fields[i].0)
        && (!(2..=3).contains(&indices.len()) || indices.windows(2).any(|w| w[1] != w[0] + 1))
    {
        return Err("明文密码需要同一表单内明确相邻的密码组合");
    }
    Ok(indices)
}

fn valid_change_roles(fields: &[(bool, Label)], indices: &[usize]) -> bool {
    indices.iter().enumerate().all(|(position, &i)| {
        let (masked, label) = &fields[i];
        *masked
            || matches!(
                (position, label),
                (0, Label::Current) | (1, Label::Password) | (2, Label::Confirm)
            )
    })
}

fn revealed_pair(labels: &[Label]) -> Option<usize> {
    let mut candidates = labels
        .iter()
        .enumerate()
        .filter(|(_, l)| **l != Label::Other);
    match (candidates.next(), candidates.next(), candidates.next()) {
        (Some((a, Label::Password)), Some((b, Label::Confirm)), None) if b == a + 1 => Some(a),
        _ => None,
    }
}

pub(super) fn eligible(input: &IUIAutomationElement) -> bool {
    unsafe {
        let hint = compact(&input_hint(input));
        input.CurrentControlType().ok() == Some(UIA_EditControlTypeId)
            && input.CurrentIsEnabled().is_ok_and(|v| v.as_bool())
            && input.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
            && input
                .CurrentIsKeyboardFocusable()
                .is_ok_and(|v| v.as_bool())
            && !has(
                &hint,
                &["otp", "验证码", "securitycode", "onetime", "pin", "动态码"],
            )
            && WritableInput::for_element(input).is_some()
    }
}

fn login_button(name: &str, input: RECT, button: RECT) -> Option<bool> {
    let h = input.bottom - input.top;
    if h <= 0 || button.bottom <= button.top || button.right <= button.left { return None; }
    let center = button.left + (button.right - button.left) / 2;
    match name {
        "hide" | "hidepassword" | "concealpassword" | "隐藏" | "隐藏密码" | "隱藏密碼"
            if button.left <= input.right + h / 2 && button.right >= input.right - h
                && button.right - button.left <= 3 * h
                && input.bottom.min(button.bottom) - input.top.max(button.top) >= h / 3 => Some(true),
        "login" | "signin" | "logon" | "登录" | "登入" | "登錄" | "登录账号" | "登录账户"
        | "continue" | "继续" | "繼續"
            if (0..=6 * h).contains(&(button.top - input.bottom))
                && (input.left..=input.right + h).contains(&center) => Some(false),
        _ => None,
    }
}

fn form(uia: &IUIAutomation, field: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    unsafe {
        let walker = uia.RawViewWalker().ok()?;
        let mut node = field.clone();
        for _ in 0..24 {
            probe::check().ok()?;
            node = walker.GetParentElement(&node).ok()?;
            if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                break;
            }
            if node.CurrentControlType().ok()? == UIA_WindowControlTypeId
                || node.CurrentAriaRole().is_ok_and(|v|
                    matches!(v.to_string().to_ascii_lowercase().as_str(), "form" | "dialog" | "alertdialog"))
            {
                return Some(node);
            }
        }
        None
    }
}

impl Registration {
    fn same_old(&self, uia: &IUIAutomation, other: &Self) -> bool {
        if self.reset != other.reset || self.split_new != other.split_new { return false; }
        match (&self.old, &other.old) {
            (None, None) => true,
            (Some(a), Some(b)) => same(uia, a, b),
            _ => false,
        }
    }

    fn matches(
        &self,
        uia: &IUIAutomation,
        first: &IUIAutomationElement,
        second: Option<&IUIAutomationElement>,
    ) -> bool {
        same(uia, &self.first, first)
            && match (&self.confirm, second) {
                (Some(a), Some(b)) => same(uia, a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

fn account_type(hint: &str) -> Option<&'static str> {
    if has(
        hint,
        &[
            "confirm",
            "firstname",
            "lastname",
            "search",
            "验证码",
            "搜索",
            "确认",
            "密码",
            "password",
            "otp",
            "phone",
            "手机",
        ],
    ) {
        None
    } else if email_hint(hint) {
        Some("email")
    } else if has(
        hint,
        &[
            "username",
            "loginname",
            "userid",
            "用户名",
            "登录名",
            "账号",
            "帐号",
            "account",
        ],
    ) {
        Some("name")
    } else {
        None
    }
}

fn registration_passwords(context: &str, edits: &[IUIAutomationElement]) -> bool {
    let mut passwords = edits.iter().filter(|e| protected_field(e));
    let Some(first) = passwords.next() else { return false };
    let second = passwords.next();
    passwords.next().is_none() && registration_hint(
        context, &compact(&input_hint(first)), second.map(|e| compact(&input_hint(e))).as_deref(),
    )
}

impl Target {
    pub(super) fn profile_contact(&self, uia: &IUIAutomation, k: Kind) -> bool {
        let edits = self.form_edits(uia).unwrap_or_default();
        let profile = edits
            .iter()
            .any(|e| identity_kind(e).is_some_and(|v| !matches!(v, Kind::Email | Kind::Phone)));
        let context = self.registration_context();
        if k == Kind::Phone && (signup(&context) || profile || registration_passwords(&context, &edits)) {
            return true;
        }
        profile && !edits.iter().any(protected_field) && !signup(&context)
    }

    pub(in super::super) fn signup_account(&self, uia: &IUIAutomation) -> Option<&'static str> {
        if self.kind == Field::Identity(Kind::Phone) {
            let context = self.registration_context();
            let register = signup(&context) || self.form_edits(uia)
                .is_some_and(|edits| registration_passwords(&context, &edits));
            return (register && !recovery(&context) && !change(&context)).then_some("phone");
        }
        if self.kind != Field::Username || protected_field(&self.field) {
            return None;
        }
        let hint = compact(&input_hint(&self.field));
        let kind = account_type(&hint)?;
        let context = self.registration_context();
        if change(&context) || recovery(&context) {
            return None;
        }
        if signup(&context) || signup_field(&hint, false) {
            // 标题或路径可能只有注册字样。仅调整独立账号步骤，密码写入保护沿用原判定。
            let shared = shared_entry(&context) || self.docs.first().is_some_and(|doc| {
                visible_text_matches(uia, doc, shared_entry).unwrap_or(false)
            });
            if shared && !self.form_edits(uia)?.iter().any(protected_field) {
                return None;
            }
            return Some(kind);
        }
        // 有些单页应用的地址和标题不含注册标记，检查同表单的新密码或确认框。
        let edits = self.form_edits(uia)?;
        registration_passwords(&context, &edits).then_some(kind)
    }

    pub(in super::super) fn same_registration_field(
        &self,
        uia: &IUIAutomation,
        old: &Target,
    ) -> bool {
        self.hwnd == old.hwnd
            && self.page == old.page
            && self.input_page == old.input_page
            && old.same_documents(uia, &self.field)
            && old.registration.as_ref().is_some_and(|r| {
                same(uia, &r.first, &self.field)
                    || r.confirm
                        .as_ref()
                        .is_some_and(|c| same(uia, c, &self.field))
            })
    }

    pub(in super::super) fn same_registration(&self, uia: &IUIAutomation, old: &Target) -> bool {
        self.same_registration_field(uia, old)
            && self.registration.as_ref().is_some_and(|r| {
                old.registration.as_ref().is_some_and(|prev| {
                    prev.same_old(uia, r) && prev.matches(uia, &r.first, r.confirm.as_ref())
                })
            })
    }

    // Chromium 的 SetValue 可能把焦点移到刚写入的控件。只允许在原表单的两个控件内移动。
    pub(in super::super) fn follow_registration_focus(
        &mut self,
        uia: &IUIAutomation,
    ) -> Option<()> {
        let focused = unsafe { uia.GetFocusedElement().ok()? };
        let r = self.registration.as_ref()?;
        if !same(uia, &focused, &r.first)
            && !r.confirm.as_ref().is_some_and(|c| same(uia, &focused, c))
        {
            return None;
        }
        if !self.same_documents(uia, &focused)
            || !(protected_field(&focused) || revealed_candidate(&focused))
        {
            return None;
        }
        self.rect = unsafe { focused.CurrentBoundingRectangle().ok()? };
        self.field = focused;
        self.validate(uia).ok()
    }

    fn registration_context(&self) -> String {
        compact(&format!(
            "{} {} {}",
            self.title_hint(),
            self.input_page.path(),
            self.input_page.fragment().unwrap_or_default()
        ))
    }

    // 首次识别时密码可能已显示。只认同一登录表单中贴着密码框的显隐按钮和下方的登录操作。
    pub(super) fn visible_login_controls(&self, uia: &IUIAutomation, input: &IUIAutomationElement) -> bool {
        if self.docs.len() != 1 || self.page.scheme() != "https" || self.page.origin() != self.input_page.origin() {
            return false;
        }
        let context = self.registration_context();
        if signup(&context) || change(&context) || reset_page(&context)
            || !has(&context, &["login", "signin", "登录", "登入", "logon"])
        {
            return false;
        }
        let Ok(rect) = (unsafe { input.CurrentBoundingRectangle() }) else { return false };
        let scope = form(uia, input);
        let Some(buttons) = bounded_controls(uia, &self.docs[0], Some(UIA_ButtonControlTypeId), 48, scope.as_ref()) else {
            return false;
        };
        let mut toggle = false;
        let mut submit = false;
        for button in buttons {
            if probe::check().is_err() { return false; }
            let Ok(name) = (unsafe { button.CurrentName() }) else { continue };
            let name = compact(&name.to_string());
            let Ok(bounds) = (unsafe { button.CurrentBoundingRectangle() }) else { continue };
            let Some(is_toggle) = login_button(&name, rect, bounds) else { continue };
            if !unsafe { button.CurrentIsOffscreen() }.is_ok_and(|v| !v.as_bool())
                || !self.same_documents(uia, &button) { continue; }
            match (&scope, form(uia, &button)) {
                (Some(a), Some(b)) if same(uia, a, &b) => (),
                (None, None) => (),
                _ => continue,
            }
            if is_toggle { toggle = true; } else { submit = true; }
            if toggle && submit { return true; }
        }
        false
    }

    pub(super) fn check_login_pair(
        &self,
        input: &IUIAutomationElement,
    ) -> Result<(), &'static str> {
        match purpose(
            &self.registration_context(),
            &compact(&input_hint(input)),
            None,
            true,
            false,
        )? {
            Purpose::Login => Ok(()),
            Purpose::Register => Err("识别为注册或新密码框"),
        }
    }

    pub(super) fn form_edits(&self, uia: &IUIAutomation) -> Option<Vec<IUIAutomationElement>> {
        probe::form_snapshot(uia, &self.field, || self.scan_edits(uia))
    }

    fn scan_edits(&self, uia: &IUIAutomation) -> Option<Vec<IUIAutomationElement>> {
        let scope = form(uia, &self.field);
        let mut edits = Vec::new();
        // Chrome 从 form 节点枚举时可能漏掉账号框。从文档枚举，仍逐项核对文档和最近的 form。
        for input in self.visible_edits(uia, scope.as_ref())? {
            probe::check().ok()?;
            if self.same_documents(uia, &input)
                && match (&scope, form(uia, &input)) {
                    (Some(a), Some(b)) => same(uia, a, &b),
                    (None, None) => true,
                    _ => false,
                }
            {
                edits.push(input);
            }
        }
        probe::check().ok()?;
        Some(edits)
    }

    pub(in super::super) fn same_password_group(&self, uia: &IUIAutomation, old: &Target) -> bool {
        self.hwnd == old.hwnd
            && self.page == old.page
            && self.input_page == old.input_page
            && self
                .registration
                .as_ref()
                .zip(old.registration.as_ref())
                .is_some_and(|(r, prev)| {
                    prev.same_old(uia, r) && prev.matches(uia, &r.first, r.confirm.as_ref())
                })
    }

    pub(in super::super) fn continues_change(&self, old: &Target) -> bool {
        self.registration.as_ref().is_some_and(|r| r.split_new)
            && old.registration.as_ref().is_some_and(|r| r.old.is_some())
            && self.hwnd == old.hwnd && self.page.origin() == old.page.origin()
            && old.input_page.origin() == self.page.origin()
    }

    pub(in super::super) fn changing(&self) -> bool {
        self.registration.as_ref().is_some_and(|r| r.reset || r.old.is_some() || r.split_new)
    }

    pub(in super::super) fn old_field(&self, uia: &IUIAutomation) -> bool {
        self.registration
            .as_ref()
            .and_then(|r| r.old.as_ref())
            .is_some_and(|e| same(uia, e, &self.field))
    }

    pub(in super::super) fn old_input(&self, uia: &IUIAutomation) -> Option<WritableInput> {
        let actual = self.detect_registration(uia).ok()??;
        if !self.old_field(uia)
            || !same(uia, actual.old.as_ref()?, &self.field)
            || !self
                .registration
                .as_ref()?
                .matches(uia, &actual.first, actual.confirm.as_ref())
            || (!protected_field(&self.field) && field_label(&self.field) != Label::Current)
            || !self.current(uia)
        {
            return None;
        }
        WritableInput::for_element(&self.field)
    }

    pub(super) fn password_rects(&self) -> Vec<RECT> {
        let Some(r) = &self.registration else { return Vec::new() };
        r.old.iter().chain([&r.first]).chain(r.confirm.iter())
            .filter_map(|e| unsafe { e.CurrentBoundingRectangle().ok() })
            .collect()
    }

    // 调用方已逐层比对当前文档和原文档。仅供建议展示，写入仍完整扫描。

    pub(super) fn cached_group(&self, uia: &IUIAutomation, old: &Target) -> Option<Registration> {
        let r = old.registration.as_ref()?;
        let confirm = r.confirm.as_ref()?;
        let fields = || r.old.iter().chain([&r.first, confirm]);
        if !fields().any(|e| same(uia, e, &self.field)) {
            return None;
        }
        let roles = r.old.iter().map(|_| Label::Current).chain([Label::Password, Label::Confirm]);
        for (field, role) in fields().zip(roles) {
            if !unsafe { field.CurrentIsOffscreen() }.is_ok_and(|off| !off.as_bool())
                || !unsafe { field.CurrentIsEnabled() }.is_ok_and(|enabled| enabled.as_bool())
                || (!protected_field(field) && (field_label(field) != role || !eligible(field))) {
                return None;
            }
        }
        Some(r.clone())
    }

    pub(super) fn detect_registration(
        &self,
        uia: &IUIAutomation,
    ) -> Result<Option<Registration>, &'static str> {
        let edits = self.form_edits(uia).ok_or("无法检查注册表单")?;
        let fields: Vec<_> = edits
            .iter()
            .map(|e| probe::check().map(|_| (protected_field(e), field_label(e))))
            .collect::<Result<_, _>>()?;
        let indices = match password_indices(&fields) {
            Err(_) if field_label(&self.field) == Label::Current
                && self.verified_reveal(uia, &self.field)
                && (edits.len() == 1 || self.find_pair(uia).is_ok()) => return Ok(None),
            result => result?,
        };
        let revealed = indices.iter().any(|&i| !fields[i].0);
        let mut passwords: Vec<_> = indices.iter().map(|&i| &edits[i]).collect();
        let old = if passwords.len() >= 2
            && change_fields(
                &passwords
                    .iter()
                    .map(|p| compact(&input_hint(p)))
                    .collect::<Vec<_>>(),
            ) {
            if !valid_change_roles(&fields, &indices) {
                return Err("明文改密字段角色不明确");
            }
            if !eligible(passwords[0]) {
                return Err("旧密码框不可写");
            }
            Some(passwords.remove(0).clone())
        } else {
            None
        };
        if revealed && old.is_none() && passwords.len() > 1 {
            let labels: Vec<_> = fields.into_iter().map(|(_, label)| label).collect();
            let i = revealed_pair(&labels).ok_or("未找到明确相邻的明文密码和确认框")?;
            if indices != [i, i + 1] {
                return Err("明文密码组合与表单不一致");
            }
        }
        let [first, rest @ ..] = passwords.as_slice() else {
            return Err("当前表单未找到可见的受保护密码框");
        };
        if passwords.len() > 2 {
            return Err("同一表单有三个或更多密码框，按修改密码处理");
        }
        let second = rest.first().copied();
        let context = self.registration_context();
        let a = compact(&input_hint(first));
        let b = second.map(|e| compact(&input_hint(e)));
        // 填入后占位文字可能消失。仅复用已验证的同一组控件。
        let known = self
            .registration
            .as_ref()
            .is_some_and(|r| r.matches(uia, first, second));
        if self.registration_pair() && second.is_none() {
            return Err("原注册密码框不完整，请隐藏明文并确保两格可见");
        }
        if !old.as_ref().is_some_and(|e| same(uia, e, &self.field))
            && !passwords.iter().any(|p| same(uia, p, &self.field))
        {
            return Err("焦点不在当前表单密码框内");
        }
        let account = edits
            .windows(2)
            .any(|pair| same(uia, &pair[1], first) && field_kind(&pair[0]) == Ok(Field::Username));
        let reset = reset_page(&context);
        if reset && (old.is_some() || revealed || self.page.scheme() != "https"
            || self.page.origin() != self.input_page.origin()
            || !reset_fields(&a, b.as_deref()))
        {
            return Err("重置页面只允许明确的新密码框和确认框");
        }
        let step = if !reset && old.is_none() && !revealed && !account
            && self.page.origin() == self.input_page.origin() && self.page.scheme() == "https" {
            split_change(&context, &a, b.as_deref())
        } else { None };
        if step == Some(false) {
            if !eligible(first) { return Err("旧密码框不可写"); }
            return Ok(Some(Registration { split_new: false, reset: false, old: Some((*first).clone()), first: (*first).clone(), confirm: None }));
        }
        if revealed && old.is_none() && second.is_none() {
            if !single_revealed_signup(&context, &a, known && !self.changing()) {
                if self.verified_reveal(uia, first) && (account || edits.len() == 1) {
                    if account { self.find_pair(uia)?; }
                    return Ok(None);
                }
                return Err(super::REVEAL_NEEDS_PAIR);
            }
        } else if old.is_none()
            && !reset && step.is_none() && purpose(&context, &a, b.as_deref(), account, known)? == Purpose::Login
        {
            return Ok(None);
        }
        if !passwords.iter().all(|p| eligible(p)) {
            return Err("注册密码框不可写");
        }
        if let Some(other) = second {
            let a =
                unsafe { first.CurrentBoundingRectangle() }.map_err(|_| "注册密码框位置不可读")?;
            let b = unsafe { other.CurrentBoundingRectangle() }.map_err(|_| "确认框位置不可读")?;
            let vertical = b.top >= a.bottom
                && b.top - a.bottom <= 8 * (a.bottom - a.top)
                && a.left < b.right
                && a.right > b.left;
            let horizontal = b.left >= a.right
                && b.left - a.right < a.right - a.left
                && a.top < b.bottom
                && a.bottom > b.top;
            if !vertical && !horizontal {
                return Err("注册密码框不相邻");
            }
        }
        Ok(Some(Registration {
            split_new: step == Some(true),
            reset,
            old,
            first: (*first).clone(),
            confirm: second.cloned(),
        }))
    }

    pub(in super::super) fn contains_account(&self, uia: &IUIAutomation, account: &Target) -> bool {
        self.hwnd == account.hwnd
            && self.page == account.page
            && self.input_page == account.input_page
            && self.same_documents(uia, &account.field)
            && self.form_edits(uia).is_some_and(|edits| {
                edits.iter().any(|e| same(uia, e, &self.field))
                    && edits.iter().any(|e| same(uia, e, &account.field))
            })
    }

    // 只在用户主动填入或保存时读取明确标为邮箱或账号的普通输入框。
    pub(in super::super) fn registration_username(&self, uia: &IUIAutomation) -> String {
        self.registration_accounts(uia).0
    }

    pub(in super::super) fn registration_accounts(&self, uia: &IUIAutomation) -> (String, Option<String>) {
        if self.registration.as_ref().is_some_and(|r| r.reset) {
            return (String::new(), None);
        }
        let mut best = None;
        let mut names = std::collections::BTreeSet::new();
        for input in self.form_edits(uia).unwrap_or_default() {
            if protected_field(&input) || field_label(&input) != Label::Other {
                continue;
            }
            let hint = compact(&input_hint(&input));
            let score = match account_type(&hint) {
                Some("email") => 2,
                Some(_) => 1,
                None => continue,
            };
            if let Some(raw) = value_pattern(&input).and_then(|p| unsafe { p.CurrentValue().ok() })
            {
                let value = raw.to_string().trim().to_owned();
                if account_type(&hint) == Some("name") && super::super::signup::valid("name", &value) {
                    names.insert(value.clone());
                }
                if !value.is_empty()
                    && value.len() <= 320
                    && best.as_ref().is_none_or(|(s, _)| score > *s)
                {
                    best = Some((score, value));
                }
            }
        }
        match best {
            Some((2, email)) if names.len() == 1 && !names.contains(&email) => (email, names.pop_first()),
            other => (other.map(|(_, value)| value).unwrap_or_default(), None),
        }
    }

    // 校验提示可能引发重排或重建确认框。只在原文档的同一组新密码框内恢复。
    pub(in super::super) fn complete_pair(
        &mut self,
        uia: &IUIAutomation,
        secret: &str,
    ) -> Result<(), &'static str> {
        let expected = self.registration.clone().ok_or("原表单不存在")?;
        let mut reason = "确认框尚未稳定";
        for delay in [0, 45, 100, 180] {
            if delay > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            self.validate_source()?;
            if unsafe { GetForegroundWindow() } != self.hwnd {
                return Err("前台窗口已变化");
            }
            let Ok(focus) = (unsafe { uia.GetFocusedElement() }) else {
                continue;
            };
            if !self.same_documents(uia, &focus) {
                continue;
            }
            let mut current = self.clone();
            current.field = focus;
            let Ok(Some(actual)) = current.detect_registration(uia) else {
                reason = "重新识别密码组合失败";
                continue;
            };
            let Some(confirm) = actual.confirm.as_ref() else {
                continue;
            };
            if !expected.same_old(uia, &actual) {
                return Err("当前密码框已变化");
            }

            if !same(uia, &current.field, &actual.first) && !same(uia, &current.field, confirm) {
                return Err("焦点已离开新密码组");
            }
            let verify = |e: &IUIAutomationElement| {
                if protected_field(e) {
                    return None;
                }
                value_pattern(e)
                    .and_then(|p| unsafe { p.CurrentValue().ok() })
                    .map(|v| v.as_wide().iter().copied().eq(secret.encode_utf16()))
            };
            let first_value = verify(&actual.first);
            if !pair_continuity(
                same(uia, &expected.first, &actual.first),
                expected
                    .confirm
                    .as_ref()
                    .is_some_and(|e| same(uia, e, confirm))
                    || expected.old.is_some(),
                first_value,
            ) {
                reason = "无法核验首框或原密码组合";
                continue;
            }
            let Ok(rect) = (unsafe { current.field.CurrentBoundingRectangle() }) else {
                continue;
            };
            current.rect = rect;
            current.registration = Some(actual.clone());
            let Some(input) = current.registration_input(uia, true) else {
                reason = "确认框校验失败";
                continue;
            };
            if verify(confirm) != Some(true) && input.write(secret).is_none() {
                reason = "确认框拒绝写入";
                continue;
            }
            *self = current;
            let _ = self.follow_registration_focus(uia);
            if verify(confirm) == Some(false) {
                reason = "确认框回读不一致";
                continue;
            }
            return Ok(());
        }
        Err(reason)
    }

    pub(in super::super) fn registration_input(
        &self,
        uia: &IUIAutomation,
        second: bool,
    ) -> Option<WritableInput> {
        let expected = self.registration.as_ref()?;
        let actual = self.detect_registration(uia).ok()??;
        if self.old_field(uia)
            || !expected.same_old(uia, &actual)
            || !expected.matches(uia, &actual.first, actual.confirm.as_ref())
        {
            return None;
        }
        let input = if second {
            actual.confirm.as_ref()?
        } else {
            &actual.first
        };
        let writable = WritableInput::for_element(input)?;
        self.current(uia).then_some(writable)
    }

    pub(in super::super) fn registration_pair(&self) -> bool {
        self.registration
            .as_ref()
            .is_some_and(|r| r.confirm.is_some())
    }
}

// 首框重建后，仅在仍有原控件且能核实已写入的新密码时继续。
fn pair_continuity(first_same: bool, other_same: bool, first_matches: Option<bool>) -> bool {
    match first_matches {
        Some(false) => false,
        Some(true) => first_same || other_same,
        None => first_same,
    }
}

fn single_revealed_signup(context: &str, hint: &str, known: bool) -> bool {
    !recovery(hint) && accept_registration(context, hint, None, known)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_login_needs_aligned_controls() {
        let field = RECT { left: 20, top: 100, right: 360, bottom: 150 };
        let eye = RECT { left: 360, top: 102, right: 410, bottom: 148 };
        let login = RECT { left: 20, top: 220, right: 410, bottom: 270 };
        assert_eq!(login_button("hidepassword", field, RECT { right: 480, ..eye }), Some(true));
        assert_eq!(login_button("hide", field, RECT { left: 430, right: 470, ..eye }), None);
        for label in ["hide", "hidepassword", "隐藏密码"] {
            assert_eq!(login_button(label, field, eye), Some(true));
            assert_eq!(login_button(label, field, login), None);
        }
        for label in ["登录", "signin", "login"] {
            assert_eq!(login_button(label, field, login), Some(false));
            assert_eq!(login_button(label, field, eye), None);
        }
        for label in ["signup", "resetpassword", "设置密码", "showpassword", "forgotpassword"] {
            assert_eq!(login_button(label, field, eye), None);
            assert_eq!(login_button(label, field, login), None);
        }
    }

    #[test]
    fn pair_retry_requires_a_verified_anchor() {
        assert!(pair_continuity(true, false, None));
        assert!(pair_continuity(false, true, Some(true)));
        assert!(!pair_continuity(false, true, None));
        assert!(!pair_continuity(false, false, Some(true)));
        assert!(!pair_continuity(true, true, Some(false)));
    }

    #[test]
    fn combined_account_step_requires_explicit_shared_heading() {
        for label in ["登录或注册", "Sign in or sign up", "Log in or register", "註冊或登入"] {
            assert!(shared_entry(label));
        }
        for label in ["创建账号", "Already registered? Sign in", "注册已有账号登录", "Sign up", "Login"] {
            assert!(!shared_entry(label));
        }
    }

    #[test]
    fn login_labels_do_not_turn_a_single_password_into_a_change_form() {
        for label in [
            "current-password",
            "当前密码",
            "Password Forgot Password?",
            "密码 忘记密码",
            "Password",
        ] {
            assert_eq!(
                purpose("login", &compact(label), None, true, false),
                Ok(Purpose::Login)
            );
        }
        assert_eq!(
            purpose("", "currentpassword", None, false, false),
            Ok(Purpose::Login)
        );
        assert_eq!(
            purpose("loginsignup", "password", None, true, false),
            Ok(Purpose::Register)
        );
    }

    #[test]
    fn registration_markers_do_not_override_conflicting_field_roles() {
        for hint in ["Signup-EmailField", "register_username", "注册邮箱", "create_account_email"] {
            assert!(signup_field(hint, false), "{hint}");
            assert!(!signup_field(hint, true), "{hint}");
        }
        for hint in ["Signup-PasswordField", "register-password", "注册密码", "註冊密碼"] {
            assert!(signup_field(hint, true), "{hint}");
            assert!(!signup_field(hint, false), "{hint}");
            assert_eq!(purpose("", &compact(hint), None, true, false), Ok(Purpose::Register));
        }
        for hint in ["signup-email-code", "signup-email-otp", "signup-password-captcha",
            "signup-current-password", "signup-password-reset", "signup-payment-email",
            "signup-email-cvv", "注册邮箱验证码", "signup-password-2fa", "login password",
            "createAccount-birthday", "createAccount-address"] {
            assert!(!signup_field(hint, false) && !signup_field(hint, true), "{hint}");
        }
    }

    #[test]
    fn keep_registration_and_recovery_separate_from_login() {
        assert_eq!(
            purpose("signup", "password", None, true, false),
            Ok(Purpose::Register)
        );
        assert_eq!(
            purpose("", "newpassword", Some("confirmpassword"), true, false),
            Ok(Purpose::Register)
        );
        for page in ["resetpassword", "forgotpassword", "修改密码"] {
            assert!(purpose(page, "currentpassword", None, true, false).is_err());
        }
        for hint in ["oldpassword", "confirmpassword", "原密码"] {
            assert!(purpose("login", hint, None, true, false).is_err());
        }
        assert!(purpose("", "currentpassword", Some("newpassword"), true, false).is_err());
        assert!(purpose("", "password", Some("password"), true, false).is_err());
    }

    #[test]
    fn reset_is_generator_only() {
        for page in ["resetpassword", "passwordreset", "forgotpassword", "passwordrecovery", "重置密码", "找回密码"] {
            assert!(reset_page(page));
            for field in ["password", "currentpassword", "newpassword", "新密码"] {
                assert!(purpose(page, field, None, true, true).is_err());
            }
        }
        assert!(reset_fields("新密码", None));
        assert!(reset_fields("newpassword", Some("confirmnewpassword")));
        for field in ["password", "oldpassword", "currentpasswordnewpassword", "旧密码新密码",
            "confirmnewpassword", "重置代码", "newpasswordresetcode", "onetimecode"] {
            assert!(!reset_fields(field, None));
        }
        for other in ["password", "oldpassword", "confirmcurrentpassword", "重置代码"] {
            assert!(!reset_fields("新密码", Some(other)));
        }
    }

    #[test]
    fn split_change_requires_explicit_context_and_roles() {
        assert_eq!(split_change("changepassword", "currentpassword", None), Some(false));
        assert_eq!(split_change("修改密码", "新密码", Some("确认新密码")), Some(true));
        for ctx in ["login", "resetpassword", "signup", ""] {
            assert_eq!(split_change(ctx, "newpassword", None), None);
        }
        assert_eq!(split_change("changepassword", "password", None), None);
    }

    #[test]
    fn changes_require_explicit_roles_in_order() {
        let check =
            |names: &[&str]| change_fields(&names.iter().map(|s| compact(s)).collect::<Vec<_>>());
        assert!(check(&[
            "Current Password",
            "New Password",
            "Confirm new password"
        ]));
        assert!(check(&["原密码", "新密码", "确认"]));
        assert!(check(&["旧密码", "新密码"]));
        assert!(!check(&["密码", "新密码", "确认"]));
        assert!(!check(&["旧密码", "确认新密码", "新密码"]));
        assert!(!check(&["旧密码", "新密码", "当前密码"]));
    }

    #[test]
    fn registration_context_ignores_case_and_separators() {
        assert!(signup(&compact("Create an account with us")));
        assert!(signup(&compact("/sign-up")));
        assert!(change(&compact("/reset-password")));
        assert!(confirm(&compact("Confirm Password")));
    }

    #[test]
    fn missing_placeholders_require_the_original_controls() {
        assert!(accept_registration("", "edit", Some("edit"), true));
        assert!(!accept_registration("", "edit", Some("edit"), false));
        assert!(!accept_registration(
            "resetpassword",
            "edit",
            Some("edit"),
            true
        ));
        assert!(!accept_registration(
            "",
            "currentpassword",
            Some("edit"),
            true
        ));
        assert!(!accept_registration("", "edit", Some("oldpassword"), true));
    }

    #[test]
    fn email_labels_reach_both_account_and_signup_detection() {
        for label in [
            "电子邮件",
            "电子邮件地址",
            "邮箱",
            "邮件地址",
            "E-mail",
            "Email address",
        ] {
            let hint = format!("{label} _r_t_-control textbox");
            assert_eq!(classify(false, &hint), Some(Field::Username));
            assert_eq!(account_type(&compact(&hint)), Some("email"));
        }
        for label in ["电子邮件验证码", "搜索电子邮件", "确认电子邮件"] {
            assert_eq!(classify(false, label), None);
            assert_eq!(account_type(&compact(label)), None);
        }
    }

    #[test]
    fn account_labels_exclude_other_identity_fields() {
        assert_eq!(account_type(&compact("Email address")), Some("email"));
        assert_eq!(account_type(&compact("User name")), Some("name"));
        assert_eq!(account_type("用户名"), Some("name"));
        for label in ["firstname", "confirmemail", "手机号", "验证码", "password"] {
            assert_eq!(account_type(label), None);
        }
    }

    #[test]
    fn single_visible_password_requires_signup_or_same_verified_field() {
        let fields = [(false, Label::Other), (false, label("密码 *"))];
        assert_eq!(password_indices(&fields).unwrap(), [1]);
        assert!(single_revealed_signup("register", "密码", false));
        assert!(single_revealed_signup("创建账号", "密码", false));
        assert!(single_revealed_signup("", "newpassword", false));
        assert!(single_revealed_signup("", "password", true));
        assert!(!single_revealed_signup("login", "password", false));
        assert!(password_indices(&[(false, label("确认密码"))]).is_err());
        for (context, hint) in [
            ("resetpassword", "password"),
            ("register", "currentpassword"),
            ("register", "确认密码"),
            ("forgotpassword", "password"),
            ("", "找回密码"),
        ] {
            assert!(!single_revealed_signup(context, hint, true));
        }
    }

    #[test]
    fn change_visibility_combinations_keep_all_password_fields() {
        for mask in 0..8 {
            let fields = [
                (false, Label::Other),
                (mask & 1 != 0, label("当前密码 *")),
                (mask & 2 != 0, label("新密码 *")),
                (mask & 4 != 0, label("确认新密码 *")),
            ];
            let indices = password_indices(&fields).unwrap();
            assert_eq!(indices, [1, 2, 3]);
            assert!(valid_change_roles(&fields, &indices));
            assert_eq!(password_indices(&fields[..3]).unwrap(), [1, 2]);
        }
        assert!(password_indices(&[(false, label("Current password"))]).is_err());
        assert!(
            password_indices(&[
                (false, Label::Current),
                (false, Label::Other),
                (true, Label::Password)
            ])
            .is_err()
        );
        assert!(!valid_change_roles(
            &[(false, Label::Password), (true, Label::Password)],
            &[0, 1]
        ));
    }

    #[test]
    fn revealed_registration_requires_one_adjacent_explicit_pair() {
        let pair =
            |names: &[&str]| revealed_pair(&names.iter().map(|s| label(s)).collect::<Vec<_>>());
        assert_eq!(pair(&["邮箱", "密码", "确认"]), Some(1));
        assert_eq!(pair(&["Password", "Confirm password"]), Some(0));
        assert_eq!(pair(&["密码"]), None);
        assert_eq!(pair(&["邮箱", "确认"]), None);
        assert_eq!(pair(&["密码", "验证码", "确认"]), None);
        assert_eq!(pair(&["密码", "密码", "确认"]), None);
        assert_eq!(pair(&["旧密码", "确认"]), None);
        assert_eq!(pair(&["当前密码", "新密码", "确认"]), None);
    }

    #[test]
    fn generic_password_and_confirmation_are_a_pair() {
        assert!(registration_hint("", "password", Some("confirmpassword")));
        assert!(registration_hint("注册", "密码", Some("确认密码")));
        assert!(registration_hint("signup", "password", None));
        assert!(registration_hint("", "newpassword", None));
        assert!(!registration_hint("", "password", None));
        assert!(!registration_hint("", "password", Some("password")));
        assert!(!registration_hint(
            "resetpassword",
            "newpassword",
            Some("confirm")
        ));
        assert!(!registration_hint(
            "signup",
            "currentpassword",
            Some("newpassword")
        ));
        assert!(!registration_hint("", "confirmpassword", None));
    }
}

impl Target {
    // 只有明确同一个表单内的空白账号和注册密码才能组合填入。
    fn bundle(
        &self,
        uia: &IUIAutomation,
    ) -> Option<(Vec<(&'static str, IUIAutomationElement)>, Target)> {
        if self.docs.len() != 1 {
            return None;
        }
        let inputs = self.form_edits(uia)?;
        if inputs.len() < 2 || !inputs.iter().any(protected_field) { return None; }
        let scope = form(uia, &self.field)?;
        let mut accounts = Vec::new();
        let mut passwords = Vec::new();
        for input in inputs {
            if !same(uia, &scope, &form(uia, &input)?) {
                return None;
            }
            if protected_field(&input) {
                passwords.push(input);
            } else if let Some(kind) = account_type(&compact(&input_hint(&input))) {
                if accounts.iter().any(|(k, _)| *k == kind)
                    || field_kind(&input) != Ok(Field::Username)
                    || !Self::account_value(&input).ok()?.is_empty()
                {
                    return None;
                }
                accounts.push((kind, input));
            }
        }
        if !accounts.iter().any(|(_, e)| same(uia, e, &self.field)) {
            return None;
        }
        let mut next = self.clone();
        next.field = passwords.first()?.clone();
        next.kind = Field::Password;
        next.pair = None;
        next.paired_username = None;
        next.verified_pair = None;
        let group = next.detect_registration(uia).ok()??;
        if group.old.is_some()
            || !same(uia, &next.field, &group.first)
            || passwords.len() != 1 + usize::from(group.confirm.is_some())
            || passwords.iter().any(|e| {
                !value_pattern(e)
                    .is_some_and(|v| unsafe { v.CurrentValue() }.is_ok_and(|x| x.is_empty()))
            })
        {
            return None;
        }
        next.registration = Some(group);
        Some((accounts, next))
    }

    pub(in super::super) fn bundle_kind(&self, uia: &IUIAutomation) -> Option<String> {
        let (accounts, _) = self.bundle(uia)?;
        Some(
            accounts
                .iter()
                .find(|(_, e)| !same(uia, e, &self.field))
                .map_or("single", |(k, _)| *k)
                .to_owned(),
        )
    }

    pub(in super::super) fn start_bundle(
        &self,
        uia: &IUIAutomation,
        kind: &str,
        value: &str,
        other: &str,
    ) -> Option<Target> {
        self.validate(uia).ok()?;
        let (accounts, mut next) = self.bundle(uia)?;
        if kind == "phone" || self.signup_account(uia)? != kind || accounts.len() != 1 + usize::from(!other.is_empty())
        {
            return None;
        }
        if accounts
            .iter()
            .any(|(k, _)| !super::super::signup::valid(k, if *k == kind { value } else { other }))
        {
            return None;
        }
        let scope = form(uia, &self.field)?;
        // Chromium 的 SetValue 可能把焦点移动到刚写入的账号框。
        // 只接受已经复核的同一组账号控件，不能接管用户切换到的其他字段。
        let account_focus = || {
            // 校验提示可使表单重排。这里按原控件写入，不依赖起始坐标。
            if unsafe { GetForegroundWindow() } != self.hwnd || self.validate_source().is_err() {
                return false;
            }
            unsafe { uia.GetFocusedElement() }.is_ok_and(|focused| {
                accounts.iter().any(|(_, e)| same(uia, &focused, e))
                    && self.same_documents(uia, &focused)
                    && form(uia, &focused).is_some_and(|f| same(uia, &scope, &f))
                    && unsafe { focused.CurrentIsOffscreen() }.is_ok_and(|v| !v.as_bool())
            })
        };
        for (k, input) in &accounts {
            let text = if *k == kind { value } else { other };
            if !account_focus()
                || !self.same_documents(uia, input)
                || !same(uia, &scope, &form(uia, input)?)
                || !Self::account_value(input).ok()?.is_empty()
            {
                return None;
            }
            WritableInput::for_element(input)?.write(text)?;
        }
        // SetValue 返回时辅助功能树可能尚未同步，只等待读回，不重复写入。
        for attempt in 0..6 {
            if !account_focus() || !same(uia, &scope, &form(uia, &next.field)?) {
                return None;
            }
            if accounts.iter().all(|(k, input)| {
                Self::account_value(input).ok().as_deref()
                    == Some(if *k == kind { value } else { other })
            }) {
                break;
            }
            if attempt == 5 {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        unsafe {
            next.field.SetFocus().ok()?;
        }
        for _ in 0..5 {
            if next.display_focus(uia) == Ok(None) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        next.refresh_display_rect(uia).ok()?;
        let group = next.registration.as_ref()?;
        for e in std::iter::once(&group.first).chain(&group.confirm) {
            if !protected_field(e) || !unsafe { value_pattern(e)?.CurrentValue().ok()? }.is_empty()
            {
                return None;
            }
        }
        Some(next)
    }
}
