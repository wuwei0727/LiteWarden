use super::*;

#[derive(Clone)]
pub(in super::super) struct Registration {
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
            "注册",
            "创建账户",
            "创建账号",
        ],
    )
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
    has(text, &["forgotpassword", "找回密码", "忘记密码"])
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

fn form(uia: &IUIAutomation, field: &IUIAutomationElement) -> Option<IUIAutomationElement> {
    unsafe {
        let walker = uia.RawViewWalker().ok()?;
        let mut node = field.clone();
        for _ in 0..24 {
            node = walker.GetParentElement(&node).ok()?;
            if node.CurrentControlType().ok()? == UIA_DocumentControlTypeId {
                break;
            }
            if node
                .CurrentAriaRole()
                .is_ok_and(|v| v.to_string().eq_ignore_ascii_case("form"))
            {
                return Some(node);
            }
        }
        None
    }
}

impl Registration {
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

impl Target {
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
                old.registration
                    .as_ref()
                    .is_some_and(|prev| prev.matches(uia, &r.first, r.confirm.as_ref()))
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
        if !self.same_documents(uia, &focused) || !protected_field(&focused) {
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
        let scope = form(uia, &self.field);
        Some(
            self.visible_edits(uia)?
                .into_iter()
                .filter(|input| {
                    self.same_documents(uia, input)
                        && match (&scope, form(uia, input)) {
                            (Some(a), Some(b)) => same(uia, a, &b),
                            (None, None) => true,
                            _ => false,
                        }
                })
                .collect(),
        )
    }

    pub(super) fn detect_registration(
        &self,
        uia: &IUIAutomation,
    ) -> Result<Option<Registration>, &'static str> {
        let edits = self.form_edits(uia).ok_or("无法检查注册表单")?;
        let passwords: Vec<_> = edits.iter().filter(|e| protected_field(e)).collect();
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
        // 填入后占位文字可能消失。仅复用已验证的同一组受保护控件。
        let known = self
            .registration
            .as_ref()
            .is_some_and(|r| r.matches(uia, first, second));
        if self.registration_pair() && second.is_none() {
            return Err("原注册密码框不完整，请隐藏明文并确保两格可见");
        }
        if !passwords.iter().any(|p| same(uia, p, &self.field)) {
            return Err("焦点不在当前表单密码框内");
        }
        let account = edits
            .windows(2)
            .any(|pair| same(uia, &pair[1], first) && field_kind(&pair[0]) == Ok(Field::Username));
        if purpose(&context, &a, b.as_deref(), account, known)? == Purpose::Login {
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
            first: (*first).clone(),
            confirm: second.cloned(),
        }))
    }

    // 只在用户点选生成密码时读取明确标为邮箱或账号的普通输入框。
    pub(in super::super) fn registration_username(&self, uia: &IUIAutomation) -> String {
        let mut best = None;
        for input in self.form_edits(uia).unwrap_or_default() {
            if protected_field(&input) {
                continue;
            }
            let hint = compact(&input_hint(&input));
            if has(
                &hint,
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
                ],
            ) {
                continue;
            }
            let score = if has(&hint, &["email", "邮箱", "电子邮件"]) {
                2
            } else if has(
                &hint,
                &["username", "loginname", "用户名", "登录名", "账号", "帐号"],
            ) {
                1
            } else {
                continue;
            };
            if let Some(raw) = value_pattern(&input).and_then(|p| unsafe { p.CurrentValue().ok() })
            {
                let value = raw.to_string().trim().to_owned();
                if !value.is_empty()
                    && value.len() <= 320
                    && best.as_ref().is_none_or(|(s, _)| score > *s)
                {
                    best = Some((score, value));
                }
            }
        }
        best.map(|(_, value)| value).unwrap_or_default()
    }

    pub(in super::super) fn registration_input(
        &self,
        uia: &IUIAutomation,
        second: bool,
    ) -> Option<WritableInput> {
        let expected = self.registration.as_ref()?;
        let actual = self.detect_registration(uia).ok()??;
        if !expected.matches(uia, &actual.first, actual.confirm.as_ref()) {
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

#[cfg(test)]
mod tests {
    use super::*;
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
