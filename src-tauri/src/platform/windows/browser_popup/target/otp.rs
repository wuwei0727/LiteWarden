use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hint {
    Other,
    Excluded,
    Digit,
    Manual,
    Authenticator,
}

pub(super) fn hint(text: &str) -> Hint {
    classify_hint(text, false)
}

// 注册标记本身只排除动态码；校验注册字段时仍需检查所有其他冲突信号。
pub(super) fn allows_registration(text: &str) -> bool {
    classify_hint(text, true) == Hint::Other
}

fn classify_hint(text: &str, registration: bool) -> Hint {
    let s: String = text
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    let has = |terms: &[&str]| terms.iter().any(|t| s.contains(t));
    let strong = has(&[
        "totp",
        "authenticator",
        "authenticationapp",
        "验证器",
        "驗證器",
        "身分驗證應用",
        "身份验证应用",
        "动态口令",
        "动态验证码",
    ]);
    let generic = has(&[
        "onetimecode",
        "onetimepassword",
        "verificationcode",
        "securitycode",
        "2fa",
        "twofactor",
        "secondfactor",
        "mfacode",
        "验证码",
        "驗證碼",
        "动态码",
        "双重验证",
        "双因素认证",
        "两步验证",
        "二步验证",
    ]) || s.replace("forgotpassword", "").contains("otp");
    if (!registration && has(&["注册", "註冊", "创建账号", "建立帳戶", "signup", "createaccount"])) || has(&[
        "captcha",
        "支付", "付款", "转账", "轉帳", "交易確認", "交易确认",
        "payment", "checkout", "transferconfirmation", "confirmtransaction",
        "修改密码", "修改密碼", "更改密碼", "更改密码", "changepassword",
        "recoverycode",
        "backupcode",
        "恢复码",
        "恢复代码",
        "恢复代碼",
        "备用码",
        "备份码",
        "图形验证",
        "图片验证",
        "短信",
        "簡訊",
        "電子郵件",
        "備用碼",
        "備份碼",
        "復原碼",
        "recoverykey",
        "textmessage",
        "senttoyour",
        "sentacodeto",
        "smscode",
        "emailcode",
        "cvv",
        "cvc",
    ]) || ((strong || generic)
        && has(&[
            "sms",
            "email",
            "mailcode",
            "phone",
            "mobile",
            "textmessage",
            "邮箱",
            "郵箱",
            "郵件",
            "手機",
            "邮件",
            "手机",
            "短讯",
            "找回",
            "重置",
            "reset",
            "recovery",
            "backup",
        ]))
    {
        return Hint::Excluded;
    }
    if !strong
        && !generic
        && (1..=6).any(|i| {
            s.contains(&format!("digit{i}of6"))
                || s.contains(&format!("第{i}位共6位"))
                || s == format!("{i}of6")
                || s == format!("第{i}格共6格")
        })
    {
        return Hint::Digit;
    }
    if strong {
        Hint::Authenticator
    } else if generic {
        Hint::Manual
    } else {
        Hint::Other
    }
}

#[derive(Clone)]
pub(in super::super) struct Codes {
    items: Vec<IUIAutomationElement>,
    rects: Vec<RECT>,
    pub automatic: bool,
    pub contextual: bool,
    pub readonly_account: Option<String>,
}

pub(super) fn empty(e: &IUIAutomationElement) -> bool {
    // Chrome 切换焦点时可能暂时拿不到 ValuePattern。仅在读取失败时重查一次，
    // 已有输入、受保护字段和仍无法确认空值的控件一律停止。
    let read_empty = || {
        if protected_field(e) {
            return Some(false);
        }
        unsafe { value_pattern(e)?.CurrentValue().ok().map(|s| s.is_empty()) }
    };
    read_empty().or_else(|| {
        probe::check().ok()?;
        read_empty()
    }) == Some(true)
}

// 无标签分格只能作为候选，必须再核对整行和上方的验证器说明。
pub(super) fn anonymous(e: &IUIAutomationElement) -> bool {
    unsafe {
        e.CurrentName().is_ok_and(|name| name.is_empty())
            && e.CurrentBoundingRectangle().is_ok_and(|r| {
                let w = r.right - r.left;
                let h = r.bottom - r.top;
                h > 0 && w > 0 && w <= h * 2 && h <= w * 3
            })
    }
}

fn adjacent(a: RECT, b: RECT) -> bool {
    let w = a.right - a.left;
    let h = a.bottom - a.top;
    w > 0
        && h > 0
        && b.left >= a.right
        && b.left - a.right <= w
        && (a.top - b.top).abs() <= h / 4
        && (a.bottom - b.bottom).abs() <= h / 4
        && (w - (b.right - b.left)).abs() <= w / 3
}

// 非标准名称仅用于进入分格探测，不能单独证明这是验证码。
fn digit_shape(r: RECT, label: &str) -> bool {
    let w = r.right - r.left;
    let h = r.bottom - r.top;
    h > 0
        && w > 0
        && w <= h * 2
        && h <= w * 3
        && hint(&format!("{label} verification code")) != Hint::Excluded
        && ![
            "search",
            "搜索",
            "password",
            "密码",
            "pin code",
            "card number",
            "银行卡",
        ]
        .iter()
        .any(|word| label.contains(word))
}

pub(super) fn possible_digit(e: &IUIAutomationElement, label: &str) -> bool {
    unsafe {
        e.CurrentBoundingRectangle()
            .is_ok_and(|r| digit_shape(r, label))
    }
}

// 上方可有标题或多行说明，下方只取紧邻的辅助文字，排除切换验证方式的链接。
fn label_gap(first: RECT, last: RECT, r: RECT) -> Option<i32> {
    let h = first.bottom - first.top;
    if h <= 0 || r.right <= first.left || r.left >= last.right || r.bottom <= r.top {
        return None;
    }
    let above = first.top - r.bottom;
    let below = r.top - first.bottom;
    if (0..=2 * h).contains(&above) {
        Some(above)
    } else if (0..=h / 2).contains(&below) {
        Some(below)
    } else {
        None
    }
}

// UIA 可能拆分说明中的数字、粗体或链接。按语义顺序核对近处的输入指令，
// 允许“生成的当前 6 位验证码”等修饰语，不能仅凭标题和通用标签判断。
fn authenticator_instruction(text: &str) -> bool {
    if hint(text) != Hint::Authenticator {
        return false;
    }
    let has = |terms: &[&str]| terms.iter().any(|word| text.contains(word));
    if has(&["无法使用", "無法使用", "改用", "切换", "instead", "switchto", "cantuse", "cannotuse"]) {
        return false;
    }
    let ordered = |parts: &[&[&str]]| {
        let mut rest = text;
        for part in parts {
            let Some(end) = part.iter().filter_map(|word| {
                rest.find(word).map(|start| start + word.len())
            }).min() else {
                return false;
            };
            rest = &rest[end..];
        }
        true
    };
    let app = &["authenticator", "authenticationapp", "totp"][..];
    let action = &["enter", "type", "provide"][..];
    ordered(&[
        &["输入", "輸入"],
        &["验证器", "驗證器", "身份验证应用", "身分驗證應用"],
        &["生成", "產生", "显示", "顯示"],
        &["代码", "代碼", "验证码", "驗證碼", "动态码", "動態碼"],
    ]) || ordered(&[action, &["code"], &["from", "generatedby", "generatedfor", "inyour", "inthe"], app])
        || ordered(&[action, app, &["generated", "generates", "shows"], &["code"]])
}

fn inbox_instruction(text: &str) -> bool {
    let s = text.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase()
        .replace("你的", "").replace("您的", "");
    ["checkyourinbox", "checkyouremail", "checkyourmailbox", "codesenttoyouremail",
     "检查收件箱", "檢查收件匣", "查看收件箱", "查看收件匣", "检查邮箱", "查看邮箱",
     "檢查信箱", "查看信箱", "查收邮件", "查收郵件"]
        .iter().any(|term| s.contains(term))
}

pub(super) const INBOX: &str = "当前页面要求查收邮件";

// UIA 可能将加粗的收件人拆成单独节点。只接受一个完整地址，拒绝遮挡或多收件人。
fn delivery_recipient<'a>(text: &'a str, isolated: Option<&str>, expected: Option<&str>) -> Option<&'a str> {
    let (before, after) = text.split_once('@')?;
    if after.contains('@') || text.contains(['*', '•', '…', '●']) { return None; }
    let left = before.rsplit(|c: char| c.is_whitespace() || "：:，。(<（「“到至向给".contains(c)).next()?;
    let right = after.split(|c: char| c.is_whitespace() || !c.is_ascii() || ",;)>]".contains(c))
        .next()?.trim_end_matches('.');
    if left.is_empty() || left.starts_with('.') || left.ends_with('.') || left.contains("..")
        || !left.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        || !right.contains('.') || right.split('.').any(|s| s.is_empty()
            || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')) { return None; }
    let prefix = &before[..before.len() - left.len()];
    let compact = prefix.to_lowercase().replace(char::is_whitespace, "");
    let address = &text[prefix.len()..before.len() + 1 + right.len()];
    // 已有登录上下文时只认完整、唯一且精确相等的账号，不依赖语种或文本节点的拆分。
    if let Some(user) = expected { return (address == user).then_some(address); }
    // 邮件挑战中单独标注的地址不依赖提示的语言及词序。仍须由调用方核对账号和站点。
    if isolated == Some(address) && !prefix.trim().is_empty() && !after[right.len()..].trim().is_empty() {
        return Some(address);
    }
    if !["sentto", "sentacodeto", "sentanemailto", "emailedto", "sentaverificationcodeto",
        "wesent", "wevesent", "we’vesent", "we'vesent", "发送至", "发送到", "发送给", "發送至", "發送到",
        "寄至", "寄到", "已向", "我们向", "我們向"]
        .iter().any(|s| compact.contains(s)) { return None; }
    Some(address)
}

pub(super) fn verify_code_document(doc: &IUIAutomationElement, page: &Url) -> Result<(), &'static str> {
    if unsafe { doc.CurrentName() }.is_ok_and(|name| inbox_instruction(&name.to_string())) {
        return Err(INBOX);
    }
    if challenge_route(page.path()) == Hint::Excluded {
        return Err("非登录验证器流程");
    }
    Ok(())
}

fn challenge_route(path: &str) -> Hint {
    let mut challenge = false;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let segment = segment.to_ascii_lowercase();
        match segment.as_str() {
            "reset" | "recovery" | "reset-password" | "change-password" | "register"
            | "signup" | "sign-up" | "checkout" | "payment" | "transfer" | "enroll"
            | "setup" | "sms" | "email" | "email-code" | "backup-code"
            | "email-verification" | "verify-email" | "email-otp" | "check-inbox" => return Hint::Excluded,
            "mfa" | "2fa" | "mfa-challenge" | "two-factor" | "two_factor" | "two-factor-authentication" => challenge = true,
            _ => {}
        }
    }
    if challenge { Hint::Manual } else { Hint::Other }
}

// 页面证据只决定能否参与登录续填。窗口、来源、会话、账号和时限由 Follow 复核。
#[derive(Default)]
struct ChallengeText {
    title: bool,
    prompt: bool,
    excluded: bool,
    fragments: String,
    nearby: String,
}

impl ChallengeText {
    fn observe(&mut self, text: &str, close: bool) {
        let part: String = text.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect();
        if part.is_empty() { return; }
        if self.fragments.len() + part.len() > 4096 {
            self.excluded = true;
            return;
        }
        self.fragments.push_str(&part);
        if close { self.nearby.push_str(&part); }
        let s = &self.fragments;
        self.excluded |= hint(&format!("{s} verification code")) == Hint::Excluded;
        self.title |= ["twofactorauthentication", "multifactorauthentication",
            "twofactorverification", "twostepverification", "twostepauthentication",
            "双重身份验证", "雙重身分驗證", "雙重身份驗證", "双重身份认证", "雙重身分認證",
            "双因素认证", "雙因素認證", "双因素验证", "雙因素驗證",
            "双重验证", "雙重驗證", "两步验证", "兩步驗證", "两步认证", "兩步認證"]
            .iter().any(|t| s.contains(t));
        let prompt = &self.nearby;
        // 仅作未标注控件的辅助证据。标题和附近的登录动作可以来自不同文本节点。
        let login = ["登入", "登录", "login", "signin"].iter().any(|word| prompt.contains(word));
        let action = ["完成", "輸入", "输入", "required", "enter", "complete"]
            .iter().any(|word| prompt.contains(word));
        self.prompt |= login && action;
    }

    fn classify(&self, nearby: Option<Hint>) -> (Hint, bool) {
        if self.excluded || nearby == Some(Hint::Excluded) {
            return (Hint::Excluded, false);
        }
        if nearby == Some(Hint::Authenticator) || authenticator_instruction(&self.nearby) {
            return (Hint::Authenticator, false);
        }
        // 通用双因素说明仅可在核对本次登录及唯一候选后升级。
        if self.qualifies() || (self.title && ["enterthecode", "verificationcode", "onetimecode", "输入验证码", "動態碼", "动态码",
            "应用中的身份验证码", "应用中的验证码", "應用程式中的驗證碼", "應用程式中的身分驗證碼"]
            .iter().any(|t| self.nearby.contains(t))) {
            return (Hint::Manual, true);
        }
        if self.title || self.prompt || nearby == Some(Hint::Manual) || hint(&self.nearby) == Hint::Manual {
            return (Hint::Manual, false);
        }
        (Hint::Other, false)
    }

    fn form_evidence(&self, nearby: Option<Hint>, route: Hint, structured: bool) -> (Hint, bool) {
        let (purpose, linked) = self.classify(nearby);
        if route == Hint::Excluded || purpose == Hint::Excluded {
            return (Hint::Excluded, false);
        }
        if purpose == Hint::Authenticator {
            return (purpose, false);
        }
        // 明确的验证码输入语义或完整六格，仍需独立的二步验证信号。
        // 不要求页面出现特定提示句，也不把单独的 one-time-code 当成验证器。
        if linked || (structured && (self.title || route == Hint::Manual)) {
            return (Hint::Manual, true);
        }
        (purpose, false)
    }

    fn qualifies(&self) -> bool {
        self.title && self.prompt && !self.excluded
    }
}

fn nearby_hint(labels: impl Iterator<Item = (i32, Hint)>) -> Option<Hint> {
    let mut nearest = None;
    for (gap, h) in labels {
        if h == Hint::Excluded {
            return Some(h);
        }
        if !matches!(h, Hint::Authenticator | Hint::Manual) {
            continue;
        }
        if nearest.is_none_or(|(d, _)| gap < d || (gap == d && h == Hint::Authenticator)) {
            nearest = Some((gap, h));
        }
    }
    nearest.map(|(_, h)| h)
}

pub(super) fn wide_candidate(r: RECT, label: &str) -> bool {
    let h = r.bottom - r.top;
    let w = r.right - r.left;
    h > 0
        && w > 2 * h
        && w <= 20 * h
        && hint(label) == Hint::Other
        && digit_shape(
            RECT {
                right: r.left + h,
                ..r
            },
            label,
        )
        && ![
            "name",
            "address",
            "邮编",
            "地址",
            "姓名",
            "credit",
            "coupon",
            "邀请码",
            "优惠码",
        ]
        .iter()
        .any(|k| label.contains(k))
}

fn part(code: &str, count: usize, i: usize) -> Option<&str> {
    match count {
        1 if i == 0 => Some(code),
        6 if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) && i < 6 => {
            Some(&code[i..i + 1])
        }
        _ => None,
    }
}

fn matches_progress(
    code: &str,
    count: usize,
    sent: usize,
    mut matches: impl FnMut(usize, &str) -> bool,
) -> bool {
    sent <= count
        && matches!(count, 1 | 6)
        && (0..count).all(|i| {
            part(code, count, i).is_some_and(|v| matches(i, if i < sent { v } else { "" }))
        })
}

fn value_is(e: &IUIAutomationElement, expected: &str) -> bool {
    !protected_field(e)
        && value_pattern(e)
            .and_then(|p| unsafe { p.CurrentValue().ok() })
            .is_some_and(|s| s.as_wide().iter().copied().eq(expected.encode_utf16()))
}

// 同列的其他登录框隔开了上方字段标签与验证码说明。旁列控件不能遮断本列提示。
fn separated_by_input(first: RECT, last: RECT, label: RECT, preceding: &[RECT]) -> bool {
    preceding.iter().any(|r| {
        label.bottom <= r.top && r.bottom <= first.top
            && r.left < last.right && r.right > first.left
            && label.left < r.right && label.right > r.left
    })
}

#[test]
fn login_fields_separate_account_labels_from_code_instructions() {
    let rect = |left, top| RECT { left, top, right: left + 300, bottom: top + 30 };
    let code = rect(0, 200);
    let password = rect(0, 120);
    assert!(separated_by_input(code, code, rect(0, 20), &[password]));
    assert!(!separated_by_input(code, code, rect(0, 160), &[password]));
    assert!(!separated_by_input(code, code, rect(0, 20), &[rect(320, 120)]));
    assert!(!separated_by_input(code, code, rect(0, 20), &[]));
}

fn passive_focus_owner(kind: UIA_CONTROLTYPE_ID, editable: bool) -> bool {
    kind == UIA_DocumentControlTypeId
        || (!editable && (kind == UIA_GroupControlTypeId || kind == UIA_TextControlTypeId))
}

fn otp_visible(r: RECT) -> bool {
    r.right - r.left > 2 && r.bottom - r.top > 2
}

#[test]
fn otp_ignores_tiny_helper_but_keeps_six_boxes() {
    let widths = [1, 65, 65, 65, 65, 65, 65];
    assert_eq!(widths.into_iter().filter(|&side| otp_visible(RECT {
        left: 0, top: 0, right: side, bottom: side,
    })).count(), 6);
}

impl Target {
    fn heading(&self, uia: &IUIAutomation, first: RECT, last: RECT, structured: bool, preceding: &[RECT]) -> Option<(Hint, bool)> {
        unsafe {
            let height = first.bottom - first.top;
            // 分格组件可能仅向 UIA 暴露一个带验证码语义的输入框。
            let scan_prompt = structured || first != last || first.right - first.left > 2 * height;
            let mut text = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_TextControlTypeId.0),
                )
                .ok()?;
            if scan_prompt {
                let group = uia.CreatePropertyCondition(
                    UIA_ControlTypePropertyId, &VARIANT::from(UIA_GroupControlTypeId.0)
                ).ok()?;
                text = uia.CreateOrCondition(&text, &group).ok()?;
            }
            let cache = uia.CreateCacheRequest().ok()?;
            cache.AddProperty(UIA_BoundingRectanglePropertyId).ok()?;
            cache.AddProperty(UIA_IsOffscreenPropertyId).ok()?;
            cache.AddProperty(UIA_NamePropertyId).ok()?;
            let labels = self.docs[0].FindAllBuildCache(TreeScope_Descendants, &text, &cache).ok()?;
            let n = labels.Length().ok()?;
            if n > 256 {
                return None;
            }
            let mut nearby = Vec::new();
            let mut challenge = ChallengeText::default();
            for i in 0..n {
                probe::check().ok()?;
                let e = labels.GetElement(i).ok()?;
                let bounds = e.CachedBoundingRectangle().ok()?;
                if separated_by_input(first, last, bounds, preceding) { continue; }
                let gap = label_gap(first, last, bounds);
                let above = first.top - bounds.bottom;
                if gap.is_none() && !(scan_prompt && (0..=6 * height).contains(&above)
                    && bounds.right > first.left && bounds.left < last.right) {
                    continue;
                }
                if e.CachedIsOffscreen().ok()?.as_bool() || bounds.bottom <= bounds.top {
                    continue;
                }
                let name = e.CachedName().ok()?.to_string();
                if name.trim().is_empty() || !self.same_documents(uia, &e) {
                    continue;
                }
                let normalized = name.to_lowercase();
                if [
                    "改用",
                    "切换至",
                    "其他方式",
                    "try another",
                    "instead",
                    "switch to",
                ]
                .iter()
                .any(|word| normalized.contains(word))
                {
                    continue;
                }
                if scan_prompt {
                    challenge.observe(&name, (0..=3 * height).contains(&above));
                }
                let Some(gap) = gap else { continue };
                let h = if hint(&format!("{name} verification code")) == Hint::Excluded {
                    Hint::Excluded
                } else {
                    hint(&name)
                };
                nearby.push((gap, h));
            }
            let hint = nearby_hint(nearby.into_iter());
            Some(challenge.form_evidence(hint, challenge_route(self.input_page.path()), structured))
        }
    }

    pub(in super::super) fn verification_account(&self, uia: &IUIAutomation, expected: Option<&str>) -> Option<String> {
        if !self.single_page() || self.kind != Field::Totp || self.page != self.input_page
            || !verified_location(&self.bar, &self.page)
            || unsafe { GetForegroundWindow() } != self.hwnd { return None; }
        self.validate_source().ok()?;
        if let Some(codes) = &self.codes {
            // 在验证器页只允许已关联的登录和明确的验证器控件，不能用网页文本发起新登录。
            let user = expected?;
            if !codes.automatic { return None; }
            if let Some(account) = &codes.readonly_account {
                return (account == user).then(|| account.clone());
            }
        }
        Self::recipient_above(uia, self.docs.first()?, self.rect, expected, false, |label| self.same_documents(uia, label))
    }

    // 单页应用常在切换步骤时保留原文档标题。仅在验证码识别失败后查正文。
    pub(super) fn inbox_prompt(&self, uia: &IUIAutomation) -> bool {
        self.single_page() && self.docs.first().is_some_and(|doc|
            Self::recipient_above(uia, doc, self.rect, None, true,
                |label| self.same_documents(uia, label)).is_some())
    }

    fn recipient_above(uia: &IUIAutomation, doc: &IUIAutomationElement, rect: RECT, expected: Option<&str>,
        require_inbox: bool, same_document: impl Fn(&IUIAutomationElement) -> bool) -> Option<String> {
        let mut prompt = String::new();
        let mut isolated = None;
        for label in controls(uia, doc, UIA_TextControlTypeId)? {
            probe::check().ok()?;
            let r = unsafe { label.CurrentBoundingRectangle().ok()? };
            if r.bottom > rect.top || r.bottom <= r.top || r.left >= rect.right
                || r.right <= rect.left || rect.top - r.bottom > 5 * (rect.bottom - rect.top)
                || unsafe { label.CurrentIsOffscreen().ok()?.as_bool() } || !same_document(&label)
            { continue; }
            let text = unsafe { label.CurrentName().ok()? }.to_string();
            if text.contains('@') { isolated = Some(text.trim().to_owned()); }
            prompt.push_str(&text);
            prompt.push(' ');
            if prompt.len() > 1024 { return None; }
        }
        if require_inbox && !inbox_instruction(&prompt) { return None; }
        delivery_recipient(&prompt, isolated.as_deref(), expected).map(str::to_owned)
    }

    pub(super) fn code_fields(&self, uia: &IUIAutomation) -> Option<Codes> {
        self.scan_codes(uia, true)
    }

    // 只在既有判断失败后调用，不改变候选、聚焦、重试或写入决策。
    pub(in super::super) fn observe_manual_code(&self) {
        if let Some(group) = &self.codes && !group.automatic && !group.contextual {
            self.observe_code_metadata(group.items.len());
        }
    }

    fn observe_code_metadata(&self, count: usize) {
        if !crate::diag_log::is_verbose() || !matches!(count, 1 | 6)
            || self.kind != Field::Totp || !self.single_page()
            || unsafe { GetForegroundWindow() } != self.hwnd || self.validate_source().is_err()
            || verify_code_document(&self.docs[0], &self.input_page).is_err()
        { return; }
        let result = metadata::code_diagnostic(&self.field, count).unwrap_or("属性不可用");
        crate::diag_log::debug("browser-popup", &format!("站点={} 动态码辅助判断（仅观察） 控件数={count} 结果={result}", super::super::diagnostic_site(&self.page, true)));
    }

    // 换页后焦点可能停在文档本身。只从当前焦点向上找文档，不扫描其他标签或子框架。
    pub(in super::super) fn focus_next_field(
        uia: &IUIAutomation, hwnd: HWND, owner: &IUIAutomationElement,
        origin: &str, username: &str, expected: Field,
    ) -> Option<()> {
        unsafe {
            let kind = owner.CurrentControlType().ok()?;
            if !passive_focus_owner(kind, kind != UIA_DocumentControlTypeId && value_pattern(owner).is_some())
                || owner.CurrentIsOffscreen().ok()?.as_bool()
                || GetForegroundWindow() != hwnd { return None; }
            let root = uia.ElementFromHandle(hwnd).ok()?;
            let doc = if kind == UIA_DocumentControlTypeId {
                owner.clone()
            } else {
                documents(uia, &root, owner)?.first()?.clone()
            };
            let page = document_url(&doc)?;
            if page.origin().ascii_serialization() != origin { return None; }
            let mut edits = Vec::new();
            for e in document_edits(uia, &doc)? {
                probe::check().ok()?;
                if !e.CurrentIsOffscreen().ok()?.as_bool() && e.CurrentIsEnabled().ok()?.as_bool() {
                    edits.push(e);
                }
            }
            // 六个独立格子还须由 scan_codes 确认属于同一组。
            if !matches!(edits.len(), 1 | 6) { return None; }
            let field = edits.first()?.clone();
            let password = expected == Field::Password;
            if password {
                if edits.len() != 1 || !protected_field(&field) || field_kind(&field) != Ok(Field::Password)
                    || !value_pattern(&field)?.CurrentValue().ok()?.is_empty() { return None; }
            } else if expected != Field::Totp {
                return None;
            }
            let recognized = password || probe_kind(&field) == Ok(Field::Totp);
            if !recognized && !crate::diag_log::is_verbose() { return None; }
            if !password && recognized && !empty(&field) { return None; }
            let docs = documents(uia, &root, &field)?;
            if docs.len() != 1 || !same(uia, &doc, &docs[0]) { return None; }
            let target = Self {
                hwnd, input_page: page.clone(), page, kind: expected,
                rect: field.CurrentBoundingRectangle().ok()?, docs,
                bar: address_bar(uia, &root)?, root, field,
                registration: None, codes: None, pair: None, paired_username: None, verified_pair: None,
            };
            if !recognized {
                target.observe_code_metadata(edits.len());
                return None;
            }
            target.validate_source().ok()?;
            if password {
                target.verify_password_step(uia, username).ok()?;
            } else {
                let group = target.code_fields(uia);
                if !group.as_ref().is_some_and(|g| g.automatic || g.contextual) {
                    target.observe_code_metadata(edits.len());
                    return None;
                }
                let group = group?;
                if group.items.len() != edits.len()
                    || group.readonly_account.as_ref().is_some_and(|v| !v.eq_ignore_ascii_case(username))
                    || !group.items.iter().zip(&edits).all(|(a,b)| same(uia, a, b))
                    || !target.same_documents(uia, &target.field) { return None; }
            }
            target.validate_source().ok()?;
            probe::check().ok()?;
            if !same(uia, owner, &bridge::focused(uia).ok()?)
                || (!password && !empty(&target.field)) || GetForegroundWindow() != hwnd { return None; }
            // 只请求聚焦，绝不在探测中写入。下一轮重新核验来源、登录关联和空值。
            target.field.SetFocus().ok()
        }
    }

    fn scan_codes(&self, uia: &IUIAutomation, require_empty: bool) -> Option<Codes> {
        let reject = |reason: &str| {
            crate::diag_log::debug("browser-popup", &format!("动态码控件探测失败：{reason}"));
            None
        };
        if let Err(reason) = verify_code_document(self.docs.first()?, &self.input_page) {
            return reject(reason);
        }
        let Some(mut edits) = self.form_edits(uia) else {
            return reject("无法枚举同文档表单控件");
        };
        let custom = unsafe { self.field.CurrentControlType().ok()? != UIA_EditControlTypeId };
        edits.retain(|e| unsafe { e.CurrentBoundingRectangle().map(otp_visible).unwrap_or(true) });
        // 某些表单的 UIA 枚举不包含正在编辑的控件，直接复核同文档的焦点框。
        if edits.is_empty() && self.same_documents(uia, &self.field)
            && probe_kind(&self.field) == Ok(Field::Totp)
            && unsafe { self.field.CurrentBoundingRectangle().is_ok_and(otp_visible) }
        {
            edits.push(self.field.clone());
            crate::diag_log::debug("browser-popup", "动态码枚举为空，已复核原焦点");
        }
        let mut preceding = Vec::new();
        let readonly_account = if self.docs.len() == 1
            && let Some((account, value)) = self.readonly_login(uia).ok()?
        {
            // 即使只读账号位于 form 外，其上方的邮箱标签仍属于账号，不是验证码提示。
            preceding.push(unsafe { account.CurrentBoundingRectangle().ok()? });
            edits.retain(|e| !same(uia, e, &account));
            Some(value)
        } else { None };
        let field_count = edits.len();
        let single = field_count == 1;
        let walker = unsafe { uia.RawViewWalker().ok()? };
        let parent = unsafe { walker.GetParentElement(&self.field).ok()? };
        let mut items = Vec::new();
        let group = unsafe {
            parent
                .CurrentName()
                .ok()
                .map(|n| n.to_string())
                .unwrap_or_default()
        };
        if hint(&format!("{group} verification code")) == Hint::Excluded {
            return reject("分组提示为其他验证方式");
        }
        let mut strong = hint(&group) == Hint::Authenticator;
        let mut explicit_code = false;
        let mut digit = false;
        let mut unnamed = false;
        for e in edits {
            probe::check().ok()?;
            let label = input_hint(&e);
            let role = hint(&label);
            let kind = field_with_hint(&e, Some(label));
            let focused = same(uia, &e, &self.field);
            let candidate = if focused || single || role != Hint::Other {
                probe_with_kind(&e, kind)
            } else {
                kind
            };
            match role {
                Hint::Excluded => return reject("字段属于其他验证方式"),
                Hint::Other if candidate == Ok(Field::Totp) => unnamed = true,
                Hint::Other => {
                    if matches!(candidate, Ok(Field::Username | Field::Password)) {
                        preceding.push(unsafe { e.CurrentBoundingRectangle().ok()? });
                    }
                    continue;
                }
                Hint::Authenticator => strong = true,
                Hint::Digit => {
                    digit = true;
                }
                Hint::Manual => explicit_code = true,
            }
            if candidate.ok()? != Field::Totp || (require_empty && !empty(&e)) {
                return reject("候选类型变化或已有内容");
            }
            items.push(e);
        }
        if !items.iter().any(|e| same(uia, e, &self.field)) {
            crate::diag_log::debug("browser-popup", &format!("动态码候选数量={} 单框={single}", items.len()));
            return reject("原焦点不在可写候选组");
        }
        // 逐格核对同组关系、尺寸和位置。
        let segmented = items.len() == 6;
        let mut needs_label = false;
        if segmented {
            // 部分组件给每一个格子单独包一层容器。仍要求同一表单、共同分组和完整的一行。
            let mut wrapped = false;
            let mut last: Option<RECT> = None;
            for e in &items {
                let p = unsafe { walker.GetParentElement(e).ok()? };
                let r = unsafe { e.CurrentBoundingRectangle().ok()? };
                if !same(uia, &parent, &p) {
                    let group_root = unsafe { walker.GetParentElement(&parent).ok()? };
                    let other_root = unsafe { walker.GetParentElement(&p).ok()? };
                    if !same(uia, &group_root, &other_root) || same(uia, &group_root, &self.docs[0])
                    {
                        return reject("分格不在同一组");
                    }
                    let name = unsafe { p.CurrentName().ok()?.to_string() };
                    if hint(&format!("{name} verification code")) == Hint::Excluded {
                        return reject("子容器提示为其他验证方式");
                    }
                    wrapped = true;
                }
                if r.right - r.left > 2 * (r.bottom - r.top)
                    || last.is_some_and(|prev| !adjacent(prev, r))
                {
                    return reject("分格尺寸、排列或间距不符");
                }
                last = Some(r);
            }
            needs_label = wrapped
                || ((unnamed || digit)
                    && !matches!(hint(&group), Hint::Manual | Hint::Authenticator));
        } else if items.len() != 1 || digit {
            return reject("分格数量不完整");
        }
        let rects = items
            .iter()
            .map(|e| unsafe { e.CurrentBoundingRectangle().ok() })
            .collect::<Option<Vec<_>>>()?;
        // 单框与六格统一评估，写入前的重新扫描也走同一条路径。
        let isolated = field_count == items.len();
        let structured = isolated && (segmented || explicit_code);
        let evidence = self.heading(uia, *rects.first()?, *rects.last()?, structured, &preceding);
        let linked = evidence.is_some_and(|(_, linked)| linked);
        match evidence.map(|pair| pair.0) {
            Some(Hint::Excluded) => return reject("邻近说明为其他验证方式"),
            Some(Hint::Authenticator) if single || segmented => strong = true,
            Some(Hint::Manual) if (segmented && needs_label) || (!segmented && unnamed) => strong = false,
            Some(Hint::Manual) => (),
            Some(Hint::Other) if single && hint(&group) == Hint::Manual => strong = false,
            _ if needs_label => return reject("分格缺少验证说明"),
            _ if !segmented && unnamed && !(strong && single) => return reject("单框缺少验证器说明"),
            _ => (),
        }
        let contextual = isolated && !strong && (linked ||
            (structured && readonly_account.is_some() && evidence.is_some()));
        if require_empty {
            crate::diag_log::debug(
                "browser-popup",
                &format!(
                    "动态码控件已核验 数量={} 自定义={custom} 验证器={strong} 登录挑战={contextual}",
                    items.len()
                ),
            );
        }
        Some(Codes {
            rects,
            items,
            automatic: strong,
            contextual,
            readonly_account,
        })
    }

    // 仅恢复同一文档、同一组位置和已写前缀的重绘控件。绝不重放已经发送的字符。
    fn rebind_codes(
        &self,
        uia: &IUIAutomation,
        expected: &Codes,
        code: &str,
        sent: usize,
        automatic: bool,
    ) -> Result<Codes, &'static str> {
        if unsafe { GetForegroundWindow() } != self.hwnd {
            return Err("前台窗口变化");
        }
        self.validate_source()?;
        let focus = bridge::focused(uia).map_err(|_| "焦点不可读")?;
        if !self.same_documents(uia, &focus) || probe_kind(&focus) != Ok(Field::Totp) {
            return Err("焦点已离开动态码组");
        }
        let mut fresh = self.clone();
        fresh.field = focus;
        let actual = fresh.scan_codes(uia, false).ok_or("重绘后无法确认控件组")?;
        if automatic && actual.readonly_account != expected.readonly_account {
            return Err("验证页面账号已变化");
        }
        if actual.rects != expected.rects || (automatic && !actual.automatic && !(expected.contextual && actual.contextual)) {
            return Err("重绘后布局或验证方式变化");
        }
        if !matches_progress(code, actual.items.len(), sent, |i, v| {
            value_is(&actual.items[i], v)
        }) {
            return Err("已写内容不一致或后续格已有输入");
        }
        Ok(actual)
    }

    pub(in super::super) fn code_count(&self) -> usize {
        self.codes.as_ref().map_or(0, |c| c.items.len())
    }

    // 全部写入后的回读失败不等同于控件拒写，也不能据此判断服务端验证成功。
    fn after_send(&self, fields: &Codes) -> &'static str {
        match document_pair(&self.docs) {
            None => "已完整发送，原文档不可读",
            Some((page, input)) if page != self.page || input != self.input_page => {
                "已完整发送，页面已切换"
            }
            _ if fields.items.iter().all(empty) => "已完整发送，输入框已清空",
            _ if fields
                .items
                .iter()
                .any(|e| unsafe { e.CurrentBoundingRectangle().is_err() }) =>
            {
                "已完整发送，原控件已失效"
            }
            _ => "已完整发送，回读不一致或控件重绘",
        }
    }

    pub(in super::super) fn write_code(
        &self,
        uia: &IUIAutomation,
        code: &str,
        automatic: bool,
        start: usize,
        deadline: std::time::Instant,
    ) -> Result<(), (&'static str, usize)> {
        let expected = self.codes.as_ref().ok_or(("缺少原控件组", 0))?;
        let mut actual = self
            .rebind_codes(uia, expected, code, start, automatic)
            .map_err(|r| (r, start))?;
        let count = actual.items.len();
        // 单一输入框（包括视觉分格）一次写入完整值。独立分格从已确认的前缀之后开始。
        for i in start..count {
            let focus = bridge::focused(uia).map_err(|_| ("焦点读取失败", i))?;
            if !actual.items.iter().any(|x| same(uia, x, &focus))
                || unsafe { actual.items[i].CurrentBoundingRectangle().ok() }
                    != Some(expected.rects[i])
            {
                actual = self
                    .rebind_codes(uia, expected, code, i, automatic)
                    .map_err(|r| (r, i))?;
                crate::diag_log::debug("browser-popup", "动态码组已重新核验，继续剩余格");
            }
            let e = &actual.items[i];
            if !self.same_documents(uia, e) || probe_kind(e) != Ok(Field::Totp) {
                return Err(("目标文档或字段变化", i));
            }
            if !empty(e) {
                return Err(("目标不为空或不可读取", i));
            }
            if i > 0
                && !value_is(
                    &actual.items[i - 1],
                    part(code, count, i - 1).ok_or(("分格索引异常", i))?,
                )
            {
                return Err(("上一格被清空或已变化", i));
            }
            let writer = WritableInput::for_element(e).ok_or(("控件不可写", i))?;
            self.validate_source().map_err(|r| (r, i))?;
            let focus = bridge::focused(uia).map_err(|_| ("写入前焦点不可读", i))?;
            if unsafe { GetForegroundWindow() } != self.hwnd
                || !actual.items.iter().any(|x| same(uia, x, &focus))
            {
                return Err(("写入前焦点离开控件组", i));
            }
            let v = part(code, count, i).ok_or(("验证码和分格数量不符", i))?;
            if std::time::Instant::now() >= deadline {
                return Err(("动态码已到换码边界", i));
            }
            if start > 0
                && !matches_progress(code, count, i, |j, value| value_is(&actual.items[j], value))
            {
                return Err(("恢复时用户已修改输入", i));
            }
            if unsafe { GetForegroundWindow() } != self.hwnd {
                return Err(("前台窗口变化", i));
            }
            writer.write(v).ok_or(("控件拒绝写入", i))?;
            if !value_is(e, v) {
                // 框架有时下一帧才提交更新。只等待回读，不发送第二次写入。
                std::thread::sleep(std::time::Duration::from_millis(32));
                actual = self
                    .rebind_codes(uia, expected, code, i + 1, automatic)
                    .map_err(|r| {
                        (
                            if i + 1 == count {
                                self.after_send(&actual)
                            } else {
                                r
                            },
                            i + 1,
                        )
                    })?;
            }
        }
        if !matches_progress(code, count, count, |i, v| value_is(&actual.items[i], v)) {
            return Err((self.after_send(&actual), count));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "只读检查指定浏览器窗口的验证文档，不读取输入框"]
    fn inspect_verification_document() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let uia: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
            let root = uia.ElementFromHandle(HWND(raw as _)).unwrap();
            let docs = controls(&uia, &root, UIA_DocumentControlTypeId).unwrap();
            let inbox = std::env::var("LW_TEST_CONTEXT").as_deref() == Ok("inbox");
            let doc = docs.iter().find(|d| d.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool())
                && d.CurrentName().is_ok_and(|name| if inbox { inbox_instruction(&name.to_string()) } else { hint(&name.to_string()) == Hint::Authenticator })).expect("未找到指定验证文档");
            let page = document_url(doc).unwrap();
            assert_eq!(page.scheme(), "https");
            let bar = web_source(&uia, &root, std::slice::from_ref(doc), &page).expect("来源不可用");
            assert!(verified_location(&bar, &page), "未核实原生地址栏");
            assert!(!verified_location(doc, &page));
            drop(bar);
            let expected = if inbox { Err("当前页面要求查收邮件") } else { Ok(()) };
            assert_eq!(verify_code_document(doc, &page), expected);
            if inbox {
                let edits = controls(&uia, doc, UIA_EditControlTypeId).unwrap();
                let mut visible = edits.iter().filter(|e| e.CurrentIsOffscreen().is_ok_and(|v| !v.as_bool()));
                let rect = visible.next().unwrap().CurrentBoundingRectangle().unwrap();
                assert!(visible.next().is_none());
                assert!(Target::recipient_above(&uia, doc, rect, None, false, |_| true).is_some(), "未识别收件提示");
            }
            println!("邮箱标题={inbox}，路径排除={}", challenge_route(page.path()) == Hint::Excluded);
            drop((docs, root, uia));
            CoUninitialize();
        }
    }

    #[test]
    fn only_one_unmasked_delivery_recipient_is_usable() {
        for text in ["我们向 demo+1@example.test 发送了验证码", "验证码已发送至demo+1@example.test。",
            "We sent a code to demo+1@example.test."] {
            assert_eq!(delivery_recipient(text, None, None), Some("demo+1@example.test"));
        }
        for text in ["demo@example.test", "发送至 d***o@example.test", "发送至 …o@example.test",
            "Sent to a@example.test or b@example.test", "Sent to foo@", "Sent to @example.test"] {
            assert_eq!(delivery_recipient(text, None, None), None);
        }
        let selected = Some("demo@example.test");
        assert_eq!(delivery_recipient("→ demo@example.test", None, selected), selected);
        for text in ["other@example.test", "notdemo@example.test", "d***o@example.test",
            "demo@example.test or other@example.test"] {
            assert_eq!(delivery_recipient(text, None, selected), None);
        }
    }

    #[test]
    fn inbox_is_not_an_authenticator_challenge() {
        for title in ["检查你的收件箱 - 示例", "請檢查您的收件匣", "Check your e-mail", "Check your inbox"] {
            assert!(inbox_instruction(title));
        }
        for title in ["查看你的身份验证器应用", "Email & authenticator settings", "Inbox", "验证身份"] {
            assert!(!inbox_instruction(title));
        }
        for route in ["/email-verification", "/mfa/verify-email", "/email-otp"] {
            assert_eq!(challenge_route(route), Hint::Excluded);
        }
    }

    #[test]
    fn passive_discovery_leaves_interactive_controls_alone() {
        assert!(passive_focus_owner(UIA_DocumentControlTypeId, true));
        assert!(passive_focus_owner(UIA_GroupControlTypeId, false));
        assert!(!passive_focus_owner(UIA_GroupControlTypeId, true));
        for kind in [UIA_EditControlTypeId, UIA_ButtonControlTypeId, UIA_ComboBoxControlTypeId,
            UIA_HyperlinkControlTypeId, UIA_PaneControlTypeId] {
            assert!(!passive_focus_owner(kind, false));
        }
    }
    use super::*;
    #[test]
    fn resume_each_split_boundary_without_replaying_or_overwriting() {
        let code = "082653";
        assert_eq!(part(code, 1, 0), Some(code));
        for sent in 1..6 {
            let mut cells = vec![String::new(); 6];
            for (i, cell) in cells.iter_mut().take(sent).enumerate() {
                *cell = part(code, 6, i).unwrap().into();
            }
            for changed in 0..6 {
                let mut modified = cells.clone();
                modified[changed] = "9".into();
                assert!(!matches_progress(code, 6, sent, |i, v| modified[i] == v));
            }
            assert!(!matches_progress("982653", 6, sent, |i, v| cells[i] == v));
            let mut writes = Vec::new();
            for next in sent..6 {
                assert!(matches_progress(code, 6, next, |i, v| cells[i] == v));
                cells[next] = part(code, 6, next).unwrap().into();
                writes.push(next);
            }
            assert_eq!(writes, (sent..6).collect::<Vec<_>>());
            assert_eq!(cells.concat(), code);
        }
    }

    #[test]
    fn replay_split_rerender_and_interruption() {
        let code = "083294";
        for count in [1, 6] {
            let mut values = vec![String::new(); count];
            for i in 0..count {
                assert!(matches_progress(code, count, i, |j, v| values[j] == v));
                values[i] = part(code, count, i).unwrap().to_owned();
                let redrawn = values.clone();
                assert!(matches_progress(code, count, i + 1, |j, v| redrawn[j] == v));
                assert!(!matches_progress(code, count, i, |j, v| redrawn[j] == v));
                assert!(!matches_progress(code, count, i + 1, |j, v| j != i && redrawn[j] == v));
            }
            values[0].clear();
            assert!(!matches_progress(code, count, count, |j, v| values[j] == v));
        }
        assert!(part("01234567", 6, 0).is_none());
        assert!(part(code, 5, 0).is_none());
    }

    #[test]
    fn visual_single_input_is_only_a_candidate() {
        let r = RECT {
            left: 10,
            right: 420,
            top: 20,
            bottom: 80,
        };
        assert!(wide_candidate(r, "edit textbox"));
        for label in ["password", "搜索", "sms", "邮箱", "credit card", "恢复代码"] {
            assert!(!wide_candidate(r, label));
        }
    }

    #[test]
    fn split_inputs_must_be_close_and_aligned() {
        let a = RECT {
            left: 10,
            top: 30,
            right: 70,
            bottom: 90,
        };
        let b = RECT {
            left: 78,
            right: 138,
            ..a
        };
        assert!(adjacent(a, b));
        assert!(!adjacent(a, RECT { top: 60, ..b }));
        assert!(!adjacent(
            a,
            RECT {
                left: 170,
                right: 230,
                ..b
            }
        ));
        assert!(!adjacent(a, RECT { right: 330, ..b }));
        assert_eq!(hint("通过您的验证器应用进行验证"), Hint::Authenticator);
        assert_eq!(hint("通过电子邮件发送验证码"), Hint::Excluded);
    }

    #[test]
    fn named_digits_and_nearby_instructions() {
        let first = RECT {
            left: 10,
            right: 70,
            top: 200,
            bottom: 260,
        };
        let last = RECT {
            left: 360,
            right: 420,
            ..first
        };
        for name in ["", "input_1", "第一个输入格", "digit-4"] {
            assert!(digit_shape(first, name));
        }
        for name in ["sms", "搜索", "password", "恢复代码", "邮箱"] {
            assert!(!digit_shape(first, name));
        }
        let above = RECT {
            left: 20,
            right: 400,
            top: 100,
            bottom: 155,
        };
        let below = RECT {
            top: 270,
            bottom: 290,
            ..above
        };
        assert_eq!(label_gap(first, last, above), Some(45));
        assert_eq!(label_gap(first, last, below), Some(10));
        assert_eq!(
            label_gap(
                first,
                last,
                RECT {
                    top: 320,
                    bottom: 365,
                    ..above
                }
            ),
            None
        );
        assert_eq!(
            label_gap(
                first,
                last,
                RECT {
                    left: 430,
                    right: 650,
                    ..above
                }
            ),
            None
        );
        for text in [
            "通过双因素验证器（TOTP）应用获取验证码",
            "输入由您的身份验证器应用生成的代码。",
            "Use your authenticator app",
        ] {
            assert_eq!(
                nearby_hint([(1, Hint::Other), (10, hint(text))].into_iter()),
                Some(Hint::Authenticator)
            );
        }
        assert_eq!(
            nearby_hint([(10, Hint::Authenticator), (20, hint("恢复代码"))].into_iter()),
            Some(Hint::Excluded)
        );
        assert_eq!(nearby_hint([(10, Hint::Other)].into_iter()), None);
    }

    #[test]
    fn delayed_six_digit_instructions_on_different_layouts() {
        for (size, spacing, below) in [(80, 12, false), (100, 9, true), (36, 6, false)] {
            let row: Vec<_> = (0..6)
                .map(|i| {
                    let left = 50 + i * (size + spacing);
                    RECT {
                        left,
                        top: 300,
                        right: left + size,
                        bottom: 300 + size,
                    }
                })
                .collect();
            assert!(
                row.iter()
                    .enumerate()
                    .all(|(i, r)| digit_shape(*r, &format!("field-{i}")))
            );
            assert!(row.windows(2).all(|w| adjacent(w[0], w[1])));
            let top = if below {
                row[0].bottom + 8
            } else {
                row[0].top - size - 18
            };
            let text = RECT {
                left: 52,
                right: row[5].right,
                top,
                bottom: top + 18,
            };
            let gap = label_gap(row[0], row[5], text).unwrap();
            for (label, expected) in [
                ("", None),
                ("验证码", Some(Hint::Manual)),
                ("使用验证器应用获取代码", Some(Hint::Authenticator)),
                ("短信验证码", Some(Hint::Excluded)),
            ] {
                assert_eq!(nearby_hint([(gap, hint(label))].into_iter()), expected);
            }
        }
    }

    #[test]
    fn single_box_generic_label_does_not_hide_authenticator_instruction() {
        let field = RECT { left: 134, top: 178, right: 698, bottom: 227 };
        let gap = |top, bottom| label_gap(field, field, RECT { top, bottom, ..field }).unwrap();
        for (prompt, label) in [
            ("输入由您的身份验证器应用生成的代码。", "验证码"),
            ("输入身份验证器应用中为你的账户生成的当前 6 位验证码。", "验证码"),
            ("請輸入驗證器應用程式產生的 6 位驗證碼", "驗證碼"),
            ("Enter the current 6-digit code generated for your account in the authenticator app", "Verification code"),
            ("Enter the code from your authenticator app", "Verification code"),
        ] {
            let nearest = nearby_hint([(gap(87, 105), hint(prompt)), (gap(151, 167), hint(label))].into_iter());
            assert_eq!(nearest, Some(Hint::Manual));
            let mut text = ChallengeText::default();
            text.observe(prompt, true);
            text.observe(label, true);
            assert_eq!(text.classify(nearest), (Hint::Authenticator, false));
            for other in ["短信", "电子邮件", "恢复代码"] {
                let mut mixed = ChallengeText::default();
                mixed.observe(prompt, true);
                mixed.observe(other, true);
                assert_eq!(mixed.classify(nearest), (Hint::Excluded, false));
            }
            let mut distant = ChallengeText::default();
            distant.observe(prompt, false);
            distant.observe(label, true);
            assert_eq!(distant.classify(nearest), (Hint::Manual, false));
        }
    }

    #[test]
    fn single_box_needs_two_nearby_signals_and_no_alternate_delivery() {
        let mut labels = ChallengeText::default();
        labels.observe("Two-Factor Authentication", false);
        assert!(!labels.qualifies());
        labels.observe("Your second factor is required to complete login.", false);
        assert!(!labels.qualifies());
        labels.observe("Your second factor is required to complete login.", true);
        assert!(labels.qualifies());
        labels.observe("Sent by SMS", true);
        assert!(!labels.qualifies());
    }

    #[test]
    fn split_authenticator_prompt_must_describe_the_code_source() {
        let mut text = ChallengeText::default();
        for part in ["输入身份", "验证器应用中为你的账户生成的当前", "6", "位验证码"] {
            text.observe(part, true);
        }
        assert_eq!(text.classify(None), (Hint::Authenticator, false));
        for other in ["短信", "郵件", "backup code", "重置密码", "captcha", "SMS"] {
            let mut mixed = ChallengeText::default();
            mixed.observe(&text.nearby, true);
            mixed.observe(other, true);
            assert_eq!(mixed.classify(Some(Hint::Manual)), (Hint::Excluded, false));
        }
        for prompt in ["查看你的身份验证器应用。输入验证码", "输入验证码。无法使用验证器？",
            "Enter verification code. Switch to authenticator app", "输入当前 6 位验证码"] {
            let mut ambiguous = ChallengeText::default();
            ambiguous.observe(prompt, true);
            assert_eq!(ambiguous.classify(Some(Hint::Manual)), (Hint::Manual, false));
        }
    }

    #[test]
    fn split_challenge_requires_two_signals_and_rejects_alternate_channels() {
        let mut labels = ChallengeText::default();
        labels.observe("Two-Factor", true);
        labels.observe("Authentication", true);
        assert_eq!(labels.classify(None), (Hint::Manual, false));
        labels.observe("Your second", true);
        labels.observe("factor is required to complete login.", true);
        assert_eq!(labels.classify(None), (Hint::Manual, true));
        for text in ["SMS", "Email", "Backup code", "恢复码", "簡訊", "電子郵件"] {
            let mut other = ChallengeText::default();
            other.observe(&labels.fragments, true);
            other.observe(text, true);
            assert_eq!(other.classify(Some(Hint::Authenticator)), (Hint::Excluded, false));
        }
    }

    #[test]
    fn app_code_challenges_need_a_second_factor_context() {
        for (title, prompt) in [
            ("双重身份验证", "请输入应用中的身份验证码："),
            ("雙重身分驗證", "請輸入應用程式中的驗證碼"),
            ("Two-step verification", "Enter the verification code from your app"),
        ] {
            let mut text = ChallengeText::default();
            text.observe(prompt, true);
            assert_eq!(text.form_evidence(Some(Hint::Manual), Hint::Other, true), (Hint::Manual, false));
            text.observe(title, false);
            assert_eq!(text.form_evidence(Some(Hint::Manual), Hint::Other, false), (Hint::Manual, true));
            for conflict in ["短信", "邮箱", "付款", "恢复码", "SMS", "email", "payment"] {
                let mut mixed = ChallengeText::default();
                mixed.observe(title, false);
                mixed.observe(prompt, true);
                mixed.observe(conflict, true);
                assert_eq!(mixed.form_evidence(None, Hint::Other, true), (Hint::Excluded, false));
            }
        }
    }

    #[test]
    fn localized_second_step_needs_a_title_and_nearby_login_instruction() {
        for (title, instruction) in [
            ("兩步驗證", "請完成第二重驗證以繼續登入。"),
            ("两步验证", "请完成第二重验证以继续登录。"),
            ("雙重驗證", "請完成第二步驗證以登入"),
        ] {
            let mut labels = ChallengeText::default();
            labels.observe(instruction, true);
            assert_eq!(labels.classify(Some(Hint::Manual)), (Hint::Manual, false));
            let mut labels = ChallengeText::default();
            labels.observe(title, false);
            labels.observe(instruction, false);
            assert_eq!(labels.classify(None), (Hint::Manual, false));
            for part in instruction.chars() { labels.observe(&part.to_string(), true); }
            assert_eq!(labels.classify(None), (Hint::Manual, true));
            for channel in ["簡訊", "短信", "電子郵件", "邮箱", "備用碼", "恢复码", "重置"] {
                let mut other = ChallengeText::default();
                other.observe(title, false);
                other.observe(instruction, true);
                other.observe(channel, true);
                assert_eq!(other.classify(None), (Hint::Excluded, false));
            }
        }
    }

    #[test]
    fn structural_challenge_requires_independent_evidence_and_respects_exclusions() {
        let mut text = ChallengeText::default();
        let route = challenge_route("/session/mfa-challenge/123");
        assert_eq!(text.form_evidence(None, route, true), (Hint::Manual, true));
        assert_eq!(text.form_evidence(None, route, false), (Hint::Other, false));
        for path in ["/", "/login", "/profile/2fa-settings", "/not-mfa"] {
            assert_eq!(text.form_evidence(None, challenge_route(path), true), (Hint::Other, false));
        }
        text.observe("兩步驗證", false);
        assert_eq!(text.form_evidence(None, Hint::Other, true), (Hint::Manual, true));
        assert_eq!(text.form_evidence(None, Hint::Other, false), (Hint::Manual, false));
        for path in ["/mfa/setup", "/checkout/2fa", "/reset-password", "/signup/mfa"] {
            assert_eq!(text.form_evidence(None, challenge_route(path), true), (Hint::Excluded, false));
        }
        for other in ["SMS", "电子邮件", "備用碼", "支付", "註冊", "修改密码", "重置"] {
            let mut mixed = ChallengeText::default();
            mixed.observe(other, true);
            assert_eq!(mixed.form_evidence(None, route, true), (Hint::Excluded, false));
        }
    }

    #[test]
    fn ambiguous_codes_never_trigger_automatic_fill() {
        for s in [
            "OTP",
            "one-time-code",
            "验证码",
            "2FA code",
            "Verification Code 1 of 6",
        ] {
            assert_eq!(hint(s), Hint::Manual);
        }
        for s in [
            "SMS OTP",
            "email verification code",
            "短信验证码",
            "邮箱动态验证码",
            "recovery code",
            "captcha",
            "图形验证码",
            "backup code",
        ] {
            assert_eq!(hint(s), Hint::Excluded);
        }
        for s in ["TOTP", "Authenticator code", "身份验证器验证码"] {
            assert_eq!(hint(s), Hint::Authenticator);
        }
        assert_eq!(hint("Digit 3 of 6"), Hint::Digit);
        assert_eq!(hint("2 of 6"), Hint::Digit);
        assert_eq!(hint("第 6 格，共 6 格"), Hint::Digit);
        assert_eq!(hint("7 of 6"), Hint::Other);
        assert_eq!(hint("Digit 3 of 4"), Hint::Other);
        assert_eq!(hint("Password Forgot Password?"), Hint::Other);
    }
}

#[test]
#[ignore = "只读核验 LW_TEST_HWND 前台浏览器中聚焦的六格验证器，不填入或提交"]
fn inspect_segmented_authenticator() {
    inspect_authenticator(6);
}

#[test]
#[ignore = "只读核验 LW_TEST_HWND 前台浏览器中的单框验证器，不填入或提交"]
fn inspect_single_authenticator() {
    inspect_authenticator(1);
}

#[test]
#[ignore = "仅在独立 Chrome 的虚构测试域名写入固定测试数字并回读"]
fn chrome_linked_code_write() {
    use windows::Win32::System::Com::*;
    let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
    let hwnd = HWND(raw as _);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        assert_eq!(GetForegroundWindow(), hwnd);
        assert!(get_window_title(hwnd).starts_with("LW-OTP-1816"));
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let pid = uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() as u32;
        let target = Target::capture(&uia, hwnd, pid, &mut Default::default(), std::iter::empty(), None, None).unwrap();
        assert!(matches!(target.page.as_str(), "https://lw-otp.test/login" | "https://lw-otp.test/mfa"));
        assert_eq!(target.input_page, target.page);
        assert!(target.codes.as_ref().is_some_and(|c| c.contextual && !c.automatic));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        target.write_code(&uia, "123456", true, 0, deadline).unwrap();
        let fields = &target.codes.as_ref().unwrap().items;
        for (i, field) in fields.iter().enumerate() {
            assert!(value_is(field, part("123456", fields.len(), i).unwrap()));
        }
    }
}

#[cfg(test)]
fn inspect_authenticator(expected: usize) {
    use windows::Win32::System::Com::*;
    let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
    let hwnd = HWND(raw as _);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        let uia: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).unwrap();
        for _ in 0..3 {
            assert_eq!(GetForegroundWindow(), hwnd);
            let root = uia.ElementFromHandle(hwnd).unwrap();
            let field = uia.GetFocusedElement().unwrap();
            let docs = documents(&uia, &root, &field).unwrap();
            let page = document_url(docs.last().unwrap()).unwrap();
            let input_page = document_url(&docs[0]).unwrap();
            let target = Target {
                hwnd, page, input_page, kind: probe_kind(&field).unwrap(),
                rect: field.CurrentBoundingRectangle().unwrap(),
                docs, bar: address_bar(&uia, &root).unwrap(), root, field,
                registration: None, codes: None, pair: None,
                paired_username: None, verified_pair: None,
            };
            assert_eq!(target.kind, Field::Totp);
            let start = std::time::Instant::now();
            let _budget = probe::Budget::begin(&uia, start);
            probe::track(hwnd, &target.field);
            let evidence = target.scan_codes(&uia, false);
            if std::env::var("LW_TEST_CONTEXT").as_deref() == Ok("excluded") {
                assert!(evidence.is_none());
                probe::check().unwrap();
                continue;
            }
            let codes = evidence.expect("验证码控件识别失败");
            eprintln!("scan_ms={}", start.elapsed().as_millis());
            probe::check().unwrap();
            assert_eq!(codes.items.len(), expected);
            if let Ok(mode) = std::env::var("LW_TEST_CONTEXT") {
                assert_eq!(codes.contextual, mode == "linked");
                assert!(!codes.automatic);
            } else {
                assert!(codes.automatic);
            }
        }
    }
}

// 只在公开练习站的隔离浏览器中使用站点公布的测试数据，不读取密码库。
#[test]
#[ignore = "独立 Chrome 公开练习站，要求 LW_TEST_HWND 和站点提供的演示数据"]
fn public_mfa_form() {
    use windows::Win32::System::Com::*;
    let hwnd = HWND(std::env::var("LW_TEST_HWND").unwrap().parse::<isize>().unwrap() as _);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        assert_eq!(GetForegroundWindow(), hwnd);
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let pid = uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() as u32;
        let target = Target::capture(&uia, hwnd, pid, &mut Default::default(), std::iter::empty(), None, None).unwrap();
        assert_eq!(target.input_page, target.page);
        let user = match target.page.as_str() {
            "https://authenticationtest.com/totpChallenge/" => "totp@authenticationtest.com",
            "https://seleniumbase.io/realworld/login" => "demo_user",
            _ => panic!("非测试页面"),
        };
        match target.kind {
            Field::Username => {
                let password = std::env::var("LW_DEMO_PASSWORD").unwrap();
                target.checked_login_input(&uia, Field::Username, None).unwrap().write(user).unwrap();
                target.checked_login_input(&uia, Field::Password, None).unwrap().write(&password).unwrap();
            }
            Field::Totp => {
                let seed = std::env::var("LW_DEMO_SEED").unwrap();
                let otp = litewarden_core::totp::generate_totp_now(&seed).unwrap();
                assert!(otp.remaining_secs > 3);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                target.write_code(&uia, &otp.code, false, 0, deadline).unwrap();
                assert!(value_is(&target.field, &otp.code));
            }
            _ => panic!("请聚焦测试账号框或动态码框"),
        }
    }
}
