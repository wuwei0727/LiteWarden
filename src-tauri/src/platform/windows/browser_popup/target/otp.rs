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
        "mfacode",
        "验证码",
        "动态码",
        "双重验证",
        "二步验证",
    ]) || s.replace("forgotpassword", "").contains("otp");
    if has(&[
        "captcha",
        "recoverycode",
        "backupcode",
        "恢复码",
        "备用码",
        "备份码",
        "图形验证",
        "图片验证",
        "短信",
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
        && (1..=6)
            .any(|i| s.contains(&format!("digit{i}of6")) || s.contains(&format!("第{i}位共6位")))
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
    pub automatic: bool,
}

fn empty(e: &IUIAutomationElement) -> bool {
    !protected_field(e)
        && unsafe {
            value_pattern(e).is_some_and(|v| v.CurrentValue().is_ok_and(|text| text.is_empty()))
        }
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

impl Target {
    // 只看同一文档内紧贴六格上方、水平重叠的最近说明，忽略下方的其他验证方式。
    fn heading(&self, uia: &IUIAutomation, first: RECT, last: RECT) -> Option<Hint> {
        unsafe {
            let text = uia
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &VARIANT::from(UIA_TextControlTypeId.0),
                )
                .ok()?;
            let labels = self.docs[0].FindAll(TreeScope_Descendants, &text).ok()?;
            let n = labels.Length().ok()?;
            if n > 128 {
                return None;
            }
            let mut nearest = None;
            for i in 0..n {
                let e = labels.GetElement(i).ok()?;
                let r = e.CurrentBoundingRectangle().ok()?;
                let gap = first.top - r.bottom;
                if gap < 0
                    || gap > 2 * (first.bottom - first.top)
                    || r.right <= first.left
                    || r.left >= last.right
                    || r.bottom <= r.top
                    || e.CurrentIsOffscreen().ok()?.as_bool()
                    || !self.same_documents(uia, &e)
                {
                    continue;
                }
                let h = hint(&e.CurrentName().ok()?.to_string());
                if h == Hint::Excluded {
                    return None;
                }
                if nearest.is_none_or(|(d, _)| gap < d) {
                    nearest = Some((gap, h));
                }
            }
            nearest.map(|(_, h)| h)
        }
    }

    pub(super) fn code_fields(&self, uia: &IUIAutomation) -> Option<Codes> {
        let edits = self.form_edits(uia)?;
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
            return None;
        }
        let mut strong = hint(&group) == Hint::Authenticator;
        let mut digit = false;
        let mut unnamed = false;
        for e in edits {
            match hint(&input_hint(&e)) {
                Hint::Excluded => return None,
                Hint::Other if anonymous(&e) && field_kind(&e).ok() == Some(Field::Totp) => {
                    unnamed = true;
                }
                Hint::Other => continue,
                Hint::Authenticator => strong = true,
                Hint::Digit => {
                    digit = true;
                }
                Hint::Manual => (),
            }
            if field_kind(&e).ok()? != Field::Totp || !empty(&e) {
                return None;
            }
            items.push(e);
        }
        if !items.iter().any(|e| same(uia, e, &self.field)) {
            return None;
        }
        // 逐格核对同组关系、尺寸和位置。
        if items.len() == 6 {
            let mut last: Option<RECT> = None;
            for e in &items {
                let p = unsafe { walker.GetParentElement(e).ok()? };
                let r = unsafe { e.CurrentBoundingRectangle().ok()? };
                if !same(uia, &parent, &p)
                    || r.right - r.left > 2 * (r.bottom - r.top)
                    || last.is_some_and(|prev| !adjacent(prev, r))
                {
                    return None;
                }
                last = Some(r);
            }
            if (unnamed || digit) && !matches!(hint(&group), Hint::Manual | Hint::Authenticator) {
                let first = unsafe { items[0].CurrentBoundingRectangle().ok()? };
                match self.heading(uia, first, last?)? {
                    Hint::Authenticator => strong = true,
                    Hint::Manual => (),
                    _ => return None,
                }
            }
        } else if items.len() != 1 || digit || unnamed {
            return None;
        }
        Some(Codes {
            items,
            automatic: strong,
        })
    }

    pub(in super::super) fn write_code(
        &self,
        uia: &IUIAutomation,
        code: &str,
        automatic: bool,
    ) -> Option<()> {
        let expected = self.codes.as_ref()?;
        let actual = self.code_fields(uia)?;
        if !self.current(uia)
            || (automatic && !actual.automatic)
            || expected.items.len() != actual.items.len()
            || !expected
                .items
                .iter()
                .zip(&actual.items)
                .all(|(a, b)| same(uia, a, b))
        {
            return None;
        }
        let split = actual.items.len() == 6;
        if split && (code.len() != 6 || !code.is_ascii()) {
            return None;
        }
        for (i, e) in actual.items.iter().enumerate() {
            let focus = unsafe { uia.GetFocusedElement().ok()? };
            if unsafe { GetForegroundWindow() } != self.hwnd
                || !actual.items.iter().any(|x| same(uia, x, &focus))
                || !self.same_documents(uia, e)
                || self.validate_page().is_err()
                || field_kind(e).ok()? != Field::Totp
                || !empty(e)
            {
                return None;
            }
            WritableInput::for_element(e)?.write(if split { &code[i..i + 1] } else { code })?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(hint("Digit 3 of 4"), Hint::Other);
        assert_eq!(hint("Password Forgot Password?"), Hint::Other);
    }
}
