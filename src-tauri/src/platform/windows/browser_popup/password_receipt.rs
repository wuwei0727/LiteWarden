use super::*;
use crate::state::{AppState, BrowserPopupSettings};
use std::time::{Duration, Instant};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

fn input_stamp() -> Option<u32> {
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        ..Default::default()
    };
    unsafe { GetLastInputInfo(&mut info).as_bool().then_some(info.dwTime) }
}

pub(super) fn occupied(field: &IUIAutomationElement) -> Option<bool> {
    if !protected_field(field) {
        return None;
    }
    unsafe {
        if !value_pattern(field)?.CurrentValue().ok()?.is_empty() {
            return Some(true);
        }
        // 受保护的原生 EDIT 即使有值，也可能始终返回空字符串。
        // 仅在浏览器同时提供空文本范围时才接受空值。只比较端点，不读取文本。
        let framework = field.CurrentFrameworkId().ok()?.to_string();
        if !matches!(framework.as_str(), "Chrome" | "Firefox") {
            return None;
        }
        let pattern: IUIAutomationTextPattern =
            field.GetCurrentPatternAs(UIA_TextPatternId).ok()?;
        let range = pattern.DocumentRange().ok()?;
        let span = range
            .CompareEndpoints(
                TextPatternRangeEndpoint_Start,
                &range,
                TextPatternRangeEndpoint_End,
            )
            .ok()?;
        (span == 0).then_some(false)
    }
}

const CHECKS: [u64; 6] = [80, 240, 520, 1000, 1800, 2800];

pub(in super::super) struct PasswordReceipt {
    target: Target,
    id: u32,
    clicked: Instant,
    sent: Instant,
    next: usize,
    session: uuid::Uuid,
    cipher: String,
    user: String,
    settings: BrowserPopupSettings,
    stamp: Option<u32>,
    retried: bool,
}

fn retry_allowed(sent: Duration, retried: bool, stamp: Option<u32>, now: Option<u32>) -> bool {
    !retried && sent < Duration::from_secs(1) && stamp.is_some() && stamp == now
}

impl PasswordReceipt {
    pub(in super::super) fn new(
        t: &Target,
        id: u32,
        clicked: Instant,
        session: uuid::Uuid,
        cipher: &VaultCipher,
        settings: &BrowserPopupSettings,
    ) -> Option<Self> {
        let mut target = if t.kind == Field::Username {
            t.login_pair()?
        } else {
            t.clone()
        };
        if !protected_field(&target.field) {
            return None;
        }
        if t.kind == Field::Username {
            target.rect = unsafe { target.field.CurrentBoundingRectangle().ok()? };
        }
        Some(Self {
            target,
            id,
            clicked,
            sent: Instant::now(),
            next: 0,
            session,
            cipher: cipher.id.clone(),
            user: cipher.username.clone().unwrap_or_default(),
            settings: settings.clone(),
            stamp: input_stamp(),
            retried: false,
        })
    }

    pub(in super::super) fn sent(mut self) -> Self {
        self.sent = Instant::now();
        self
    }

    pub(in super::super) fn wait(&self) -> Duration {
        Duration::from_millis(CHECKS[self.next]).saturating_sub(self.sent.elapsed())
    }

    pub(in super::super) fn due(&self) -> bool {
        self.wait().is_zero()
    }

    pub(in super::super) fn poll(&mut self, state: &AppState, uia: &IUIAutomation) -> bool {
        let result = self.check(state, uia);
        self.next += 1;
        if matches!(result, Ok(false)) && self.next < CHECKS.len() {
            return true;
        }
        let status = match result {
            Ok(true) => "已观测到非空",
            Ok(false) => "等待结束仍为空",
            Err(reason) => reason,
        };
        crate::diag_log::info(
            "browser-popup",
            &format!(
                "#{} 密码框复核={} 写入后={}ms 点击后={}ms 已补填={}",
                self.id,
                status,
                self.sent.elapsed().as_millis(),
                self.clicked.elapsed().as_millis(),
                self.retried
            ),
        );
        false
    }

    fn check(&mut self, state: &AppState, uia: &IUIAutomation) -> Result<bool, &'static str> {
        if unsafe { GetForegroundWindow() } != self.target.hwnd
            || self.settings != state.browser_popup()
        {
            return Err("窗口或设置已变化");
        }
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        if guard.as_ref().is_none_or(|s| s.session_id != self.session) {
            return Err("会话变化");
        }
        drop(guard);
        self.target.validate_source()?;
        let old = &self.target.field;
        if let Err(err) = unsafe { old.CurrentProcessId() } {
            if err.code().0 as u32 != UIA_E_ELEMENTNOTAVAILABLE {
                return Err("控件不可读");
            }
            return self.replace(state, uia);
        }
        occupied(old).ok_or("系统未提供空值状态")
    }

    // 只处理原控件已经失效、同一文档内账号框未变、新密码框仍有焦点的情况。
    fn replace(&mut self, state: &AppState, uia: &IUIAutomation) -> Result<bool, &'static str> {
        let mut new = self.target.clone();
        if self.user.is_empty()
            || !new.single_page()
            || new.page.scheme() != "https"
            || !new.paired()
            || !retry_allowed(self.sent.elapsed(), self.retried, self.stamp, input_stamp())
        {
            return Err("控件已失效，停止补填");
        }
        new.field = unsafe { uia.GetFocusedElement() }.map_err(|_| "焦点不可读")?;
        if !protected_field(&new.field) || !new.same_documents(uia, &new.field) {
            return Err("新框未通过文档或类型核验");
        }
        new.verify_account(uia, &self.user)?;
        let input = new.checked_login_input(uia, Field::Password, None)?;
        if occupied(&new.field) != Some(false) {
            return Err("新密码框无法确认空值");
        }
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let cipher = guard
            .as_ref()
            .filter(|s| s.session_id == self.session)
            .and_then(|s| {
                s.snapshot.ciphers.iter().find(|c| {
                    c.id == self.cipher
                        && !c.deleted
                        && c.cipher_type == 1
                        && c.username.as_ref() == Some(&self.user)
                })
            })
            .ok_or("登录条目已变化")?;
        let password = cipher
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or("缺少密码")?;
        if self.settings != state.browser_popup()
            || unsafe { GetForegroundWindow() } != new.hwnd
            || !retry_allowed(self.sent.elapsed(), self.retried, self.stamp, input_stamp())
        {
            return Err("用户操作或环境变化");
        }
        self.retried = true;
        input.write_empty_password(password)?;
        self.target = new;
        Ok(false)
    }
}

#[test]
fn replacement_retry_is_short_lived_and_never_replayed_after_input() {
    let first = Duration::from_millis(240);
    assert!(retry_allowed(first, false, Some(7), Some(7)));
    assert!(!retry_allowed(first, true, Some(7), Some(7)));
    assert!(!retry_allowed(first, false, Some(7), Some(8)));
    assert!(!retry_allowed(first, false, None, None));
    assert!(!retry_allowed(
        Duration::from_secs(1),
        false,
        Some(7),
        Some(7)
    ));
}
