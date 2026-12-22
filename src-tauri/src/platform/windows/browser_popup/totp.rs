use super::*;
use crate::state::UnlockedSession;
use litewarden_core::{
    matcher::{PopupPortMatch, browser_popup_match},
    totp::generate_totp_now,
};
use uuid::Uuid;

const WINDOW: Duration = Duration::from_secs(90);
fn should_wait(remaining: u64, period: u64) -> bool {
    remaining <= 5.min(period.saturating_sub(1) / 2)
}

pub(super) struct QuickStep {
    pub username: Option<String>,
    pub id: String,
    pub session: Uuid,
    pub window: isize,
    pub page: tauri::Url,
    pub first: Field,
}

pub(super) struct Follow {
    pub id: String,
    next: Field,
    username: String,
    related: bool,
    bar: IUIAutomationElement,
    session: Uuid,
    window: isize,
    origin: String,
    at: Instant,
}

fn same_site(origin: &str, page: &tauri::Url, input: &tauri::Url) -> bool {
    page.scheme() == "https"
        && page.origin() == input.origin()
        && page.origin().ascii_serialization() == origin
}

fn next_step(
    first: Field,
    both: bool,
    has_totp: bool,
    settings: &BrowserPopupSettings,
    split_login: bool,
) -> Option<Field> {
    if both || first == Field::Password {
        return has_totp.then_some(Field::Totp);
    }
    (first == Field::Username && split_login && settings.follow_password && settings.password)
        .then_some(Field::Password)
}

// 仅在用户已选定条目且账号写入成功后调用。相关条目只授权密码这一步。
fn allow_follow(kind: Match, next: Field, related_uri: bool) -> bool {
    kind == Match::Direct
        || (next == Field::Password
            && related_uri
            && matches!(kind, Match::Manual | Match::Smart(_)))
}

fn quick_next(
    first: Field,
    cipher: &litewarden_core::models::VaultCipher,
    page: &tauri::Url,
    settings: &BrowserPopupSettings,
) -> Option<(Field, bool)> {
    if !settings.enabled
        || page.scheme() != "https"
        || settings
            .excluded_hosts
            .iter()
            .any(|h| Some(h.as_str()) == page.host_str())
    {
        return None;
    }
    let next = next_step(
        first,
        false,
        cipher.has_totp,
        settings,
        cipher.password.as_ref().is_some_and(|v| !v.is_empty()),
    )?;
    let kind = match browser_popup_match(cipher, page) {
        Some(PopupPortMatch::Same) => Match::Direct,
        Some(_) => return None,
        None => Match::Manual,
    };
    if !allow_follow(kind, next, search::related_login_uri(cipher, page)) {
        return None;
    }
    Some((next, kind != Match::Direct))
}

impl Follow {
    pub fn after_quick(step: QuickStep, state: &AppState, uia: &IUIAutomation) -> Option<Self> {
        let settings = state.browser_popup();
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0 as isize != step.window {
            return None;
        }
        let root = unsafe { uia.ElementFromHandle(hwnd) }.ok()?;
        let bar = target::address_bar(uia, &root)?;
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref().filter(|s| s.session_id == step.session)?;
        let cipher = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| c.id == step.id && !c.deleted && c.cipher_type == 1)?;
        if step.username.is_some() && cipher.username != step.username {
            return None;
        }
        let (next, related) = quick_next(step.first, cipher, &step.page, &settings)?;
        Some(Self {
            id: step.id,
            session: step.session,
            window: step.window,
            username: cipher.username.clone().unwrap_or_default(),
            related,
            next,
            bar,
            origin: step.page.origin().ascii_serialization(),
            at: Instant::now(),
        })
    }

    pub fn expects(&self, kind: Field) -> bool {
        self.next == kind
    }

    pub fn after_fill(
        p: &Popup,
        index: usize,
        mode: Option<FillMode>,
        state: &AppState,
    ) -> Option<Self> {
        let row = p.data.rows.get(index)?;
        let (first, both) = fill_plan(p.data.mode, mode, row)?;
        if p.target.page.scheme() != "https"
            || p.target.page.origin() != p.target.input_page.origin()
        {
            return None;
        }
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref()?;
        let cipher = session.snapshot.ciphers.iter().find(|c| {
            c.id == row.cipher_id
                && !c.deleted
                && c.username.as_deref().unwrap_or_default() == row.username
        })?;
        let next = next_step(
            first,
            both,
            cipher.has_totp,
            &p.settings,
            p.data.mode == "username"
                && p.data.accounts.is_none()
                && row.has_password
                && p.target.single_page(),
        )?;
        let related = row.kind != Match::Direct;
        if !allow_follow(
            row.kind,
            next,
            related && search::related_login_uri(cipher, &p.target.input_page),
        ) {
            return None;
        }
        crate::diag_log::debug(
            "browser-popup",
            &format!(
                "#{} 已关联登录下一步={next:?} 本次相关账号={related}",
                p.data.id
            ),
        );
        Some(Self {
            id: cipher.id.clone(),
            username: row.username.clone(),
            related,
            next,
            bar: p.target.address_bar_handle(),
            session: session.session_id,
            window: p.target.hwnd.0 as isize,
            origin: p.target.input_page.origin().ascii_serialization(),
            at: Instant::now(),
        })
    }

    pub fn still_active(&self) -> bool {
        if self.at.elapsed() >= WINDOW || unsafe { GetForegroundWindow() }.0 as isize != self.window
        {
            return false;
        }
        let Ok(origin) = tauri::Url::parse(&self.origin) else {
            return false;
        };
        target::value_pattern(&self.bar)
            .and_then(|p| unsafe { p.CurrentValue().ok() })
            .is_some_and(|v| target::address_matches(&origin, &v.to_string()))
    }

    pub fn password_pending(&self) -> bool {
        self.next == Field::Password
    }

    pub fn fill_password(
        &mut self,
        popup: &Popup,
        state: &AppState,
        uia: &IUIAutomation,
    ) -> Result<bool, &'static str> {
        if !self.password_pending()
            || popup.data.mode != "password"
            || !popup.settings.follow_password
        {
            return Err("当前不是分步登录密码页");
        }
        {
            let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
            let session = guard.as_ref().ok_or("密码库已锁定")?;
            if !self.applies(&popup.target, session) {
                return Err("来源、窗口或会话已变化");
            }
        }
        if self.username.trim().is_empty() {
            return Err("原账号不可用");
        }
        popup.target.verify_password_step(uia, &self.username)?;
        popup.validate(state, uia)?;
        let input = popup.target.checked_input(uia, Field::Password)?;
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard.as_ref().ok_or("密码库已锁定")?;
        let cipher = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| {
                c.id == self.id
                    && c.cipher_type == 1
                    && !c.deleted
                    && c.username.as_deref() == Some(self.username.as_str())
            })
            .ok_or("所选条目或账号已变化")?;
        let matched = browser_popup_match(cipher, &popup.target.input_page);
        if matched != Some(PopupPortMatch::Same)
            && !(self.related
                && matched.is_none()
                && search::related_login_uri(cipher, &popup.target.input_page))
        {
            return Err("所选条目与当前登录页不再匹配");
        }
        let password = cipher
            .password
            .as_deref()
            .filter(|v| !v.is_empty() && !v.contains('\0'))
            .ok_or("条目没有可用密码")?;
        if !self.applies(&popup.target, session) || state.browser_popup() != popup.settings {
            return Err("会话已过期或设置已变更");
        }
        popup.target.validate(uia)?;
        input.write_empty_password(password)?;
        let has_totp = !self.related && cipher.has_totp;
        drop(guard);
        state.touch_activity();
        self.next = Field::Totp;
        Ok(has_totp)
    }

    pub fn applies(&self, target: &Target, session: &UnlockedSession) -> bool {
        self.at.elapsed() < WINDOW
            && self.session == session.session_id
            && self.window == target.hwnd.0 as isize
            && same_site(&self.origin, &target.page, &target.input_page)
    }
}

#[derive(Default)]
pub(super) struct Request {
    session: Option<Uuid>,
    pending: Option<(usize, bool)>,
    refresh: Option<Instant>,
    periods: Vec<u64>,
}

impl Popup {
    pub fn prepare_codes(
        &mut self,
        state: &AppState,
        follow: &mut Option<Follow>,
    ) -> Result<(), &'static str> {
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard.as_ref().ok_or("密码库已锁定")?;
        self.otp.session = Some(session.session_id);
        let preferred = follow
            .take()
            .filter(|f| f.next == Field::Totp && f.applies(&self.target, session));
        if let Some(f) = preferred {
            if let Some(pos) = self.data.rows.iter().position(|r| r.cipher_id == f.id) {
                self.data.rows.swap(0, pos);
                if self.settings.auto_totp
                    && self.target.codes.as_ref().is_some_and(|c| c.automatic)
                {
                    self.otp.pending = Some((0, true));
                }
            }
        }
        self.data.rows.truncate(self.settings.max_rows);
        self.refresh_codes(session).ok_or("动态码不可用")
    }

    fn refresh_codes(&mut self, session: &UnlockedSession) -> Option<()> {
        if Some(session.session_id) != self.otp.session {
            return None;
        }
        let mut codes = Vec::new();
        self.otp.periods.clear();
        for row in &self.data.rows {
            let c = session.snapshot.ciphers.iter().find(|c| {
                c.id == row.cipher_id
                    && c.username.as_deref().unwrap_or_default() == row.username
                    && browser_popup_match(c, &self.target.input_page) == Some(PopupPortMatch::Same)
            })?;
            let value = c
                .totp_secret
                .as_deref()
                .and_then(|secret| generate_totp_now(secret).ok());
            self.otp
                .periods
                .push(value.as_ref().map_or(0, |v| v.period));
            codes.push(value.map(|v| (v.code, v.remaining_secs)));
        }
        if !codes.iter().any(Option::is_some) {
            return None;
        }
        self.data.codes = codes;
        self.otp.refresh = Some(Instant::now() + Duration::from_millis(850));
        Some(())
    }

    pub fn request_code(&mut self, index: usize) {
        self.otp.pending = Some((index, false));
    }

    // 等待换码时不阻塞焦点监听。任何失焦、锁库或目标变化都会取消本次写入。
    pub fn tick_code(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> Option<()> {
        if self.otp.pending.is_none() && self.otp.refresh.is_some_and(|at| Instant::now() < at) {
            return Some(());
        }
        self.validate(state, uia).ok()?;
        let guard = state.session.try_lock().ok()?;
        self.refresh_codes(guard.as_ref()?)?;
        if let Some((index, automatic)) = self.otp.pending {
            let (code, remaining) = self.data.codes.get(index)?.as_ref()?;
            if !should_wait(*remaining, *self.otp.periods.get(index)?) {
                let result = self.target.write_code(uia, code, automatic);
                drop(guard);
                if result.is_some() {
                    state.touch_activity();
                    crate::diag_log::info(
                        "browser-popup",
                        if automatic {
                            "已自动填入动态码"
                        } else {
                            "已点选填入动态码"
                        },
                    );
                } else {
                    crate::diag_log::warn(
                        "browser-popup",
                        "动态码框已变化或网页拒绝写入，停止填充",
                    );
                }
                return None;
            }
            self.data.waiting = Some(index);
        }
        window.emit_to(LABEL, EVENT, &self.data).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wait_near_expiry_but_never_for_an_entire_period() {
        assert!(should_wait(5, 30));
        assert!(!should_wait(6, 30));
        for period in 1..=30 {
            assert!(!should_wait(period, period));
        }
    }

    #[test]
    fn selected_related_login_can_only_continue_to_password() {
        assert!(allow_follow(Match::Manual, Field::Password, true));
        assert!(!allow_follow(Match::Manual, Field::Password, false));
        assert!(!allow_follow(Match::Manual, Field::Totp, true));
        assert!(!allow_follow(Match::OtherPort, Field::Password, true));
        assert!(!allow_follow(Match::OuterPage, Field::Password, true));
        assert!(allow_follow(Match::Direct, Field::Totp, false));
    }

    #[test]
    fn split_login_only_follows_the_selected_step() {
        let mut settings = BrowserPopupSettings::default();
        assert_eq!(
            next_step(Field::Username, false, false, &settings, true),
            Some(Field::Password)
        );
        assert_eq!(
            next_step(Field::Username, false, true, &settings, false),
            None
        );
        assert_eq!(
            next_step(Field::Username, true, true, &settings, false),
            Some(Field::Totp)
        );
        assert_eq!(
            next_step(Field::Password, false, false, &settings, false),
            None
        );
        settings.follow_password = false;
        assert_eq!(
            next_step(Field::Username, false, true, &settings, true),
            None
        );
        assert_eq!(
            next_step(Field::Password, false, true, &settings, false),
            Some(Field::Totp)
        );
        settings.follow_password = true;
        settings.password = false;
        assert_eq!(
            next_step(Field::Username, false, true, &settings, true),
            None
        );
    }

    #[test]
    fn quick_fill_follows_selected_login_only() {
        let mut settings = BrowserPopupSettings::default();
        let mut cipher: litewarden_core::models::VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"fixture","name":"example","cipherType":1,"username":"demo","password":"demo",
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://login.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let page = tauri::Url::parse("https://login.example.org/login").unwrap();
        assert_eq!(
            quick_next(Field::Username, &cipher, &page, &settings),
            Some((Field::Password, false))
        );
        assert_eq!(
            quick_next(Field::Password, &cipher, &page, &settings),
            Some((Field::Totp, false))
        );
        settings.follow_password = false;
        assert_eq!(quick_next(Field::Username, &cipher, &page, &settings), None);
        settings.excluded_hosts.push("login.example.org".into());
        assert_eq!(quick_next(Field::Password, &cipher, &page, &settings), None);
        settings.excluded_hosts.clear();
        cipher.has_totp = false;
        assert_eq!(quick_next(Field::Password, &cipher, &page, &settings), None);
        cipher.has_totp = true;
        cipher.uris = vec!["https://unrelated.test".into()];
        assert_eq!(quick_next(Field::Password, &cipher, &page, &settings), None);
    }

    #[test]
    fn old_settings_keep_totp_preference_with_new_password_switch() {
        let settings: BrowserPopupSettings = serde_json::from_str(r#"{"autoTotp":false}"#).unwrap();
        assert!(settings.follow_password);
        assert!(!settings.auto_totp);
    }

    #[test]
    fn follow_only_within_original_https_origin() {
        let url = |s| tauri::Url::parse(s).unwrap();
        let origin = "https://example.test";
        let page = url("https://example.test/second-step");
        assert!(same_site(origin, &page, &page));
        for other in [
            "https://example.test:8443",
            "https://a.example.test",
            "https://example.test.invalid",
            "http://example.test",
        ] {
            assert!(!same_site(origin, &page, &url(other)));
            assert!(!same_site(origin, &url(other), &page));
        }
    }
}
