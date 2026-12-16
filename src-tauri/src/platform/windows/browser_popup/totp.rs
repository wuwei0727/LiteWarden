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

pub(super) struct Follow {
    pub id: String,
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

impl Follow {
    pub fn after_password(
        p: &Popup,
        index: usize,
        mode: Option<FillMode>,
        state: &AppState,
    ) -> Option<Self> {
        let row = p.data.rows.get(index)?;
        let (first, both) = fill_plan(p.data.mode, mode, row)?;
        if row.kind != Match::Direct
            || (!both && first != Field::Password)
            || p.target.page.origin() != p.target.input_page.origin()
        {
            return None;
        }
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref()?;
        let cipher = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| c.id == row.cipher_id && c.has_totp)?;
        Some(Self {
            id: cipher.id.clone(),
            session: session.session_id,
            window: p.target.hwnd.0 as isize,
            origin: p.target.input_page.origin().ascii_serialization(),
            at: Instant::now(),
        })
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
        let preferred = follow.take().filter(|f| f.applies(&self.target, session));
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
