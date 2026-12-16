use super::*;
use crate::state::RegistrationDraft;
use litewarden_core::password_gen::{PasswordOptions, generate_password};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Signup {
    pub settings_open: bool,
    password: Option<Zeroizing<String>>,
    pub draft_id: Option<String>,
}

impl Signup {
    fn prepare<'a>(
        &mut self,
        drafts: &'a mut Vec<RegistrationDraft>,
        site: String,
        username: String,
    ) -> Option<&'a mut RegistrationDraft> {
        if let Some(id) = &self.draft_id {
            return drafts.iter_mut().find(|d| &d.id == id && d.site == site);
        }
        let id = uuid::Uuid::new_v4().to_string();
        drafts.push(RegistrationDraft {
            id: id.clone(),
            site,
            username,
            password: self.password.take()?,
            partial: true,
            edit: None,
        });
        self.draft_id = Some(id);
        drafts.last_mut()
    }

    pub fn generate(&mut self, mut options: PasswordOptions) {
        options.length = options.length.clamp(8, 128);
        if !(options.lowercase || options.uppercase || options.digits || options.symbols) {
            options.lowercase = true;
            options.uppercase = true;
            options.digits = true;
        }
        self.password = Some(Zeroizing::new(generate_password(&options)));
    }
}

impl Popup {
    pub(super) fn apply_signup(&mut self, state: &AppState, uia: &IUIAutomation) -> Option<()> {
        self.validate(state, uia).ok()?;
        if self.target.registration.is_none() || !self.settings.password {
            return None;
        }
        let username = self.target.registration_username(uia);
        let first = self.target.registration_input(uia, false)?;
        let mut guard = state.session.try_lock().ok()?;
        let session = guard.as_mut()?;
        let draft = self.signup.prepare(
            &mut session.registrations,
            site_label(&self.target.input_page),
            username,
        )?;
        self.signup.settings_open = false;
        let filled = self.target.current(uia) && first.write(&draft.password).is_some();
        let complete = filled
            && (!self.target.registration_pair()
                || self
                    .target
                    .follow_registration_focus(uia)
                    .and_then(|_| self.target.registration_input(uia, true))
                    .and_then(|input| input.write(&draft.password))
                    .is_some());
        let _ = self.target.follow_registration_focus(uia);
        draft.partial = !complete;
        self.data.mode = if complete {
            "registered"
        } else if filled {
            "partial"
        } else {
            "refused"
        };
        drop(guard);
        state.touch_activity();
        crate::diag_log::info(
            "browser-popup",
            if complete {
                "注册密码已填入，草稿待保存"
            } else {
                "注册密码未完全填入，已保留草稿"
            },
        );
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_reuses_the_draft_and_never_falls_back_to_another_site() {
        let mut signup = Signup::default();
        signup.generate(PasswordOptions::default());
        let mut drafts = vec![];
        let site = "example.test".to_owned();
        let secret = signup
            .prepare(&mut drafts, site.clone(), String::new())
            .unwrap()
            .password
            .clone();
        let retry = signup
            .prepare(&mut drafts, site.clone(), String::new())
            .unwrap();
        assert!(retry.password == secret);
        assert_eq!(drafts.len(), 1);
        assert!(
            signup
                .prepare(&mut drafts, "other.test".into(), String::new())
                .is_none()
        );
        drafts.clear();
        assert!(signup.prepare(&mut drafts, site, String::new()).is_none());
    }

    #[test]
    fn options_apply_to_the_pending_secret_only() {
        let mut signup = Signup::default();
        signup.generate(PasswordOptions {
            length: 26,
            uppercase: false,
            lowercase: false,
            symbols: false,
            digits: true,
            ..Default::default()
        });
        let value = signup.password.as_ref().unwrap();
        assert_eq!(value.len(), 26);
        assert!(value.chars().all(|c| c.is_ascii_digit()));
        signup.generate(PasswordOptions {
            length: 0,
            ..Default::default()
        });
        assert_eq!(signup.password.unwrap().len(), 8);
        assert!(signup.draft_id.is_none());
    }
}
