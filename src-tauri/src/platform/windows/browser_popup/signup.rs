use super::*;
use crate::state::RegistrationDraft;
use litewarden_core::password_gen::{PasswordOptions, generate_password};
use zeroize::Zeroizing;

#[derive(Clone, Serialize)]
pub(super) struct Accounts {
    pub kind: &'static str,
    pub values: Vec<(String, usize)>,
    pub pinned: usize,
    pub continued: bool,
    pub random: bool,
    pub duck: bool,
    pub length: usize,
    pub digits: bool,
    pub uppercase: bool,
    pub underscore: bool,
    pub combo: Option<String>,
    pub other: Vec<String>,
}

pub(super) fn valid_password(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.contains(['\0', '\r', '\n'])
}

pub(super) fn valid(kind: &str, value: &str) -> bool {
    if value.is_empty()
        || value.len() > 254
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if kind == "phone" {
        let digits = value.strip_prefix('+').unwrap_or(value);
        return (5..=15).contains(&digits.len()) && digits.bytes().all(|v| v.is_ascii_digit());
    }
    if kind == "email" {
        value.split_once('@').is_some_and(|(name, host)| {
            !name.is_empty()
                && !host.contains('@')
                && host.contains('.')
                && host.split('.').all(|part| !part.is_empty())
        })
    } else {
        value.len() <= 64
            && value.chars().any(char::is_alphabetic)
            && value
                .chars()
                .all(|c| c.is_alphanumeric() || "._-".contains(c))
    }
}

impl Accounts {
    pub fn ranked<'a>(
        kind: &'static str,
        names: impl Iterator<Item = &'a str>,
        limit: usize,
    ) -> Self {
        let mut counts = std::collections::BTreeMap::new();
        for value in names.map(str::trim).filter(|v| valid(kind, v)) {
            let key = if kind == "email" {
                value.to_ascii_lowercase()
            } else {
                value.to_owned()
            };
            counts.entry(key).or_insert((value, 0usize)).1 += 1;
        }
        let mut values: Vec<_> = counts.into_values().collect();
        values.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        Self {
            kind,
            pinned: 0, continued: false, random: false, duck: false,
            length: 12, digits: true, uppercase: true, underscore: false,
            combo: None, other: vec![],
            values: values
                .into_iter()
                .take(limit.min(5))
                .map(|(v, count)| (v.to_owned(), count))
                .collect(),
        }
    }
}

#[derive(Default)]
pub(super) struct Signup {
    pub settings_open: bool,
    pub(super) password: Option<Zeroizing<String>>,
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
            source: crate::state::DraftSource::Registration,
            alternate: None,
            id: id.clone(),
            site,
            username,
            password: self.password.take()?,
            partial: true,
            manual_change: false,
            login_reminder: false,
            edit: None,
        });
        self.draft_id = Some(id);
        drafts.last_mut()
    }

    pub fn generate(&mut self, options: PasswordOptions) {
        self.password = Some(Self::candidate(options));
    }

    fn candidate(mut options: PasswordOptions) -> Zeroizing<String> {
        options.length = options.length.clamp(8, 128);
        if !(options.lowercase || options.uppercase || options.digits || options.symbols) {
            options.lowercase = true;
            options.uppercase = true;
            options.digits = true;
        }
        Zeroizing::new(generate_password(&options))
    }
}

pub(super) fn alternate_account(session: &crate::state::UnlockedSession, target: &Target, user: &str, alias: Option<String>) -> Option<String> {
    if target.changing() || !valid("email", user) { return None; }
    alias.or_else(|| session.signup_flow.as_ref()
        .filter(|f| f.matches(target) && f.email == user && valid("name", &f.name))
        .map(|f| f.name.clone())).filter(|name| name != user)
}

// 首格写入成功才替换原草稿。确认框失败时重试必须使用同一个新密码。
fn write_first(
    draft: &mut RegistrationDraft,
    replacement: Option<Zeroizing<String>>,
    write: impl FnOnce(&str) -> bool,
) -> bool {
    let Some(secret) = replacement else {
        return write(&draft.password);
    };
    if !write(&secret) {
        return false;
    }
    if let Some(edit) = &mut draft.edit {
        zeroize::Zeroize::zeroize(&mut edit.password);
        edit.password.push_str(&secret);
    }
    draft.password = secret;
    true
}

impl Popup {
    pub(super) fn resolve_username(
        &self,
        uia: &IUIAutomation,
        session: &crate::state::UnlockedSession,
        source: Option<&(Target, String, uuid::Uuid, std::time::Instant)>,
        mut username: String,
    ) -> String {
        if username.is_empty() && !self.target.changing()
            && let Some(f) = session.signup_flow.as_ref().filter(|f| f.matches(&self.target)) {
            return f.primary().to_owned();
        }
        let selected = source.filter(|(old, _, _, started)| {
            self.target.changing() && (self.target.same_registration(uia, old) ||
                (started.elapsed().as_secs() < 180 && self.target.continues_change(old)))
        });
        if self.target.changing() {
            let mut candidates = session.snapshot.ciphers.iter().filter(|c| {
                !c.deleted
                    && c.cipher_type == 1
                    && self.target.match_kind(c, "") == Some(Match::Direct)
                    && c.username.as_ref().is_some_and(|v| !v.is_empty())
            });
            let chosen = if let Some((_, id, _, _)) =
                selected.filter(|(_, _, sid, _)| *sid == session.session_id)
            {
                candidates.find(|c| &c.id == id)
            } else {
                let first = candidates.next();
                first.filter(|_| username.is_empty() && candidates.next().is_none())
            };
            if let Some(user) = chosen.and_then(|c| c.username.as_ref()) {
                username.clone_from(user);
            }
        }
        username
    }

    pub(super) fn apply_signup(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        source: Option<&(Target, String, uuid::Uuid, std::time::Instant)>,
        renew: Option<PasswordOptions>,
    ) -> Option<()> {
        self.validate(state, uia).ok()?;
        if self.target.registration.is_none() || !self.settings.password {
            return None;
        }
        let (username, alias) = self.target.registration_accounts(uia);
        let first = self.target.registration_input(uia, false)?;
        let mut guard = state.session.try_lock().ok()?;
        let session = guard.as_mut()?;
        if self.data.mode == "resume" {
            let flow = session.signup_flow.as_ref().filter(|f| f.matches(&self.target))?;
            let draft = flow.resumable(&session.registrations, &username)?;
            if self.signup.draft_id.as_ref() != Some(&draft.id) {
                return None;
            }
        }
        let username = self.resolve_username(uia, session, source, username);
        let alternate = alternate_account(session, &self.target, &username, alias);
        let draft = self.signup.prepare(
            &mut session.registrations,
            site_label(&self.target.input_page),
            username,
        )?;
        if self.target.changing() { draft.source = crate::state::DraftSource::PasswordChange; }
        if alternate.is_some() { draft.alternate = alternate; }
        self.signup.settings_open = false;
        let replacing = renew.is_some();
        let filled = write_first(draft, renew.map(Signup::candidate), |secret| {
            self.target.current(uia) && first.write(secret).is_some()
        });
        if replacing && filled {
            self.data.generation = self.data.generation.wrapping_add(1);
        }
        let complete = if filled && self.target.registration_pair() {
            match self.target.complete_pair(uia, &draft.password) {
                Ok(()) => true,
                Err(reason) => {
                    crate::diag_log::warn("browser-popup", &format!("确认密码未同步：{reason}"));
                    false
                }
            }
        } else {
            filled
        };
        let _ = self.target.follow_registration_focus(uia);
        draft.partial = !complete;
        self.data.mode = if complete {
            "registered"
        } else if filled {
            "partial"
        } else {
            "refused"
        };
        if filled && !self.target.changing()
            && let Some(f) = session.signup_flow.as_mut().filter(|f| f.matches(&self.target) && f.primary() == draft.username) {
            f.draft = Some(draft.id.clone());
        }
        session.record_drafts(state);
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
    fn replacement_commits_only_after_write_and_updates_parked_edit() {
        let mut signup = Signup::default();
        signup.generate(PasswordOptions::default());
        let mut drafts = vec![];
        let draft = signup
            .prepare(&mut drafts, "example.test".into(), "demo".into())
            .unwrap();
        let original = draft.password.clone();
        draft.edit = Some(crate::state::RegistrationEdit {
            name: "test".into(),
            username: "user".into(),
            password: original.to_string(),
            uri: "https://example.test".into(),
            folder_id: None,
        });
        let next = Zeroizing::new("test-replacement".to_owned());
        assert!(!write_first(draft, Some(next.clone()), |_| false));
        assert!(draft.password == original);
        assert!(draft.edit.as_ref().unwrap().password == *original);
        assert!(write_first(draft, Some(next.clone()), |v| v == next.as_str()));
        assert!(draft.password == next);
        assert!(draft.edit.as_ref().unwrap().password == *next);
        assert!(write_first(draft, None, |v| v == next.as_str()));
        assert_eq!(drafts.len(), 1);
    }

    #[test]
    fn rank_distinct_accounts_by_vault_frequency() {
        let names = [
            "a@example.org",
            "Bob",
            "12222",
            "b@test.io",
            "B@test.io",
            "x@@test.io",
            "Bob",
            "Amy",
        ];
        assert_eq!(
            Accounts::ranked("email", names.into_iter(), 5).values,
            [("b@test.io".into(), 2), ("a@example.org".into(), 1)]
        );
        assert_eq!(
            Accounts::ranked("name", names.into_iter(), 1).values,
            [("Bob".into(), 2)]
        );
    }

    #[test]
    fn custom_password_is_preserved_without_trimming_or_regeneration() {
        let sample = "  Demo-密码-123! ";
        assert!(valid_password(sample));
        for invalid in ["", "a\0b", "a\nb", "a\rb", &"x".repeat(4097)] {
            assert!(!valid_password(invalid));
        }
        let mut signup = Signup {
            password: Some(Zeroizing::new(sample.to_owned())),
            ..Default::default()
        };
        let mut drafts = vec![];
        for _ in 0..2 {
            let draft = signup
                .prepare(&mut drafts, "example.test".into(), "demo".into())
                .unwrap();
            assert!(draft.password.as_str() == sample);
            assert!(!draft.manual_change);
        }
        assert_eq!(drafts.len(), 1);
        assert!(signup.password.is_none());
    }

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

use crate::state::{SignupFlow, SignupPrefs, UnlockedSession};

impl SignupFlow {
    pub(super) fn matches(&self, t: &Target) -> bool {
        t.page.origin() == t.input_page.origin()
            && self.in_scope(t.hwnd.0 as isize, &t.page.origin().ascii_serialization())
    }

    fn in_scope(&self, window: isize, origin: &str) -> bool {
        self.window == window
            && self.at.elapsed() < Duration::from_secs(600)
            && origin.starts_with("https://")
            && self.origin == origin
    }

    pub(super) fn resumable<'a>(
        &self,
        drafts: &'a [RegistrationDraft],
        account: &str,
    ) -> Option<&'a RegistrationDraft> {
        let id = self.draft.as_ref()?;
        drafts.iter().find(|d| {
            &d.id == id && d.edit.is_none() && d.username == self.primary()
                && !d.username.is_empty() && (account.is_empty() || account == d.username)
        })
    }

    fn accepts(&self, kind: &str, value: &str) -> bool {
        self.get(kind).is_empty() || self.get(kind) == value
    }

    fn get(&self, kind: &str) -> &str {
        match kind {
            "email" => &self.email,
            "phone" => &self.phone,
            _ => &self.name,
        }
    }

    fn primary(&self) -> &str {
        [&self.email, &self.name, &self.phone]
            .into_iter()
            .find(|v| !v.is_empty())
            .map(String::as_str)
            .unwrap_or_default()
    }
}

pub fn remember(session: &mut UnlockedSession, target: &Target, kind: &str, value: &str) {
    if target.page.scheme() != "https" || target.page.origin() != target.input_page.origin() {
        return;
    }
    if !session
        .signup_flow
        .as_ref()
        .is_some_and(|f| f.matches(target) && f.accepts(kind, value))
    {
        session.signup_flow = Some(SignupFlow {
            window: target.hwnd.0 as isize,
            origin: target.page.origin().ascii_serialization(),
            at: Instant::now(),
            email: String::new(),
            name: String::new(),
            phone: String::new(),
            draft: None,
        });
    }
    if let Some(f) = &mut session.signup_flow {
        match kind {
            "email" => f.email = value.into(),
            "phone" => f.phone = value.into(),
            _ => f.name = value.into(),
        }
    }
}

impl Accounts {
    pub fn build(
        kind: &'static str,
        session: &UnlockedSession,
        prefs: &SignupPrefs,
        t: &Target,
        limit: usize,
    ) -> Self {
        let mut a = Self::ranked(
            kind,
            prefs
                .history
                .then_some(&session.snapshot.ciphers)
                .into_iter()
                .flatten()
                .filter(|c| !c.deleted && c.cipher_type == 1)
                .filter_map(|c| c.username.as_deref()),
            limit,
        );
        let saved = match kind {
            "email" => &prefs.email,
            "phone" => &prefs.phone,
            _ => &prefs.name,
        };
        if prefs.history && kind != "name" {
            for v in session
                .snapshot
                .ciphers
                .iter()
                .filter(|c| !c.deleted && c.cipher_type == 4)
                .filter_map(|c| c.identity.as_ref())
                .filter_map(|v| {
                    if kind == "email" {
                        v.email.as_deref()
                    } else {
                        v.phone.as_deref()
                    }
                })
            {
                if valid(kind, v) && !a.values.iter().any(|(s, _)| s.eq_ignore_ascii_case(v)) {
                    a.values.push((v.into(), 0));
                }
            }
        }
        let last = session
            .signup_flow
            .as_ref()
            .filter(|f| f.matches(t))
            .map(|f| f.get(kind))
            .filter(|s| !s.is_empty());
        a.prioritize(saved, last);
        a.random = prefs.random;
        a.duck = prefs.duck;
        a.length = prefs.length;
        a.digits = prefs.digits;
        a.uppercase = prefs.uppercase;
        a.underscore = prefs.underscore;
        a
    }

    fn prioritize(&mut self, saved: &[String], last: Option<&str>) {
        let kind = self.kind;
        self.continued = last.is_some();
        for v in saved.iter().map(String::as_str).rev().chain(last) {
            self.values
                .retain(|(s, _)| s != v && !(kind == "email" && s.eq_ignore_ascii_case(v)));
            self.values.insert(0, (v.into(), 0));
        }
        self.pinned = self
            .values
            .iter()
            .take_while(|(v, _)| saved.contains(v) || Some(v.as_str()) == last)
            .count();
    }
}

#[cfg(test)]
mod preference_tests {
    use super::*;

    #[test]
    fn scope_and_account_switch() {
        let mut flow = SignupFlow {
            window: 1,
            origin: "https://example.org".into(),
            at: Instant::now(),
            email: "a@example.org".into(),
            name: String::new(),
            phone: String::new(),
            draft: None,
        };
        assert!(flow.in_scope(1, "https://example.org"));
        assert!(!flow.in_scope(1, "https://example.org:444"));
        assert!(!flow.in_scope(2, "https://example.org"));
        assert!(!flow.in_scope(1, "https://example.org.evil.test"));
        assert!(!flow.accepts("email", "b@example.org"));
        assert!(flow.accepts("name", "Example"));
        flow.at -= Duration::from_secs(601);
        assert!(!flow.in_scope(1, "https://example.org"));
    }

    #[test]
    fn password_handoff_rechecks_the_selected_draft() {
        let mut flow = SignupFlow {
            window: 1, origin: "https://example.org".into(), at: Instant::now(),
            email: "a@example.org".into(), name: String::new(), phone: String::new(), draft: None,
        };
        let mut signup = Signup::default();
        let mut drafts = Vec::new();
        signup.generate(PasswordOptions::default());
        let draft = signup.prepare(&mut drafts, "example.org".into(), flow.primary().into()).unwrap();
        flow.draft = Some(draft.id.clone());
        assert!(flow.resumable(&drafts, "").is_some());
        assert!(flow.resumable(&drafts, "b@example.org").is_none());
        let mut next = Signup { draft_id: flow.draft.clone(), ..Default::default() };
        let secret = drafts[0].password.clone();
        let resumed = next.prepare(&mut drafts, "example.org".into(), flow.primary().into()).unwrap();
        assert!(resumed.password == secret);
        assert_eq!(drafts.len(), 1);
        drafts[0].username = "other@example.org".into();
        assert!(flow.resumable(&drafts, "").is_none());
        assert!(flow.resumable(&[], "").is_none());
    }

    #[test]
    fn defaults_before_history_and_continuation_first() {
        let mut a = Accounts::ranked("email", ["a@example.org", "b@example.org"].into_iter(), 5);
        a.prioritize(&["B@example.org".into()], Some("c@example.org"));
        assert_eq!(a.values.len(), 3);
        assert_eq!(a.pinned, 2);
        assert_eq!(a.values[0].0, "c@example.org");
        assert_eq!(a.values[1].0, "B@example.org");
        let mut hidden = Accounts::ranked("phone", ["12345678"].into_iter(), 0);
        hidden.prioritize(&["+12345678".into()], None);
        assert_eq!(hidden.values, vec![("+12345678".to_owned(), 0)]);
        assert!(!valid("phone", "12345abc"));
        assert!(!valid("phone", "1234"));
    }

    #[test]
    fn prefs_round_trip() {
        let p: SignupPrefs =
            serde_json::from_str(r#"{"matchedOnly":true,"history":false}"#).unwrap();
        assert!(p.matched_only && p.strong && p.suggest_email && !p.history);
        assert_eq!(serde_json::to_value(p).unwrap()["suggestPhone"], true);
    }
}
