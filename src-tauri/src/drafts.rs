use crate::state::{AppState, RegistrationDraft, UnlockedSession};
use litewarden_core::crypto::{SymmetricKey, decrypt_bytes, encrypt_bytes};
use litewarden_core::store::VaultStore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const READ_ERROR: &str = "无法读取本机草稿，原记录已保留。新草稿暂存在内存，请在锁库前处理。";
const WRITE_ERROR: &str = "本机草稿写入失败，最新更改可能在锁库后丢失。请检查数据目录并刷新重试。";

#[derive(Default, PartialEq)]
pub enum DraftStatus {
    #[default]
    Saved,
    Dirty,
    Unreadable,
}

fn storage_key(server: &str, account: &str) -> String {
    let owner = format!("{}\0{account}", server.trim_end_matches('/'));
    format!("login_drafts_v1_{:x}", Sha256::digest(owner.as_bytes()))
}

fn load(store: &VaultStore, owner: &str, key: &SymmetricKey) -> Result<Vec<RegistrationDraft>, ()> {
    let Some(data) = store.get_setting(owner).map_err(|_| ())? else {
        return Ok(Vec::new());
    };
    if !data.starts_with("2.") {
        return Err(());
    }
    let bytes = Zeroizing::new(decrypt_bytes(&data, key).map_err(|_| ())?);
    let (stored_owner, rows): (String, Vec<RegistrationDraft>) =
        serde_json::from_slice(&bytes).map_err(|_| ())?;
    if stored_owner != owner {
        return Err(());
    }
    Ok(rows)
}

fn save(
    store: &VaultStore,
    owner: &str,
    key: &SymmetricKey,
    rows: &[RegistrationDraft],
) -> Result<(), ()> {
    if rows.is_empty() {
        return store.delete_setting(owner).map_err(|_| ());
    }
    let bytes = Zeroizing::new(serde_json::to_vec(&(owner, rows)).map_err(|_| ())?);
    let data = encrypt_bytes(&bytes, key).map_err(|_| ())?;
    store.set_setting(owner, &data).map_err(|_| ())
}

impl UnlockedSession {
    fn draft_key(&self) -> String {
        storage_key(&self.meta.server_url, &self.snapshot.profile.id)
    }

    // 损坏的草稿不能阻止解锁，也不能被空列表覆盖。
    pub fn restore_drafts(mut self, state: &AppState) -> Self {
        match state
            .open_store()
            .map_err(|_| ())
            .and_then(|store| load(&store, &self.draft_key(), &self.user_key))
        {
            Ok(rows) => self.registrations = rows,
            Err(()) => {
                self.draft_status = DraftStatus::Unreadable;
                crate::diag_log::warn("drafts", READ_ERROR);
            }
        }
        self
    }

    pub fn persist_drafts(&mut self, state: &AppState) -> Result<(), &'static str> {
        if self.draft_status == DraftStatus::Unreadable {
            return Err(READ_ERROR);
        }
        self.draft_status = DraftStatus::Dirty;
        let store = state.open_store().map_err(|_| WRITE_ERROR)?;
        save(
            &store,
            &self.draft_key(),
            &self.user_key,
            &self.registrations,
        )
        .map_err(|_| WRITE_ERROR)?;
        self.draft_status = DraftStatus::Saved;
        Ok(())
    }

    // 用户确认的删除先落盘。失败时恢复原列表，以便重试。
    pub fn discard_drafts(
        &mut self,
        state: &AppState,
        ids: &[String],
        all: bool,
    ) -> Result<(), &'static str> {
        if all {
            if ids.is_empty()
                || !self
                    .registrations
                    .iter()
                    .rev()
                    .map(|d| &d.id)
                    .eq(ids.iter())
            {
                return Err("草稿列表已变化，请刷新后重新确认");
            }
            let previous = std::mem::take(&mut self.registrations);
            if let Err(err) = self.persist_drafts(state) {
                self.registrations = previous;
                return Err(err);
            }
        } else {
            let [id] = ids else {
                return Err("缺少草稿编号");
            };
            let index = self
                .registrations
                .iter()
                .position(|d| &d.id == id)
                .ok_or("草稿已失效")?;
            let row = self.registrations.remove(index);
            if let Err(err) = self.persist_drafts(state) {
                self.registrations.insert(index, row);
                return Err(err);
            }
        }
        if self
            .signup_flow
            .as_ref()
            .and_then(|flow| flow.draft.as_ref())
            .is_some_and(|id| ids.contains(id))
        {
            self.signup_flow = None;
        }
        Ok(())
    }

    pub fn record_drafts(&mut self, state: &AppState) {
        if let Err(reason) = self.persist_drafts(state) {
            crate::diag_log::warn("drafts", reason);
        }
    }

    pub fn draft_warning(&mut self, state: &AppState) -> Option<&'static str> {
        match self.draft_status {
            DraftStatus::Saved => None,
            DraftStatus::Unreadable => Some(READ_ERROR),
            DraftStatus::Dirty => self.persist_drafts(state).err(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{DraftSource, RegistrationEdit};
    use serde_json::json;

    fn session(account: &str) -> UnlockedSession {
        UnlockedSession {
            session_id: uuid::Uuid::new_v4(),
            signup_prefs: Default::default(),
            signup_flow: None,
            registrations: vec![],
            draft_status: Default::default(),
            meta: serde_json::from_value(json!({
                "serverUrl":"https://vault.test","email":"user@example.test","deviceId":"test",
                "kdf":0,"kdfIterations":1,"protectedKey":"fixture","acceptInvalidCerts":false
            })).unwrap(),
            user_key: SymmetricKey::from_bytes(&[42; 64]).unwrap(),
            access_token: None,
            snapshot: serde_json::from_value(json!({
                "profile":{"id":account, "serverUrl":"https://vault.test","email":"user@example.test","organizationCount":0},
                "ciphers":[], "folders":[]
            })).unwrap(),
        }
    }

    fn sample(id: &str) -> RegistrationDraft {
        RegistrationDraft {
            source: DraftSource::PasswordChange,
            id: id.into(),
            site: "private.example".into(),
            username: "fixture-user".into(),
            alternate: Some("alt@example.test".into()),
            password: "fixture-password".to_string().into(),
            partial: true,
            manual_change: false,
            login_reminder: false,
            edit: Some(RegistrationEdit {
                name: "name".into(),
                username: "edited".into(),
                password: "edited-password".into(),
                uri: "https://private.example".into(),
                folder_id: Some("folder".into()),
            }),
        }
    }

    #[test]
    fn encrypted_drafts_survive_restart_and_clear_only_confirmed_rows() {
        let path = std::env::temp_dir().join(format!("lw-drafts-{}.db", uuid::Uuid::new_v4()));
        {
            let state = AppState::new(path.clone());
            let mut s = session("a").restore_drafts(&state);
            s.registrations = vec![sample("one"), sample("two")];
            s.persist_drafts(&state).unwrap();
            let store = state.open_store().unwrap();
            store.clear_account().unwrap();
            let blob = store.get_setting(&s.draft_key()).unwrap().unwrap();
            for secret in [
                "private.example",
                "fixture-password",
                "fixture-user",
                "edited-password",
            ] {
                assert!(!blob.contains(secret));
            }
            assert!(
                load(
                    &store,
                    &s.draft_key(),
                    &SymmetricKey::from_bytes(&[7; 64]).unwrap()
                )
                .is_err()
            );
        }
        {
            let state = AppState::new(path.clone());
            assert!(session("b").restore_drafts(&state).registrations.is_empty());
            let mut s = session("a").restore_drafts(&state);
            assert_eq!(s.registrations.len(), 2);
            let draft = &s.registrations[0];
            assert_eq!(draft.password.as_str(), "fixture-password");
            assert_eq!(draft.edit.as_ref().unwrap().password, "edited-password");
            assert!(draft.partial);
            assert!(s.discard_drafts(&state, &["one".into()], true).is_err());
            s.discard_drafts(&state, &["one".into()], false).unwrap();
            let mut s = session("a").restore_drafts(&state);
            assert_eq!(s.registrations.len(), 1);
            s.discard_drafts(&state, &["two".into()], true).unwrap();
            assert!(
                state
                    .open_store()
                    .unwrap()
                    .get_setting(&s.draft_key())
                    .unwrap()
                    .is_none()
            );
            assert!(session("a").restore_drafts(&state).registrations.is_empty());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_local_data_never_gets_overwritten() {
        let path = std::env::temp_dir().join(format!("lw-drafts-{}.db", uuid::Uuid::new_v4()));
        {
            let state = AppState::new(path.clone());
            let store = state.open_store().unwrap();
            let owner = session("a").draft_key();
            store.set_setting(&owner, "bad-data").unwrap();
            let mut s = session("a").restore_drafts(&state);
            assert!(s.draft_warning(&state).is_some());
            s.registrations.push(sample("new"));
            assert!(s.discard_drafts(&state, &["new".into()], false).is_err());
            assert_eq!(s.registrations.len(), 1);
            assert_eq!(
                store.get_setting(&owner).unwrap().as_deref(),
                Some("bad-data")
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}
