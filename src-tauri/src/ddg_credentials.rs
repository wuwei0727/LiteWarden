use base64::{engine::general_purpose::STANDARD, Engine as _};
use litewarden_core::store::VaultStore;
use zeroize::Zeroizing;

const LEGACY: &str = "ddg_email_token";
const SEALED: &str = "ddg_email_token_dpapi_v1";
const USER: &str = "ddg_email_username";
const READ_ERROR: &str = "无法解密 DuckDuckGo 令牌，请在当前 Windows 账户重新绑定";
const WRITE_ERROR: &str = "无法加密 DuckDuckGo 令牌，未保存新配置";

#[cfg(windows)]
fn seal(token: &str) -> Result<String, String> {
    let bytes = crate::platform::windows::dpapi::protect_bytes(token.as_bytes())
        .map_err(|_| WRITE_ERROR)?;
    Ok(STANDARD.encode(bytes))
}

#[cfg(windows)]
fn open(encoded: &str) -> Result<Zeroizing<String>, String> {
    let bytes = STANDARD.decode(encoded).map_err(|_| READ_ERROR)?;
    if bytes.is_empty() {
        return Err(READ_ERROR.into());
    }
    let plain = Zeroizing::new(
        crate::platform::windows::dpapi::unprotect_bytes(&bytes).map_err(|_| READ_ERROR)?,
    );
    let token = std::str::from_utf8(&plain).map_err(|_| READ_ERROR)?;
    if token.is_empty() {
        return Err(READ_ERROR.into());
    }
    Ok(Zeroizing::new(token.to_owned()))
}

#[cfg(not(windows))]
fn seal(_: &str) -> Result<String, String> {
    Err(WRITE_ERROR.into())
}
#[cfg(not(windows))]
fn open(_: &str) -> Result<Zeroizing<String>, String> {
    Err(READ_ERROR.into())
}

fn setting(store: &VaultStore, key: &str) -> Result<Option<String>, String> {
    store.get_setting(key).map_err(|e| e.to_string())
}

pub fn migrate(store: &VaultStore) -> Result<(), String> {
    if setting(store, LEGACY)?.map(Zeroizing::new).is_none() {
        return Ok(());
    }
    // Re-read under the transaction so a concurrent save or unbind wins.
    store.update_private_settings(|| {
        if let Some(raw) = setting(store, LEGACY)?.map(Zeroizing::new) {
            if !raw.is_empty() && setting(store, SEALED)?.is_none() {
                let sealed = seal(&raw)?;
                store
                    .set_setting(SEALED, &sealed)
                    .map_err(|e| e.to_string())?;
            }
            store.delete_setting(LEGACY).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
}

pub fn load(store: &VaultStore) -> Result<Option<Zeroizing<String>>, String> {
    migrate(store)?;
    setting(store, SEALED)?.as_deref().map(open).transpose()
}

pub fn save(store: &VaultStore, username: &str, token: &str) -> Result<(), String> {
    let sealed = seal(token)?;
    store.update_private_settings(|| {
        store
            .set_setting(SEALED, &sealed)
            .map_err(|e| e.to_string())?;
        store
            .set_setting(USER, username)
            .map_err(|e| e.to_string())?;
        store.delete_setting(LEGACY).map_err(|e| e.to_string())
    })
}

pub fn clear(store: &VaultStore) -> Result<(), String> {
    store.update_private_settings(|| {
        for key in [LEGACY, SEALED, USER] {
            store.delete_setting(key).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn migration_survives_reopen_and_removes_plaintext() {
        let path = std::env::temp_dir().join(format!("lw-ddg-{}.db", uuid::Uuid::new_v4()));
        let token = "fixture-only-0123456789";
        {
            let store = VaultStore::open(&path).unwrap();
            store.set_setting(LEGACY, token).unwrap();
            store.set_setting(USER, "demo").unwrap();
            migrate(&store).unwrap();
            let encrypted = setting(&store, SEALED).unwrap().unwrap();
            assert_ne!(encrypted, token);
            migrate(&store).unwrap();
            assert_eq!(setting(&store, SEALED).unwrap(), Some(encrypted));
            assert!(setting(&store, LEGACY).unwrap().is_none());
        }
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(token.len()).any(|w| w == token.as_bytes()));
        {
            let store = VaultStore::open(&path).unwrap();
            assert_eq!(load(&store).unwrap().unwrap().as_str(), token);
            assert_eq!(setting(&store, USER).unwrap().as_deref(), Some("demo"));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn corruption_never_falls_back_and_unbind_removes_both_keys() {
        let store = VaultStore::open_in_memory().unwrap();
        save(&store, "demo", "fixture-one").unwrap();
        assert_eq!(load(&store).unwrap().unwrap().as_str(), "fixture-one");
        store.set_setting(SEALED, "aW52YWxpZA==").unwrap();
        store.set_setting(LEGACY, "old-token").unwrap();
        assert_eq!(load(&store).unwrap_err(), READ_ERROR);
        save(&store, "new", "fixture-two").unwrap();
        assert_eq!(load(&store).unwrap().unwrap().as_str(), "fixture-two");
        store.set_setting(LEGACY, "stale").unwrap();
        clear(&store).unwrap();
        for key in [LEGACY, SEALED, USER] {
            assert!(setting(&store, key).unwrap().is_none());
        }
    }

    #[test]
    fn failed_write_rolls_back() {
        let store = VaultStore::open_in_memory().unwrap();
        store.set_setting(LEGACY, "fixture").unwrap();
        let result = store.update_private_settings(|| {
            store.delete_setting(LEGACY).unwrap();
            Err("simulated failure".into())
        });
        assert!(result.is_err());
        assert_eq!(setting(&store, LEGACY).unwrap().as_deref(), Some("fixture"));
    }
}
