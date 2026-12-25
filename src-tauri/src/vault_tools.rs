use super::*;
use tauri::State;

fn history(raw: &RawCipher) -> &[serde_json::Value] {
    raw.extra
        .get("passwordHistory")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

#[tauri::command]
pub async fn password_history(
    state: State<'_, AppState>,
    id: String,
    revision: String,
) -> Result<Vec<(String, String)>, String> {
    let guard = state.session.lock().await;
    let session = guard.as_ref().ok_or("密码库已锁定")?;
    let sync = load_cached_raw_sync(&state)?;
    let raw = sync
        .ciphers
        .iter()
        .find(|c| {
            c.id == id
                && c.cipher_type == 1
                && c.organization_id.is_none()
                && c.deleted_date.is_none()
                && c.revision_date.as_ref() == Some(&revision)
        })
        .ok_or("请重新同步")?;
    let key = resolve_cipher_effective_key(&sync, raw, &session.user_key)?;
    history(raw)
        .iter()
        .take(5)
        .map(|v| {
            let pw = decrypt_string(v["password"].as_str().ok_or("历史格式错误")?, &key)
                .map_err(|_| "历史解密失败")?;
            Ok((
                v["lastUsedDate"].as_str().unwrap_or_default().to_owned(),
                pw,
            ))
        })
        .collect()
}
