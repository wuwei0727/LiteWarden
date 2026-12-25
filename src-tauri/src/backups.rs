use crate::{AppState, ExportFormat, build_vault_export, perform_batch_import_ciphers};
use litewarden_core::{
    crypto::{SymmetricKey, decrypt_string, encrypt_string},
    models::AccountSummary,
    restore::inspect,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tauri::{Emitter, Manager, State};

static JOB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn directory(p: &AccountSummary) -> PathBuf {
    crate::default_app_data_dir()
        .join("backups")
        .join(hash(format!("{}\n{}", p.server_url, p.id).as_bytes()))
}
#[derive(Default, Serialize, Deserialize)]
struct Policy {
    days: u8,
    keep: usize,
    secret: String,
}
fn read(dir: &Path, key: &SymmetricKey) -> Result<Policy, String> {
    let path = dir.join("schedule");
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(Policy::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let plain = decrypt_string(&raw, key).map_err(|_| "无法读取自动备份设置，请重新设置")?;
    serde_json::from_str(&plain).map_err(|_| "备份设置损坏".into())
}
fn atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("目录无效")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(uuid::Uuid::new_v4().to_string());
    let mut file = fs::File::create_new(&tmp).map_err(|e| e.to_string())?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result.map_err(|e: std::io::Error| e.to_string())
}
#[derive(Serialize)]
struct FileInfo {
    name: String,
    time: i64,
    size: u64,
}
fn files(dir: &Path) -> Result<Vec<FileInfo>, String> {
    let mut list = vec![];
    if !dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(list);
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = entry.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().into_owned();
        let Some((stamp, sum)) = name
            .strip_prefix("auto-")
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.split_once('-'))
        else {
            continue;
        };
        let Ok(time) = stamp.parse::<i64>() else {
            continue;
        };
        if sum.len() != 64
            || !sum.bytes().all(|b| b.is_ascii_hexdigit())
            || !e.file_type().is_ok_and(|t| t.is_file())
        {
            continue;
        }
        list.push(FileInfo {
            name,
            time,
            size: e.metadata().map_err(|e| e.to_string())?.len(),
        });
    }
    list.sort_by_key(|f| std::cmp::Reverse(f.time));
    Ok(list)
}
// 读取时若文件正在变化，停止恢复。自动备份额外核对落盘时的摘要。
fn read_backup(path: &Path) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|_| "无法打开备份")?;
    let size = file.metadata().map_err(|_| "无法读取备份大小")?.len();
    let mut raw = String::new();
    file.take(size.saturating_add(1)).read_to_string(&mut raw)
        .map_err(|_| "无法读取备份，请检查文件是否完整")?;
    if raw.len() as u64 != size {
        return Err("备份文件正在变化，请稍后重试".into());
    }
    if let Some((stamp, sum)) = path.file_stem().and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("auto-")).and_then(|s| s.split_once('-'))
        && stamp.parse::<i64>().is_ok() && sum.len() == 64
        && sum.bytes().all(|b| b.is_ascii_hexdigit())
        && !hash(raw.as_bytes()).eq_ignore_ascii_case(sum)
    {
        return Err("自动备份与原始文件不一致，请选择其他备份".into());
    }
    Ok(raw)
}

fn prune(dir: &Path, keep: usize) -> Result<(), String> {
    if keep == 0 {
        return Ok(());
    }
    let mut retained = 0;
    for old in files(dir)? {
        let path = dir.join(&old.name);
        if fs::read(&path)
            .is_ok_and(|data| old.name == format!("auto-{}-{}.json", old.time, hash(&data)))
        {
            retained += 1;
            if retained <= keep {
                continue;
            }
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
pub fn mark_manual(dir: &Path) {
    let _ = atomic(&dir.join("last-manual"), now().to_string().as_bytes());
}
fn due(days: u8, last: i64, current: i64, mode: &str) -> bool {
    days > 0
        && (mode == "force"
            || mode == "tick" && current.saturating_sub(last) >= i64::from(days) * 86400)
}
pub fn start_scheduler(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let state = app.state::<AppState>();
            let unlocked = state.session.lock().await.is_some();
            if unlocked && run(&state, "tick".into()).await.is_err() {
                crate::diag_log::info("backup", "scheduled check failed or vault locked");
            }
        }
    });
}
async fn run(state: &AppState, mode: String) -> Result<Value, String> {
    let _job = JOB.lock().await;
    let (dir, key, sid) = {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("请先解锁")?;
        (
            directory(&s.snapshot.profile),
            s.user_key.clone(),
            s.session_id,
        )
    };
    let policy = read(&dir, &key)?;
    let mut history = files(&dir)?;
    let last = history.first().map_or(0, |f| f.time);
    if due(policy.days, last, now(), &mode) {
        let mut snapshot = {
            let guard = state.session.lock().await;
            guard
                .as_ref()
                .filter(|s| s.session_id == sid)
                .ok_or("请重新解锁")?
                .snapshot
                .clone()
        };
        snapshot
            .ciphers
            .retain(|c| !c.deleted && c.organization_id.is_none());
        if snapshot.ciphers.is_empty() {
            return Err("当前没有可自动备份的个人条目".into());
        }
        let pwd = decrypt_string(&policy.secret, &key).map_err(|_| "请重新设置备份密码")?;
        let content = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let output =
                build_vault_export(&snapshot, ExportFormat::EncryptedJson, Some(&pwd), false)
                    .map_err(|e| e.to_string())?;
            if inspect(&output.content, &pwd, &snapshot)?.len() != output.item_count {
                return Err("备份条目数不符".into());
            }
            Ok(output.content)
        })
        .await
        .map_err(|_| "备份任务中断")??;
        if !state
            .session
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| s.session_id == sid)
        {
            return Err("已锁定，取消写入".into());
        }
        let path = dir.join(format!("auto-{}-{}.json", now(), hash(content.as_bytes())));
        atomic(&path, content.as_bytes())?;
        if fs::read(&path).map_err(|e| e.to_string())? != content.as_bytes() {
            return Err("备份回读不一致".into());
        }
        prune(&dir, policy.keep)?;
        history = files(&dir)?;
    }
    let manual = fs::read_to_string(dir.join("last-manual"))
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    Ok(
        json!({"days":policy.days,"keep":policy.keep,"history":history,"dir":dir,"last":manual.max(history.first().map_or(0,|f|f.time))}),
    )
}
#[tauri::command]
pub async fn backup_status(state: State<'_, AppState>, mode: String) -> Result<Value, String> {
    run(&state, mode).await
}

#[tauri::command]
pub async fn backup_policy(
    state: State<'_, AppState>,
    days: u8,
    keep: usize,
    master: String,
    password: String,
) -> Result<(), String> {
    if !matches!(days, 0 | 1 | 7) || !matches!(keep, 0 | 5 | 10 | 30) {
        return Err("无效的计划".into());
    }
    let _job = JOB.lock().await;
    let (meta, key, dir, sid) = {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("请先解锁")?;
        (
            s.meta.clone(),
            s.user_key.clone(),
            directory(&s.snapshot.profile),
            s.session_id,
        )
    };
    if days > 0 && password == master {
        return Err("请使用与主密码不同的独立密码".into());
    }
    crate::verify_export_password(meta, master).await?;
    if days > 0 && (password.trim().chars().count() < 12 || password.trim() != password) {
        return Err("请设置至少 12 位且首尾无空格的独立密码".into());
    }
    let secret = if days == 0 {
        String::new()
    } else {
        encrypt_string(&password, &key).map_err(|e| e.to_string())?
    };
    let data = serde_json::to_string(&Policy { days, keep, secret }).map_err(|e| e.to_string())?;
    let encrypted = encrypt_string(&data, &key).map_err(|e| e.to_string())?;
    if !state
        .session
        .lock()
        .await
        .as_ref()
        .is_some_and(|s| s.session_id == sid)
    {
        return Err("请重新解锁".into());
    }
    atomic(&dir.join("schedule"), encrypted.as_bytes())
}

#[tauri::command]
pub async fn backup_pick(app: tauri::AppHandle) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let hwnd = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize);
        return tokio::task::spawn_blocking(move || {
            crate::pick_file_dialog_path(
                hwnd,
                "",
                "加密 JSON\0*.json\0\0",
                "json\0",
                "选择要校验的加密备份\0",
                false,
            )
        })
        .await
        .map_err(|_| "选择文件失败".into());
    }
    #[cfg(not(windows))]
    Err("仅支持 Windows".into())
}

#[tauri::command]
pub async fn backup_restore(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: PathBuf,
    password: String,
    confirmation: Option<String>,
) -> Result<Value, String> {
    let _job = JOB.lock().await;
    let (snapshot, sid) = {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("请先解锁")?;
        (s.snapshot.clone(), s.session_id)
    };
    let revision = |s: &litewarden_core::models::VaultSnapshot| {
        s.ciphers
            .iter()
            .map(|c| (c.id.clone(), c.revision_date.clone(), c.deleted))
            .collect::<Vec<_>>()
    };
    let before = revision(&snapshot);
    let snapshot_stamp = serde_json::to_vec(&before).map_err(|_| "无法核对密码库版本")?;
    let (token, rows) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        if path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case("json"))
            || !path.is_file()
        {
            return Err("请选择 JSON 文件".into());
        }
        let raw = read_backup(&path)?;
        let rows = inspect(&raw, &password, &snapshot)?;
        let mut digest = Sha256::new();
        digest.update(sid.as_bytes());
        digest.update(snapshot_stamp);
        digest.update(raw.as_bytes());
        for r in &rows {
            digest.update(r.status.as_bytes());
        }
        Ok((format!("{:x}", digest.finalize()), rows))
    })
    .await
    .map_err(|_| "校验任务中断")??;
    if !state
        .session
        .lock()
        .await
        .as_ref()
        .is_some_and(|s| s.session_id == sid)
    {
        return Err("请重新解锁".into());
    }
    if let Some(expected) = confirmation {
        if !state
            .session
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| s.session_id == sid && revision(&s.snapshot) == before)
        {
            return Err("密码库已变化，请重新预览".into());
        }
        if expected != token {
            return Err("文件或目标库已变化，请重新预览".into());
        }
        let inputs = rows
            .into_iter()
            .filter(|r| r.status == "新增")
            .map(|r| r.input)
            .collect();
        let out = perform_batch_import_ciphers(&state, inputs, Some(sid), |_, _| {}).await?;
        if let Some(snapshot) = out.snapshot {
            let _ = app.emit("vault-synced", &snapshot);
        }
        return Ok(json!({"added":out.imported_count,"failed":out.failed_count}));
    }
    Ok(
        json!({"token":token,"items":rows.iter().map(|r|json!({"name":r.input.name,"status":r.status,"user":r.input.username})).collect::<Vec<_>>()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_backup_never_replaces_valid_history() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let path = dir.join(format!("auto-1-{}.json", hash(b"complete")));
        atomic(&path, b"complete").unwrap();
        atomic(&dir.join("unfinished"), b"partial").unwrap();
        let damaged = dir.join(format!("auto-2-{}.json", hash(b"new file")));
        atomic(&damaged, b"new").unwrap();
        assert!(read_backup(&damaged).is_err());
        prune(&dir, 1).unwrap();
        assert_eq!(read_backup(&path).unwrap(), "complete");
        assert_eq!(files(&dir).unwrap().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn schedule_is_opt_in() {
        assert!(!due(0, 0, 999999, "force"));
        assert!(!due(1, 0, 999999, "list"));
        assert!(!due(1, 1, 86400, "tick"));
        assert!(due(1, 1, 86401, "tick"));
        assert!(!due(7, 1, 86401, "tick"));
        assert!(due(7, 1, 604801, "tick"));
    }
    #[test]
    fn retention_preserves_manual_and_modified_files() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let manual = dir.join("manual.json");
        atomic(&manual, b"test").unwrap();
        for i in 1..=4 {
            let path = dir.join(format!("auto-{i}-{}.json", hash(b"test")));
            atomic(&path, b"test").unwrap();
            if i == 1 {
                atomic(&path, b"edited").unwrap();
            }
        }
        prune(&dir, 0).unwrap();
        assert_eq!(files(&dir).unwrap().len(), 4);
        prune(&dir, 2).unwrap();
        assert_eq!(
            files(&dir)
                .unwrap()
                .iter()
                .map(|f| f.time)
                .collect::<Vec<_>>(),
            [4, 3, 1]
        );
        assert!(manual.exists());
        for entry in fs::read_dir(&dir).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
