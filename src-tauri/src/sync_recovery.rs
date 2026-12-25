use crate::state::{AppState, perform_sync};
use litewarden_core::models::VaultSnapshot;
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};
use uuid::Uuid;

pub static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
const DELAYS: [u64; 3] = [10, 30, 90];

#[derive(Clone, Copy)]
pub struct Retry {
    pub session: Uuid,
    attempt: usize,
    pub due: Instant,
}

fn transient(message: &str) -> bool {
    message.starts_with("网络请求失败:")
        || [500, 502, 503, 504]
            .iter()
            .any(|s| message.starts_with(&format!("服务端返回错误 ({s}):")))
}

fn next(session: Uuid, attempt: usize, message: &str, now: Instant) -> Option<Retry> {
    if !transient(message) {
        return None;
    }
    Some(Retry {
        session,
        attempt,
        due: now + Duration::from_secs(*DELAYS.get(attempt)?),
    })
}

pub async fn sync(state: &AppState) -> Result<VaultSnapshot, String> {
    let session = state
        .session
        .lock()
        .await
        .as_ref()
        .ok_or("密码库处于锁定状态")?
        .session_id;
    attempt(state, session, 0).await
}

async fn attempt(state: &AppState, session: Uuid, n: usize) -> Result<VaultSnapshot, String> {
    let result = perform_sync(state, session).await;
    let mut retry = state.sync_retry.lock().await;
    if !state
        .session
        .lock()
        .await
        .as_ref()
        .is_some_and(|s| s.session_id == session)
    {
        return Err("解锁会话已变化".into());
    }
    *retry = result
        .as_ref()
        .err()
        .and_then(|e| next(session, n, e, Instant::now()));
    if retry.is_some() && state.get_auto_sync_interval_mins() == 0 {
        *retry = None;
    }
    WAKE.notify_one();
    if retry.is_some() {
        crate::diag_log::info("sync", "同步网络异常，已安排延迟重试");
    }
    result
}

// 从已有后台定时器唤醒，每个会话至多一个待处理请求，不重放任何条目写入。
pub async fn tick(app: &tauri::AppHandle) {
    let state = app.state::<AppState>();
    let Some(task) = state
        .sync_retry
        .lock()
        .await
        .take_if(|r| r.due <= Instant::now())
    else {
        return;
    };
    if state.get_auto_sync_interval_mins() == 0
        || !state
            .session
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| s.session_id == task.session)
    {
        return;
    }
    let _ = app.emit("vault-sync-started", ());
    match attempt(&state, task.session, task.attempt + 1).await {
        Ok(snapshot) => {
            let _ = app.emit("vault-synced", snapshot);
        }
        Err(e) => {
            let _ = app.emit("vault-sync-error", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_recovery() {
        let session = Uuid::new_v4();
        let now = Instant::now();
        for (i, secs) in DELAYS.iter().enumerate() {
            let r = next(session, i, "网络请求失败: offline", now).unwrap();
            assert_eq!(r.session, session);
            assert_eq!(r.due - now, Duration::from_secs(*secs));
        }
        assert!(next(session, 3, "网络请求失败: offline", now).is_none());
        assert!(transient("服务端返回错误 (503): unavailable"));
        for e in [
            "服务端返回错误 (401): login",
            "服务端返回错误 (429): rate",
            "本地存储错误",
            "认证失败",
        ] {
            assert!(!transient(e))
        }
    }
}
