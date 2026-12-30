use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::error::CoreResult;

/// 持久化账号元数据（仅包含非明文敏感信息与服务端密文，绝不落盘主密码或明文密码库）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccountMeta {
    pub server_url: String,
    pub email: String,
    pub device_id: String,
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub protected_key: String,
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub api_client_id: Option<String>,
    #[serde(default)]
    pub encrypted_client_secret: Option<String>,
    pub accept_invalid_certs: bool,
    pub synced_at: Option<String>,
}

pub struct VaultStore {
    conn: Connection,
}

impl VaultStore {
    pub fn open(path: &Path) -> CoreResult<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// 将 WAL 日志刷回主库文件并截断，便于迁移或备份时得到完整单文件
    pub fn checkpoint_wal(&self) -> CoreResult<()> {
        let busy: i32 = self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(crate::error::CoreError::Validation("数据库正忙，请稍后重试".into()));
        }
        Ok(())
    }

    pub fn verify_snapshot(path: &Path) -> CoreResult<()> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let result: String = conn.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        if result != "ok" {
            return Err(crate::error::CoreError::Validation("数据库完整性校验失败".into()));
        }
        conn.prepare("SELECT id FROM account_state LIMIT 1")?;
        Ok(())
    }

    fn init_schema(&self) -> CoreResult<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS account_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                meta_json TEXT NOT NULL,
                raw_sync_json TEXT
            );
            CREATE TABLE IF NOT EXISTS window_bindings (
                exe_key TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (exe_key, cipher_id)
            );
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fill_usage (
                scope_key TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                use_count INTEGER NOT NULL DEFAULT 1,
                last_used_at TEXT NOT NULL,
                PRIMARY KEY (scope_key, cipher_id)
            );
            ",
        )?;
        Ok(())
    }

    pub fn save_account(&self, meta: &StoredAccountMeta, raw_sync_json: Option<&str>) -> CoreResult<()> {
        let meta_json = serde_json::to_string(meta)?;
        self.conn.execute(
            "
            INSERT INTO account_state (id, meta_json, raw_sync_json)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                meta_json = excluded.meta_json,
                raw_sync_json = COALESCE(excluded.raw_sync_json, account_state.raw_sync_json)
            ",
            params![meta_json, raw_sync_json],
        )?;
        Ok(())
    }

    /// 锁定时只判断是否有可解锁的账号，无需读取整份同步缓存。
    pub fn has_account(&self) -> CoreResult<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM account_state WHERE id = 1)",
            [],
            |row| row.get(0),
        )?)
    }

    /// 锁屏和快捷窗只需要账号信息，避免反复读取整库密文。
    pub fn load_meta(&self) -> CoreResult<Option<StoredAccountMeta>> {
        let raw: Option<String> = self.conn.query_row(
            "SELECT meta_json FROM account_state WHERE id = 1",
            [],
            |r| r.get(0),
        ).optional()?;
        Ok(raw.map(|json| serde_json::from_str(&json)).transpose()?)
    }

    pub fn load_account(&self) -> CoreResult<Option<(StoredAccountMeta, Option<String>)>> {
        let row = self
            .conn
            .query_row(
                "SELECT meta_json, raw_sync_json FROM account_state WHERE id = 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?;

        match row {
            Some((meta_json, raw_sync_json)) => {
                let meta: StoredAccountMeta = serde_json::from_str(&meta_json)?;
                Ok(Some((meta, raw_sync_json)))
            }
            None => Ok(None),
        }
    }

    pub fn clear_account(&self) -> CoreResult<()> {
        self.conn.execute("DELETE FROM account_state", [])?;
        self.conn.execute("DELETE FROM window_bindings", [])?;
        self.conn.execute("DELETE FROM fill_usage", [])?;
        self.conn
            .execute("DELETE FROM app_settings WHERE key LIKE 'pin_%'", [])?;
        Ok(())
    }

    /// 记住某个桌面程序（exe 名称）优先推荐的密码条目
    pub fn bind_window_cipher(&self, exe_name: &str, cipher_id: &str) -> CoreResult<()> {
        let exe_key = exe_name.trim().to_ascii_lowercase();
        if exe_key.is_empty() {
            return Ok(());
        }
        let now = chrono::Utc::now().to_rfc3339();
        self.conn.execute(
            "
            INSERT INTO window_bindings (exe_key, cipher_id, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(exe_key, cipher_id) DO UPDATE SET updated_at = excluded.updated_at
            ",
            params![exe_key, cipher_id, now],
        )?;
        Ok(())
    }

    /// 取消某个桌面程序与条目的记忆绑定
    pub fn unbind_window_cipher(&self, exe_name: &str, cipher_id: &str) -> CoreResult<()> {
        let exe_key = exe_name.trim().to_ascii_lowercase();
        self.conn.execute(
            "DELETE FROM window_bindings WHERE exe_key = ?1 AND cipher_id = ?2",
            params![exe_key, cipher_id],
        )?;
        Ok(())
    }

    /// 查询该桌面程序最近记住的条目 ID 列表
    pub fn get_bound_ciphers(&self, exe_name: &str) -> CoreResult<Vec<String>> {
        let exe_key = exe_name.trim().to_ascii_lowercase();
        if exe_key.is_empty() {
            return Ok(vec![]);
        }
        let mut stmt = self.conn.prepare(
            "SELECT cipher_id FROM window_bindings WHERE exe_key = ?1 ORDER BY updated_at DESC",
        )?;
        let rows = stmt
            .query_map(params![exe_key], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_setting(&self, key: &str) -> CoreResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM app_settings WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> CoreResult<()> {
        self.conn.execute(
            "
            INSERT INTO app_settings (key, value)
            VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            ",
            params![key, value],
        )?;
        Ok(())
    }

    /// Replace related settings atomically and scrub deleted SQLite cells.
    pub fn update_private_settings(&self, update: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        self.conn.pragma_update(None, "secure_delete", true).map_err(|e| e.to_string())?;
        let tx = self.conn.unchecked_transaction().map_err(|e| e.to_string())?;
        update()?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn delete_setting(&self, key: &str) -> CoreResult<()> {
        self.conn
            .execute("DELETE FROM app_settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// 记录一次成功填充行为，用于自动学习“越用越准”的推荐排序
    pub fn record_fill_usage(
        &self,
        exe_name: &str,
        clean_title: &str,
        is_browser: bool,
        cipher_id: &str,
    ) -> CoreResult<()> {
        let now = chrono::Utc::now().to_rfc3339();
        let mut scopes: Vec<String> = vec!["global".into()];

        if is_browser {
            let title_key: String = clean_title
                .trim()
                .to_ascii_lowercase()
                .chars()
                .take(64)
                .collect();
            if !title_key.is_empty() {
                scopes.push(format!("web:{title_key}"));
            }
        } else {
            let exe_key = exe_name.trim().to_ascii_lowercase();
            if !exe_key.is_empty() {
                scopes.push(format!("exe:{exe_key}"));
            }
        }

        for scope in scopes {
            self.record_scope_usage(&scope, cipher_id, &now)?;
        }
        Ok(())
    }

    fn record_scope_usage(&self, scope: &str, cipher_id: &str, now: &str) -> CoreResult<()> {
        self.conn.execute(
            "
            INSERT INTO fill_usage (scope_key, cipher_id, use_count, last_used_at)
            VALUES (?1, ?2, 1, ?3)
            ON CONFLICT(scope_key, cipher_id) DO UPDATE SET
                use_count = fill_usage.use_count + 1,
                last_used_at = excluded.last_used_at
            ",
            params![scope, cipher_id, now],
        )?;
        Ok(())
    }

    // 浮窗按外层网页和实际输入来源隔离，不混用快捷填充的标题或全局统计。
    pub fn record_popup_usage(&self, site: &str, cipher_id: &str) -> CoreResult<()> {
        self.record_scope_usage(&format!("popup:{site}"), cipher_id, &chrono::Utc::now().to_rfc3339())
    }

    pub fn forget_popup_usage(&self, site: &str, cipher_id: &str) -> CoreResult<()> {
        self.conn.execute(
            "DELETE FROM fill_usage WHERE scope_key = ?1 AND cipher_id = ?2",
            params![format!("popup:{site}"), cipher_id],
        )?;
        Ok(())
    }

    pub fn popup_usage(&self, site: &str) -> CoreResult<Vec<(String, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT cipher_id, use_count FROM fill_usage WHERE scope_key = ?1
             ORDER BY last_used_at DESC, cipher_id",
        )?;
        let rows = stmt.query_map(params![format!("popup:{site}")], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 忘掉某个上下文（当前网页域名或桌面程序）下对指定条目的自动学习记录
    pub fn forget_fill_usage(
        &self,
        exe_name: &str,
        clean_title: &str,
        is_browser: bool,
        cipher_id: &str,
    ) -> CoreResult<()> {
        let context_scope = if is_browser {
            let title_key: String = clean_title
                .trim()
                .to_ascii_lowercase()
                .chars()
                .take(64)
                .collect();
            if title_key.is_empty() {
                None
            } else {
                Some(format!("web:{title_key}"))
            }
        } else {
            let exe_key = exe_name.trim().to_ascii_lowercase();
            if exe_key.is_empty() {
                None
            } else {
                Some(format!("exe:{exe_key}"))
            }
        };

        if let Some(scope) = context_scope {
            self.conn.execute(
                "DELETE FROM fill_usage WHERE scope_key = ?1 AND cipher_id = ?2",
                params![scope, cipher_id],
            )?;
        }
        Ok(())
    }

    /// 获取针对当前上下文自动学习到的使用偏好分数（范围：上下文学习 650~780，全局常用 10~80）
    pub fn get_usage_scores(
        &self,
        exe_name: &str,
        clean_title: &str,
        is_browser: bool,
    ) -> CoreResult<std::collections::HashMap<String, u32>> {
        let mut scores = std::collections::HashMap::new();

        // 1. 当前应用 / 当前网页标题的专属历史使用（高权重）
        let context_scope = if is_browser {
            let title_key: String = clean_title
                .trim()
                .to_ascii_lowercase()
                .chars()
                .take(64)
                .collect();
            if title_key.is_empty() {
                None
            } else {
                Some(format!("web:{title_key}"))
            }
        } else {
            let exe_key = exe_name.trim().to_ascii_lowercase();
            if exe_key.is_empty() {
                None
            } else {
                Some(format!("exe:{exe_key}"))
            }
        };

        if let Some(scope) = context_scope {
            let mut stmt = self.conn.prepare(
                "SELECT cipher_id, use_count FROM fill_usage WHERE scope_key = ?1 ORDER BY last_used_at DESC LIMIT 20",
            )?;
            let rows = stmt
                .query_map(params![scope], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (rank_idx, (cid, count)) in rows.into_iter().enumerate() {
                let recency_bonus = 60u32.saturating_sub((rank_idx as u32) * 8);
                let freq_bonus = count.min(20) * 4;
                scores.insert(cid, 660 + recency_bonus + freq_bonus);
            }
        }

        Ok(scores)
    }
}

#[cfg(test)]
mod popup_usage_tests {
    use super::*;

    #[test]
    fn locked_status_never_reads_the_cache_blob() {
        let store = VaultStore::open_in_memory().unwrap();
        assert!(store.load_meta().unwrap().is_none());
        let meta = r#"{"email":"demo@example.test","serverUrl":"https://example.test","deviceId":"demo","kdf":0,"kdfIterations":600000,"protectedKey":"fixture","acceptInvalidCerts":false}"#;
        store.conn.execute(
            "INSERT INTO account_state(id,meta_json,raw_sync_json) VALUES(1,?1,zeroblob(1048576))",
            [meta],
        ).unwrap();
        assert_eq!(store.load_meta().unwrap().unwrap().device_id,"demo");
        assert!(store.load_account().is_err());
    }

    #[test]
    fn popup_counts_are_local_to_the_origin_pair() {
        let store = VaultStore::open_in_memory().unwrap();
        let site = "https://a.test|https://login.test";
        store.record_popup_usage(site, "one").unwrap();
        store.record_popup_usage(site, "one").unwrap();
        store.record_scope_usage(&format!("popup:{site}"), "two", "9999-01-01T00:00:00Z").unwrap();
        assert_eq!(store.popup_usage(site).unwrap(), vec![("two".into(), 1), ("one".into(), 2)]);
        assert!(store.popup_usage("https://b.test|https://login.test").unwrap().is_empty());
        assert!(store.popup_usage("https://a.test|https://login.test:8443").unwrap().is_empty());
        store.forget_popup_usage(site, "one").unwrap();
        assert_eq!(store.popup_usage(site).unwrap(), vec![("two".into(), 1)]);
        store.clear_account().unwrap();
        assert!(store.popup_usage(site).unwrap().is_empty());
    }
}
