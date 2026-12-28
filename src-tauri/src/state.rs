use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use tokio::sync::Mutex;

use litewarden_core::api::{BitwardenClient, ServerEndpoints};
use litewarden_core::crypto::{
    KdfConfig, SymmetricKey, decrypt_bytes, decrypt_rsa_bytes, decrypt_string, decrypt_user_key,
    derive_master_key, derive_master_password_hash, encrypt_string,
};
use litewarden_core::error::CoreError;
use litewarden_core::matcher::TargetWindowInfo;
use litewarden_core::models::{
    CipherWriteInput, LoginOutcome, RawCipher, RawSyncResponse, TwoFactorChallenge, VaultSnapshot,
};
use litewarden_core::passkey::{
    CreatePasskeyRequest, CreatePasskeyResponse, PasskeySelfTestResult, SignAssertionRequest,
    create_passkey, credential_id_to_bytes, decrypt_passkey_record, encrypt_passkey_record,
    self_test_passkey_record, sign_assertion, user_handle_to_bytes,
};
use litewarden_core::pin::{
    PinPolicy, PinProtectedPayload, seal_user_key_with_pin, unseal_user_key_with_pin,
};
use litewarden_core::store::{StoredAccountMeta, VaultStore};
use litewarden_core::vault::{
    build_cipher_update_request, decrypt_sync_response, encrypt_cipher_for_create,
    encrypt_cipher_for_update, encrypt_folder_name,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::platform::windows::{dpapi, win_hello};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DraftSource {
    Registration,
    PasswordChange,
    LoginEntry,
    LoginReminder,
    Manual,
}

// 仅用于本机加密存储，不进同步快照、生成历史或诊断日志。
#[derive(Serialize, Deserialize)]
pub struct RegistrationDraft {
    pub source: DraftSource,
    pub alternate: Option<String>,
    pub id: String,
    pub site: String,
    pub username: String,
    #[serde(serialize_with = "serialize_secret", deserialize_with = "deserialize_secret")]
    pub password: zeroize::Zeroizing<String>,
    pub partial: bool,
    pub manual_change: bool,
    pub login_reminder: bool,
    pub edit: Option<RegistrationEdit>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationEdit {
    pub name: String,
    pub username: String,
    pub password: String,
    pub uri: String,
    pub folder_id: Option<String>,
}

impl Drop for RegistrationEdit {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

fn serialize_secret<S: serde::Serializer>(secret: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret)
}

fn deserialize_secret<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(reader).map(Zeroizing::new)
}

pub struct UnlockedSession {
    pub draft_status: crate::drafts::DraftStatus,
    pub signup_prefs: std::sync::OnceLock<SignupPrefs>,
    pub signup_flow: Option<SignupFlow>,
    pub session_id: Uuid,
    pub registrations: Vec<RegistrationDraft>,
    pub meta: StoredAccountMeta,
    pub user_key: SymmetricKey,
    pub access_token: Option<String>,
    pub snapshot: VaultSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserPopupSettings {
    pub enabled: bool,
    pub username: bool,
    pub password: bool,
    pub show_locked: bool,
    pub follow_password: bool,
    pub auto_totp: bool,
    pub delay_ms: u64,
    pub max_rows: usize,
    pub excluded_hosts: Vec<String>,
    pub desktop_enabled: bool,
    pub desktop_show_locked: bool,
    pub desktop_visual: bool,
    pub excluded_apps: Vec<String>,
}

impl Default for BrowserPopupSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            username: true,
            password: true,
            show_locked: false,
            follow_password: true,
            auto_totp: true,
            delay_ms: 80,
            max_rows: 5,
            excluded_hosts: Vec::new(),
            desktop_enabled: true,
            desktop_show_locked: true,
            desktop_visual: true,
            excluded_apps: Vec::new(),
        }
    }
}

impl BrowserPopupSettings {
    fn normalized(mut self) -> Self {
        self.delay_ms = self.delay_ms.clamp(80, 800);
        self.max_rows = self.max_rows.clamp(1, 8);
        self.excluded_apps = self.excluded_apps.iter()
            .filter_map(|s| s.trim().rsplit(['/', '\\']).next())
            .filter(|s| !s.is_empty()).map(str::to_lowercase).collect();
        self.excluded_apps.sort();
        self.excluded_apps.dedup();
        self.excluded_hosts = self.excluded_hosts.iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }
}

#[derive(Default)]
struct Capture {
    generation: u64,
    pending: bool,
    target: Option<TargetWindowInfo>,
    focus: isize,
}

impl Capture {
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.pending = true;
        self.target = None;
        self.focus = 0;
        self.generation
    }

    fn finish(&mut self, generation: u64, target: Option<TargetWindowInfo>, focus: isize) -> bool {
        if generation != self.generation { return false; }
        self.pending = false;
        self.focus = if target.is_some() { focus } else { 0 };
        self.target = target;
        self.generation = self.generation.wrapping_add(1);
        true
    }
}

pub struct AppState {
    browser_popup: std::sync::RwLock<BrowserPopupSettings>,
    pub db_path: std::sync::RwLock<PathBuf>,
    pub session: Mutex<Option<UnlockedSession>>,
    metadata_write: Mutex<()>,
    write_client: Mutex<Option<(Uuid, BitwardenClient)>>,
    capture: std::sync::Mutex<Capture>,
    pub session_pin: std::sync::Mutex<Option<PinProtectedPayload>>,
    pub hide_on_blur: AtomicBool,
    pub clear_before_type: AtomicBool,
    pub tab_delay_ms: AtomicU64,
    pub char_delay_ms: AtomicU64,
    pub default_sequence: std::sync::Mutex<String>,
    /// "idle" | "system_lock_only"
    pub auto_lock_mode: std::sync::Mutex<String>,
    /// 闲置自动锁定分钟数（1..=60）
    pub auto_lock_minutes: AtomicU64,
    /// 剪贴板密码自动清空秒数（0 = 不清空，否则 5..=300）
    pub clipboard_clear_secs: AtomicU64,
    /// 最近一次有效用户活动时间（Unix 秒）
    pub last_activity_unix: AtomicU64,
    /// 关闭主窗口时是否最小化到系统托盘（默认 true）
    pub close_to_tray: AtomicBool,
    /// 后台自动同步间隔（分钟；0 表示仅手动，默认 15 分钟）
    pub auto_sync_interval_mins: AtomicU64,
    pub sync_retry: Mutex<Option<crate::sync_recovery::Retry>>,
    pub sync_in_flight: AtomicBool,
    pub last_sync_success_ms: AtomicU64,
    pub qa_positioned: AtomicBool,
    pub verbose_logging: AtomicBool,
}

impl AppState {
    pub fn new(db_path: PathBuf) -> Self {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let state = Self {
            browser_popup: std::sync::RwLock::new(BrowserPopupSettings::default()),
            db_path: std::sync::RwLock::new(db_path),
            session: Mutex::new(None),
            metadata_write: Mutex::new(()),
            write_client: Mutex::new(None),
            capture: std::sync::Mutex::default(),
            session_pin: std::sync::Mutex::new(None),
            hide_on_blur: AtomicBool::new(true),
            clear_before_type: AtomicBool::new(true),
            tab_delay_ms: AtomicU64::new(90),
            char_delay_ms: AtomicU64::new(11),
            default_sequence: std::sync::Mutex::new("{USERNAME}{TAB}{PASSWORD}".into()),
            auto_lock_mode: std::sync::Mutex::new("idle".into()),
            auto_lock_minutes: AtomicU64::new(15),
            clipboard_clear_secs: AtomicU64::new(30),
            last_activity_unix: AtomicU64::new(now_unix),
            close_to_tray: AtomicBool::new(true),
            auto_sync_interval_mins: AtomicU64::new(15),
            sync_retry: Mutex::new(None),
            sync_in_flight: AtomicBool::new(false),
            last_sync_success_ms: AtomicU64::new(0),
            qa_positioned: AtomicBool::new(false),
            verbose_logging: AtomicBool::new(false),
        };
        state.reload_settings_from_store();
        state
    }

    pub fn current_db_path(&self) -> PathBuf {
        self.db_path
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn set_db_path(&self, next: PathBuf) {
        if let Some(parent) = next.parent() {
            crate::diag_log::update_data_dir(parent);
        }
        if let Ok(mut g) = self.db_path.write() {
            *g = next;
        }
        self.reload_settings_from_store();
    }

    pub fn reload_settings_from_store(&self) {
        let db_path = self.current_db_path();
        let store = VaultStore::open(&db_path).ok();
        let popup = store.as_ref()
            .and_then(|s| s.get_setting("browser_popup").ok().flatten())
            .and_then(|v| serde_json::from_str::<BrowserPopupSettings>(&v).ok())
            .unwrap_or_default().normalized();
        *self.browser_popup.write().unwrap_or_else(|e| e.into_inner()) = popup;
        let hide_on_blur = store
            .as_ref()
            .and_then(|s| s.get_setting("quick_access_hide_on_blur").ok().flatten())
            .map(|v| v != "false")
            .unwrap_or(true);
        let clear_before_type = store
            .as_ref()
            .and_then(|s| s.get_setting("autotype_clear_before_type").ok().flatten())
            .map(|v| v != "false")
            .unwrap_or(true);
        let tab_delay_ms = store
            .as_ref()
            .and_then(|s| s.get_setting("autotype_tab_delay_ms").ok().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(90)
            .clamp(10, 1500);
        let char_delay_ms = store
            .as_ref()
            .and_then(|s| s.get_setting("autotype_char_delay_ms").ok().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(11)
            .clamp(0, 200);
        let default_sequence = store
            .as_ref()
            .and_then(|s| s.get_setting("autotype_default_sequence").ok().flatten())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "{USERNAME}{TAB}{PASSWORD}".into());
        let auto_lock_mode = store
            .as_ref()
            .and_then(|s| s.get_setting("security_auto_lock_mode").ok().flatten())
            .filter(|v| v == "idle" || v == "system_lock_only")
            .unwrap_or_else(|| "idle".into());
        let auto_lock_minutes = store
            .as_ref()
            .and_then(|s| s.get_setting("security_auto_lock_minutes").ok().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(15)
            .clamp(1, 60);
        let clipboard_clear_secs = store
            .as_ref()
            .and_then(|s| s.get_setting("security_clipboard_clear_secs").ok().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30)
            .min(300);
        let close_to_tray = store
            .as_ref()
            .and_then(|s| s.get_setting("desktop_close_to_tray").ok().flatten())
            .map(|v| v != "false")
            .unwrap_or(true);
        let auto_sync_interval_mins = store
            .as_ref()
            .and_then(|s| s.get_setting("sync_interval_minutes").ok().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| if v == 0 { 0 } else { v.clamp(5, 120) })
            .unwrap_or(15);
        let verbose_logging = store
            .as_ref()
            .and_then(|s| s.get_setting("desktop_verbose_logging").ok().flatten())
            .map(|v| v == "true")
            .unwrap_or(false);

        self.hide_on_blur.store(hide_on_blur, Ordering::Relaxed);
        self.clear_before_type.store(clear_before_type, Ordering::Relaxed);
        self.tab_delay_ms.store(tab_delay_ms, Ordering::Relaxed);
        self.char_delay_ms.store(char_delay_ms, Ordering::Relaxed);
        if let Ok(mut g) = self.default_sequence.lock() {
            *g = default_sequence;
        }
        if let Ok(mut g) = self.auto_lock_mode.lock() {
            *g = auto_lock_mode;
        }
        self.auto_lock_minutes.store(auto_lock_minutes, Ordering::Relaxed);
        self.clipboard_clear_secs.store(clipboard_clear_secs, Ordering::Relaxed);
        self.close_to_tray.store(close_to_tray, Ordering::Relaxed);
        self.auto_sync_interval_mins.store(auto_sync_interval_mins, Ordering::Relaxed);
        self.verbose_logging.store(verbose_logging, Ordering::Relaxed);
        crate::diag_log::set_verbose(verbose_logging);
    }

    pub fn touch_activity(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_activity_unix.store(now, Ordering::SeqCst);
    }

    pub fn get_last_activity_unix(&self) -> u64 {
        self.last_activity_unix.load(Ordering::SeqCst)
    }

    pub fn get_auto_lock_mode(&self) -> String {
        self.auto_lock_mode
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "idle".into())
    }

    pub fn set_auto_lock_mode(&self, mode: &str) -> Result<(), String> {
        let normalized = if mode == "system_lock_only" {
            "system_lock_only"
        } else {
            "idle"
        };
        if let Ok(mut guard) = self.auto_lock_mode.lock() {
            *guard = normalized.to_string();
        }
        let store = self.open_store()?;
        store
            .set_setting("security_auto_lock_mode", normalized)
            .map_err(|e| e.to_string())
    }

    pub fn get_auto_lock_minutes(&self) -> u64 {
        self.auto_lock_minutes.load(Ordering::SeqCst)
    }

    pub fn set_auto_lock_minutes(&self, minutes: u64) -> Result<(), String> {
        let clamped = minutes.clamp(1, 60);
        self.auto_lock_minutes.store(clamped, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("security_auto_lock_minutes", &clamped.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn get_clipboard_clear_secs(&self) -> u64 {
        self.clipboard_clear_secs.load(Ordering::SeqCst)
    }

    pub fn set_clipboard_clear_secs(&self, secs: u64) -> Result<(), String> {
        let clamped = if secs == 0 { 0 } else { secs.clamp(5, 300) };
        self.clipboard_clear_secs.store(clamped, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("security_clipboard_clear_secs", &clamped.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn get_hide_on_blur(&self) -> bool {
        self.hide_on_blur.load(Ordering::SeqCst)
    }

    pub fn browser_popup(&self) -> BrowserPopupSettings {
        self.browser_popup.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_browser_popup(&self, settings: BrowserPopupSettings) -> Result<(), String> {
        let settings = settings.normalized();
        let json = serde_json::to_string(&settings).map_err(|e| e.to_string())?;
        self.open_store()?.set_setting("browser_popup", &json).map_err(|e| e.to_string())?;
        *self.browser_popup.write().unwrap_or_else(|e| e.into_inner()) = settings;
        Ok(())
    }

    pub fn set_hide_on_blur(&self, value: bool) -> Result<(), String> {
        self.hide_on_blur.store(value, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting(
                "quick_access_hide_on_blur",
                if value { "true" } else { "false" },
            )
            .map_err(|e| e.to_string())
    }

    pub fn get_clear_before_type(&self) -> bool {
        self.clear_before_type.load(Ordering::SeqCst)
    }

    pub fn set_clear_before_type(&self, value: bool) -> Result<(), String> {
        self.clear_before_type.store(value, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting(
                "autotype_clear_before_type",
                if value { "true" } else { "false" },
            )
            .map_err(|e| e.to_string())
    }

    pub fn get_tab_delay_ms(&self) -> u64 {
        self.tab_delay_ms.load(Ordering::SeqCst)
    }

    pub fn set_tab_delay_ms(&self, ms: u64) -> Result<(), String> {
        let clamped = ms.clamp(10, 1500);
        self.tab_delay_ms.store(clamped, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("autotype_tab_delay_ms", &clamped.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn get_char_delay_ms(&self) -> u64 {
        self.char_delay_ms.load(Ordering::SeqCst)
    }

    pub fn set_char_delay_ms(&self, ms: u64) -> Result<(), String> {
        let clamped = ms.clamp(0, 200);
        self.char_delay_ms.store(clamped, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("autotype_char_delay_ms", &clamped.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn get_default_sequence(&self) -> String {
        self.default_sequence
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "{USERNAME}{TAB}{PASSWORD}".into())
    }

    pub fn set_default_sequence(&self, seq: String) -> Result<(), String> {
        let trimmed = seq.trim();
        let final_seq = if trimmed.is_empty() {
            "{USERNAME}{TAB}{PASSWORD}".to_string()
        } else {
            trimmed.to_string()
        };
        if let Ok(mut guard) = self.default_sequence.lock() {
            *guard = final_seq.clone();
        }
        let store = self.open_store()?;
        store
            .set_setting("autotype_default_sequence", &final_seq)
            .map_err(|e| e.to_string())
    }

    pub fn mark_qa_positioned(&self) -> bool {
        self.qa_positioned.swap(true, Ordering::SeqCst)
    }

    pub fn load_default_pin_policy(&self) -> PinPolicy {
        self.open_store()
            .ok()
            .and_then(|s| s.get_setting("pin_default_policy").ok().flatten())
            .and_then(|json| serde_json::from_str::<PinPolicy>(&json).ok())
            .unwrap_or_default()
    }

    pub fn save_default_pin_policy(&self, policy: &PinPolicy) -> Result<(), String> {
        let store = self.open_store()?;
        let json = serde_json::to_string(policy).map_err(|e| e.to_string())?;
        store
            .set_setting("pin_default_policy", &json)
            .map_err(|e| e.to_string())
    }

    pub fn load_pin_payload(&self) -> Option<PinProtectedPayload> {
        if let Ok(guard) = self.session_pin.lock() {
            if let Some(p) = guard.as_ref() {
                return Some(p.clone());
            }
        }
        let store = self.open_store().ok()?;
        let encoded = store.get_setting("pin_payload_dpapi").ok().flatten()?;
        let raw_bytes = BASE64.decode(encoded).ok()?;

        #[cfg(windows)]
        let plain_bytes = dpapi::unprotect_bytes(&raw_bytes).ok()?;
        #[cfg(not(windows))]
        let plain_bytes = raw_bytes;

        serde_json::from_slice::<PinProtectedPayload>(&plain_bytes).ok()
    }

    pub fn save_pin_payload(&self, payload: &PinProtectedPayload) -> Result<(), String> {
        self.save_default_pin_policy(&payload.policy)?;
        if payload.policy.require_master_on_restart {
            if let Ok(mut guard) = self.session_pin.lock() {
                *guard = Some(payload.clone());
            }
            let store = self.open_store()?;
            store
                .delete_setting("pin_payload_dpapi")
                .map_err(|e| e.to_string())?;
            return Ok(());
        }

        if let Ok(mut guard) = self.session_pin.lock() {
            *guard = None;
        }
        let plain_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;

        #[cfg(windows)]
        let protected = dpapi::protect_bytes(&plain_bytes)?;
        #[cfg(not(windows))]
        let protected = plain_bytes;

        let encoded = BASE64.encode(protected);
        let store = self.open_store()?;
        store
            .set_setting("pin_payload_dpapi", &encoded)
            .map_err(|e| e.to_string())
    }

    pub fn clear_pin(&self) -> Result<(), String> {
        if let Ok(mut guard) = self.session_pin.lock() {
            *guard = None;
        }
        let store = self.open_store()?;
        store
            .delete_setting("pin_payload_dpapi")
            .map_err(|e| e.to_string())
    }

    pub fn get_pin_status(&self) -> PinStatusDto {
        if let Some(payload) = self.load_pin_payload() {
            let remaining = payload
                .policy
                .max_attempts
                .saturating_sub(payload.failed_attempts);
            PinStatusDto {
                enabled: true,
                policy: payload.policy,
                failed_attempts: payload.failed_attempts,
                remaining_attempts: remaining,
            }
        } else {
            let policy = self.load_default_pin_policy();
            PinStatusDto {
                enabled: false,
                remaining_attempts: policy.max_attempts,
                policy,
                failed_attempts: 0,
            }
        }
    }

    pub fn get_close_to_tray(&self) -> bool {
        self.close_to_tray.load(Ordering::SeqCst)
    }

    pub fn set_close_to_tray(&self, value: bool) -> Result<(), String> {
        self.close_to_tray.store(value, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("desktop_close_to_tray", if value { "true" } else { "false" })
            .map_err(|e| e.to_string())
    }

    pub fn get_auto_sync_interval_mins(&self) -> u64 {
        self.auto_sync_interval_mins.load(Ordering::SeqCst)
    }

    pub fn set_auto_sync_interval_mins(&self, mins: u64) -> Result<(), String> {
        let clamped = if mins == 0 { 0 } else { mins.clamp(5, 120) };
        self.auto_sync_interval_mins.store(clamped, Ordering::SeqCst);
        let store = self.open_store()?;
        store
            .set_setting("sync_interval_minutes", &clamped.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn has_winhello_key(&self) -> bool {
        self.open_store()
            .ok()
            .and_then(|s| s.get_setting("winhello_protected_key").ok().flatten())
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    pub fn clear_winhello(&self) -> Result<(), String> {
        let store = self.open_store()?;
        store
            .delete_setting("winhello_protected_key")
            .map_err(|e| e.to_string())
    }

    pub fn get_winhello_status(&self) -> WinHelloStatusDto {
        #[cfg(windows)]
        {
            let (available, reason) = win_hello::check_availability();
            let enabled = available && self.has_winhello_key();
            WinHelloStatusDto {
                available,
                enabled,
                reason,
            }
        }
        #[cfg(not(windows))]
        {
            WinHelloStatusDto {
                available: false,
                enabled: false,
                reason: "当前平台不支持 Windows Hello".into(),
            }
        }
    }

    #[cfg(windows)]
    pub fn begin_capture(&self) -> u64 {
        self.capture.lock().unwrap_or_else(|e| e.into_inner()).begin()
    }

    #[cfg(windows)]
    pub fn finish_capture(&self, generation: u64, target: Option<TargetWindowInfo>, focus: isize) -> bool {
        self.capture.lock().unwrap_or_else(|e| e.into_inner()).finish(generation, target, focus)
    }

    pub fn capture_snapshot(&self) -> (u64, bool, Option<TargetWindowInfo>, isize) {
        let c = self.capture.lock().unwrap_or_else(|e| e.into_inner());
        (c.generation, c.pending, c.target.clone(), c.focus)
    }

    pub fn get_captured_target(&self) -> Option<TargetWindowInfo> {
        self.capture_snapshot().2
    }

    pub fn open_store(&self) -> Result<VaultStore, String> {
        let p = self.current_db_path();
        VaultStore::open(&p).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PinStatusDto {
    pub enabled: bool,
    pub policy: PinPolicy,
    pub failed_attempts: u32,
    pub remaining_attempts: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WinHelloStatusDto {
    pub available: bool,
    pub enabled: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopBehaviorDto {
    pub close_to_tray: bool,
    pub autostart_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatusDto {
    /// "logged_out" | "locked" | "unlocked"
    pub status: String,
    pub email: Option<String>,
    pub server_url: Option<String>,
    pub synced_at: Option<String>,
    pub pin_enabled: bool,
    pub pin_remaining_attempts: u32,
    pub winhello_available: bool,
    pub winhello_enabled: bool,
    pub snapshot: Option<VaultSnapshot>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequestDto {
    pub server_url: String,
    pub email: String,
    pub master_password: String,
    pub accept_invalid_certs: Option<bool>,
    pub two_factor_provider: Option<u8>,
    pub two_factor_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginApiKeyRequestDto {
    pub server_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub master_password: String,
    pub accept_invalid_certs: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LoginResultDto {
    Unlocked { snapshot: VaultSnapshot },
    TwoFactorRequired { challenge: TwoFactorChallenge },
}

pub fn build_kdf_config(
    kdf: u8,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<KdfConfig, CoreError> {
    match kdf {
        0 => Ok(KdfConfig::Pbkdf2Sha256 { iterations }),
        1 => Ok(KdfConfig::Argon2id {
            iterations,
            memory_mib: memory.unwrap_or(64),
            parallelism: parallelism.unwrap_or(4),
        }),
        other => Err(CoreError::UnsupportedKdf(other)),
    }
}

pub async fn perform_login(
    state: &AppState,
    req: LoginRequestDto,
) -> Result<LoginResultDto, String> {
    let accept_invalid = req.accept_invalid_certs.unwrap_or(false);
    let endpoints = ServerEndpoints::from_input(&req.server_url).map_err(|e| e.to_string())?;
    let client = BitwardenClient::new(endpoints.clone(), accept_invalid).map_err(|e| e.to_string())?;

    let prelogin = client.prelogin(&req.email).await.map_err(|e| e.to_string())?;
    let kdf_cfg = build_kdf_config(
        prelogin.kdf,
        prelogin.kdf_iterations,
        prelogin.kdf_memory,
        prelogin.kdf_parallelism,
    )
    .map_err(|e| e.to_string())?;

    // KDF 属于计算密集任务，放到阻塞线程池避免卡住 UI
    let email_clone = req.email.clone();
    let password_clone = req.master_password.clone();
    let (master_key, password_hash) = tokio::task::spawn_blocking(move || {
        let mk = derive_master_key(&email_clone, &password_clone, kdf_cfg)?;
        let hash = derive_master_password_hash(&mk, &password_clone);
        Ok::<_, CoreError>((mk, hash))
    })
    .await
    .map_err(|e| format!("密钥派生线程异常: {e}"))?
    .map_err(|e| e.to_string())?;

    // 复用已有 device_id，避免每次登录都被服务端当成新设备发告警邮件
    let device_id = state
        .open_store()
        .ok()
        .and_then(|s| s.load_meta().ok().flatten())
        .map(|m| m.device_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let outcome = client
        .login(
            &req.email,
            &password_hash,
            &device_id,
            req.two_factor_provider,
            req.two_factor_token.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;

    match outcome {
        LoginOutcome::TwoFactorRequired(challenge) => {
            Ok(LoginResultDto::TwoFactorRequired { challenge })
        }
        LoginOutcome::Authenticated(token) => {
            let raw_sync = client
                .sync(&token.access_token)
                .await
                .map_err(|e| e.to_string())?;

            let protected_key = token
                .key
                .clone()
                .or_else(|| raw_sync.profile.key.clone())
                .ok_or_else(|| "服务端未返回受保护的对称密钥".to_string())?;

            let user_key = decrypt_user_key(&protected_key, &master_key)
                .map_err(|e| format!("主密钥解密对称密钥失败: {e}"))?;

            let synced_at = chrono::Utc::now().to_rfc3339();
            let meta = StoredAccountMeta {
                server_url: endpoints.base_url.clone(),
                email: req.email.trim().to_lowercase(),
                device_id,
                kdf: token.kdf.unwrap_or(prelogin.kdf),
                kdf_iterations: token.kdf_iterations.unwrap_or(prelogin.kdf_iterations),
                kdf_memory: token.kdf_memory.or(prelogin.kdf_memory),
                kdf_parallelism: token.kdf_parallelism.or(prelogin.kdf_parallelism),
                protected_key,
                refresh_token: token.refresh_token.clone(),
                api_client_id: None,
                encrypted_client_secret: None,
                accept_invalid_certs: accept_invalid,
                synced_at: Some(synced_at.clone()),
            };

            let raw_sync_json =
                serde_json::to_string(&raw_sync).map_err(|e| e.to_string())?;
            let store = state.open_store()?;
            store
                .save_account(&meta, Some(&raw_sync_json))
                .map_err(|e| e.to_string())?;

            let snapshot = decrypt_sync_response(
                &raw_sync,
                &user_key,
                &endpoints.base_url,
                Some(synced_at),
            )
            .map_err(|e| e.to_string())?;

            let mut guard = state.session.lock().await;
            *guard = Some(UnlockedSession {
                session_id: Uuid::new_v4(),
                signup_prefs: Default::default(),
                signup_flow: None,
                registrations: Vec::new(),
                draft_status: Default::default(),
                meta,
                user_key,
                access_token: Some(token.access_token),
                snapshot: snapshot.clone(),
            }.restore_drafts(state));

            Ok(LoginResultDto::Unlocked { snapshot })
        }
    }
}

pub async fn perform_login_api_key(
    state: &AppState,
    req: LoginApiKeyRequestDto,
) -> Result<VaultSnapshot, String> {
    let accept_invalid = req.accept_invalid_certs.unwrap_or(false);
    let endpoints = ServerEndpoints::from_input(&req.server_url).map_err(|e| e.to_string())?;
    let client =
        BitwardenClient::new(endpoints.clone(), accept_invalid).map_err(|e| e.to_string())?;

    let device_id = state
        .open_store()
        .ok()
        .and_then(|s| s.load_meta().ok().flatten())
        .map(|m| m.device_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let token = client
        .login_with_api_key(&req.client_id, &req.client_secret, &device_id)
        .await
        .map_err(|e| format!("API Key 认证失败：{e}"))?;

    let raw_sync = client
        .sync(&token.access_token)
        .await
        .map_err(|e| format!("拉取密码库失败：{e}"))?;

    let email = raw_sync.profile.email.trim().to_lowercase();
    let (kdf, kdf_iterations, kdf_memory, kdf_parallelism) =
        if let (Some(k), Some(iters)) = (token.kdf, token.kdf_iterations) {
            (k, iters, token.kdf_memory, token.kdf_parallelism)
        } else {
            let pre = client.prelogin(&email).await.map_err(|e| e.to_string())?;
            (
                pre.kdf,
                pre.kdf_iterations,
                pre.kdf_memory,
                pre.kdf_parallelism,
            )
        };

    let kdf_cfg = build_kdf_config(kdf, kdf_iterations, kdf_memory, kdf_parallelism)
        .map_err(|e| e.to_string())?;

    let protected_key = token
        .key
        .clone()
        .or_else(|| raw_sync.profile.key.clone())
        .ok_or_else(|| "服务端未返回受保护的对称密钥".to_string())?;

    let email_clone = email.clone();
    let password_clone = req.master_password.clone();
    let protected_key_clone = protected_key.clone();
    let user_key = tokio::task::spawn_blocking(move || {
        let mk = derive_master_key(&email_clone, &password_clone, kdf_cfg)?;
        decrypt_user_key(&protected_key_clone, &mk)
    })
    .await
    .map_err(|e| format!("密钥派生线程异常: {e}"))?
    .map_err(|_| "主密码错误，无法解密密码库（API Key 有效，请核对主密码）".to_string())?;

    // 使用用户对称密钥加密 Client Secret 后落盘，避免明文泄露，同时支持解锁后静默刷新 Token
    let encrypted_secret =
        encrypt_string(req.client_secret.trim(), &user_key).map_err(|e| e.to_string())?;

    let synced_at = chrono::Utc::now().to_rfc3339();
    let meta = StoredAccountMeta {
        server_url: endpoints.base_url.clone(),
        email,
        device_id,
        kdf,
        kdf_iterations,
        kdf_memory,
        kdf_parallelism,
        protected_key,
        refresh_token: token.refresh_token.clone(),
        api_client_id: Some(req.client_id.trim().to_string()),
        encrypted_client_secret: Some(encrypted_secret),
        accept_invalid_certs: accept_invalid,
        synced_at: Some(synced_at.clone()),
    };

    let raw_sync_json = serde_json::to_string(&raw_sync).map_err(|e| e.to_string())?;
    let store = state.open_store()?;
    store
        .save_account(&meta, Some(&raw_sync_json))
        .map_err(|e| e.to_string())?;

    let snapshot = decrypt_sync_response(&raw_sync, &user_key, &endpoints.base_url, Some(synced_at))
        .map_err(|e| e.to_string())?;

    let mut guard = state.session.lock().await;
    *guard = Some(UnlockedSession {
        session_id: Uuid::new_v4(),
        signup_prefs: Default::default(),
        signup_flow: None,
        registrations: Vec::new(),
        draft_status: Default::default(),
        meta,
        user_key,
        access_token: Some(token.access_token),
        snapshot: snapshot.clone(),
    }.restore_drafts(state));

    Ok(snapshot)
}

fn parse_cached_sync(raw: Option<String>) -> tokio::task::JoinHandle<Result<RawSyncResponse, String>> {
    tokio::task::spawn_blocking(move || {
        let json = raw.ok_or("本地尚无同步缓存，请重新登录同步")?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    })
}

pub async fn perform_unlock(
    state: &AppState,
    master_password: String,
) -> Result<VaultSnapshot, String> {
    let store = state.open_store()?;
    let (meta, raw_sync_json) = store
        .load_account()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "尚未登录任何账号".to_string())?;

    let kdf_cfg = build_kdf_config(
        meta.kdf,
        meta.kdf_iterations,
        meta.kdf_memory,
        meta.kdf_parallelism,
    )
    .map_err(|e| e.to_string())?;

    // 与密码派生并行解析密文，验证成功前不解密。
    let pending_sync = parse_cached_sync(raw_sync_json);
    let email = meta.email.clone();
    let protected_key = meta.protected_key.clone();
    let user_key = tokio::task::spawn_blocking(move || {
        let mk = derive_master_key(&email, &master_password, kdf_cfg)?;
        decrypt_user_key(&protected_key, &mk)
    })
    .await
    .map_err(|e| format!("解锁线程异常: {e}"))?
    .map_err(|_| "主密码错误，无法解锁本地密码库".to_string())?;

    let raw_sync = pending_sync.await.map_err(|_| "缓存解析线程异常")??;

    let snapshot = decrypt_sync_response(
        &raw_sync,
        &user_key,
        &meta.server_url,
        meta.synced_at.clone(),
    )
    .map_err(|e| e.to_string())?;

    let mut guard = state.session.lock().await;
    *guard = Some(UnlockedSession {
        session_id: Uuid::new_v4(),
        signup_prefs: Default::default(),
        signup_flow: None,
        registrations: Vec::new(),
        draft_status: Default::default(),
        meta,
        user_key,
        access_token: None,
        snapshot: snapshot.clone(),
    }.restore_drafts(state));
    drop(guard);

    // 用主密码解锁成功后，自动重置 PIN 错误次数计数
    if let Some(mut pin_payload) = state.load_pin_payload() {
        if pin_payload.failed_attempts > 0 {
            pin_payload.failed_attempts = 0;
            let _ = state.save_pin_payload(&pin_payload);
        }
    }

    Ok(snapshot)
}

pub async fn perform_set_pin(
    state: &AppState,
    master_password: String,
    pin: String,
    policy: PinPolicy,
) -> Result<PinStatusDto, String> {
    let meta = {
        let guard = state.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| "请先解锁密码库再设置快速 PIN".to_string())?;
        session.meta.clone()
    };

    let kdf_cfg = build_kdf_config(
        meta.kdf,
        meta.kdf_iterations,
        meta.kdf_memory,
        meta.kdf_parallelism,
    )
    .map_err(|e| e.to_string())?;

    let email = meta.email.clone();
    let protected_key = meta.protected_key.clone();

    let payload = tokio::task::spawn_blocking(move || {
        // 先用主密码进行真实密码学核验，防止他人趁解锁态篡改 PIN
        let mk = derive_master_key(&email, &master_password, kdf_cfg)
            .map_err(|e| e.to_string())?;
        let verified_user_key = decrypt_user_key(&protected_key, &mk)
            .map_err(|_| "主密码验证失败，请核对当前主密码后再试".to_string())?;
        seal_user_key_with_pin(&verified_user_key, &pin, policy).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PIN 封装线程异常: {e}"))??;

    state.save_pin_payload(&payload)?;
    Ok(state.get_pin_status())
}

pub fn perform_update_pin_policy(state: &AppState, policy: PinPolicy) -> Result<PinStatusDto, String> {
    let sanitized = PinPolicy {
        max_attempts: policy.max_attempts.clamp(1, 20),
        require_master_on_restart: policy.require_master_on_restart,
        min_length: policy.min_length.clamp(4, 32),
    };
    if let Some(mut payload) = state.load_pin_payload() {
        payload.policy = sanitized;
        if payload.failed_attempts >= payload.policy.max_attempts {
            payload.failed_attempts = 0;
        }
        state.save_pin_payload(&payload)?;
    } else {
        state.save_default_pin_policy(&sanitized)?;
    }
    Ok(state.get_pin_status())
}

pub async fn perform_unlock_with_pin(
    state: &AppState,
    pin: String,
) -> Result<VaultSnapshot, String> {
    let mut payload = state
        .load_pin_payload()
        .ok_or_else(|| "当前未启用快速 PIN（或已设置重启后需用主密码），请使用主密码解锁".to_string())?;

    if payload.failed_attempts >= payload.policy.max_attempts {
        let _ = state.clear_pin();
        return Err("PIN 错误次数已达上限，已自动清除本地 PIN，请使用主密码解锁".into());
    }

    let store = state.open_store()?;
    let (meta, raw_sync_json) = store
        .load_account()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "尚未登录任何账号".to_string())?;

    // 与密码派生并行解析密文，验证成功前不解密。
    let pending_sync = parse_cached_sync(raw_sync_json);
    let payload_clone = payload.clone();
    let unseal_res = tokio::task::spawn_blocking(move || unseal_user_key_with_pin(&payload_clone, &pin))
        .await
        .map_err(|e| format!("PIN 解封线程异常: {e}"))?;

    let user_key = match unseal_res {
        Ok(k) => {
            if payload.failed_attempts > 0 {
                payload.failed_attempts = 0;
                let _ = state.save_pin_payload(&payload);
            }
            k
        }
        Err(_) => {
            payload.failed_attempts = payload.failed_attempts.saturating_add(1);
            if payload.failed_attempts >= payload.policy.max_attempts {
                let _ = state.clear_pin();
                return Err(format!(
                    "PIN 连续错误已达 {} 次上限，已自动销毁本地 PIN，请改用主密码解锁",
                    payload.policy.max_attempts
                ));
            }
            let remaining = payload
                .policy
                .max_attempts
                .saturating_sub(payload.failed_attempts);
            let _ = state.save_pin_payload(&payload);
            return Err(format!("PIN 不正确（还可尝试 {remaining} 次，超限将自动清除 PIN）"));
        }
    };

    let raw_sync = pending_sync.await.map_err(|_| "缓存解析线程异常")??;

    let snapshot = decrypt_sync_response(
        &raw_sync,
        &user_key,
        &meta.server_url,
        meta.synced_at.clone(),
    )
    .map_err(|e| e.to_string())?;

    let mut guard = state.session.lock().await;
    *guard = Some(UnlockedSession {
        session_id: Uuid::new_v4(),
        signup_prefs: Default::default(),
        signup_flow: None,
        registrations: Vec::new(),
        draft_status: Default::default(),
        meta,
        user_key,
        access_token: None,
        snapshot: snapshot.clone(),
    }.restore_drafts(state));

    Ok(snapshot)
}

pub async fn perform_enable_winhello(
    state: &AppState,
    master_password: String,
    parent_hwnd: isize,
) -> Result<WinHelloStatusDto, String> {
    #[cfg(not(windows))]
    {
        let _ = (state, master_password, parent_hwnd);
        return Err("当前平台不支持 Windows Hello".into());
    }

    #[cfg(windows)]
    {
        let (available, reason) = win_hello::check_availability();
        if !available {
            return Err(reason);
        }

        let meta = {
            let guard = state.session.lock().await;
            let session = guard
                .as_ref()
                .ok_or_else(|| "请先解锁密码库再启用 Windows Hello".to_string())?;
            session.meta.clone()
        };

        let kdf_cfg = build_kdf_config(
            meta.kdf,
            meta.kdf_iterations,
            meta.kdf_memory,
            meta.kdf_parallelism,
        )
        .map_err(|e| e.to_string())?;
        let email = meta.email.clone();
        let protected_key = meta.protected_key.clone();

        // 1. 先核验主密码真实正确性（防止解锁态下被他人私自绑定）
        let verified_key = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&email, &master_password, kdf_cfg)
                .map_err(|e| e.to_string())?;
            decrypt_user_key(&protected_key, &mk)
                .map_err(|_| "主密码验证失败，请核对当前主密码后再试".to_string())
        })
        .await
        .map_err(|e| format!("主密码核验线程异常: {e}"))??;

        // 2. 绑定当前窗口 HWND，唤起系统原生 Windows Hello 弹窗确认本人生物识别/系统 PIN
        tokio::task::spawn_blocking(move || {
            win_hello::request_verification_for_window(
                parent_hwnd,
                "验证你的身份以启用 LiteWarden Windows Hello 解锁",
            )
        })
        .await
        .map_err(|e| format!("Windows Hello 验证线程异常: {e}"))??;

        // 3. 使用当前 Windows 用户 DPAPI 封装 user_key，绝不存明文主密码
        let raw_bytes = Zeroizing::new(verified_key.to_bytes());
        let sealed = dpapi::protect_bytes(&raw_bytes)?;
        let encoded = BASE64.encode(&sealed);

        let store = state.open_store()?;
        store
            .set_setting("winhello_protected_key", &encoded)
            .map_err(|e| e.to_string())?;

        Ok(state.get_winhello_status())
    }
}

pub async fn perform_unlock_with_winhello(
    state: &AppState,
    parent_hwnd: isize,
) -> Result<VaultSnapshot, String> {
    #[cfg(not(windows))]
    {
        let _ = (state, parent_hwnd);
        return Err("当前平台不支持 Windows Hello".into());
    }

    #[cfg(windows)]
    {
        let store = state.open_store()?;
        let encoded = store
            .get_setting("winhello_protected_key")
            .map_err(|e| e.to_string())?
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "尚未启用 Windows Hello 解锁，请使用主密码或 PIN 解锁".to_string())?;

        // 先通过系统原生 Windows Hello 生物识别/PIN 校验，通过后才允许 DPAPI 解封密钥
        tokio::task::spawn_blocking(move || {
            win_hello::request_verification_for_window(
                parent_hwnd,
                "验证你的身份以解锁 LiteWarden 密码库",
            )
        })
        .await
        .map_err(|e| format!("Windows Hello 验证线程异常: {e}"))??;

        let sealed = BASE64
            .decode(encoded.as_bytes())
            .map_err(|e| format!("Windows Hello 密钥格式异常: {e}"))?;
        let plain_bytes = Zeroizing::new(dpapi::unprotect_bytes(&sealed)?);
        let user_key = SymmetricKey::from_bytes(&plain_bytes).map_err(|e| e.to_string())?;

        let (meta, raw_sync_json) = store
            .load_account()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "尚未登录任何账号".to_string())?;

        let raw_sync: RawSyncResponse = match raw_sync_json {
            Some(json) => serde_json::from_str(&json).map_err(|e| e.to_string())?,
            None => return Err("本地尚无同步缓存，请重新登录同步".into()),
        };

        let snapshot = decrypt_sync_response(
            &raw_sync,
            &user_key,
            &meta.server_url,
            meta.synced_at.clone(),
        )
        .map_err(|e| e.to_string())?;

        let mut guard = state.session.lock().await;
        *guard = Some(UnlockedSession {
            session_id: Uuid::new_v4(),
            signup_prefs: Default::default(),
            signup_flow: None,
            registrations: Vec::new(),
            draft_status: Default::default(),
            meta,
            user_key,
            access_token: None,
            snapshot: snapshot.clone(),
        }.restore_drafts(state));
        drop(guard);

        if let Some(mut pin_payload) = state.load_pin_payload() {
            if pin_payload.failed_attempts > 0 {
                pin_payload.failed_attempts = 0;
                let _ = state.save_pin_payload(&pin_payload);
            }
        }

        Ok(snapshot)
    }
}

async fn acquire_fresh_token(
    client: &BitwardenClient,
    meta: &StoredAccountMeta,
    refresh_token: Option<&str>,
    user_key: &SymmetricKey,
) -> Result<litewarden_core::models::TokenSuccessResponse, String> {
    if let Some(rt) = refresh_token {
        return client.refresh_token(rt).await.map_err(|e| e.to_string());
    }
    if let (Some(cid), Some(enc_secret)) = (
        meta.api_client_id.as_deref(),
        meta.encrypted_client_secret.as_deref(),
    ) {
        let secret = decrypt_string(enc_secret, user_key).map_err(|e| e.to_string())?;
        return client
            .login_with_api_key(cid, &secret, &meta.device_id)
            .await
            .map_err(|e| e.to_string());
    }
    Err("登录凭证已过期，请退出后重新登录".to_string())
}

struct SyncFlightGuard<'a>(&'a AtomicBool);

impl Drop for SyncFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub fn now_millis_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub async fn perform_sync(state: &AppState, expected: Uuid) -> Result<VaultSnapshot, String> {
    if state
        .sync_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("正在同步中，请稍候".to_string());
    }
    let _flight_guard = SyncFlightGuard(&state.sync_in_flight);
    let (meta, user_key, existing_access_token) = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().filter(|s| s.session_id == expected).ok_or_else(|| "密码库处于锁定状态".to_string())?;
        (
            session.meta.clone(),
            session.user_key.clone(),
            session.access_token.clone(),
        )
    };

    let endpoints = ServerEndpoints::from_input(&meta.server_url).map_err(|e| e.to_string())?;
    let client = BitwardenClient::new(endpoints.clone(), meta.accept_invalid_certs)
        .map_err(|e| e.to_string())?;

    let mut access_token = existing_access_token;
    let mut updated_refresh_token = meta.refresh_token.clone();

    // 若当前无有效 access_token，优先用 refresh_token 或加密存储的 API Key 静默换取
    if access_token.is_none() {
        let refreshed =
            acquire_fresh_token(&client, &meta, updated_refresh_token.as_deref(), &user_key)
                .await?;
        access_token = Some(refreshed.access_token);
        if refreshed.refresh_token.is_some() {
            updated_refresh_token = refreshed.refresh_token;
        }
    }

    let token_str = access_token.as_deref().unwrap();
    let (raw_sync, raw_sync_json) = match client.sync_with_json(token_str).await {
        Ok(res) => res,
        Err(CoreError::ApiError { status: 401, .. }) => {
            let refreshed = acquire_fresh_token(
                &client,
                &meta,
                updated_refresh_token.as_deref(),
                &user_key,
            )
            .await?;
            access_token = Some(refreshed.access_token.clone());
            if refreshed.refresh_token.is_some() {
                updated_refresh_token = refreshed.refresh_token;
            }
            client
                .sync_with_json(&refreshed.access_token)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let synced_at = chrono::Utc::now().to_rfc3339();
    let previous_sync = meta.synced_at.clone();
    let mut new_meta = meta;
    new_meta.refresh_token = updated_refresh_token;
    new_meta.synced_at = Some(synced_at.clone());

    let snapshot = decrypt_sync_response(&raw_sync, &user_key, &new_meta.server_url, Some(synced_at))
        .map_err(|e| e.to_string())?;

    let mut guard = state.session.lock().await;
    if !guard.as_ref().is_some_and(|s| s.session_id == expected && s.meta.synced_at == previous_sync) {
        return Err("同步期间会话或本地数据已变化，已丢弃旧响应".into());
    }
    let store = state.open_store()?;
    store
        .save_account(&new_meta, Some(&raw_sync_json))
        .map_err(|e| e.to_string())?;

    if let Some(session) = guard.as_mut() {
        session.meta = new_meta;
        session.access_token = access_token;
        session.snapshot = snapshot.clone();
    }
    state
        .last_sync_success_ms
        .store(now_millis_u64(), Ordering::SeqCst);

    Ok(snapshot)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherMutationResultDto {
    pub snapshot: VaultSnapshot,
    pub cipher_id: String,
}

struct AuthedWriteCtx {
    session_id: Uuid,
    registration: Option<String>,
    client: BitwardenClient,
    meta: StoredAccountMeta,
    user_key: SymmetricKey,
    access_token: String,
}

async fn prepare_authed_write(state: &AppState) -> Result<AuthedWriteCtx, String> {
    prepare_write_for_draft(state, None).await
}

async fn prepare_write_for_draft(state: &AppState, draft: Option<&str>) -> Result<AuthedWriteCtx, String> {
    let (session_id, mut meta, user_key, existing_access_token) = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().ok_or_else(|| "密码库处于锁定状态".to_string())?;
        if draft.is_some_and(|id| !session.registrations.iter().any(|r| r.id == id)) {
            return Err("草稿已失效".into());
        }
        (session.session_id, session.meta.clone(), session.user_key.clone(), session.access_token.clone())
    };

    // 连接池只在同一解锁会话内复用，认证信息仍逐请求传入。
    let client = {
        let mut cached = state.write_client.lock().await;
        if let Some((_, client)) = cached.as_ref().filter(|(id, _)| *id == session_id) {
            client.clone()
        } else {
            let endpoints = ServerEndpoints::from_input(&meta.server_url).map_err(|e| e.to_string())?;
            let client = BitwardenClient::new(endpoints, meta.accept_invalid_certs).map_err(|e| e.to_string())?;
            *cached = Some((session_id, client.clone()));
            client
        }
    };

    let access_token = match existing_access_token {
        Some(t) => t,
        None => {
            let refreshed =
                acquire_fresh_token(&client, &meta, meta.refresh_token.as_deref(), &user_key)
                    .await?;
            if refreshed.refresh_token.is_some() {
                meta.refresh_token = refreshed.refresh_token;
            }
            refreshed.access_token
        }
    };

    Ok(AuthedWriteCtx {
        session_id,
        registration: draft.map(str::to_owned),
        client,
        meta,
        user_key,
        access_token,
    })
}

async fn validate_pending_write(state: &AppState, ctx: &AuthedWriteCtx) -> Result<(), String> {
    let guard = state.session.lock().await;
    let session = guard.as_ref().filter(|s| s.session_id == ctx.session_id)
        .ok_or("解锁会话已变化，未发送保存请求")?;
    if ctx.registration.as_ref().is_some_and(|id| !session.registrations.iter().any(|d| &d.id == id)) {
        return Err("草稿已失效，未发送保存请求".into());
    }
    if session.meta.synced_at != ctx.meta.synced_at {
        return Err("本地密码库已变化，请重新核对后保存".into());
    }
    Ok(())
}

async fn refresh_write_token(ctx: &mut AuthedWriteCtx) -> Result<(), String> {
    let refreshed = acquire_fresh_token(
        &ctx.client,
        &ctx.meta,
        ctx.meta.refresh_token.as_deref(),
        &ctx.user_key,
    )
    .await?;
    ctx.access_token = refreshed.access_token;
    if refreshed.refresh_token.is_some() {
        ctx.meta.refresh_token = refreshed.refresh_token;
    }
    Ok(())
}

fn load_cached_raw_sync(state: &AppState) -> Result<RawSyncResponse, String> {
    let store = state.open_store()?;
    let (_, raw_json) = store
        .load_account()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "尚未登录任何账号".to_string())?;
    let json = raw_json.ok_or_else(|| "本地缓存为空，请先执行一次同步".to_string())?;
    serde_json::from_str(&json).map_err(|e| format!("解析本地缓存失败: {e}"))
}

async fn commit_raw_sync_mutation(
    state: &AppState,
    ctx: AuthedWriteCtx,
    raw_sync: RawSyncResponse,
) -> Result<VaultSnapshot, String> {
    commit_mutation(state, ctx, raw_sync, None).await
}

async fn commit_mutation(
    state: &AppState,
    ctx: AuthedWriteCtx,
    raw_sync: RawSyncResponse,
    metadata_only: Option<&[String]>,
) -> Result<VaultSnapshot, String> {
    let synced_at = chrono::Utc::now().to_rfc3339();
    let mut new_meta = ctx.meta;
    let base_sync = new_meta.synced_at.replace(synced_at.clone());

    let raw_sync_json = serde_json::to_string(&raw_sync).map_err(|e| e.to_string())?;
    // 仅收藏/分组变化时直接更新已解锁的快照，避免重复解密整库。
    let snapshot = if let Some(ids) = metadata_only {
        let mut snapshot = {
            let guard = state.session.lock().await;
            guard.as_ref().filter(|s| s.session_id == ctx.session_id && s.meta.synced_at == base_sync)
                .ok_or("本地密码库已变化，请同步后核对")?.snapshot.clone()
        };
        for id in ids {
            let saved = raw_sync.ciphers.iter().find(|c| &c.id == id).ok_or("条目已变化")?;
            let row = snapshot.ciphers.iter_mut().find(|c| &c.id == id).ok_or("条目已变化")?;
            row.favorite = saved.favorite;
            row.folder_id.clone_from(&saved.folder_id);
            row.revision_date.clone_from(&saved.revision_date);
        }
        snapshot.ciphers.sort_by_cached_key(|c| (!c.favorite, c.name.to_lowercase()));
        snapshot.synced_at = Some(synced_at);
        snapshot
    } else {
        decrypt_sync_response(&raw_sync, &ctx.user_key, &new_meta.server_url, Some(synced_at))
            .map_err(|e| e.to_string())?
    };

    // 保存浮窗发起请求后可能发生锁库或切换账号，旧响应不能写回新会话。
    let mut guard = state.session.lock().await;
    if guard.as_ref().map(|s| s.session_id) != Some(ctx.session_id) {
        return Err("解锁会话已变化，请重新同步确认结果".into());
    }
    if guard.as_ref().is_some_and(|s| s.meta.synced_at != base_sync) {
        return Err("请求已发出，但本地库已更新。请先同步确认结果，避免重复保存。".into());
    }
    if let Some(id) = &ctx.registration
        && !guard.as_ref().is_some_and(|s| s.registrations.iter().any(|d| &d.id == id))
    {
        return Err("草稿已失效，请同步后检查保存结果".into());
    }
    let store = state.open_store()?;
    store
        .save_account(&new_meta, Some(&raw_sync_json))
        .map_err(|e| e.to_string())?;

    if let Some(session) = guard.as_mut() {
        session.meta = new_meta;
        session.access_token = Some(ctx.access_token);
        session.snapshot = snapshot.clone();
    }

    Ok(snapshot)
}

pub async fn perform_create_cipher(
    state: &AppState,
    input: CipherWriteInput,
) -> Result<CipherMutationResultDto, String> {
    create_for_draft(state, input, None).await
}

pub async fn create_for_draft(
    state: &AppState,
    input: CipherWriteInput,
    draft: Option<&str>,
) -> Result<CipherMutationResultDto, String> {
    let mut ctx = prepare_write_for_draft(state, draft).await?;
    let payload = encrypt_cipher_for_create(&input, &ctx.user_key).map_err(|e| e.to_string())?;

    validate_pending_write(state, &ctx).await?;
    let created = match ctx.client.create_cipher(&ctx.access_token, &payload).await {
        Ok(c) => c,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            validate_pending_write(state, &ctx).await?;
            ctx.client
                .create_cipher(&ctx.access_token, &payload)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let new_id = created.id.clone();
    let mut raw_sync = load_cached_raw_sync(state)?;
    raw_sync.ciphers.push(created);
    let snapshot = commit_raw_sync_mutation(state, ctx, raw_sync).await?;
    Ok(CipherMutationResultDto {
        snapshot,
        cipher_id: new_id,
    })
}

pub struct BatchImportOutcome {
    pub snapshot: Option<VaultSnapshot>,
    pub imported_count: usize,
    pub failed_count: usize,
    pub first_error: Option<String>,
}

pub async fn perform_batch_import_ciphers<F>(
    state: &AppState,
    inputs: Vec<CipherWriteInput>,
    expected_session: Option<Uuid>,
    mut on_progress: F,
) -> Result<BatchImportOutcome, String>
where
    F: FnMut(usize, usize),
{
    let total = inputs.len();
    if total == 0 {
        return Ok(BatchImportOutcome {
            snapshot: None,
            imported_count: 0,
            failed_count: 0,
            first_error: None,
        });
    }

    let mut ctx = prepare_authed_write(state).await?;
    if expected_session.is_some_and(|id| id != ctx.session_id) {
        return Err("密码库已切换，请重新预览".into());
    }
    let mut raw_sync = load_cached_raw_sync(state)?;
    let mut imported_count = 0usize;
    let mut failed_count = 0usize;
    let mut first_error: Option<String> = None;

    for (idx, input) in inputs.into_iter().enumerate() {
        if let Some(id) = expected_session
            && !state.session.lock().await.as_ref().is_some_and(|s| s.session_id == id)
        {
            return Err("恢复已停止，部分条目可能已写入。请解锁并同步后重新预览。".into());
        }
        let payload = match encrypt_cipher_for_create(&input, &ctx.user_key) {
            Ok(p) => p,
            Err(e) => {
                failed_count += 1;
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
                on_progress(idx + 1, total);
                continue;
            }
        };

        let res = match ctx.client.create_cipher(&ctx.access_token, &payload).await {
            Ok(c) => Ok(c),
            Err(CoreError::ApiError { status: 401, .. }) => {
                refresh_write_token(&mut ctx).await?;
                if let Some(id) = expected_session
                    && !state.session.lock().await.as_ref().is_some_and(|s| s.session_id == id)
                {
                    return Err("恢复已停止，请解锁并同步后重新预览".into());
                }
                ctx.client
                    .create_cipher(&ctx.access_token, &payload)
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e.to_string()),
        };

        match res {
            Ok(created) => {
                raw_sync.ciphers.push(created);
                imported_count += 1;
            }
            Err(err) => {
                failed_count += 1;
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        on_progress(idx + 1, total);
    }

    let snapshot = if imported_count > 0 {
        Some(commit_raw_sync_mutation(state, ctx, raw_sync).await?)
    } else {
        None
    };

    Ok(BatchImportOutcome {
        snapshot,
        imported_count,
        failed_count,
        first_error,
    })
}

async fn fetch_latest_raw_cipher(
    ctx: &mut AuthedWriteCtx,
    cipher_id: &str,
) -> Result<litewarden_core::models::RawCipher, String> {
    match ctx.client.get_cipher(&ctx.access_token, cipher_id).await {
        Ok(c) => Ok(c),
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(ctx).await?;
            ctx.client
                .get_cipher(&ctx.access_token, cipher_id)
                .await
                .map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn check_edit_revision(expected: &str, latest: Option<&str>) -> Result<(), String> {
    if expected.trim().is_empty() || latest != Some(expected) {
        return Err("条目版本已变化或无法核对，未写入。请保留需要的修改，同步后重新打开条目。".into());
    }
    Ok(())
}

#[test]
fn stale_edit_cannot_replace_remote_changes() {
    assert!(check_edit_revision("v1", Some("v1")).is_ok());
    assert!(check_edit_revision("v1", Some("v2")).is_err());
    assert!(check_edit_revision("v1", None).is_err());
    assert!(check_edit_revision("", Some("")).is_err());
}

#[test]
fn two_clients_require_a_refresh_before_resubmitting_an_edit() {
    let mut remote = ("v1", "initial");
    let (a, b) = (remote, remote);
    fn save(remote: &mut (&'static str, &'static str), base: &str, next: (&'static str, &'static str)) -> Result<(), String> {
        check_edit_revision(base, Some(remote.0))?;
        *remote = next;
        Ok(())
    }
    save(&mut remote, a.0, ("v2", "A")).unwrap();
    assert!(save(&mut remote, b.0, ("v3", "B")).is_err());
    assert_eq!(remote, ("v2", "A"));
    let refreshed = remote;
    save(&mut remote, refreshed.0, ("v3", "A+B")).unwrap();
    assert_eq!(remote, ("v3", "A+B"));
    assert!(save(&mut remote, refreshed.0, ("v4", "late retry")).is_err());
}

fn update_error(error: CoreError) -> String {
    match error {
        CoreError::ApiError { status: 409 | 412, .. } =>
            "云端条目已变化，保存冲突。请保留输入，同步并重新打开条目后再保存。".into(),
        other => other.to_string(),
    }
}

#[test]
fn update_conflicts_do_not_echo_server_content() {
    for status in [409, 412] {
        let message = update_error(CoreError::ApiError { status, message: "server-detail".into() });
        assert!(message.contains("保存冲突") && !message.contains("server-detail"));
    }
}

pub async fn perform_update_cipher(
    state: &AppState,
    cipher_id: String,
    input: CipherWriteInput,
    revision: &str,
    draft: Option<&str>,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_write_for_draft(state, draft).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;
    let latest_existing = fetch_latest_raw_cipher(&mut ctx, &cipher_id).await
        .map_err(|_| "无法核对云端版本，未写入。请检查网络并同步后再试。")?;
    check_edit_revision(revision, latest_existing.revision_date.as_deref())?;
    if latest_existing.deleted_date.is_some() || latest_existing.organization_id.is_some()
        || (draft.is_some() && latest_existing.cipher_type != 1)
    {
        return Err("条目已删除或不可编辑，请同步后再试".into());
    }
    let mut encrypted = encrypt_cipher_for_update(&latest_existing, &input, &ctx.user_key)
        .map_err(|e| e.to_string())?;
    if draft.is_some() {
        // 浮窗更新保留原密文和未知字段，仅替换密码、名称、分组，并可追加注册备用账号。
        let changed = encrypted.login.take().ok_or("缺少登录信息")?;
        let password = changed.password.ok_or("密码不能为空")?;
        encrypted.login = latest_existing.login;
        let login = encrypted.login.as_mut().ok_or("登录信息已变化")?;
        login.password = Some(password);
        login.extra = changed.extra;
        let extra = encrypted.fields.take();
        encrypted.fields = latest_existing.fields;
        if let Some(fields) = extra.filter(|v| !v.is_empty()) {
            encrypted.fields.get_or_insert_with(Vec::new).extend(fields);
        }
        encrypted.notes = latest_existing.notes;
        encrypted.favorite = latest_existing.favorite;
    }
    let req_body = build_cipher_update_request(&encrypted);

    validate_pending_write(state, &ctx).await?;
    let updated = match ctx
        .client
        .update_cipher(&ctx.access_token, &cipher_id, &req_body)
        .await
    {
        Ok(c) => c,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            validate_pending_write(state, &ctx).await?;
            ctx.client
                .update_cipher(&ctx.access_token, &cipher_id, &req_body)
                .await
                .map_err(update_error)?
        }
        Err(e) => return Err(update_error(e)),
    };

    if let Some(pos) = raw_sync.ciphers.iter().position(|c| c.id == cipher_id) {
        raw_sync.ciphers[pos] = updated;
    } else {
        raw_sync.ciphers.push(updated);
    }
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

#[path = "vault_tools.rs"]
pub mod vault_tools;

pub async fn perform_toggle_cipher_favorite(
    state: &AppState,
    cipher_id: String,
    favorite: bool,
) -> Result<VaultSnapshot, String> {
    let result = change_metadata(state, vec![MetadataTarget { id: cipher_id, revision: None }],
        MetadataAction::Favorite(favorite)).await?;
    Ok(result.snapshot)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "value")]
pub enum MetadataAction {
    Favorite(bool),
    Folder(Option<String>),
    Trash,
}

#[test]
fn metadata_commands_match_vault_actions() {
    use serde_json::{from_value, json};
    let parse = |v| from_value::<MetadataAction>(v).unwrap();
    assert!(matches!(parse(json!({"kind":"folder","value":null})), MetadataAction::Folder(None)));
    assert!(matches!(parse(json!({"kind":"folder","value":"f"})), MetadataAction::Folder(Some(f)) if f == "f"));
    assert!(matches!(parse(json!({"kind":"favorite","value":false})), MetadataAction::Favorite(false)));
    assert!(matches!(parse(json!({"kind":"trash"})), MetadataAction::Trash));
    assert!(from_value::<MetadataAction>(json!({"kind":"delete"})).is_err());
}

#[derive(Deserialize)]
pub struct MetadataTarget {
    pub id: String,
    pub revision: Option<String>,
}

#[derive(Serialize)]
pub struct MetadataResult {
    pub snapshot: VaultSnapshot,
    pub completed: Vec<String>,
    pub error: Option<String>,
}

// 同一条目在写响应和同步结果中的时间精度可能不同。仅元数据更新允许
// 不到 2ms 的舍入差，且必须核对原密文、收藏和分组，删除仍严格匹配版本。
fn same_metadata_base(cached: &RawCipher, remote: &RawCipher) -> bool {
    let (Some(a), Some(b)) = (&cached.revision_date, &remote.revision_date) else { return false };
    if a == b { return true; }
    let (Ok(a), Ok(b)) = (chrono::DateTime::parse_from_rfc3339(a), chrono::DateTime::parse_from_rfc3339(b))
        else { return false };
    if (a - b).abs() >= chrono::Duration::milliseconds(2) { return false; }
    let mut normalized = cached.clone();
    normalized.revision_date.clone_from(&remote.revision_date);
    build_cipher_update_request(&normalized) == build_cipher_update_request(remote)
}

#[cfg(test)]
#[path = "metadata_tests.rs"]
mod metadata_tests;

#[test]
fn metadata_rounding_does_not_hide_changes() {
    let cached: RawCipher = serde_json::from_value(serde_json::json!({
        "id":"a","type":1,"name":"ciphertext","revisionDate":"2026-12-26T12:52:17.6394487Z"
    })).unwrap();
    let mut remote = cached.clone();
    remote.revision_date = Some("2026-12-26T12:52:17.64Z".into());
    assert!(same_metadata_base(&cached, &remote));
    remote.favorite = true;
    assert!(!same_metadata_base(&cached, &remote));
    remote.favorite = false;
    remote.name = Some("changed".into());
    assert!(!same_metadata_base(&cached, &remote));
    remote.name.clone_from(&cached.name);
    remote.revision_date = Some("2026-12-26T12:52:18Z".into());
    assert!(!same_metadata_base(&cached, &remote));
}

pub async fn change_metadata(
    state: &AppState, targets: Vec<MetadataTarget>, action: MetadataAction,
) -> Result<MetadataResult, String> {
    let _write = state.metadata_write.lock().await;
    let trash = matches!(action, MetadataAction::Trash);
    if targets.is_empty() || targets.len() > 4 || (trash && targets.len() != 1) {
        return Err("批量操作条数无效".into());
    }
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw = load_cached_raw_sync(state)?;
    if let MetadataAction::Folder(Some(id)) = &action
        && !raw.folders.iter().any(|f| &f.id == id) {
        return Err("分组不存在，请重新选择".into());
    }
    let mut indices = Vec::new();
    for target in &targets {
        let index = raw.ciphers.iter().position(|c| c.id == target.id)
            .ok_or("找不到条目，请刷新列表")?;
        let cached = &raw.ciphers[index];
        if indices.contains(&index) || cached.deleted_date.is_some() || cached.organization_id.is_some() {
            return Err("条目重复、已删除或只读".into());
        }
        if let Some(base) = &target.revision {
            check_edit_revision(base, cached.revision_date.as_deref())?;
        }
        indices.push(index);
    }

    let fetch = async |ctx: &AuthedWriteCtx| {
        futures_util::future::join_all(targets.iter().map(|t|
            ctx.client.get_cipher(&ctx.access_token, &t.id)
        )).await
    };
    let mut latest = fetch(&ctx).await;
    if latest.iter().any(|r| matches!(r, Err(CoreError::ApiError { status: 401, .. }))) {
        refresh_write_token(&mut ctx).await?;
        validate_pending_write(state, &ctx).await?;
        latest = fetch(&ctx).await;
    }
    let mut rows = Vec::new();
    for ((target, &index), result) in targets.iter().zip(&indices).zip(latest) {
        let mut c = result.map_err(|_| "无法核对云端版本，未修改条目，请同步后重试")?;
        if c.id != target.id || c.deleted_date.is_some() || c.organization_id.is_some() {
            return Err("云端条目已变化或只读，请同步后重试".into());
        }
        if let Some(base) = &target.revision {
            if trash || !same_metadata_base(&raw.ciphers[index], &c) {
                check_edit_revision(base, c.revision_date.as_deref())?;
            }
        }
        let unchanged = match &action {
            MetadataAction::Favorite(value) => {
                let same = c.favorite == *value;
                c.favorite = *value;
                same
            }
            MetadataAction::Folder(folder) => {
                let same = c.folder_id == *folder;
                c.folder_id.clone_from(folder);
                same
            }
            MetadataAction::Trash => false,
        };
        rows.push((c, unchanged));
    }
    validate_pending_write(state, &ctx).await?;
    let save = async |ctx: &AuthedWriteCtx, mut c: RawCipher, unchanged: bool| {
        if unchanged { return Ok(c); }
        if trash {
            ctx.client.soft_delete_cipher(&ctx.access_token, &c.id).await?;
            c.deleted_date = Some(chrono::Utc::now().to_rfc3339());
            return Ok(c);
        }
        ctx.client.update_cipher_metadata(&ctx.access_token, &c.id, c.favorite, c.folder_id.as_deref()).await
    };
    let results = futures_util::future::join_all(rows.iter().map(|(c, same)| save(&ctx, c.clone(), *same))).await;
    let mut completed = Vec::new();
    let mut error = None;
    let mut metadata_only = !trash;
    let mut refreshed = false;
    for ((index, (c, same)), mut result) in indices.into_iter().zip(rows).zip(results) {
        if matches!(result, Err(CoreError::ApiError { status: 401, .. })) {
            if !refreshed {
                refresh_write_token(&mut ctx).await?;
                refreshed = true;
            }
            validate_pending_write(state, &ctx).await?;
            result = save(&ctx, c, same).await;
        }
        match result {
            Ok(saved) => {
                completed.push(saved.id.clone());
                let cached = &mut raw.ciphers[index];
                cached.favorite = saved.favorite;
                cached.folder_id.clone_from(&saved.folder_id);
                cached.revision_date.clone_from(&saved.revision_date);
                metadata_only &= build_cipher_update_request(cached) == build_cipher_update_request(&saved);
                *cached = saved;
            }
            Err(e) => error = Some(match e {
                CoreError::Validation(msg) => msg,
                CoreError::ApiError { status, .. } => format!("云端更新失败（HTTP {status}），请同步后核对"),
                _ => "无法确认云端更新，请同步后核对".into(),
            }),
        }
    }
    if completed.is_empty() {
        return Err(error.unwrap_or_else(|| "操作失败".into()));
    }
    let snapshot = commit_mutation(state, ctx, raw, metadata_only.then_some(&completed)).await?;
    Ok(MetadataResult { snapshot, completed, error })
}

pub async fn perform_soft_delete_cipher(
    state: &AppState,
    cipher_id: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;
    let existing_idx = raw_sync
        .ciphers
        .iter()
        .position(|c| c.id == cipher_id)
        .ok_or_else(|| "找不到指定条目".to_string())?;

    if raw_sync.ciphers[existing_idx].organization_id.is_some() {
        return Err("组织共享条目当前处于只读保护模式，暂不支持删除".into());
    }

    match ctx.client.soft_delete_cipher(&ctx.access_token, &cipher_id).await {
        Ok(()) => {}
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .soft_delete_cipher(&ctx.access_token, &cipher_id)
                .await
                .map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }

    raw_sync.ciphers[existing_idx].deleted_date = Some(chrono::Utc::now().to_rfc3339());
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

pub async fn perform_restore_cipher(
    state: &AppState,
    cipher_id: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;
    let existing_idx = raw_sync
        .ciphers
        .iter()
        .position(|c| c.id == cipher_id)
        .ok_or_else(|| "找不到指定条目".to_string())?;

    let restored = match ctx.client.restore_cipher(&ctx.access_token, &cipher_id).await {
        Ok(c) => c,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .restore_cipher(&ctx.access_token, &cipher_id)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    raw_sync.ciphers[existing_idx] = restored;
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

pub async fn perform_permanent_delete_cipher(
    state: &AppState,
    cipher_id: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;
    let existing_idx = raw_sync
        .ciphers
        .iter()
        .position(|c| c.id == cipher_id)
        .ok_or_else(|| "找不到指定条目".to_string())?;

    if raw_sync.ciphers[existing_idx].organization_id.is_some() {
        return Err("组织共享条目当前处于只读保护模式，暂不支持删除".into());
    }
    if raw_sync.ciphers[existing_idx].deleted_date.is_none() {
        return Err("为防止误删，请先将条目移入回收站后再永久删除".into());
    }

    match ctx
        .client
        .permanent_delete_cipher(&ctx.access_token, &cipher_id)
        .await
    {
        Ok(()) => {}
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .permanent_delete_cipher(&ctx.access_token, &cipher_id)
                .await
                .map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }

    raw_sync.ciphers.remove(existing_idx);
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

pub async fn perform_create_folder(state: &AppState, name: String) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let enc_name = encrypt_folder_name(&name, &ctx.user_key).map_err(|e| e.to_string())?;

    let created = match ctx.client.create_folder(&ctx.access_token, &enc_name).await {
        Ok(f) => f,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .create_folder(&ctx.access_token, &enc_name)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut raw_sync = load_cached_raw_sync(state)?;
    raw_sync.folders.push(created);
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

pub async fn perform_rename_folder(
    state: &AppState,
    folder_id: String,
    name: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let enc_name = encrypt_folder_name(&name, &ctx.user_key).map_err(|e| e.to_string())?;

    let updated = match ctx
        .client
        .update_folder(&ctx.access_token, &folder_id, &enc_name)
        .await
    {
        Ok(f) => f,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .update_folder(&ctx.access_token, &folder_id, &enc_name)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut raw_sync = load_cached_raw_sync(state)?;
    if let Some(pos) = raw_sync.folders.iter().position(|f| f.id == folder_id) {
        raw_sync.folders[pos] = updated;
    } else {
        raw_sync.folders.push(updated);
    }
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

pub async fn perform_delete_folder(
    state: &AppState,
    folder_id: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;

    match ctx.client.delete_folder(&ctx.access_token, &folder_id).await {
        Ok(()) => {}
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .delete_folder(&ctx.access_token, &folder_id)
                .await
                .map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }

    let mut raw_sync = load_cached_raw_sync(state)?;
    raw_sync.folders.retain(|f| f.id != folder_id);
    for cipher in &mut raw_sync.ciphers {
        if cipher.folder_id.as_deref() == Some(folder_id.as_str()) {
            cipher.folder_id = None;
        }
    }
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

/// 零写入本地密码学自检：从本地密文缓存解封真实 Passkey 私钥，跑通一次 W3C WebAuthn ES256 签名与验签后立即内存清零
/// 解密某条 RawCipher 实际使用的有效对称密钥（自动处理组织密钥与独立 cipher.key）
fn resolve_cipher_effective_key(
    raw_sync: &RawSyncResponse,
    raw_cipher: &RawCipher,
    user_key: &SymmetricKey,
) -> Result<SymmetricKey, String> {
    let base_key_owned = if let Some(org_id) = raw_cipher.organization_id.as_deref() {
        let enc_priv = raw_sync
            .profile
            .private_key
            .as_deref()
            .ok_or_else(|| "缺少用户 RSA 私钥，无法解封组织密钥".to_string())?;
        let priv_der =
            Zeroizing::new(decrypt_bytes(enc_priv, user_key).map_err(|e| e.to_string())?);
        let org = raw_sync
            .profile
            .organizations
            .iter()
            .find(|o| o.id == org_id)
            .and_then(|o| o.key.as_deref())
            .ok_or_else(|| "找不到对应的组织密钥".to_string())?;
        let org_bytes =
            Zeroizing::new(decrypt_rsa_bytes(org, &priv_der).map_err(|e| e.to_string())?);
        Some(SymmetricKey::from_bytes(&org_bytes).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let base_key = base_key_owned.as_ref().unwrap_or(user_key);

    if let Some(enc_ck) = raw_cipher.key.as_deref() {
        if !enc_ck.is_empty() {
            let ck_bytes =
                Zeroizing::new(decrypt_bytes(enc_ck, base_key).map_err(|e| e.to_string())?);
            return SymmetricKey::from_bytes(&ck_bytes).map_err(|e| e.to_string());
        }
    }
    Ok(base_key.clone())
}

pub async fn perform_self_test_cipher_passkey(
    state: &AppState,
    cipher_id: String,
    credential_id: String,
) -> Result<PasskeySelfTestResult, String> {
    let user_key = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().ok_or_else(|| "密码库处于锁定状态".to_string())?;
        session.user_key.clone()
    };

    let raw_sync = load_cached_raw_sync(state)?;
    let raw_cipher = raw_sync
        .ciphers
        .iter()
        .find(|c| c.id == cipher_id)
        .ok_or_else(|| "找不到指定的密码条目".to_string())?;

    let effective_key = resolve_cipher_effective_key(&raw_sync, raw_cipher, &user_key)?;

    let creds = raw_cipher
        .login
        .as_ref()
        .and_then(|l| l.fido2_credentials.as_ref())
        .ok_or_else(|| "该条目不包含通行密钥".to_string())?;

    for raw_cred in creds {
        if let Ok(record) = decrypt_passkey_record(raw_cred, &effective_key) {
            if record.credential_id == credential_id {
                return self_test_passkey_record(&record).map_err(|e| e.to_string());
            }
        }
    }

    Err("未能找到或解密指定的通行密钥".into())
}

/// 从指定条目中移除一条 Passkey 凭据并同步到云端与本地缓存
pub async fn perform_delete_cipher_passkey(
    state: &AppState,
    cipher_id: String,
    credential_id: String,
) -> Result<VaultSnapshot, String> {
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;
    let mut latest = fetch_latest_raw_cipher(&mut ctx, &cipher_id).await?;
    let effective_key = resolve_cipher_effective_key(&raw_sync, &latest, &ctx.user_key)?;

    let mut removed = false;
    if let Some(ref mut login) = latest.login {
        if let Some(ref mut list) = login.fido2_credentials {
            let before = list.len();
            list.retain(|raw_cred| {
                match decrypt_passkey_record(raw_cred, &effective_key) {
                    Ok(rec) => rec.credential_id != credential_id,
                    Err(_) => true,
                }
            });
            removed = list.len() < before;
        }
    }

    if !removed {
        return Err("未在当前条目中找到该通行密钥".into());
    }

    let req_body = build_cipher_update_request(&latest);
    let updated = match ctx
        .client
        .update_cipher(&ctx.access_token, &cipher_id, &req_body)
        .await
    {
        Ok(c) => c,
        Err(CoreError::ApiError { status: 401, .. }) => {
            refresh_write_token(&mut ctx).await?;
            ctx.client
                .update_cipher(&ctx.access_token, &cipher_id, &req_body)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    if let Some(pos) = raw_sync.ciphers.iter().position(|c| c.id == cipher_id) {
        raw_sync.ciphers[pos] = updated;
    }
    commit_raw_sync_mutation(state, ctx, raw_sync).await
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct PluginCredentialMeta {
    pub discoverable: bool,
    pub credential_id_bytes: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id_bytes: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

#[cfg(windows)]
pub struct PluginAssertionOutput {
    pub credential_id_bytes: Vec<u8>,
    pub user_handle_bytes: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

#[cfg(windows)]
pub async fn is_vault_unlocked(state: &AppState) -> bool {
    state.session.lock().await.is_some()
}

#[cfg(windows)]
pub async fn collect_plugin_passkey_metadata(
    state: &AppState,
) -> Result<Vec<PluginCredentialMeta>, String> {
    plugin_metadata(state, true).await
}

#[cfg(windows)]
pub(crate) async fn plugin_metadata(
    state: &AppState,
    strict: bool,
) -> Result<Vec<PluginCredentialMeta>, String> {
    let (user_key, session_id) = {
        let guard = state.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| "密码库处于锁定状态".to_string())?;
        (session.user_key.clone(), session.session_id)
    };

    let raw_sync = load_cached_raw_sync(state)?;
    let mut out = Vec::new();
    for raw_cipher in &raw_sync.ciphers {
        if raw_cipher.deleted_date.is_some() || raw_cipher.cipher_type != 1 {
            continue;
        }
        let Some(creds) = raw_cipher
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_ref())
        else {
            continue;
        };
        if creds.is_empty() {
            continue;
        }
        let Ok(eff_key) = resolve_cipher_effective_key(&raw_sync, raw_cipher, &user_key) else {
            if strict { return Err("无法读取完整的通行密钥列表".into()); }
            continue;
        };
        let login = raw_cipher.login.as_ref()
            .and_then(|l| l.username.as_deref())
            .and_then(|value| decrypt_string(value, &eff_key).ok());
        for raw_cred in creds {
            if let Ok(rec) = decrypt_passkey_record(raw_cred, &eff_key) {
                let cred_bytes = credential_id_to_bytes(&rec.credential_id);
                let user_bytes = user_handle_to_bytes(rec.user_handle.as_deref());
                let user_id_bytes = if user_bytes.is_empty() {
                    cred_bytes.clone()
                } else {
                    user_bytes
                };
                let rp_name = rec
                    .rp_name
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| rec.rp_id.clone());
                let user_name = crate::platform::windows::passkey_plugin::candidates::account_label(
                    login.as_deref(),
                    rec.user_name.as_deref(),
                    rec.user_display_name.as_deref(),
                    &rec.rp_id,
                );
                let user_display_name = user_name.clone();
                out.push(PluginCredentialMeta {
                    discoverable: rec.discoverable,
                    credential_id_bytes: cred_bytes,
                    rp_id: rec.rp_id.to_ascii_lowercase(),
                    rp_name,
                    user_id_bytes,
                    user_name,
                    user_display_name,
                });
            } else if strict {
                return Err("无法读取完整的通行密钥列表".into());
            }
        }
    }
    if state.session.lock().await.as_ref().map(|s| s.session_id) != Some(session_id) {
        return Err("密码库会话已变化".into());
    }
    crate::platform::windows::passkey_plugin::candidates::normalize(&mut out);
    Ok(out)
}

#[cfg(windows)]
pub async fn sign_passkey_for_plugin(
    state: &AppState,
    rp_id: &str,
    client_data_hash: &[u8],
    selected_id: &[u8],
    session_id: Uuid,
) -> Result<PluginAssertionOutput, String> {
    let user_key = {
        let guard = state.session.lock().await;
        let session = guard
            .as_ref().filter(|s| s.session_id == session_id)
            .ok_or_else(|| "密码库处于锁定状态，请先解锁 LiteWarden".to_string())?;
        session.user_key.clone()
    };

    let raw_sync = load_cached_raw_sync(state)?;
    for raw_cipher in &raw_sync.ciphers {
        if raw_cipher.deleted_date.is_some() || raw_cipher.cipher_type != 1 {
            continue;
        }
        let Some(creds) = raw_cipher
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_ref())
        else {
            continue;
        };
        if creds.is_empty() {
            continue;
        }
        let Ok(eff_key) = resolve_cipher_effective_key(&raw_sync, raw_cipher, &user_key) else {
            continue;
        };

        for raw_cred in creds {
            let Ok(rec) = decrypt_passkey_record(raw_cred, &eff_key) else {
                continue;
            };
            if !rec.rp_id.eq_ignore_ascii_case(rp_id) {
                continue;
            }
            let cred_bytes = credential_id_to_bytes(&rec.credential_id);
            if selected_id.is_empty() || selected_id != cred_bytes {
                continue;
            }

            let signed = sign_assertion(
                &rec,
                &SignAssertionRequest {
                    rp_id: rp_id.to_string(),
                    challenge_b64url: String::new(),
                    origin: format!("https://{rp_id}"),
                    client_data_hash: Some(client_data_hash.to_vec()),
                    user_verified: true,
                },
            )
            .map_err(|e| e.to_string())?;

            let user_handle_bytes = user_handle_to_bytes(rec.user_handle.as_deref());
            let user_name = rec.user_name.clone().unwrap_or_default();
            let user_display_name = rec
                .user_display_name
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| user_name.clone());

            return Ok(PluginAssertionOutput {
                credential_id_bytes: cred_bytes,
                user_handle_bytes,
                authenticator_data: signed.authenticator_data,
                signature_der: signed.signature_der,
                user_name,
                user_display_name,
            });
        }
    }

    Err(format!("密码库中未找到适用于 {rp_id} 的通行密钥"))
}

#[cfg(windows)]
pub async fn create_passkey_for_plugin(
    state: &AppState,
    rp_id: String,
    rp_name: Option<String>,
    user_handle_bytes: &[u8],
    user_name: String,
    user_display_name: Option<String>,
    client_data_hash: &[u8],
) -> Result<(CreatePasskeyResponse, Vec<u8>), String> {
    let req = CreatePasskeyRequest {
        rp_id: rp_id.clone(),
        rp_name: rp_name.clone(),
        user_handle_b64url: URL_SAFE_NO_PAD.encode(user_handle_bytes),
        user_name: user_name.clone(),
        user_display_name: user_display_name.clone(),
        challenge_b64url: String::new(),
        origin: format!("https://{rp_id}"),
        client_data_hash: Some(client_data_hash.to_vec()),
        discoverable: true,
        user_verified: true,
    };
    let (record, response) = create_passkey(&req).map_err(|e| e.to_string())?;
    let cred_bytes = credential_id_to_bytes(&record.credential_id);

    // 尝试将新生成的 Passkey 写入个人密码库并加密同步到云端
    let mut ctx = prepare_authed_write(state).await?;
    let mut raw_sync = load_cached_raw_sync(state)?;

    let target_cipher_id = {
        let guard = state.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| "密码库处于锁定状态".to_string())?;
        let rp_lower = rp_id.to_ascii_lowercase();
        let uname_trimmed = user_name.trim();
        let uri_matches: Vec<_> = session
            .snapshot
            .ciphers
            .iter()
            .filter(|c| {
                !c.deleted
                    && c.organization_id.is_none()
                    && c.cipher_type == 1
                    && c.uris.iter().any(|u| u.to_ascii_lowercase().contains(&rp_lower))
            })
            .collect();

        // 1. 优先精确匹配同站点且用户名一致的条目（避免多账号站点串号挂到第一个账号上）
        let exact_user = if !uname_trimmed.is_empty() {
            uri_matches.iter().find(|c| {
                c.username
                    .as_deref()
                    .map(|u| u.trim().eq_ignore_ascii_case(uname_trimmed))
                    .unwrap_or(false)
            })
        } else {
            None
        };

        // 2. 若无用户名精确匹配：仅当已有条目未填用户名（或本次注册未提供用户名）时才复用
        exact_user
            .or_else(|| {
                if uname_trimmed.is_empty() {
                    uri_matches.first()
                } else {
                    uri_matches
                        .iter()
                        .find(|c| c.username.as_deref().map(|u| u.trim().is_empty()).unwrap_or(true))
                }
            })
            .map(|c| c.id.clone())
    };

    if let Some(cid) = target_cipher_id {
        let mut latest = fetch_latest_raw_cipher(&mut ctx, &cid).await?;
        let eff_key = resolve_cipher_effective_key(&raw_sync, &latest, &ctx.user_key)?;
        let enc_cred = encrypt_passkey_record(&record, &eff_key).map_err(|e| e.to_string())?;
        if let Some(ref mut login) = latest.login {
            let list = login.fido2_credentials.get_or_insert_with(Vec::new);
            list.push(enc_cred);
        }
        let req_body = build_cipher_update_request(&latest);
        let updated = match ctx
            .client
            .update_cipher(&ctx.access_token, &cid, &req_body)
            .await
        {
            Ok(c) => c,
            Err(CoreError::ApiError { status: 401, .. }) => {
                refresh_write_token(&mut ctx).await?;
                ctx.client
                    .update_cipher(&ctx.access_token, &cid, &req_body)
                    .await
                    .map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        if let Some(pos) = raw_sync.ciphers.iter().position(|c| c.id == cid) {
            raw_sync.ciphers[pos] = updated;
        }
        let _ = commit_raw_sync_mutation(state, ctx, raw_sync).await?;
    } else {
        // 未找到已有登录条目时自动创建一条关联该站点的登录条目
        let display = rp_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| rp_id.clone());
        let create_input = CipherWriteInput {
            cipher_type: 1,
            folder_id: None,
            name: display,
            favorite: false,
            username: if user_name.is_empty() {
                None
            } else {
                Some(user_name)
            },
            password: None,
            totp_secret: None,
            notes: None,
            uris: vec![format!("https://{rp_id}")],
            uri_entries: None,
            fields: vec![],
            card: None,
            identity: None,
        };
        let mut payload =
            encrypt_cipher_for_create(&create_input, &ctx.user_key).map_err(|e| e.to_string())?;
        let enc_cred = encrypt_passkey_record(&record, &ctx.user_key).map_err(|e| e.to_string())?;
        if let Some(login_obj) = payload.get_mut("login").and_then(|v| v.as_object_mut()) {
            login_obj.insert(
                "fido2Credentials".into(),
                serde_json::to_value(vec![enc_cred]).map_err(|e| e.to_string())?,
            );
        }
        let created = match ctx.client.create_cipher(&ctx.access_token, &payload).await {
            Ok(c) => c,
            Err(CoreError::ApiError { status: 401, .. }) => {
                refresh_write_token(&mut ctx).await?;
                ctx.client
                    .create_cipher(&ctx.access_token, &payload)
                    .await
                    .map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        raw_sync.ciphers.push(created);
        let _ = commit_raw_sync_mutation(state, ctx, raw_sync).await?;
    }

    Ok((response, cred_bytes))
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[test]
    fn late_probes_cannot_replace_a_newer_hotkey_target() {
        let mut capture = Capture::default();
        let pinned = capture.generation;
        let first = capture.begin();
        let latest = capture.begin();
        assert!(!capture.finish(pinned, None, 0));
        assert!(!capture.finish(first, None, 0));
        assert!(capture.pending);
        assert!(capture.finish(latest, None, 123));
        assert!(!capture.pending);
        assert_eq!(capture.focus, 0);
        assert!(!capture.finish(latest, None, 0));
    }
}


pub struct SignupFlow {
    pub window: isize,
    pub origin: String,
    pub at: std::time::Instant,
    pub email: String,
    pub name: String,
    pub phone: String,
    pub draft: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SignupPrefs {
    pub email: Vec<String>,
    pub name: Vec<String>,
    pub phone: Vec<String>,
    pub suggest_email: bool,
    pub suggest_name: bool,
    pub suggest_phone: bool,
    pub history: bool,
    pub random: bool,
    pub duck: bool,
    pub strong: bool,
    pub matched_only: bool,
    pub length: usize,
    pub digits: bool,
    pub uppercase: bool,
    pub underscore: bool,
}

impl Default for SignupPrefs {
    fn default() -> Self {
        Self {
            email: vec![],
            name: vec![],
            phone: vec![],
            suggest_email: true,
            suggest_name: true,
            suggest_phone: true,
            history: true,
            random: true,
            duck: true,
            strong: true,
            matched_only: false,
            length: 12,
            digits: true,
            uppercase: true,
            underscore: false,
        }
    }
}

impl UnlockedSession {
    pub fn remove_registration(&mut self, id: &str) {
        self.registrations.retain(|draft| draft.id != id);
        if self.signup_flow.as_ref().and_then(|f| f.draft.as_deref()) == Some(id) {
            self.signup_flow = None;
        }
    }

    pub fn signup_key(&self) -> String {
        use sha2::{Digest, Sha256};
        let owner = format!(
            "{}\0{}",
            self.meta.server_url,
            self.meta.email.to_lowercase()
        );
        format!("signup_{:x}", Sha256::digest(owner.as_bytes()))
    }

    pub fn signup_preferences(&self, state: &AppState) -> Result<&SignupPrefs, String> {
        if let Some(prefs) = self.signup_prefs.get() {
            return Ok(prefs);
        }
        let prefs = match state
            .open_store()?
            .get_setting(&self.signup_key())
            .map_err(|e| e.to_string())?
        {
            Some(raw) => {
                let text = decrypt_string(&raw, &self.user_key).map_err(|_| "无法读取注册偏好")?;
                serde_json::from_str(&text).map_err(|_| "注册偏好格式无效")?
            }
            None => SignupPrefs::default(),
        };
        Ok(self.signup_prefs.get_or_init(|| prefs))
    }
}
