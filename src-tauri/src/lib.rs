mod backups;
mod vault_migration;
mod clipboard;
mod ddg_credentials;
mod diag_log;
mod diagnostics;
use diagnostics::{Event as DiagnosticEvent, record as record_event};
mod platform;
#[cfg(windows)]
mod quick_hotkey;
mod drafts;
mod state;
mod sync_recovery;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
static TRIM_TASK: platform::windows::webview_memory::IdleTask = platform::windows::webview_memory::IdleTask::new();
static TRIM_REVISION: AtomicU64 = AtomicU64::new(0);
static LAST_QA_OPEN_MS: AtomicU64 = AtomicU64::new(0);

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn mark_qa_opened_now() {
    #[cfg(windows)]
    TRIM_TASK.cancel();
    TRIM_REVISION.fetch_add(1, Ordering::Relaxed);
    LAST_QA_OPEN_MS.store(now_epoch_ms(), Ordering::SeqCst);
}

fn is_within_qa_open_grace_period() -> bool {
    let opened = LAST_QA_OPEN_MS.load(Ordering::SeqCst);
    opened > 0 && now_epoch_ms().saturating_sub(opened) < 350
}

fn request_app_exit(app: &tauri::AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        // 脱离当前 Win32 同步消息回调栈后再退出，避免 tao 事件循环重入 panic
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        handle.exit(0);
    });
}

fn schedule_memory_trim(app: &tauri::AppHandle) {
    #[cfg(windows)]
    {
        for label in ["main", "quick-access"] {
            if let Some(w) = app.get_webview_window(label) { platform::windows::webview_memory::defer(&w); }
        }
        let handle = app.clone();
        let cancel = TRIM_TASK.replace();
        let revision = TRIM_REVISION.fetch_add(1, Ordering::Relaxed) + 1;
        tauri::async_runtime::spawn(async move {
            // 快速反复切换时保留 WebView 工作集，只在持续空闲后回收一次。
            if tokio::time::timeout(std::time::Duration::from_secs(90), cancel).await.is_ok() { return; }
            if TRIM_REVISION.load(Ordering::Relaxed) != revision { return; }
            let main_visible = handle
                .get_webview_window("main")
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            let qa_visible = handle
                .get_webview_window("quick-access")
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            let panel_visible = ["autofill-popup", "login-save"].iter().any(|label|
                handle.get_webview_window(label).is_some_and(|w| w.is_visible().unwrap_or(true)));
            if !main_visible && !qa_visible && !panel_visible {
                let _ = tokio::task::spawn_blocking(|| {
                    platform::windows::window_probe::trim_process_tree_memory();
                })
                .await;
            }
        });
    }
    #[cfg(not(windows))]
    {
        let _ = app;
    }
}

fn present_quick_access_window(
    qa: &tauri::WebviewWindow,
    state: &AppState,
) -> (u128, u128, u128) {
    let start = std::time::Instant::now();
    #[cfg(windows)]
    quick_hotkey::phase("显示快捷窗");
    #[cfg(windows)]
    if let Ok(hwnd) = qa.hwnd() {
        platform::windows::browser_popup::quick::opening(hwnd.0 as isize);
    }
    mark_qa_opened_now();
    #[cfg(windows)]
    platform::windows::webview_memory::wake(qa);
    if !state.mark_qa_positioned() {
        let _ = qa.center();
    }
    if qa.is_minimized().unwrap_or(false) {
        let _ = qa.unminimize();
    }
    let _ = qa.set_always_on_top(true);
    let _ = qa.show();
    let shown = start.elapsed().as_millis();
    #[cfg(windows)]
    quick_hotkey::phase("聚焦快捷窗");
    #[cfg(windows)]
    if let Ok(hwnd) = qa.hwnd() {
        platform::windows::window_probe::request_foreground(hwnd.0 as isize);
    }
    let _ = qa.set_focus();
    let focused = start.elapsed().as_millis();
    #[cfg(windows)]
    quick_hotkey::phase("通知快捷窗");
    let _ = qa.emit("quick-access-opened", ());
    (shown, focused - shown, start.elapsed().as_millis() - focused)
}

use litewarden_core::crypto::{decrypt_user_key, derive_master_key};
use litewarden_core::export::{ExportFormat, build_vault_export};
use litewarden_core::matcher::{
    RankedCandidate, TargetWindowInfo, compile_autotype_sequence, extract_url_host_and_base,
    inject_clear_before_fields, is_mobile_app_only_cipher, rank_ciphers_for_window,
    strip_browser_title_suffix,
};
use litewarden_core::models::{CipherWriteInput, VaultCipher};
use litewarden_core::passkey::PasskeySelfTestResult;
use litewarden_core::password_gen::{
    PassphraseOptions, PasswordOptions, PinOptions, generate_alias_with_diagnostics,
    duckduckgo_request_otp, duckduckgo_verify_otp, generate_passphrase, generate_password,
    generate_pin, normalize_ddg_token,
};
use litewarden_core::pin::PinPolicy;
use litewarden_core::totp::{TotpCode, generate_totp_now};
use serde::Serialize;
use state::{
    AppState, AppStatusDto, CipherMutationResultDto, DesktopBehaviorDto, LoginApiKeyRequestDto,
    LoginRequestDto, LoginResultDto, PinStatusDto, WinHelloStatusDto, perform_create_cipher,
    perform_create_folder, perform_delete_folder, perform_enable_winhello, perform_login,
    perform_login_api_key, perform_permanent_delete_cipher, perform_rename_folder,
    perform_restore_cipher, perform_self_test_cipher_passkey, perform_set_pin,
    perform_soft_delete_cipher, perform_toggle_cipher_favorite, perform_unlock,
    perform_batch_import_ciphers,
    perform_unlock_with_pin, perform_unlock_with_winhello, perform_update_cipher,
    perform_update_pin_policy,
};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State, WindowEvent};

fn create_main_tray<M: tauri::menu::ContextMenu>(
    app: &tauri::App,
    menu: &M,
) -> Result<(), Box<dyn std::error::Error>> {
    const ID: &str = "main-tray";
    const TIP: &str = "LiteWarden 密码管理器";
    #[cfg(windows)]
    if platform::windows::passkey_plugin::detect_msix_package_identity() {
        // Windows 按 GUID 和签名发布者继承托盘偏好。不可随 MSIX 版本变更，
        // 也不能让未签名的开发程序占用此 GUID。
        const TRAY_GUID: u128 = 0x71ab8158_649c_438c_ad48_e08e004233d6;
        // Tauri 2.13 未暴露 with_guid。沿用它的菜单和全局事件分发，
        // 将非 Send 的原生图标保存在创建它的 UI 线程。
        thread_local! {
            static MAIN_TRAY: std::cell::OnceCell<tray_icon::TrayIcon> = const { std::cell::OnceCell::new() };
        }
        let mut builder = tray_icon::TrayIconBuilder::new()
            .with_id(ID)
            .with_guid(TRAY_GUID)
            .with_tooltip(TIP)
            .with_menu(menu.inner_context_owned())
            .with_menu_on_left_click(false);
        if let Some(icon) = app.default_window_icon() {
            builder = builder.with_icon(icon.clone().try_into()?);
        }
        let tray = builder.build()?;
        MAIN_TRAY.with(|slot| slot.set(tray)).map_err(|_| "托盘已初始化")?;
        return Ok(());
    }
    let mut builder = TrayIconBuilder::with_id(ID)
        .tooltip(TIP)
        .menu(menu)
        .show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn default_app_data_dir() -> std::path::PathBuf {
    let dir = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
        .join("com.litewarden.app");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct BootstrapConfig {
    #[serde(default)]
    data_dir: Option<String>,
}

fn bootstrap_config_path() -> std::path::PathBuf {
    default_app_data_dir().join("bootstrap.json")
}

fn resolve_active_data_dir() -> std::path::PathBuf {
    let default_dir = default_app_data_dir();
    let cfg_path = bootstrap_config_path();
    if let Ok(raw) = std::fs::read_to_string(&cfg_path)
        && let Ok(cfg) = serde_json::from_str::<BootstrapConfig>(&raw)
        && let Some(custom) = cfg.data_dir.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    {
        let p = std::path::PathBuf::from(&custom);
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    default_dir
}

fn save_bootstrap_data_dir(custom_dir: Option<&std::path::Path>) -> Result<(), String> {
    let default_dir = default_app_data_dir();
    let cfg_path = bootstrap_config_path();
    let normalized_custom = custom_dir.and_then(|p| {
        if p == default_dir {
            None
        } else {
            Some(p.to_string_lossy().to_string())
        }
    });
    let cfg = BootstrapConfig {
        data_dir: normalized_custom,
    };
    let content = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    use std::io::Write;
    let write = || -> std::io::Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(cfg_path.parent().unwrap())?;
        tmp.write_all(content.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&cfg_path)?;
        Ok(())
    };
    write().map_err(|e| format!("保存路径引导配置失败: {e}"))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DataStorageInfoDto {
    current_dir: String,
    default_dir: String,
    db_path: String,
    is_custom_dir: bool,
    db_size_bytes: u64,
    migration_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TargetDataDirInspectDto {
    normalized_dir: String,
    writable: bool,
    is_same_as_current: bool,
    has_existing_vault_db: bool,
    existing_size_bytes: u64,
    error: Option<String>,
}

fn build_data_storage_info(state: &AppState) -> DataStorageInfoDto {
    let db_path = state.current_db_path();
    let default_dir = default_app_data_dir();
    let current_dir = db_path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| default_dir.clone());
    let db_size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let is_custom_dir = current_dir != default_dir;
    DataStorageInfoDto {
        current_dir: current_dir.to_string_lossy().to_string(),
        default_dir: default_dir.to_string_lossy().to_string(),
        db_path: db_path.to_string_lossy().to_string(),
        is_custom_dir,
        db_size_bytes,
        migration_warning: None,
    }
}

#[tauri::command]
fn get_data_storage_info(state: State<'_, AppState>) -> DataStorageInfoDto {
    build_data_storage_info(&state)
}

#[tauri::command]
fn inspect_target_data_dir(
    state: State<'_, AppState>,
    target_dir: String,
) -> TargetDataDirInspectDto {
    let trimmed = target_dir.trim();
    if trimmed.is_empty() {
        return TargetDataDirInspectDto {
            normalized_dir: String::new(),
            writable: false,
            is_same_as_current: false,
            has_existing_vault_db: false,
            existing_size_bytes: 0,
            error: Some("目标目录不能为空".into()),
        };
    }

    let target_path = std::path::PathBuf::from(trimmed);
    if let Err(e) = std::fs::create_dir_all(&target_path) {
        return TargetDataDirInspectDto {
            normalized_dir: trimmed.into(),
            writable: false,
            is_same_as_current: false,
            has_existing_vault_db: false,
            existing_size_bytes: 0,
            error: Some(format!("无法创建目标目录: {e}")),
        };
    }

    let canonical_target = std::fs::canonicalize(&target_path).unwrap_or_else(|_| target_path.clone());
    let current_dir = state
        .current_db_path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(default_app_data_dir);
    let canonical_current = std::fs::canonicalize(&current_dir).unwrap_or(current_dir);
    let is_same = canonical_target == canonical_current;

    let probe_file = target_path.join(".litewarden_write_probe");
    let writable = std::fs::write(&probe_file, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe_file);

    let existing_db = target_path.join("vault.db");
    let has_existing_vault_db = existing_db.is_file();
    let existing_size_bytes = std::fs::metadata(&existing_db).map(|m| m.len()).unwrap_or(0);

    TargetDataDirInspectDto {
        normalized_dir: target_path.to_string_lossy().to_string(),
        writable,
        is_same_as_current: is_same,
        has_existing_vault_db,
        existing_size_bytes,
        error: if writable {
            None
        } else {
            Some("目标目录没有写入权限".into())
        },
    }
}

#[tauri::command]
async fn pick_data_directory(
    app: tauri::AppHandle,
    initial_dir: Option<String>,
) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        let owner_hwnd = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize);
        tokio::task::spawn_blocking(move || {
            use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
            use windows::Win32::System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoTaskMemFree, CoUninitialize,
            };
            use windows::Win32::UI::Shell::{
                FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
                FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName,
                SIGDN_FILESYSPATH,
            };
            use windows::core::{HSTRING, PCWSTR};

            unsafe {
                let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let need_uninit = hr_init.is_ok();
                struct ComGuard(bool);
                impl Drop for ComGuard {
                    fn drop(&mut self) {
                        if self.0 {
                            unsafe { CoUninitialize() };
                        }
                    }
                }
                let _guard = ComGuard(need_uninit);

                let dialog: IFileOpenDialog =
                    CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
                        .map_err(|e| format!("初始化系统文件夹选择框失败: {e}"))?;

                let opts = dialog
                    .GetOptions()
                    .map_err(|e| format!("读取对话框选项失败: {e}"))?;
                dialog
                    .SetOptions(
                        opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR,
                    )
                    .map_err(|e| format!("设置文件夹选择选项失败: {e}"))?;

                let title = HSTRING::from("选择 LiteWarden 数据存储文件夹");
                let _ = dialog.SetTitle(&title);

                if let Some(init) = initial_dir.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    && std::path::Path::new(init).exists()
                {
                    let init_h = HSTRING::from(init);
                    if let Ok(folder_item) =
                        SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(init_h.as_ptr()), None)
                    {
                        let _ = dialog.SetFolder(&folder_item);
                    }
                }

                let hwnd = owner_hwnd
                    .map(|h| HWND(h as *mut std::ffi::c_void))
                    .unwrap_or_default();
                match dialog.Show(hwnd) {
                    Ok(()) => {}
                    Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
                    Err(e) => return Err(format!("打开系统文件夹选择框失败: {e}")),
                }

                let item = dialog
                    .GetResult()
                    .map_err(|e| format!("获取所选文件夹失败: {e}"))?;
                let pwstr = item
                    .GetDisplayName(SIGDN_FILESYSPATH)
                    .map_err(|e| format!("读取文件夹路径失败: {e}"))?;
                let path = pwstr.to_string().unwrap_or_default();
                CoTaskMemFree(Some(pwstr.0 as *const _));
                Ok(if path.is_empty() { None } else { Some(path) })
            }
        })
        .await
        .map_err(|e| format!("文件夹选择任务异常: {e}"))?
    }
    #[cfg(not(windows))]
    {
        let _ = (app, initial_dir);
        Ok(None)
    }
}

#[tauri::command]
async fn change_data_directory(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    target_dir: String,
    mode: Option<String>,
) -> Result<DataStorageInfoDto, String> {
    let trimmed = target_dir.trim();
    if trimmed.is_empty() {
        return Err("目标目录不能为空".into());
    }
    let target_path = std::path::PathBuf::from(trimmed);
    std::fs::create_dir_all(&target_path).map_err(|e| format!("创建目标目录失败: {e}"))?;

    let probe_file = target_path.join(".litewarden_write_probe");
    std::fs::write(&probe_file, b"ok").map_err(|e| format!("目标目录不可写: {e}"))?;
    let _ = std::fs::remove_file(&probe_file);

    // Serialize the directory switch with scheduled backups and policy writes.
    let _backup_job = backups::JOB.lock().await;
    let current_db = state.current_db_path();
    let current_dir = current_db
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(default_app_data_dir);
    let canonical_target = std::fs::canonicalize(&target_path).unwrap_or_else(|_| target_path.clone());
    let canonical_current = std::fs::canonicalize(&current_dir).unwrap_or(current_dir);
    if canonical_target == canonical_current {
        return Err("当前已在使用该数据目录，无需迁移".into());
    }

    let new_db = target_path.join("vault.db");
    let switch_mode = mode.as_deref().unwrap_or("migrate");
    let mut warning = None;

    if switch_mode == "use_existing" {
        if !new_db.is_file() {
            return Err("目标目录中未找到 vault.db 文件".into());
        }
        // 校验目标库文件完整可读
        litewarden_core::store::VaultStore::open(&new_db)
            .map_err(|e| format!("目标目录中的 vault.db 无法读取: {e}"))?;

        // 切换为已有数据库时锁定内存会话，确保不与旧库凭证混淆
        {
            let mut session_guard = state.session.lock().await;
            *session_guard = None;
        }
        if let Ok(mut pin_guard) = state.session_pin.lock() {
            *pin_guard = None;
        }
        save_bootstrap_data_dir(Some(&target_path))?;
        state.set_db_path(new_db);
    } else {
        backups::migrate(&state, &target_path).await
            .map_err(|e| format!("迁移自动备份失败，仍使用原数据目录：{e}"))?;
        {
            let mut active = state.db_path.write().map_err(|_| "无法锁定数据库路径")?;
            warning = vault_migration::migrate(&mut active, new_db, || {
                save_bootstrap_data_dir(Some(&target_path))
            })?;
        }
        state.refresh_db_settings();
    }

    let mut info = build_data_storage_info(&state);
    info.migration_warning = warning;
    let _ = app.emit("data-storage-changed", &info);
    if switch_mode == "use_existing" {
        let _ = app.emit("vault-locked", ());
    }
    Ok(info)
}

#[tauri::command]
fn open_data_directory(state: State<'_, AppState>) -> Result<(), String> {
    let dir = state
        .current_db_path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(default_app_data_dir);
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("打开数据目录失败: {e}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticLogStatusDto {
    verbose_logging: bool,
    log_dir: String,
    main_log_bytes: u64,
    passkey_log_bytes: u64,
    sync_busy: bool,
    last_sync_ms: u64,
    retry_secs: Option<u64>,
    sync_minutes: u64,
    unlocked: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportDiagnosticResultDto {
    cancelled: bool,
    path: Option<String>,
}

#[tauri::command]
async fn get_diagnostic_log_status(state: State<'_, AppState>) -> Result<DiagnosticLogStatusDto, String> {
    let log_dir = diag_log::current_log_dir();
    let main_log_bytes = diag_log::file_size_or_zero(&diag_log::main_log_path())
        + diag_log::file_size_or_zero(&diag_log::main_log_old_path());
    #[cfg(windows)]
    let passkey_log_bytes = {
        let (p_cur, p_old) = platform::windows::passkey_plugin::passkey_log_paths();
        diag_log::file_size_or_zero(&p_cur) + diag_log::file_size_or_zero(&p_old)
    };
    #[cfg(not(windows))]
    let passkey_log_bytes = 0;

    let pending = *state.sync_retry.lock().await;
    let session = state.session.lock().await.as_ref().map(|s| s.session_id);
    let sync_minutes = state.get_auto_sync_interval_mins();
    Ok(DiagnosticLogStatusDto {
        sync_busy: state.sync_in_flight.load(std::sync::atomic::Ordering::Relaxed),
        last_sync_ms: state.last_sync_success_ms.load(std::sync::atomic::Ordering::Relaxed),
        retry_secs: pending.filter(|r| Some(r.session) == session && sync_minutes > 0)
            .map(|r| r.due.saturating_duration_since(std::time::Instant::now()).as_secs()),
        sync_minutes,
        unlocked: session.is_some(),
        verbose_logging: state.verbose_logging.load(std::sync::atomic::Ordering::Relaxed),
        log_dir: log_dir.to_string_lossy().into_owned(),
        main_log_bytes,
        passkey_log_bytes,
    })
}

#[tauri::command]
fn set_verbose_logging(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let store = state.open_store()?;
    store
        .set_setting("desktop_verbose_logging", if enabled { "true" } else { "false" })
        .map_err(|e| e.to_string())?;
    state
        .verbose_logging
        .store(enabled, std::sync::atomic::Ordering::Relaxed);
    diag_log::set_verbose(enabled);
    diag_log::info(
        "diag",
        if enabled {
            "verbose debug logging enabled"
        } else {
            "verbose debug logging disabled"
        },
    );
    Ok(())
}

#[tauri::command]
fn open_log_directory() -> Result<(), String> {
    let dir = diag_log::current_log_dir();
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("打开日志目录失败: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
async fn export_diagnostic_report(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ExportDiagnosticResultDto, String> {
    #[cfg(windows)]
    let owner_hwnd = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = None;

    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let default_name = format!("LiteWarden_诊断报告_{stamp}.txt");

    #[cfg(windows)]
    let chosen_path = tokio::task::spawn_blocking(move || {
        pick_save_file_path(
            owner_hwnd,
            &default_name,
            "诊断报告 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0",
            "txt\0",
            "选择诊断报告保存位置\0",
        )
    })
    .await
    .map_err(|e| format!("打开文件保存对话框失败: {e}"))?;

    #[cfg(not(windows))]
    let chosen_path: Option<std::path::PathBuf> = {
        let _ = (owner_hwnd, default_name);
        return Err("当前平台暂不支持导出诊断报告".into());
    };

    let Some(target_path) = chosen_path else {
        return Ok(ExportDiagnosticResultDto {
            cancelled: true,
            path: None,
        });
    };

    let is_custom_dir = state
        .current_db_path()
        .parent()
        .map(|p| p != default_app_data_dir())
        .unwrap_or(false);
    let verbose = state.verbose_logging.load(std::sync::atomic::Ordering::Relaxed);

    #[cfg(windows)]
    let env_summary = {
        let elevated = platform::windows::window_probe::is_current_process_elevated();
        let msix = platform::windows::passkey_plugin::detect_msix_package_identity();
        let passkey_status = platform::windows::passkey_plugin::inspect_win11_passkey_environment(0);
        format!(
            "app_version: {}\nos: {} ({})\nprocess_elevated: {}\nmsix_package_identity: {}\nwebauthn_api_version: {}\npasskey_plugin_supported: {}\npasskey_plugin_registered: {}\npasskey_plugin_enabled: {}\ndata_dir_mode: {}\nverbose_logging: {}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            elevated,
            msix,
            passkey_status.webauthn_api_version,
            passkey_status.plugin_api_supported,
            passkey_status.plugin_registered,
            passkey_status.plugin_enabled,
            if is_custom_dir { "custom" } else { "default" },
            verbose,
        )
    };
    #[cfg(not(windows))]
    let env_summary = format!(
        "app_version: {}\nos: {} ({})\ndata_dir_mode: {}\nverbose_logging: {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        if is_custom_dir { "custom" } else { "default" },
        verbose,
    );

    let mut report = String::new();
    report.push_str("=== LiteWarden 诊断报告（已脱敏，不含密码库、账号、密码或密钥） ===\n");
    report.push_str(&format!(
        "generated_at: {}\n\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z")
    ));
    report.push_str("--- 环境摘要 ---\n");
    report.push_str(&env_summary);
    report.push_str(&format!("sync_interval_minutes: {}\nsync_busy: {}\n",
        state.get_auto_sync_interval_mins(), state.sync_in_flight.load(std::sync::atomic::Ordering::Relaxed)));
    report.push('\n');

    let mut append_section = |title: &str, path: &std::path::Path, max_bytes: usize| {
        report.push_str(&format!("--- {title} ---\n"));
        if let Some(text) = diag_log::read_tail_text(path, max_bytes) {
            report.push_str(&diag_log::report_summary(&text));
            #[cfg(windows)]
            for (time, status, _) in platform::windows::browser_popup::diagnostic_events(&text) {
                report.push_str(&format!("{time} {status}\n"));
            }
        } else {
            report.push_str("(无记录)\n");
        }
        report.push('\n');
    };

    append_section("主程序日志 (litewarden.log.old)", &diag_log::main_log_old_path(), 64 * 1024);
    append_section("主程序日志 (litewarden.log)", &diag_log::main_log_path(), 192 * 1024);
    append_section("自动更新日志 (litewarden-update.log)", &diag_log::update_log_path(), 32 * 1024);

    #[cfg(windows)]
    {
        let (p_cur, p_old) = platform::windows::passkey_plugin::passkey_log_paths();
        append_section("Passkey 提供程序日志 (litewarden-passkey.log.old)", &p_old, 32 * 1024);
        append_section("Passkey 提供程序日志 (litewarden-passkey.log)", &p_cur, 96 * 1024);
    }

    #[cfg(windows)]
    {
        let summary = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::task::spawn_blocking(diagnostics::windows_report),
        ).await.ok().and_then(Result::ok).flatten();
        report.push_str("--- 系统异常与运行轨迹（UTC，最近 30 天） ---\n");
        report.push_str(summary.as_deref().unwrap_or("系统诊断不可用，请查看 Windows 应用程序事件日志。\n"));
    }
    std::fs::write(&target_path, report.as_bytes())
        .map_err(|e| format!("写入诊断报告失败: {e}"))?;
    diag_log::info("diag", "diagnostic report exported");

    Ok(ExportDiagnosticResultDto {
        cancelled: false,
        path: Some(target_path.to_string_lossy().into_owned()),
    })
}

#[tauri::command]
fn log_frontend_event(level: String, tag: String, message: String) {
    let safe_tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    let tag_ref = if safe_tag.is_empty() {
        "frontend"
    } else {
        safe_tag.as_str()
    };
    if level == "error" { record_event(DiagnosticEvent::FrontendError); }
    let prefixed = format!("ui:{tag_ref}");
    match level.as_str() {
        "error" => diag_log::error(&prefixed, &message),
        "debug" => diag_log::debug(&prefixed, &message),
        _ => diag_log::warn(&prefixed, &message),
    }
}

use litewarden_core::network;

#[tauri::command]
async fn network_settings(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    change: Option<network::Permissions>,
    clear: bool,
) -> Result<network::Network, String> {
    if window.label() != "main" || state.session.lock().await.is_none() {
        return Err("请在主窗口解锁后操作".into());
    }
    network::configure(change, clear, |value| {
        state.open_store()?.set_setting(network::KEY, value).map_err(|e| e.to_string())
    })
}

#[tauri::command]
async fn exposure_range(window: tauri::WebviewWindow, state: State<'_, AppState>, prefix: String) -> Result<String, String> {
    if window.label() != "main" || state.session.lock().await.is_none() {
        return Err("请先解锁".into());
    }
    network::exposure(&prefix).await
}

#[tauri::command]
async fn check_app_update() -> Result<litewarden_core::api::LatestReleaseInfo, String> {
    litewarden_core::api::fetch_latest_github_release(
        "wuwei0727/LiteWarden",
        env!("CARGO_PKG_VERSION"),
    )
    .await
    .map_err(|e| {
        diag_log::warn("update", &format!("check_app_update failed: {e}"));
        e.to_string()
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateProgressDto {
    stage: String,
    percent: u8,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
}

#[tauri::command]
async fn download_and_install_update(
    app: tauri::AppHandle,
    url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<(), String> {
    let trimmed_name = asset_name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.contains(['/', '\\'])
        || trimmed_name.contains("..")
    {
        return Err("无效的安装包文件名".into());
    }
    if !trimmed_name.eq_ignore_ascii_case("LiteWarden_Setup.exe") {
        return Err("更新仅支持官方单文件安装器".into());
    }

    // Never trust a digest, path or file name supplied by the webview alone.
    let release = check_app_update().await?;
    let digest = release.asset_sha256.ok_or("发布页缺少 SHA-256，无法自动安装")?;
    if !release.has_update || release.asset_url.as_deref() != Some(url.as_str())
        || release.asset_name.as_deref() != Some(trimmed_name)
        || expected_sha256.as_deref() != Some(digest.as_str())
        || !trimmed_name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err("发布信息已变化，请重新检查更新".into());
    }
    let temp_dir = std::env::temp_dir().join("litewarden-update").join(uuid::Uuid::new_v4().to_string());
    let dest_path = temp_dir.join(trimmed_name);

    let _ = app.emit(
        "app-update-progress",
        UpdateProgressDto {
            stage: "downloading".into(),
            percent: 0,
            downloaded_bytes: 0,
            total_bytes: None,
        },
    );

    let mut last_emitted_pct: i16 = -1;
    let mut last_emitted_bytes: u64 = 0;
    let app_for_emit = app.clone();

    litewarden_core::api::download_release_asset(
        &url,
        &dest_path,
        expected_sha256.as_deref(),
        env!("CARGO_PKG_VERSION"),
        |downloaded, total| {
            let pct: u8 = match total {
                Some(t) if t > 0 => ((downloaded.saturating_mul(100)) / t).min(100) as u8,
                _ => 0,
            };
            let should_emit = i16::from(pct) != last_emitted_pct
                || downloaded.saturating_sub(last_emitted_bytes) >= 128 * 1024;
            if should_emit {
                last_emitted_pct = i16::from(pct);
                last_emitted_bytes = downloaded;
                let _ = app_for_emit.emit(
                    "app-update-progress",
                    UpdateProgressDto {
                        stage: "downloading".into(),
                        percent: pct,
                        downloaded_bytes: downloaded,
                        total_bytes: total,
                    },
                );
            }
        },
    )
    .await
    .map_err(|e| {
        diag_log::warn("update", &format!("download_release_asset failed: {e}"));
        e
    })?;

    let _ = app.emit(
        "app-update-progress",
        UpdateProgressDto {
            stage: "installing".into(),
            percent: 100,
            downloaded_bytes: 0,
            total_bytes: None,
        },
    );

    #[cfg(windows)]
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let current_pid = std::process::id();
        let escaped_path = dest_path.to_string_lossy().replace('\'', "''");

        let escaped_log = diag_log::update_log_path()
            .to_string_lossy()
            .replace('\'', "''");
        let escaped_name = trimmed_name.replace('\'', "''");
        // 安装失败兜底：无论成功与否都重新拉起已安装的 LiteWarden（失败时即为旧版本），
        // 并把每一步结果写入 logs/litewarden-update.log，便于诊断报告收集
        let ps_script = r#"
$ErrorActionPreference = 'Stop'
$log = '__LOG__'
$pkgPath = '__PATH__'
function W([string]$m) {
  try { Add-Content -LiteralPath $log -Value ('[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff') + '] ' + $m) -Encoding UTF8 } catch {}
}
$p = __PID__
for ($i = 0; $i -lt 40; $i++) {
  if (-not (Get-Process -Id $p -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 250
}
$ok = $false
try {
  W 'installing __NAME__'
  if ((Get-FileHash -LiteralPath $pkgPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne '__DIGEST__') { throw 'SHA-256 mismatch' }
  $installer = Start-Process -FilePath $pkgPath -ArgumentList '--update' -Verb RunAs -PassThru -Wait
  if (!$installer -or $installer.ExitCode -ne 0) { throw 'Setup failed or was cancelled' }
  $ok = $true
  W 'install succeeded'
} catch {
  W ('install failed: ' + $_.Exception.Message)
}
try {
  $pkg = Get-AppxPackage -Name 'com.litewarden.app' | Select-Object -First 1
  if ($pkg -and $pkg.PackageFamilyName) {
    Start-Process 'explorer.exe' ('shell:AppsFolder\' + $pkg.PackageFamilyName + '!LiteWardenApp')
    W ('relaunched version ' + $pkg.Version)
  } else {
    W 'package not found, cannot relaunch'
  }
} catch {
  W ('relaunch failed: ' + $_.Exception.Message)
}
if ($ok) { Remove-Item -LiteralPath $pkgPath -Force -ErrorAction SilentlyContinue }
"#
        .replace("__LOG__", &escaped_log)
        .replace("__PATH__", &escaped_path)
        .replace("__PID__", &current_pid.to_string())
        .replace("__NAME__", &escaped_name)
        .replace("__DIGEST__", &digest);

        let utf16_bytes: Vec<u8> = ps_script
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let encoded = BASE64.encode(&utf16_bytes);

        std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("启动更新安装程序失败: {e}"))?;

        diag_log::info("update", &format!("updater launched for {trimmed_name}, exiting app"));
        record_event(DiagnosticEvent::UpdateExit);
        request_app_exit(&app);
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = dest_path;
        Err("当前平台暂不支持应用内自动安装更新".into())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HotkeyStatusDto {
    registered: bool,
    shortcut: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoTypeSettingsDto {
    browser_popup: state::BrowserPopupSettings,
    hide_on_blur: bool,
    tab_delay_ms: u64,
    char_delay_ms: u64,
    default_sequence: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SecuritySettingsDto {
    /// "idle" | "system_lock_only"
    auto_lock_mode: String,
    auto_lock_minutes: u64,
    clipboard_clear_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncSettingsDto {
    /// 自动同步间隔（分钟；0 = 仅手动）
    interval_mins: u64,
}

/// 若已解锁且开启了自动同步，且距离上次同步超过 min_stale_secs 秒，则静默拉取最新云端数据
fn spawn_silent_sync_if_stale(app: tauri::AppHandle, min_stale_secs: i64) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        if state.get_auto_sync_interval_mins() == 0 {
            return;
        }
        let pending = *state.sync_retry.lock().await;
        let should_sync = {
            let guard = state.session.lock().await;
            let Some(session) = guard.as_ref() else {
                return;
            };
            if pending.is_some_and(|task| task.session == session.session_id) {
                return;
            }
            match session
                .meta
                .synced_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            {
                Some(dt) => {
                    let elapsed = chrono::Utc::now()
                        .signed_duration_since(dt.with_timezone(&chrono::Utc))
                        .num_seconds();
                    elapsed >= min_stale_secs
                }
                None => true,
            }
        };
        if !should_sync {
            return;
        }

        let _ = app.emit("vault-sync-started", ());
        match sync_recovery::sync(&state).await {
            Ok(snapshot) => {
                diag_log::debug("sync", &format!("auto-sync ok ciphers={}", snapshot.ciphers.len()));
                let _ = app.emit("vault-synced", snapshot);
            }
            Err(err) => {
                diag_log::warn("sync", &format!("auto-sync failed: {err}"));
                let _ = app.emit("vault-sync-error", err);
            }
        }
    });
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuickAccessContextDto {
    code_sites: HashMap<String, &'static str>,
    target_generation: u64,
    target_pending: bool,
    registrations: Vec<(String, String)>,
    status: String,
    email: Option<String>,
    server_url: Option<String>,
    target: Option<TargetWindowInfo>,
    ranked: Vec<RankedCandidate>,
    ciphers: Vec<VaultCipher>,
    hotkey_registered: bool,
    hotkey_label: String,
    hide_on_blur: bool,
    pin_enabled: bool,
    pin_remaining_attempts: u32,
    winhello_available: bool,
    winhello_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuickFillResultDto {
    completed: bool,
    aborted_by_user: bool,
    message: String,
}

#[tauri::command]
async fn get_app_status(state: State<'_, AppState>) -> Result<AppStatusDto, String> {
    let pin_status = state.get_pin_status();
    let wh_status = state.get_winhello_status();
    let guard = state.session.lock().await;
    if let Some(session) = guard.as_ref() {
        return Ok(AppStatusDto {
            status: "unlocked".into(),
            email: Some(session.meta.email.clone()),
            server_url: Some(session.meta.server_url.clone()),
            synced_at: session.meta.synced_at.clone(),
            pin_enabled: pin_status.enabled,
            pin_remaining_attempts: pin_status.remaining_attempts,
            winhello_available: wh_status.available,
            winhello_enabled: wh_status.enabled,
            snapshot: Some(session.snapshot.clone()),
        });
    }
    drop(guard);

    let store = state.open_store()?;
    if let Some(meta) = store.load_meta().map_err(|e| e.to_string())? {
        return Ok(AppStatusDto {
            status: "locked".into(),
            email: Some(meta.email),
            server_url: Some(meta.server_url),
            synced_at: meta.synced_at,
            pin_enabled: pin_status.enabled,
            pin_remaining_attempts: pin_status.remaining_attempts,
            winhello_available: wh_status.available,
            winhello_enabled: wh_status.enabled,
            snapshot: None,
        });
    }

    Ok(AppStatusDto {
        status: "logged_out".into(),
        email: None,
        server_url: None,
        synced_at: None,
        pin_enabled: false,
        pin_remaining_attempts: 0,
        winhello_available: wh_status.available,
        winhello_enabled: false,
        snapshot: None,
    })
}

#[tauri::command]
async fn login_vault(
    state: State<'_, AppState>,
    req: LoginRequestDto,
) -> Result<LoginResultDto, String> {
    state.touch_activity();
    perform_login(&state, req).await
}

#[tauri::command]
async fn login_vault_api_key(
    state: State<'_, AppState>,
    req: LoginApiKeyRequestDto,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    perform_login_api_key(&state, req).await
}

async fn finish_vault_unlock(app: &tauri::AppHandle, window: &tauri::WebviewWindow) {
    #[cfg(windows)]
    platform::windows::browser_popup::finish_unlock(window);
    #[cfg(windows)]
    if window.label() == "quick-access" {
        let state = app.state::<AppState>();
        let (generation, pending, previous, _) = state.capture_snapshot();
        if !pending && let Some(previous) = previous {
            let refreshed = quick_hotkey::inspect(previous.hwnd, previous.pid).await.ok().flatten();
            state.finish_capture(generation, refreshed, 0);
        }
    }
    #[cfg(windows)]
    {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            if let Ok(creds) = state::collect_plugin_passkey_metadata(&state).await {
                let _ = platform::windows::passkey_plugin::sync_win11_passkey_credentials(&creds);
            }
        });
    }
    #[cfg(not(windows))]
    let _ = window;
    let _ = app.emit("vault-unlocked", ());
}

#[tauri::command]
async fn unlock_vault(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    master_password: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let res = perform_unlock(&state, master_password).await?;
    finish_vault_unlock(&app, &window).await;
    spawn_silent_sync_if_stale(app.clone(), 120);
    Ok(res)
}

#[tauri::command]
async fn unlock_vault_with_pin(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    pin: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let res = perform_unlock_with_pin(&state, pin).await;
    let _ = app.emit("pin-status-changed", state.get_pin_status());
    if res.is_ok() {
        finish_vault_unlock(&app, &window).await;
        spawn_silent_sync_if_stale(app.clone(), 120);
    }
    res
}

#[tauri::command]
fn get_winhello_status(state: State<'_, AppState>) -> WinHelloStatusDto {
    state.get_winhello_status()
}

#[tauri::command]
async fn enable_winhello(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    master_password: String,
) -> Result<WinHelloStatusDto, String> {
    #[cfg(windows)]
    let parent_hwnd = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let parent_hwnd = {
        let _ = window;
        0isize
    };
    let dto = perform_enable_winhello(&state, master_password, parent_hwnd).await?;
    let _ = app.emit("winhello-status-changed", &dto);
    Ok(dto)
}

#[tauri::command]
fn disable_winhello(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<WinHelloStatusDto, String> {
    state.clear_winhello()?;
    let dto = state.get_winhello_status();
    let _ = app.emit("winhello-status-changed", &dto);
    Ok(dto)
}

#[tauri::command]
async fn unlock_vault_with_winhello(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    #[cfg(windows)]
    let parent_hwnd = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let parent_hwnd = {
        let _ = window;
        0isize
    };
    let res = perform_unlock_with_winhello(&state, parent_hwnd).await?;
    finish_vault_unlock(&app, &window).await;
    spawn_silent_sync_if_stale(app.clone(), 120);
    Ok(res)
}

#[tauri::command]
fn get_sync_settings(state: State<'_, AppState>) -> SyncSettingsDto {
    SyncSettingsDto {
        interval_mins: state.get_auto_sync_interval_mins(),
    }
}

#[tauri::command]
fn set_sync_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    interval_mins: u64,
) -> Result<SyncSettingsDto, String> {
    state.set_auto_sync_interval_mins(interval_mins)?;
    let dto = SyncSettingsDto {
        interval_mins: state.get_auto_sync_interval_mins(),
    };
    let _ = app.emit("sync-settings-changed", &dto);
    Ok(dto)
}

#[cfg(windows)]
const ADMIN_PREFERENCE: &str = if cfg!(debug_assertions) { "dev_run_as_admin" } else { "desktop_run_as_admin" };
#[cfg(windows)]
const ADMIN_AUTOSTART: &str = if cfg!(debug_assertions) { "dev_autostart_admin" } else { "desktop_autostart_admin" };

#[tauri::command]
fn get_desktop_behavior(state: State<'_, AppState>) -> DesktopBehaviorDto {
    #[cfg(windows)]
    let autostart_enabled = platform::windows::autostart::is_autostart_enabled()
        || state
            .open_store()
            .ok()
            .and_then(|s| s.get_setting(ADMIN_AUTOSTART).ok().flatten())
            .map(|v| v == "true")
            .unwrap_or(false)
            && platform::windows::admin_task::is_admin_task_installed();
    #[cfg(not(windows))]
    let autostart_enabled = false;
    DesktopBehaviorDto {
        close_to_tray: state.get_close_to_tray(),
        autostart_enabled,
    }
}

#[tauri::command]
fn set_desktop_behavior(
    state: State<'_, AppState>,
    close_to_tray: Option<bool>,
    autostart_enabled: Option<bool>,
) -> Result<DesktopBehaviorDto, String> {
    if let Some(v) = close_to_tray {
        state.set_close_to_tray(v)?;
    }
    if let Some(v) = autostart_enabled {
        #[cfg(windows)]
        {
            let prefer_admin = state
                .open_store()
                .ok()
                .and_then(|s| s.get_setting(ADMIN_PREFERENCE).ok().flatten())
                .map(|s| s == "true")
                .unwrap_or(false);
            if prefer_admin && platform::windows::admin_task::is_admin_task_installed() {
                platform::windows::admin_task::install_admin_tasks(v)?;
                if let Ok(store) = state.open_store() {
                    let _ = store.set_setting(
                        ADMIN_AUTOSTART,
                        if v { "true" } else { "false" },
                    );
                }
            } else {
                platform::windows::autostart::set_autostart_enabled(v)?;
                if let Ok(store) = state.open_store() {
                    let _ = store.set_setting(ADMIN_AUTOSTART, "false");
                }
            }
        }
        #[cfg(not(windows))]
        let _ = v;
    }
    Ok(get_desktop_behavior(state))
}

#[tauri::command]
fn get_pin_status(state: State<'_, AppState>) -> PinStatusDto {
    state.get_pin_status()
}

#[tauri::command]
async fn set_pin(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    pin: String,
    policy: PinPolicy,
) -> Result<PinStatusDto, String> {
    let dto = perform_set_pin(&state, master_password, pin, policy).await?;
    let _ = app.emit("pin-status-changed", &dto);
    Ok(dto)
}

#[tauri::command]
fn update_pin_policy(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    policy: PinPolicy,
) -> Result<PinStatusDto, String> {
    let dto = perform_update_pin_policy(&state, policy)?;
    let _ = app.emit("pin-status-changed", &dto);
    Ok(dto)
}

#[tauri::command]
fn clear_pin(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<PinStatusDto, String> {
    state.clear_pin()?;
    let dto = state.get_pin_status();
    let _ = app.emit("pin-status-changed", &dto);
    Ok(dto)
}

#[tauri::command]
async fn sync_vault(
    state: State<'_, AppState>,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    record_event(DiagnosticEvent::SyncRequested);
    const MANUAL_SYNC_COOLDOWN_MS: u64 = 10_000;
    let last_ms = state
        .last_sync_success_ms
        .load(std::sync::atomic::Ordering::SeqCst);
    if last_ms > 0 {
        let elapsed = state::now_millis_u64().saturating_sub(last_ms);
        if elapsed < MANUAL_SYNC_COOLDOWN_MS {
            let wait_secs = ((MANUAL_SYNC_COOLDOWN_MS - elapsed) + 999) / 1000;
            return Err(format!("刚刚已同步过，请 {wait_secs} 秒后再试"));
        }
    }
    match sync_recovery::sync(&state).await {
        Ok(snapshot) => {
            diag_log::debug("sync", &format!("manual-sync ok ciphers={}", snapshot.ciphers.len()));
            Ok(snapshot)
        }
        Err(err) => {
            diag_log::warn("sync", &format!("manual-sync failed: {err}"));
            Err(err)
        }
    }
}

#[tauri::command]
async fn create_cipher(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    input: CipherWriteInput,
) -> Result<CipherMutationResultDto, String> {
    state.touch_activity();
    let res = perform_create_cipher(&state, input).await?;
    let _ = app.emit("vault-synced", &res.snapshot);
    Ok(res)
}

#[tauri::command]
async fn update_cipher(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
    input: CipherWriteInput,
    revision: Option<String>,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_update_cipher(&state, cipher_id, input, revision.as_deref().unwrap_or_default(), None).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn change_vault_metadata(
    window: tauri::WebviewWindow, app: tauri::AppHandle, state: State<'_, AppState>,
    targets: Vec<state::MetadataTarget>, action: state::MetadataAction,
) -> Result<state::MetadataResult, String> {
    if window.label() != "main" { return Err("仅允许在主窗口管理条目".into()); }
    if targets.iter().any(|t| t.revision.is_none()) { return Err("条目缺少版本，请先同步".into()); }
    state.touch_activity();
    let result = state::change_metadata(&state, targets, action).await?;
    let _ = app.emit("vault-synced", &result.snapshot);
    Ok(result)
}

#[tauri::command]
async fn toggle_cipher_favorite(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
    favorite: bool,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_toggle_cipher_favorite(&state, cipher_id, favorite).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn soft_delete_cipher(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_soft_delete_cipher(&state, cipher_id).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn restore_cipher(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_restore_cipher(&state, cipher_id).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn permanent_delete_cipher(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_permanent_delete_cipher(&state, cipher_id).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn create_folder(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    name: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_create_folder(&state, name).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn rename_folder(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    name: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_rename_folder(&state, folder_id, name).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn delete_folder(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = perform_delete_folder(&state, folder_id).await?;
    let _ = app.emit("vault-synced", &snapshot);
    Ok(snapshot)
}

fn clear_quick_access(app: &tauri::AppHandle) {
    #[cfg(windows)]
    platform::windows::browser_popup::cancel_unlock();
    if let Some(qa) = app.get_webview_window("quick-access") {
        let _ = qa.hide();
        let _ = app.emit_to("quick-access", "vault-locked", ());
    }
    let _ = app.emit_to("login-save", "vault-locked", ());
}

#[tauri::command]
async fn lock_vault(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    *guard = None; // SymmetricKey 触发 ZeroizeOnDrop，自动擦除内存密钥
    drop(guard);
    record_event(DiagnosticEvent::VaultLocked);
    clear_quick_access(&app);
    Ok(())
}

#[tauri::command]
async fn logout_vault(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    *guard = None;
    drop(guard);
    clear_quick_access(&app);

    let _ = state.clear_pin();
    let _ = state.clear_winhello();
    let store = state.open_store()?;
    let _ = network::configure(None, true, |_| Ok(()));
    store.clear_account().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn get_win11_passkey_status(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let passkey_count = {
        let guard = state.session.lock().await;
        guard
            .as_ref()
            .map(|s| {
                s.snapshot
                    .ciphers
                    .iter()
                    .filter(|c| !c.deleted)
                    .map(|c| c.passkeys.len())
                    .sum::<usize>()
            })
            .unwrap_or(0)
    };
    #[cfg(windows)]
    {
        let status = platform::windows::passkey_plugin::inspect_win11_passkey_environment(passkey_count);
        serde_json::to_value(status).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Ok(serde_json::json!({
            "webauthnApiVersion": 0,
            "pluginApiSupported": false,
            "hasPackageIdentity": false,
            "isPackagedMsix": false,
            "systemRegistrationReady": false,
            "pluginRegistered": false,
            "pluginEnabled": false,
            "vaultPasskeyCount": passkey_count,
            "skipUvWhenUnlocked": false,
            "statusLabel": "非 Windows 平台",
            "detail": "当前平台不使用 Win11 Passkey 插件接口。"
        }))
    }
}

#[tauri::command]
async fn register_win11_passkey_plugin(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        let msg = platform::windows::passkey_plugin::register_win11_passkey_plugin()?;
        let mut synced = 0usize;
        if let Ok(creds) = state::collect_plugin_passkey_metadata(&state).await {
            if let Ok(n) = platform::windows::passkey_plugin::sync_win11_passkey_credentials(&creds) {
                synced = n;
            }
        }
        let passkey_count = {
            let guard = state.session.lock().await;
            guard
                .as_ref()
                .map(|s| {
                    s.snapshot
                        .ciphers
                        .iter()
                        .filter(|c| !c.deleted)
                        .map(|c| c.passkeys.len())
                        .sum::<usize>()
                })
                .unwrap_or(0)
        };
        let status = platform::windows::passkey_plugin::inspect_win11_passkey_environment(passkey_count);
        Ok(serde_json::json!({
            "message": format!("{msg}（已同步 {synced} 个通行密钥到系统自动填充列表）"),
            "status": status
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("仅支持 Windows 11 24H2+ 平台".into())
    }
}

#[tauri::command]
async fn unregister_win11_passkey_plugin(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        platform::windows::passkey_plugin::unregister_win11_passkey_plugin()?;
        let passkey_count = {
            let guard = state.session.lock().await;
            guard
                .as_ref()
                .map(|s| {
                    s.snapshot
                        .ciphers
                        .iter()
                        .filter(|c| !c.deleted)
                        .map(|c| c.passkeys.len())
                        .sum::<usize>()
                })
                .unwrap_or(0)
        };
        let status = platform::windows::passkey_plugin::inspect_win11_passkey_environment(passkey_count);
        Ok(serde_json::json!({
            "message": "已取消 LiteWarden 的系统 Passkey 提供程序注册",
            "status": status
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("仅支持 Windows 11 24H2+ 平台".into())
    }
}

#[tauri::command]
async fn sync_win11_passkey_credentials(state: State<'_, AppState>) -> Result<usize, String> {
    #[cfg(windows)]
    {
        let creds = state::collect_plugin_passkey_metadata(&state).await?;
        platform::windows::passkey_plugin::sync_win11_passkey_credentials(&creds)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Ok(0)
    }
}

#[tauri::command]
async fn provision_win11_passkey_identity(state: State<'_, AppState>) -> Result<String, String> {
    #[cfg(windows)]
    {
        let data_dir = state
            .current_db_path()
            .parent()
            .ok_or_else(|| "无法解析应用数据目录".to_string())?
            .to_path_buf();
        tokio::task::spawn_blocking(move || {
            platform::windows::passkey_plugin::provision_local_passkey_identity(&data_dir)
        })
        .await
        .map_err(|e| format!("后台配置任务异常: {e}"))?
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("仅支持 Windows 11 平台".into())
    }
}

#[tauri::command]
async fn remove_win11_passkey_identity(state: State<'_, AppState>) -> Result<String, String> {
    #[cfg(windows)]
    {
        let data_dir = state
            .current_db_path()
            .parent()
            .ok_or_else(|| "无法解析应用数据目录".to_string())?
            .to_path_buf();
        tokio::task::spawn_blocking(move || {
            platform::windows::passkey_plugin::remove_local_passkey_identity(&data_dir)
        })
        .await
        .map_err(|e| format!("移除本机包身份任务异常: {e}"))?
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("仅支持 Windows 11 平台".into())
    }
}

#[tauri::command]
async fn uninstall_app_and_certs(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        platform::windows::passkey_plugin::launch_uninstall_app_and_certs()?;
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            app.exit(0);
        });
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("仅支持 Windows 平台".into())
    }
}

#[tauri::command]
fn open_windows_developer_settings() -> Result<(), String> {
    #[cfg(windows)]
    {
        platform::windows::passkey_plugin::open_windows_developer_settings()
    }
    #[cfg(not(windows))]
    {
        Err("仅支持 Windows 平台".into())
    }
}

#[tauri::command]
fn open_windows_passkey_settings() -> Result<(), String> {
    #[cfg(windows)]
    {
        platform::windows::passkey_plugin::open_windows_passkey_settings()
    }
    #[cfg(not(windows))]
    {
        Err("仅支持 Windows 平台".into())
    }
}

#[tauri::command]
fn set_win11_passkey_skip_uv(state: State<'_, AppState>, skip: bool) -> Result<bool, String> {
    let store = state.open_store()?;
    store
        .set_setting("passkey_skip_uv_when_unlocked", if skip { "true" } else { "false" })
        .map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        platform::windows::passkey_plugin::set_skip_uv_when_unlocked(skip);
    }
    Ok(skip)
}

#[tauri::command]
async fn self_test_cipher_passkey(
    state: State<'_, AppState>,
    cipher_id: String,
    credential_id: String,
) -> Result<PasskeySelfTestResult, String> {
    state.touch_activity();
    perform_self_test_cipher_passkey(&state, cipher_id, credential_id).await
}

#[tauri::command]
async fn delete_cipher_passkey(
    state: State<'_, AppState>,
    cipher_id: String,
    credential_id: String,
) -> Result<litewarden_core::models::VaultSnapshot, String> {
    state.touch_activity();
    let snapshot = state::perform_delete_cipher_passkey(&state, cipher_id, credential_id).await?;
    #[cfg(windows)]
    {
        if let Ok(creds) = state::collect_plugin_passkey_metadata(&state).await {
            let _ = platform::windows::passkey_plugin::sync_win11_passkey_credentials(&creds);
        }
    }
    Ok(snapshot)
}

#[tauri::command]
fn get_totp(secret: String) -> Result<TotpCode, String> {
    generate_totp_now(&secret).map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_screen_totp_qr(window: tauri::WebviewWindow) -> Result<String, String> {
    #[cfg(windows)]
    {
        if !matches!(window.label(), "main" | "quick-access") {
            return Err("请在条目编辑器中使用截屏识别".into());
        }
        tokio::task::spawn_blocking(move || {
            platform::windows::qr_scan::capture_virtual_screen_totp_qr(window.app_handle())
        })
        .await
        .map_err(|e| format!("截屏扫码任务异常: {e}"))?
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        Err("当前平台暂不支持截屏识别二维码".into())
    }
}

#[tauri::command]
fn decode_totp_qr_luma(width: usize, height: usize, luma_base64: String) -> Result<String, String> {
    #[cfg(windows)]
    {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(luma_base64.trim())
            .map_err(|e| format!("图像数据解码失败: {e}"))?;
        platform::windows::qr_scan::decode_totp_qr_from_luma(width, height, &bytes)
    }
    #[cfg(not(windows))]
    {
        let _ = (width, height, luma_base64);
        Err("当前平台暂不支持图像二维码解码".into())
    }
}

#[tauri::command]
async fn read_clipboard_totp_qr() -> Result<String, String> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(platform::windows::qr_scan::read_clipboard_totp_qr)
            .await
            .map_err(|e| format!("剪贴板识别任务异常: {e}"))?
    }
    #[cfg(not(windows))]
    {
        Err("当前平台暂不支持剪贴板二维码识别".into())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportBackupResultDto {
    cancelled: bool,
    path: Option<String>,
    item_count: usize,
    folder_count: usize,
}

#[cfg(windows)]
fn pick_file_dialog_path(
    owner_hwnd: Option<isize>,
    default_name: &str,
    filter_spec: &str,
    def_ext_str: &str,
    dialog_title: &str,
    is_save: bool,
) -> Option<std::path::PathBuf> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let mut file_buf: Vec<u16> = default_name.encode_utf16().collect();
    file_buf.resize(1024, 0);

    let filter: Vec<u16> = filter_spec.encode_utf16().collect();
    let def_ext: Vec<u16> = def_ext_str.encode_utf16().collect();
    let title: Vec<u16> = dialog_title.encode_utf16().collect();

    let flags = if is_save {
        OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
    } else {
        OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
    };

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner_hwnd
            .map(|h| HWND(h as *mut std::ffi::c_void))
            .unwrap_or_default(),
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        lpstrDefExt: PCWSTR(def_ext.as_ptr()),
        Flags: flags,
        ..Default::default()
    };

    let ok = unsafe {
        if is_save {
            GetSaveFileNameW(&mut ofn).as_bool()
        } else {
            GetOpenFileNameW(&mut ofn).as_bool()
        }
    };
    if !ok {
        return None;
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path_str = String::from_utf16_lossy(&file_buf[..len]);
    if path_str.trim().is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(path_str))
    }
}

#[cfg(windows)]
fn pick_save_file_path(
    owner_hwnd: Option<isize>,
    default_name: &str,
    filter_spec: &str,
    def_ext_str: &str,
    dialog_title: &str,
) -> Option<std::path::PathBuf> {
    pick_file_dialog_path(
        owner_hwnd,
        default_name,
        filter_spec,
        def_ext_str,
        dialog_title,
        true,
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportPreviewItemDto {
    name: String,
    username: Option<String>,
    primary_uri: Option<String>,
    cipher_type: u8,
    has_password: bool,
    has_totp: bool,
    is_duplicate: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportPreviewDto {
    cancelled: bool,
    file_path: Option<String>,
    detected_format: Option<litewarden_core::import::ImportFormat>,
    total_count: usize,
    duplicate_count: usize,
    items: Vec<ImportPreviewItemDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportProgressDto {
    done: usize,
    total: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportExecutionResultDto {
    imported_count: usize,
    skipped_count: usize,
    failed_count: usize,
    first_error: Option<String>,
}

#[tauri::command]
async fn pick_and_preview_import_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ImportPreviewDto, String> {
    #[cfg(windows)]
    let owner_hwnd = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = None;

    #[cfg(windows)]
    let chosen_path = tokio::task::spawn_blocking(move || {
        pick_file_dialog_path(
            owner_hwnd,
            "",
            "密码导入文件 (*.csv;*.json)\0*.csv;*.json\0CSV 文件 (*.csv)\0*.csv\0JSON 文件 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0\0",
            "csv\0",
            "选择要导入的密码文件\0",
            false,
        )
    })
    .await
    .map_err(|e| format!("打开文件选择框失败: {e}"))?;

    #[cfg(not(windows))]
    let chosen_path: Option<std::path::PathBuf> = {
        let _ = owner_hwnd;
        return Err("当前平台暂不支持文件导入".into());
    };

    let Some(path) = chosen_path else {
        return Ok(ImportPreviewDto {
            cancelled: true,
            file_path: None,
            detected_format: None,
            total_count: 0,
            duplicate_count: 0,
            items: vec![],
        });
    };

    let existing_ciphers = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().ok_or_else(|| "请先解锁密码库后再导入".to_string())?;
        session.snapshot.ciphers.clone()
    };

    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("读取导入文件失败（请确认文件为 UTF-8 编码）: {e}"))?;
    let parsed = litewarden_core::import::parse_import_content(&raw, &existing_ciphers)
        .map_err(|e| e.to_string())?;

    let duplicate_count = parsed.entries.iter().filter(|e| e.is_duplicate).count();
    let total_count = parsed.entries.len();
    let items = parsed
        .entries
        .iter()
        .take(100)
        .map(|e| ImportPreviewItemDto {
            name: e.input.name.clone(),
            username: e.input.username.clone(),
            primary_uri: e.primary_uri.clone(),
            cipher_type: e.input.cipher_type,
            has_password: e
                .input
                .password
                .as_deref()
                .map(|p| !p.is_empty())
                .unwrap_or(false),
            has_totp: e.input.totp_secret.is_some(),
            is_duplicate: e.is_duplicate,
        })
        .collect();

    Ok(ImportPreviewDto {
        cancelled: false,
        file_path: Some(path.to_string_lossy().into_owned()),
        detected_format: Some(parsed.format),
        total_count,
        duplicate_count,
        items,
    })
}

#[tauri::command]
async fn execute_vault_import(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_path: String,
    folder_id: Option<String>,
    skip_duplicates: bool,
) -> Result<ImportExecutionResultDto, String> {
    let existing_ciphers = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().ok_or_else(|| "请先解锁密码库后再导入".to_string())?;
        session.snapshot.ciphers.clone()
    };

    let raw = std::fs::read_to_string(&file_path)
        .map_err(|e| format!("读取导入文件失败: {e}"))?;
    let parsed = litewarden_core::import::parse_import_content(&raw, &existing_ciphers)
        .map_err(|e| e.to_string())?;

    let target_folder = folder_id.filter(|s| !s.trim().is_empty());
    let mut skipped_count = 0usize;
    let mut inputs = Vec::with_capacity(parsed.entries.len());

    for mut entry in parsed.entries {
        if skip_duplicates && entry.is_duplicate {
            skipped_count += 1;
            continue;
        }
        entry.input.folder_id = target_folder.clone();
        inputs.push(entry.input);
    }

    let app_for_emit = app.clone();
    let outcome = perform_batch_import_ciphers(&state, inputs, None, |done, total| {
        if done == total || done % 3 == 0 {
            let _ = app_for_emit.emit("vault-import-progress", ImportProgressDto { done, total });
        }
    })
    .await?;

    if let Some(snapshot) = outcome.snapshot {
        let _ = app.emit("vault-synced", &snapshot);
    }

    diag_log::info(
        "import",
        &format!(
            "imported={} skipped={} failed={}",
            outcome.imported_count, skipped_count, outcome.failed_count
        ),
    );

    Ok(ImportExecutionResultDto {
        imported_count: outcome.imported_count,
        skipped_count,
        failed_count: outcome.failed_count,
        first_error: outcome.first_error,
    })
}

#[cfg(windows)]
fn pick_export_save_path(owner_hwnd: Option<isize>, is_csv: bool, default_name: &str) -> Option<std::path::PathBuf> {
    let filter_spec = if is_csv {
        "CSV 备份文件 (*.csv)\0*.csv\0所有文件 (*.*)\0*.*\0\0"
    } else {
        "Bitwarden 备份文件 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0\0"
    };
    let def_ext = if is_csv { "csv\0" } else { "json\0" };
    pick_save_file_path(
        owner_hwnd,
        default_name,
        filter_spec,
        def_ext,
        "选择密码库备份保存位置\0",
    )
}

async fn verify_export_password(
    meta_clone: litewarden_core::store::StoredAccountMeta,
    master_pwd_clone: String,
) -> Result<(), String> {
    let kdf_cfg = match meta_clone.kdf {
        0 => litewarden_core::crypto::KdfConfig::Pbkdf2Sha256 {
            iterations: meta_clone.kdf_iterations.max(100_000),
        },
        1 => litewarden_core::crypto::KdfConfig::Argon2id {
            iterations: meta_clone.kdf_iterations.max(1),
            memory_mib: meta_clone.kdf_memory.unwrap_or(64),
            parallelism: meta_clone.kdf_parallelism.unwrap_or(4),
        },
        other => return Err(format!("不支持的 KDF 类型: {other}")),
    };
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mk = derive_master_key(&meta_clone.email, &master_pwd_clone, kdf_cfg)
            .map_err(|e| format!("密钥派生失败: {e}"))?;
        decrypt_user_key(&meta_clone.protected_key, &mk)
            .map_err(|_| "主密码验证失败，请检查主密码是否正确".to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| format!("验证任务异常: {e}"))??;

    Ok(())
}

#[tauri::command]
async fn export_vault_backup(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    format: ExportFormat,
    backup_password: Option<String>,
    include_deleted: Option<bool>,
) -> Result<ExportBackupResultDto, String> {
    if master_password.is_empty() {
        return Err("请输入主密码以验证身份".into());
    }
    state.touch_activity();

    let (meta, snapshot) = {
        let guard = state.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| "密码库尚未解锁，请先解锁后再导出".to_string())?;
        (session.meta.clone(), session.snapshot.clone())
    };

    // 离线验证主密码正确性（防止他人趁未锁屏导出数据）
    verify_export_password(meta, master_password.clone()).await?;
    let backup_profile = snapshot.profile.clone();
    let effective_backup_pwd = backup_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&master_password)
        .to_string();

    let inc_del = include_deleted.unwrap_or(false);
    let export_out = tokio::task::spawn_blocking(move || {
        build_vault_export(&snapshot, format, Some(&effective_backup_pwd), inc_del)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("生成备份内容异常: {e}"))??;

    let date_tag = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let (is_csv, default_name) = match format {
        ExportFormat::EncryptedJson => (false, format!("litewarden-encrypted-backup-{date_tag}.json")),
        ExportFormat::PlainJson => (false, format!("litewarden-plain-backup-{date_tag}.json")),
        ExportFormat::PlainCsv => (true, format!("litewarden-plain-backup-{date_tag}.csv")),
    };

    #[cfg(windows)]
    let chosen_path = {
        let owner_hwnd = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize);
        tokio::task::spawn_blocking(move || pick_export_save_path(owner_hwnd, is_csv, &default_name))
            .await
            .map_err(|e| format!("打开保存对话框异常: {e}"))?
    };

    #[cfg(not(windows))]
    let chosen_path: Option<std::path::PathBuf> = {
        let _ = (app, is_csv, default_name);
        return Err("当前平台暂不支持导出对话框".into());
    };

    let Some(save_path) = chosen_path else {
        return Ok(ExportBackupResultDto {
            cancelled: true,
            path: None,
            item_count: export_out.item_count,
            folder_count: export_out.folder_count,
        });
    };

    std::fs::write(&save_path, export_out.content.as_bytes())
        .map_err(|e| format!("写入备份文件失败: {e}"))?;

    if format == ExportFormat::EncryptedJson {
        backups::mark_manual(&state, &backup_profile).await;
    }
    Ok(ExportBackupResultDto {
        cancelled: false,
        path: Some(save_path.to_string_lossy().to_string()),
        item_count: export_out.item_count,
        folder_count: export_out.folder_count,
    })
}

#[tauri::command]
fn generate_password_cmd(options: PasswordOptions) -> String {
    generate_password(&options)
}

#[tauri::command]
fn generate_passphrase_cmd(options: PassphraseOptions) -> String {
    generate_passphrase(&options)
}

#[tauri::command]
fn generate_pin_cmd(options: PinOptions) -> String {
    generate_pin(&options)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DdgConfigDto {
    configured: bool,
    username: String,
}

#[tauri::command]
fn duckduckgo_get_config(state: State<'_, AppState>) -> Result<DdgConfigDto, String> {
    let store = state.open_store()?;
    let configured = ddg_credentials::load(&store)?.is_some();
    let username = store
        .get_setting("ddg_email_username")
        .map_err(|e| format!("读取 DuckDuckGo 用户名失败: {e}"))?
        .unwrap_or_default();
    Ok(DdgConfigDto {
        configured,
        username,
    })
}

#[tauri::command]
fn duckduckgo_save_token(
    state: State<'_, AppState>,
    username: Option<String>,
    token: String,
) -> Result<DdgConfigDto, String> {
    let token = zeroize::Zeroizing::new(token);
    let clean_token = normalize_ddg_token(&token).map(zeroize::Zeroizing::new).map_err(|e| {
        if e.contains("请先配置") {
            "Token 不能为空".to_string()
        } else {
            e
        }
    })?;
    let clean_user = username
        .unwrap_or_default()
        .trim()
        .trim_end_matches("@duck.com")
        .trim()
        .to_string();
    let store = state.open_store()?;
    ddg_credentials::save(&store, &clean_user, &clean_token)?;
    Ok(DdgConfigDto {
        configured: true,
        username: clean_user,
    })
}

#[tauri::command]
fn duckduckgo_clear_config(state: State<'_, AppState>) -> Result<(), String> {
    let store = state.open_store()?;
    ddg_credentials::clear(&store)
}

#[tauri::command]
async fn duckduckgo_request_otp_cmd(username: String) -> Result<String, String> {
    duckduckgo_request_otp(&username).await
}

#[tauri::command]
async fn duckduckgo_verify_otp_cmd(
    state: State<'_, AppState>,
    username: String,
    otp: String,
) -> Result<DdgConfigDto, String> {
    let (clean_user, clean_token) = duckduckgo_verify_otp(&username, &otp).await?;
    let clean_token = zeroize::Zeroizing::new(clean_token);
    let store = state.open_store()?;
    ddg_credentials::save(&store, &clean_user, &clean_token)?;
    Ok(DdgConfigDto {
        configured: true,
        username: clean_user,
    })
}

#[tauri::command]
async fn duckduckgo_generate_alias_cmd(state: State<'_, AppState>) -> Result<String, String> {
    let token = {
        let store = state.open_store()?;
        ddg_credentials::load(&store)?.ok_or("请先绑定 DuckDuckGo 账号")?
    };
    generate_alias_with_diagnostics(&token, |failure| {
        diagnostics::record(diagnostics::Event::AliasFailed(failure));
    }).await
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        platform::windows::window_probe::open_http_url_in_browser(&url)
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err("当前平台暂不支持打开外部链接".into())
    }
}

#[tauri::command]
fn copy_secret(
    state: State<'_, AppState>,
    text: String,
    is_secret: bool,
    clear_after_secs: Option<u64>,
) -> Result<u64, String> {
    state.touch_activity();
    let secs = if is_secret {
        clear_after_secs.unwrap_or_else(|| state.get_clipboard_clear_secs())
    } else {
        0
    };
    clipboard::copy_to_clipboard(&text, is_secret, Some(secs))?;
    Ok(secs)
}

#[tauri::command]
fn get_security_settings(state: State<'_, AppState>) -> SecuritySettingsDto {
    SecuritySettingsDto {
        auto_lock_mode: state.get_auto_lock_mode(),
        auto_lock_minutes: state.get_auto_lock_minutes(),
        clipboard_clear_secs: state.get_clipboard_clear_secs(),
    }
}

#[tauri::command]
fn set_security_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    auto_lock_mode: Option<String>,
    auto_lock_minutes: Option<u64>,
    clipboard_clear_secs: Option<u64>,
) -> Result<SecuritySettingsDto, String> {
    if let Some(m) = auto_lock_mode {
        state.set_auto_lock_mode(&m)?;
    }
    if let Some(mins) = auto_lock_minutes {
        state.set_auto_lock_minutes(mins)?;
    }
    if let Some(secs) = clipboard_clear_secs {
        state.set_clipboard_clear_secs(secs)?;
    }
    state.touch_activity();
    let dto = get_security_settings(state);
    let _ = app.emit("security-settings-changed", &dto);
    Ok(dto)
}

#[tauri::command]
fn report_activity(state: State<'_, AppState>) {
    state.touch_activity();
}

#[tauri::command]
fn is_running_elevated() -> bool {
    #[cfg(windows)]
    {
        platform::windows::window_probe::is_current_process_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminPrivilegeStatusDto {
    is_elevated: bool,
    task_authorized: bool,
    prefer_admin: bool,
}

#[tauri::command]
fn get_admin_privilege_status(state: State<'_, AppState>) -> AdminPrivilegeStatusDto {
    #[cfg(windows)]
    {
        let is_elevated = platform::windows::window_probe::is_current_process_elevated();
        let task_authorized = platform::windows::admin_task::is_admin_task_installed();
        let prefer_admin = state
            .open_store()
            .ok()
            .and_then(|s| s.get_setting(ADMIN_PREFERENCE).ok().flatten())
            .map(|v| v == "true")
            .unwrap_or(false);
        AdminPrivilegeStatusDto {
            is_elevated,
            task_authorized,
            prefer_admin,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        AdminPrivilegeStatusDto {
            is_elevated: false,
            task_authorized: false,
            prefer_admin: false,
        }
    }
}

#[tauri::command]
fn set_admin_privilege_mode(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    relaunch_now: Option<bool>,
) -> Result<AdminPrivilegeStatusDto, String> {
    #[cfg(windows)]
    {
        let store = state.open_store()?;
        let normal_autostart = platform::windows::autostart::is_autostart_enabled();
        let admin_autostart = store
            .get_setting(ADMIN_AUTOSTART)
            .ok()
            .flatten()
            .map(|v| v == "true")
            .unwrap_or(false);
        let want_autostart = normal_autostart || admin_autostart;

        if enabled {
            platform::windows::admin_task::install_admin_tasks(want_autostart)?;
            store
                .set_setting(ADMIN_PREFERENCE, "true")
                .map_err(|e| format!("保存管理员模式配置失败: {e}"))?;
            if want_autostart {
                let _ = store.set_setting(ADMIN_AUTOSTART, "true");
            }
            if relaunch_now.unwrap_or(false)
                && !platform::windows::window_probe::is_current_process_elevated()
                && platform::windows::admin_task::try_run_admin_launch_task()
            {
                if let Some(qa) = app.get_webview_window("quick-access") {
                    let _ = qa.hide();
                }
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.hide();
                }
                app.exit(0);
            }
        } else {
            store
                .set_setting(ADMIN_PREFERENCE, "false")
                .map_err(|e| format!("保存管理员模式配置失败: {e}"))?;
            let _ = store.set_setting(ADMIN_AUTOSTART, "false");
            platform::windows::admin_task::remove_admin_tasks(want_autostart)?;
        }

        Ok(get_admin_privilege_status(state))
    }
    #[cfg(not(windows))]
    {
        let _ = (app, state, enabled, relaunch_now);
        Err("仅 Windows 平台支持管理员权限配置".into())
    }
}

#[tauri::command]
fn relaunch_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        if platform::windows::window_probe::is_current_process_elevated() {
            return Ok(());
        }
        // 若用户已完成一次管理员计划任务授权，则直接免 UAC 静默拉起高权限实例
        if !platform::windows::admin_task::is_admin_task_installed()
            || !platform::windows::admin_task::try_run_admin_launch_task()
        {
            platform::windows::window_probe::relaunch_as_administrator()?;
        }
        // 立即关闭当前普通权限实例，释放 WebView2 数据目录与全局热键供管理员实例接管
        if let Some(qa) = app.get_webview_window("quick-access") {
            let _ = qa.hide();
        }
        if let Some(main) = app.get_webview_window("main") {
            let _ = main.hide();
        }
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("仅 Windows 平台支持以管理员身份重启".into())
    }
}

#[tauri::command]
fn get_hotkey_status() -> HotkeyStatusDto {
    #[cfg(windows)]
    {
        HotkeyStatusDto {
            registered: platform::windows::hotkey::is_hotkey_registered(),
            shortcut: platform::windows::hotkey::current_shortcut_label(),
        }
    }
    #[cfg(not(windows))]
    {
        HotkeyStatusDto {
            registered: false,
            shortcut: "Ctrl + Alt + Space".into(),
        }
    }
}

#[tauri::command]
fn set_global_hotkey(
    state: State<'_, AppState>,
    shortcut: String,
) -> Result<HotkeyStatusDto, String> {
    #[cfg(windows)]
    {
        let (registered, normalized) =
            platform::windows::hotkey::update_global_hotkey(&shortcut).map_err(|e| {
                diag_log::warn("hotkey", &format!("update_global_hotkey failed: {e}"));
                e
            })?;
        if !registered {
            diag_log::warn("hotkey", &format!("hotkey not registered: {normalized}"));
        }
        let store = state.open_store()?;
        store
            .set_setting("quick_access_hotkey", &normalized)
            .map_err(|e| e.to_string())?;
        Ok(HotkeyStatusDto {
            registered,
            shortcut: normalized,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (state, shortcut);
        Err("当前平台暂不支持全局热键".into())
    }
}

#[tauri::command]
fn get_autotype_settings(state: State<'_, AppState>) -> AutoTypeSettingsDto {
    AutoTypeSettingsDto {
        browser_popup: state.browser_popup(),
        hide_on_blur: state.get_hide_on_blur(),
        tab_delay_ms: state.get_tab_delay_ms(),
        char_delay_ms: state.get_char_delay_ms(),
        default_sequence: state.get_default_sequence(),
    }
}

#[tauri::command]
fn set_autotype_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    browser_popup: Option<state::BrowserPopupSettings>,
    hide_on_blur: Option<bool>,
    tab_delay_ms: Option<u64>,
    char_delay_ms: Option<u64>,
    default_sequence: Option<String>,
) -> Result<AutoTypeSettingsDto, String> {
    if let Some(v) = browser_popup {
        state.set_browser_popup(v)?;
        #[cfg(windows)]
        platform::windows::browser_popup::settings_changed();
    }
    if let Some(v) = hide_on_blur {
        state.set_hide_on_blur(v)?;
    }
    if let Some(v) = tab_delay_ms {
        state.set_tab_delay_ms(v)?;
    }
    if let Some(v) = char_delay_ms {
        state.set_char_delay_ms(v)?;
    }
    if let Some(v) = default_sequence {
        state.set_default_sequence(v)?;
    }
    let dto = get_autotype_settings(state);
    let _ = app.emit("autotype-settings-changed", &dto);
    Ok(dto)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationReview {
    signup_accounts: Option<[String; 2]>,
    name: String,
    uri: String,
    username: String,
    password: String,
    partial: bool,
    email: String,
    server_url: String,
    folders: Vec<litewarden_core::models::VaultFolder>,
}

#[tauri::command]
async fn registration_draft(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    id: String,
    remove: bool,
) -> Result<Option<RegistrationReview>, String> {
    if window.label() != "quick-access" {
        return Err("仅限快捷浮窗查看注册草稿".into());
    }
    let mut guard = state.session.lock().await;
    let session = guard.as_mut().ok_or("密码库已锁定")?;
    let Some(index) = session.registrations.iter().position(|r| r.id == id) else {
        return Ok(None);
    };
    if remove {
        session.discard_drafts(&state, &[id], false)?;
        return Ok(None);
    }
    let draft = &session.registrations[index];
    let edit = draft.edit.as_ref();
    Ok(Some(RegistrationReview {
        signup_accounts: draft.alternate.as_ref().filter(|_| edit.is_none_or(|e| e.uri == format!("https://{}", draft.site)))
            .map(|name| [draft.username.clone(), name.clone()]),
        name: edit.map_or_else(|| draft.site.clone(), |e| e.name.clone()),
        uri: edit.map_or_else(|| format!("https://{}", draft.site), |e| e.uri.clone()),
        username: edit.map_or_else(|| draft.username.clone(), |e| e.username.clone()),
        password: edit.map_or_else(|| draft.password.to_string(), |e| e.password.clone()),
        partial: draft.partial,
        email: session.meta.email.clone(),
        server_url: session.meta.server_url.clone(),
        folders: session.snapshot.folders.clone(),
    }))
}

#[tauri::command]
async fn get_quick_access_context(
    app: tauri::AppHandle,
) -> Result<QuickAccessContextDto, String> {
    tokio::task::spawn_blocking(move || {
        let start = std::time::Instant::now();
        let result = build_quick_context(&app.state::<AppState>());
        let elapsed = start.elapsed().as_millis();
        if elapsed >= 200 {
            diag_log::warn("quick-access", &format!("加载推荐耗时={elapsed}ms"));
        }
        result
    }).await.map_err(|_| "快捷窗口加载失败".to_string())?
}

fn build_quick_context(state: &AppState) -> Result<QuickAccessContextDto, String> {
    let (target_generation, target_pending, target, _) = state.capture_snapshot();
    let hotkey = get_hotkey_status();
    let hide_on_blur = state.get_hide_on_blur();

    let guard = state.session.blocking_lock();
    if let Some(session) = guard.as_ref() {
        let session_id = session.session_id;
        let ciphers = session.snapshot.ciphers.clone();
        drop(guard);
        #[cfg(windows)]
        let mut site_usage = Vec::new();
        let (remembered, usage_scores) = if let Some(t) = target.as_ref() {
            let web_scope_key = if t.is_browser {
                t.browser_url
                    .as_deref()
                    .and_then(extract_url_host_and_base)
                    .map(|(host, _)| host)
                    .unwrap_or_else(|| strip_browser_title_suffix(&t.title))
            } else {
                t.title.clone()
            };
            let store_opt = state.open_store().ok();
            let rem = store_opt
                .as_ref()
                .and_then(|s| s.get_bound_ciphers(&t.exe_name).ok())
                .unwrap_or_default();
            let usage = store_opt
                .as_ref()
                .and_then(|s| s.get_usage_scores(&t.exe_name, &web_scope_key, t.is_browser).ok())
                .unwrap_or_default();
            #[cfg(windows)]
            if let Some(key) = platform::windows::browser_popup::quick_scope(t)
                && let Some(store) = &store_opt
            {
                site_usage = store.popup_usage(&key).unwrap_or_default();
            } else if !t.is_browser
                && let Some(store) = &store_opt
                && let Some(id) = platform::windows::browser_popup::desktop::last_choice(store, t)
            {
                site_usage.push((id, 1));
            }
            (rem, usage)
        } else {
            (vec![], HashMap::new())
        };

        let mut ranked = rank_ciphers_for_window(
            &ciphers,
            target.as_ref(),
            &remembered,
            &usage_scores,
        );
        #[cfg(windows)]
        platform::windows::browser_popup::rank_quick(&mut ranked, site_usage);
        #[cfg(windows)]
        let code_sites = platform::windows::browser_popup::align_quick_matches(target.as_ref(), &state.browser_popup(), &ciphers, &mut ranked);
        #[cfg(not(windows))]
        let code_sites = HashMap::new();
        let guard = state.session.blocking_lock();
        let session = guard.as_ref().filter(|s| s.session_id == session_id)
            .ok_or_else(|| "密码库会话已变化".to_string())?;
        return Ok(QuickAccessContextDto {
            code_sites,
            target_generation, target_pending,
            registrations: session.registrations.iter().rev().map(|r| (r.id.clone(), r.site.clone())).collect(),
            status: "unlocked".into(),
            email: Some(session.meta.email.clone()),
            server_url: Some(session.meta.server_url.clone()),
            target,
            ranked,
            ciphers,
            hotkey_registered: hotkey.registered,
            hotkey_label: hotkey.shortcut,
            hide_on_blur,
            pin_enabled: false,
            pin_remaining_attempts: 0,
            winhello_available: false,
            winhello_enabled: false,
        });
    }
    drop(guard);
    let pin_status = state.get_pin_status();
    let wh_status = state.get_winhello_status();

    let store = state.open_store()?;
    if let Some(meta) = store.load_meta().map_err(|e| e.to_string())? {
        return Ok(QuickAccessContextDto {
            code_sites: HashMap::new(),
            target_generation, target_pending,
            registrations: vec![],
            status: "locked".into(),
            email: Some(meta.email),
            server_url: Some(meta.server_url),
            target,
            ranked: vec![],
            ciphers: vec![],
            hotkey_registered: hotkey.registered,
            hotkey_label: hotkey.shortcut,
            hide_on_blur,
            pin_enabled: pin_status.enabled,
            pin_remaining_attempts: pin_status.remaining_attempts,
            winhello_available: wh_status.available,
            winhello_enabled: wh_status.enabled,
        });
    }

    Ok(QuickAccessContextDto {
        code_sites: HashMap::new(),
        target_generation, target_pending,
        registrations: vec![],
        status: "logged_out".into(),
        email: None,
        server_url: None,
        target,
        ranked: vec![],
        ciphers: vec![],
        hotkey_registered: hotkey.registered,
        hotkey_label: hotkey.shortcut,
        hide_on_blur,
        pin_enabled: false,
        pin_remaining_attempts: 0,
        winhello_available: wh_status.available,
        winhello_enabled: false,
    })
}

#[tauri::command]
fn open_quick_access_preview(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        quick_hotkey::trigger(&app);
    }
    #[cfg(not(windows))]
    if let Some(qa) = app.get_webview_window("quick-access") {
        present_quick_access_window(&qa, &app.state::<AppState>());
    }
    Ok(())
}

#[tauri::command]
fn hide_quick_access(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    restore_focus: Option<bool>,
) -> Result<(), String> {
    if let Some(qa) = app.get_webview_window("quick-access") {
        let _ = qa.hide();
    }
    schedule_memory_trim(&app);
    #[cfg(windows)]
    if restore_focus.unwrap_or(true) {
        if let Some(target) = state.get_captured_target() {
            platform::windows::window_probe::request_foreground(target.hwnd);
        }
    }
    Ok(())
}

#[tauri::command]
async fn bind_target_to_cipher(
    state: State<'_, AppState>,
    cipher_id: String,
) -> Result<String, String> {
    let target = state
        .get_captured_target()
        .ok_or_else(|| "当前没有捕获到外部桌面窗口".to_string())?;

    if target.is_browser {
        return Err("浏览器进程不建议绑定整应用，请改用标题规则或直接搜索".into());
    }
    if target.exe_name.trim().is_empty() {
        return Err("无法读取目标窗口进程名".into());
    }

    let store = state.open_store()?;
    store
        .bind_window_cipher(&target.exe_name, &cipher_id)
        .map_err(|e| e.to_string())?;
    Ok(format!("已记住 {} 的优先推荐条目", target.exe_name))
}

#[tauri::command]
async fn forget_window_recommendation(
    state: State<'_, AppState>,
    cipher_id: String,
) -> Result<String, String> {
    let target = state
        .get_captured_target()
        .ok_or_else(|| "当前没有捕获到目标窗口".to_string())?;

    let web_scope_key = if target.is_browser {
        target
            .browser_url
            .as_deref()
            .and_then(extract_url_host_and_base)
            .map(|(host, _)| host)
            .unwrap_or_else(|| strip_browser_title_suffix(&target.title))
    } else {
        target.title.clone()
    };

    let store = state.open_store()?;
    store
        .forget_fill_usage(&target.exe_name, &web_scope_key, target.is_browser, &cipher_id)
        .map_err(|e| e.to_string())?;
    #[cfg(windows)]
    if let Some(key) = platform::windows::browser_popup::quick_scope(&target) {
        store.forget_popup_usage(&key, &cipher_id).map_err(|e| e.to_string())?;
    } else {
        platform::windows::browser_popup::desktop::forget(&store, &target, &cipher_id);
    }
    if !target.is_browser && !target.exe_name.trim().is_empty() {
        store
            .unbind_window_cipher(&target.exe_name, &cipher_id)
            .map_err(|e| e.to_string())?;
    }
    Ok("已忘掉该条目的当前窗口推荐记录".into())
}

#[tauri::command]
fn probe_cursor_window() -> Option<TargetWindowInfo> {
    #[cfg(windows)]
    {
        platform::windows::window_probe::probe_window_at_cursor()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[tauri::command]
async fn wait_for_drag_probe() -> Option<TargetWindowInfo> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(platform::windows::window_probe::wait_for_drag_probe_window)
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[tauri::command]
async fn execute_quick_fill(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cipher_id: String,
    mode: String,
    target_generation: u64,
    shown_site: Option<String>,
) -> Result<QuickFillResultDto, String> {
    record_event(DiagnosticEvent::FillRequested);
    let (generation, pending, target, focus_hwnd) = state.capture_snapshot();
    if pending || target_generation != generation {
        return Err("目标窗口识别中或已变化，请核对后再填充".into());
    }
    let target = target
        .ok_or_else(|| "未检测到目标外部窗口，请在需要填充的软件内按 Ctrl+Alt+Space 呼出".to_string())?;

    let (cipher, matched_seq, _session_id, _bound) = {
        let guard = state.session.lock().await;
        let session = guard.as_ref().ok_or_else(|| "密码库已锁定".to_string())?;
        let found = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| c.id == cipher_id)
            .cloned()
            .ok_or_else(|| "找不到指定的密码条目".to_string())?;

        let remembered = state
            .open_store()
            .ok()
            .and_then(|s| s.get_bound_ciphers(&target.exe_name).ok())
            .unwrap_or_default();
        let empty_usage = HashMap::new();
        let ranked = rank_ciphers_for_window(
            &[found.clone()],
            Some(&target),
            &remembered,
            &empty_usage,
        );
        let seq = ranked.first().and_then(|r| r.matched_sequence.clone());
        let bound = ranked.first().is_some_and(|r| {
            use litewarden_core::matcher::MatchReason::*;
            matches!(r.reason, Some(Remembered | ExactExe | ExactTitle | RegexRule))
        });
        (found, seq, session.session_id, bound)
    };

    let live_totp = cipher
        .totp_secret
        .as_deref()
        .and_then(|s| generate_totp_now(s).ok())
        .map(|t| t.code);

    let default_seq = state.get_default_sequence();
    let template = match mode.as_str() {
        "username" => "{USERNAME}".to_string(),
        "password" => "{PASSWORD}".to_string(),
        "totp" => "{TOTP}".to_string(),
        "standard" => "{USERNAME}{TAB}{PASSWORD}".to_string(),
        "submit" => {
            let base = matched_seq.unwrap_or_else(|| default_seq.clone());
            if base.to_ascii_uppercase().ends_with("{ENTER}") {
                base
            } else {
                format!("{base}{{ENTER}}")
            }
        }
        _ => matched_seq.unwrap_or(default_seq),
    };

    #[cfg(windows)]
    let complete_login = template.contains("{USERNAME}") && template.contains("{PASSWORD}");
    let field_map: HashMap<String, String> = cipher
        .fields
        .iter()
        .map(|f| (f.name.clone(), f.value.clone()))
        .collect();

    let steps = compile_autotype_sequence(
        &template,
        cipher.username.as_deref(),
        cipher.password.as_deref(),
        live_totp.as_deref(),
        &field_map,
    );

    if steps.is_empty() {
        return Err("选中条目缺少该填充模式所需的字段内容".into());
    }

    let steps = inject_clear_before_fields(steps);

    if state.capture_snapshot().0 != generation {
        return Err("目标窗口已变化，请重新选择".into());
    }
    #[cfg(windows)]
    let filling = platform::windows::browser_popup::quick::begin()?;
    // 先隐藏浮窗，再恢复焦点执行键入
    if let Some(qa) = app.get_webview_window("quick-access") {
        let _ = qa.hide();
    }
    schedule_memory_trim(&app);

    #[cfg(windows)]
    let result = {
        let popup = state.browser_popup();
        let visual = !target.is_browser && popup.desktop_visual
            && !popup.excluded_apps.contains(&target.exe_name.to_lowercase());
        let target_clone = target.clone();
        let timing = platform::windows::autotype::AutoTypeTiming {
            char_delay_ms: state.get_char_delay_ms(),
            tab_delay_ms: state.get_tab_delay_ms(),
            focus_hwnd,
        };
        let handle = app.clone();
        tokio::task::spawn_blocking(move || {
            let _filling = filling;
            platform::windows::autotype::execute_autotype(
                &target_clone, &steps, timing, &template, true, platform::windows::browser_popup::quick::Selection {
                    id: &cipher_id, session: _session_id, bound: _bound, visual, shown_site: shown_site.as_deref(),
                }, &|| {
                    let state = handle.state::<AppState>();
                    state.capture_snapshot().0 == generation
                        && state.session.try_lock().is_ok_and(|s| {
                            s.as_ref().is_some_and(|session| session.session_id == _session_id)
                        })
                },
            )
        })
        .await
        .map_err(|e| {
            diag_log::error("autotype", &format!("join error: {e}"));
            format!("自动填充执行线程异常: {e}")
        })?
        .map_err(|e| {
            if state.capture_snapshot().0 == generation
                && platform::windows::window_probe::verify_foreground_matches(&target)
                && let Some(qa) = app.get_webview_window("quick-access")
            {
                mark_qa_opened_now();
                let _ = qa.show();
                let _ = qa.set_focus();
            }
            diag_log::warn("autotype", &format!("exe={} mode={} err={e}", target.exe_name, mode));
            e
        })?
    };

    #[cfg(not(windows))]
    let result = {
        let _ = steps;
        return Err("当前平台暂不支持桌面模拟键入".into());
    };

    // 自动隐式学习（浏览器优先按真实域名学习，桌面程序按进程学习；纯手机条目不写入网页学习）
    state.touch_activity();
    if result.completed && !(target.is_browser && is_mobile_app_only_cipher(&cipher)) {
        let web_scope_key = if target.is_browser {
            target
                .browser_url
                .as_deref()
                .and_then(extract_url_host_and_base)
                .map(|(host, _)| host)
                .unwrap_or_else(|| strip_browser_title_suffix(&target.title))
        } else {
            target.title.clone()
        };
        if let Ok(store) = state.open_store() {
            #[cfg(windows)]
            if !target.is_browser && complete_login
                && cipher.username.as_ref().is_some_and(|v| !v.is_empty())
                && cipher.password.as_ref().is_some_and(|v| !v.is_empty()) {
                platform::windows::browser_popup::desktop::remember(&store, &target, &cipher.id, "quick", None);
            }
            let _ = store.record_fill_usage(
                &target.exe_name,
                &web_scope_key,
                target.is_browser,
                &cipher.id,
            );
        }
    }

    let dto = QuickFillResultDto {
        completed: result.completed,
        aborted_by_user: result.aborted_by_user,
        message: result.message,
    };

    let _ = app.emit("autotype-finished", &dto);
    Ok(dto)
}

fn show_main_window(app: &tauri::AppHandle) {
    #[cfg(windows)]
    platform::windows::browser_popup::cancel_unlock();
    present_main_window(app);
}

fn present_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let is_passkey_plugin = cfg!(windows)
        && std::env::args().any(|a| a.eq_ignore_ascii_case("--passkey-plugin"));
    let start_minimized = is_passkey_plugin || std::env::args().any(|a| a == "--minimized");
    let early_data_dir = resolve_active_data_dir();
    let _ = std::fs::create_dir_all(&early_data_dir);
    let early_db_path = early_data_dir.join("vault.db");
    let initial_store = litewarden_core::store::VaultStore::open(&early_db_path);
    network::init(initial_store.as_ref().map_err(|e| e.to_string())
        .and_then(|s| s.get_setting(network::KEY).map_err(|e| e.to_string())));
    let migration_failed = initial_store.as_ref().is_ok_and(|store| ddg_credentials::migrate(store).is_err());
    let early_verbose = initial_store.ok()
        .and_then(|s| s.get_setting("desktop_verbose_logging").ok().flatten())
        .map(|v| v == "true")
        .unwrap_or(false);
    diag_log::init(&early_data_dir, early_verbose);
    if migration_failed {
        diag_log::warn("ddg", "令牌加密迁移未完成，将在下次读取时重试");
    }
    #[cfg(windows)]
    {
        let elevated = platform::windows::window_probe::is_current_process_elevated();
        let msix = platform::windows::passkey_plugin::detect_msix_package_identity();
        diag_log::info(
            "app",
            &format!(
                "startup version={} elevated={} msix={} passkey_plugin={} minimized={}",
                env!("CARGO_PKG_VERSION"),
                elevated,
                msix,
                is_passkey_plugin,
                start_minimized
            ),
        );
    }

    #[cfg(windows)]
    {
        let is_relaunch = std::env::args().any(|a| a == "--relaunch");
        let no_elevate = std::env::args().any(|a| a == "--no-elevate");

        // 若当前为系统按需拉起的 --passkey-plugin 进程且管理员主进程桥接管道在线，
        // 则直接运行纯 Rust 无 WebView2 轻量 COM 代理并退出，避免高/中权限隔离与多余内存占用
        if is_passkey_plugin && platform::windows::passkey_plugin::try_run_headless_passkey_proxy() {
            return;
        }

        if !is_relaunch
            && !is_passkey_plugin
            && !no_elevate
            && !platform::windows::window_probe::is_current_process_elevated()
        {
            let early_store = litewarden_core::store::VaultStore::open(&early_db_path).ok();
            let prefer_admin = early_store
                .as_ref()
                .and_then(|s| s.get_setting(ADMIN_PREFERENCE).ok().flatten())
                .map(|v| v == "true")
                .unwrap_or(false);
            let admin_autostart = early_store
                .as_ref()
                .and_then(|s| s.get_setting(ADMIN_AUTOSTART).ok().flatten())
                .map(|v| v == "true")
                .unwrap_or(false);
            if prefer_admin {
                // 若无已运行实例，直接通过高权限计划任务免 UAC 启动并退出当前普通进程；
                // 若刚升级 MSIX 版本导致旧任务路径过期，自动触发一次 UAC 刷新路径再拉起。
                let watcher_exists = || unsafe {
                    windows::Win32::UI::WindowsAndMessaging::FindWindowW(
                        windows::core::w!("LiteWardenSessionWatcher"),
                        None,
                    )
                    .map(|h| !h.0.is_null())
                    .unwrap_or(false)
                };
                if !watcher_exists() {
                    if platform::windows::admin_task::has_stale_admin_task() {
                        let _ = platform::windows::admin_task::install_admin_tasks(admin_autostart);
                    }
                    if platform::windows::admin_task::is_admin_task_installed()
                        && platform::windows::admin_task::try_run_admin_launch_task()
                    {
                        // tauri dev 会随普通启动进程退出而关闭 Vite。管理员实例由计划任务
                        // 独立启动，开发时等它的会话窗口关闭后再结束启动进程。
                        #[cfg(debug_assertions)]
                        {
                            drop(early_store);
                            for _ in 0..100 {
                                if watcher_exists() {
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(100));
                            }
                            while watcher_exists() {
                                std::thread::sleep(std::time::Duration::from_secs(2));
                            }
                        }
                        return;
                    }
                }
            }
        }

        if !platform::windows::session_watch::acquire_single_instance_or_wake(is_relaunch) {
            return;
        }
    }

    diagnostics::start(&default_app_data_dir().join("diagnostics"));

    // 必须在 Builder 上提前注册 AppState，避免 release/MSIX 下前端 0ms 启动抢在 setup() 前调用 get_app_status
    let mut context = tauri::generate_context!();
    if start_minimized
        && let Some(main) = context.config_mut().app.windows.iter_mut().find(|w| w.label == "main")
    {
        main.visible = false;
        main.focus = false;
    }
    tauri::Builder::default()
        .manage(AppState::new(early_db_path))
        .setup(move |app| {
            tauri::async_runtime::spawn(async {
                loop {
                    let _ = tokio::task::spawn_blocking(diagnostics::maintain).await;
                    tokio::time::sleep(std::time::Duration::from_secs(86400)).await;
                }
            });
            backups::start_scheduler(app.handle().clone());
            #[cfg(windows)]
            {
                platform::windows::autostart::refresh_autostart_exe_if_enabled();
                let admin_autostart = app
                    .state::<AppState>()
                    .open_store()
                    .ok()
                    .and_then(|s| s.get_setting(ADMIN_AUTOSTART).ok().flatten())
                    .map(|v| v == "true")
                    .unwrap_or(false);
                platform::windows::admin_task::sync_admin_task_exe_if_elevated(admin_autostart);
            }

            // 系统托盘图标与右键菜单（左键点击唤起主窗口）
            {
                let item_show = MenuItem::with_id(app, "tray-show", "显示主窗口", true, None::<&str>)?;
                let item_qa = MenuItem::with_id(app, "tray-quick-access", "呼出快捷填充", true, None::<&str>)?;
                let item_sync = MenuItem::with_id(app, "tray-sync", "立即同步密码库", true, None::<&str>)?;
                let item_lock = MenuItem::with_id(app, "tray-lock", "锁定密码库", true, None::<&str>)?;
                let sep = PredefinedMenuItem::separator(app)?;
                let item_quit = MenuItem::with_id(app, "tray-quit", "退出 LiteWarden", true, None::<&str>)?;
                let menu = Menu::with_items(
                    app,
                    &[&item_show, &item_qa, &item_sync, &item_lock, &sep, &item_quit],
                )?;

                create_main_tray(app, &menu)?;
                app.on_tray_icon_event(|handle, event| {
                    if event.id() == "main-tray" && matches!(event, TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }) {
                        show_main_window(handle);
                    }
                });
                app.on_menu_event(|app_handle, event| match event.id.as_ref() {
                        "tray-show" => show_main_window(app_handle),
                        "tray-quick-access" => {
                            #[cfg(windows)]
                            quick_hotkey::trigger(app_handle);
                            #[cfg(not(windows))]
                            if let Some(qa) = app_handle.get_webview_window("quick-access") {
                                let state = app_handle.state::<AppState>();
                                present_quick_access_window(&qa, &state);
                            }
                        }
                        "tray-sync" => {
                            let handle = app_handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let state = handle.state::<AppState>();
                                if let Ok(snapshot) = sync_recovery::sync(&state).await {
                                    let _ = handle.emit("vault-synced", snapshot);
                                }
                            });
                        }
                        "tray-lock" => {
                            let handle = app_handle.clone();
                            tauri::async_runtime::spawn(async move {
                                {
                                    let state = handle.state::<AppState>();
                                    let mut guard = state.session.lock().await;
                                    *guard = None;
                                }
                                if let Some(qa) = handle.get_webview_window("quick-access") {
                                    let _ = qa.hide();
                                }
                                let _ = handle.emit("vault-locked", "manual_tray");
                            });
                        }
                        "tray-quit" => {
                            request_app_exit(&app_handle);
                        }
                        _ => {}
                    });
            }

            #[cfg(windows)]
            for label in ["main", "quick-access"] {
                if let Some(w) = app.get_webview_window(label) {
                    let tracked = w.clone();
                    platform::windows::webview_memory::defer(&w);
                    w.on_window_event(move |event| match event {
                        WindowEvent::Focused(true) => platform::windows::webview_memory::wake(&tracked),
                        WindowEvent::Focused(false) => platform::windows::webview_memory::defer(&tracked),
                        _ => {}
                    });
                }
            }
            if let Some(window) = app.get_webview_window("main") {
                if start_minimized {
                    let _ = window.hide();
                    schedule_memory_trim(app.handle());
                } else {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }

                // 点击主窗口关闭按钮时：按用户设置最小化到托盘或彻底退出
                let main_clone = window.clone();
                let app_for_close = app.handle().clone();
                window.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        #[cfg(windows)]
                        platform::windows::browser_popup::cancel_unlock();
                        if app_for_close.state::<AppState>().get_close_to_tray() {
                            api.prevent_close();
                            let _ = main_clone.hide();
                            schedule_memory_trim(&app_for_close);
                        } else {
                            api.prevent_close();
                            request_app_exit(&app_for_close);
                        }
                    }
                });
            }

            // Quick Access 浮窗失焦事件：受用户设置 quick_access_hide_on_blur 控制（呼出 350ms 内防焦点抖动秒关）
            if let Some(qa) = app.get_webview_window("quick-access") {
                let qa_clone = qa.clone();
                let app_for_blur = app.handle().clone();
                qa.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        // Alt+F4 与浮窗关闭按钮一致，保留当前会话内的新增草稿。
                        api.prevent_close();
                        let _ = qa_clone.hide();
                        schedule_memory_trim(&app_for_blur);
                        return;
                    }
                    if let WindowEvent::Focused(false) = event {
                        let window = qa_clone.clone();
                        let handle = app_for_blur.clone();
                        let opened = LAST_QA_OPEN_MS.load(Ordering::SeqCst);
                        tauri::async_runtime::spawn(async move {
                            // 呼出后立刻点回网页时，防抖结束后再核对，避免丢掉唯一的焦点事件。
                            if is_within_qa_open_grace_period() {
                                tokio::time::sleep(std::time::Duration::from_millis(360)).await;
                            }
                            if opened != LAST_QA_OPEN_MS.load(Ordering::SeqCst)
                                || !window.is_visible().unwrap_or(false)
                                || window.is_focused().unwrap_or(true)
                            {
                                return;
                            }
                            if handle.state::<AppState>().get_hide_on_blur() {
                                diag_log::info("quick-access", "快捷浮窗失焦，按设置收起");
                                let _ = window.hide();
                                schedule_memory_trim(&handle);
                            }
                            #[cfg(windows)]
                            platform::windows::browser_popup::quick::refocus_after_blur();
                        });
                    }
                });
            }

            // 启动 Windows 11 Passkey 插件进程外 COM 服务（若已安装稀疏包身份）
            #[cfg(windows)]
            {
                let skip_uv = app
                    .state::<AppState>()
                    .open_store()
                    .ok()
                    .and_then(|s| s.get_setting("passkey_skip_uv_when_unlocked").ok().flatten())
                    .map(|v| v == "true")
                    .unwrap_or(false);
                platform::windows::passkey_plugin::set_skip_uv_when_unlocked(skip_uv);
                if platform::windows::window_probe::is_current_process_elevated()
                    && !is_passkey_plugin
                {
                    // 管理员权限主进程不注册高权限 COM，改为启动安全命名管道服务；
                    // 浏览器请求 Passkey 时由系统按需拉起 --passkey-plugin 代理转发。
                    platform::windows::passkey_plugin::start_passkey_bridge_server(
                        app.handle().clone(),
                    );
                } else {
                    platform::windows::passkey_plugin::start_passkey_com_server(
                        app.handle().clone(),
                    );
                }
                // 轻量代理已在单实例检查前返回。所有常驻主进程都需要网页建议。
                platform::windows::browser_popup::start(app.handle().clone());
            }

            // 启动 Windows 全局热键监听（从本地设置读取，默认 Ctrl + Alt + Space）
            #[cfg(windows)]
            {
                let saved_hotkey = app
                    .state::<AppState>()
                    .open_store()
                    .ok()
                    .and_then(|s| s.get_setting("quick_access_hotkey").ok().flatten())
                    .unwrap_or_else(|| "Ctrl + Alt + Space".into());

                let app_handle = app.handle().clone();
                quick_hotkey::monitor(app_handle.clone());
                platform::windows::hotkey::start_global_hotkey_listener(saved_hotkey, move || {
                    quick_hotkey::trigger(&app_handle);
                });

                // 启动 Windows 锁屏（Win+L）、系统睡眠/休眠与单实例唤醒监听
                let app_for_syslock = app.handle().clone();
                let app_for_wake = app.handle().clone();
                platform::windows::session_watch::start_session_lock_watcher(
                    move |reason| {
                        let handle = app_for_syslock.clone();
                        let reason_str = reason.to_string();
                        tauri::async_runtime::spawn(async move {
                            let locked_now = {
                                let state = handle.state::<AppState>();
                                let mut guard = state.session.lock().await;
                                if guard.is_some() {
                                    *guard = None;
                                    true
                                } else {
                                    false
                                }
                            };
                            if locked_now {
                                if let Some(qa) = handle.get_webview_window("quick-access") {
                                    let _ = qa.hide();
                                }
                                let _ = handle.emit("vault-locked", reason_str);
                            }
                        });
                    },
                    move || {
                        show_main_window(&app_for_wake);
                    },
                );
                // 浮窗处于“钉住不关闭”且可见时，自动跟随用户点击的新外部窗口实时刷新推荐列表
                let app_for_follow = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_millis(350));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        interval.tick().await;
                        let Some(qa) = app_for_follow.get_webview_window("quick-access") else {
                            continue;
                        };
                        if !qa.is_visible().unwrap_or(false) {
                            continue;
                        }
                        let state = app_for_follow.state::<AppState>();
                        if state.get_hide_on_blur() {
                            continue;
                        }
                        let (generation, pending, previous, _) = state.capture_snapshot();
                        if pending { continue; }
                        if let Some(new_target) =
                            quick_hotkey::follow_target().await
                        {
                            let changed = match previous {
                                Some(prev) => {
                                    prev.hwnd != new_target.hwnd
                                        || prev.title != new_target.title
                                        || prev.browser_url != new_target.browser_url
                                }
                                None => true,
                            };
                            if changed && unsafe { windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow().0 as isize } == new_target.hwnd {
                                let focus = platform::windows::window_probe::capture_focus_hwnd(new_target.hwnd).unwrap_or(0);
                                if !state.finish_capture(generation, Some(new_target), focus) { continue; }
                                let _ = qa.emit("quick-access-target-changed", ());
                            }
                        }
                    }
                });
            }

            // 启动后台闲置自动锁定轮询任务（每 10 秒检查一次，CPU 占用可忽略）
            {
                let app_for_idle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
                    loop {
                        interval.tick().await;
                        let state = app_for_idle.state::<AppState>();
                        if state.get_auto_lock_mode() != "idle" {
                            continue;
                        }
                        let timeout_secs = state.get_auto_lock_minutes().saturating_mul(60);
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let elapsed = now.saturating_sub(state.get_last_activity_unix());
                        if elapsed < timeout_secs {
                            continue;
                        }
                        let locked_now = {
                            let mut guard = state.session.lock().await;
                            if guard.is_some() {
                                *guard = None;
                                true
                            } else {
                                false
                            }
                        };
                        if locked_now {
                            if let Some(qa) = app_for_idle.get_webview_window("quick-access") {
                                let _ = qa.hide();
                            }
                            let _ = app_for_idle.emit("vault-locked", "idle_timeout");
                        }
                    }
                });
            }

            // 启动后台定时自动同步任务（默认每 15 分钟静默同步一次，可在设置中调整或关闭）
            {
                let app_for_autosync = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let mut next = std::time::Instant::now();
                    loop {
                        let state = app_for_autosync.state::<AppState>();
                        let due = state.sync_retry.lock().await.as_ref().map(|r| r.due);
                        if let Some(at) = due {
                            let wait = at.saturating_duration_since(std::time::Instant::now());
                            let _ = tokio::time::timeout(wait, sync_recovery::WAKE.notified()).await;
                            sync_recovery::tick(&app_for_autosync).await;
                            continue;
                        }
                        let wait = next.saturating_duration_since(std::time::Instant::now());
                        if tokio::time::timeout(wait, sync_recovery::WAKE.notified()).await.is_ok() {
                            continue;
                        }
                        next = std::time::Instant::now() + std::time::Duration::from_secs(60);
                        let mins = app_for_autosync
                            .state::<AppState>()
                            .get_auto_sync_interval_mins();
                        if mins == 0 {
                            continue;
                        }
                        spawn_silent_sync_if_stale(app_for_autosync.clone(), (mins * 60) as i64);
                    }
                });
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_status,
            login_vault,
            login_vault_api_key,
            unlock_vault,
            unlock_vault_with_pin,
            get_winhello_status,
            enable_winhello,
            disable_winhello,
            unlock_vault_with_winhello,
            get_desktop_behavior,
            set_desktop_behavior,
            get_sync_settings,
            set_sync_settings,
            get_pin_status,
            set_pin,
            update_pin_policy,
            clear_pin,
            sync_vault,
            create_cipher,
            state::vault_tools::password_history,
            update_cipher,
            toggle_cipher_favorite,
            change_vault_metadata,
            soft_delete_cipher,
            restore_cipher,
            permanent_delete_cipher,
            create_folder,
            rename_folder,
            delete_folder,
            get_win11_passkey_status,
            register_win11_passkey_plugin,
            unregister_win11_passkey_plugin,
            sync_win11_passkey_credentials,
            provision_win11_passkey_identity,
            remove_win11_passkey_identity,
            uninstall_app_and_certs,
            open_windows_developer_settings,
            open_windows_passkey_settings,
            set_win11_passkey_skip_uv,
            self_test_cipher_passkey,
            delete_cipher_passkey,
            lock_vault,
            logout_vault,
            get_totp,
            scan_screen_totp_qr,
            decode_totp_qr_luma,
            read_clipboard_totp_qr,
            generate_password_cmd,
            backups::backup_status,
            backups::backup_policy,
            backups::backup_pick,
            backups::backup_restore,
            export_vault_backup,
            generate_passphrase_cmd,
            generate_pin_cmd,
            duckduckgo_get_config,
            duckduckgo_save_token,
            duckduckgo_clear_config,
            duckduckgo_request_otp_cmd,
            duckduckgo_verify_otp_cmd,
            duckduckgo_generate_alias_cmd,
            open_external_url,
            copy_secret,
            get_security_settings,
            set_security_settings,
            report_activity,
            is_running_elevated,
            get_admin_privilege_status,
            set_admin_privilege_mode,
            relaunch_as_admin,
            get_hotkey_status,
            set_global_hotkey,
            get_autotype_settings,
            set_autotype_settings,
            #[cfg(windows)]
            platform::windows::browser_popup::signup_preferences,
            #[cfg(windows)]
            platform::windows::browser_popup::autofill_diagnostics,
            #[cfg(windows)]
            platform::windows::browser_popup::popup_action,
            #[cfg(windows)]
            platform::windows::browser_popup::save::login_save,
            registration_draft,
            get_quick_access_context,
            open_quick_access_preview,
            hide_quick_access,
            bind_target_to_cipher,
            forget_window_recommendation,
            probe_cursor_window,
            wait_for_drag_probe,
            execute_quick_fill,
            get_data_storage_info,
            inspect_target_data_dir,
            pick_data_directory,
            change_data_directory,
            open_data_directory,
            get_diagnostic_log_status,
            set_verbose_logging,
            open_log_directory,
            export_diagnostic_report,
            log_frontend_event,
            network_settings,
            exposure_range,
            check_app_update,
            download_and_install_update,
            pick_and_preview_import_file,
            execute_vault_import,
        ])
        .build(context)
        .expect("启动 LiteWarden 桌面端失败")
        .run(|_app_handle, event| {
            // 防止后台 COM 服务 / 消息循环线程导致进程退出阶段在任务管理器残留无窗口僵尸进程
            if matches!(event, tauri::RunEvent::Exit) {
                record_event(DiagnosticEvent::CleanExit);
                #[cfg(windows)]
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    unsafe {
                        let _ = windows::Win32::System::Threading::TerminateProcess(
                            windows::Win32::System::Threading::GetCurrentProcess(),
                            0,
                        );
                    }
                });
            }
        });
}
