use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use litewarden_core::passkey::build_ctap2_authenticator_get_info_cbor;
use serde::Serialize;
use tauri::{Emitter, Manager};
use windows::Win32::Foundation::{
    BOOL, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_POINTER, FreeLibrary,
    HMODULE, HWND, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoInitializeEx, CoRegisterClassObject,
    CoTaskMemAlloc, IClassFactory, REGCLS_MULTIPLEUSE,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{GetMessageW, MSG, SW_SHOWNORMAL};
use windows::core::{GUID, HRESULT, Interface, PCWSTR, s, w};

use crate::state::{
    AppState, PluginCredentialMeta, collect_plugin_passkey_metadata, create_passkey_for_plugin,
    is_vault_unlocked, sign_passkey_for_plugin,
};
use super::passkey_bridge::{
    BridgeRequest, BridgeResponse, call_bridge, is_bridge_alive, start_bridge_server,
};

/// LiteWarden Windows 11 Passkey 插件 COM CLSID（须与 AppxManifest.xml 中 ComServer Class Id 一致）
pub const CLSID_LITEWARDEN_PASSKEY_PLUGIN: GUID =
    GUID::from_u128(0x7a4b9e12_4f2c_4b89_9d1a_8e5f3c102b4d);

/// `pluginauthenticator.idl` 定义的 IPluginAuthenticator IID
pub const IID_IPLUGIN_AUTHENTICATOR: GUID =
    GUID::from_u128(0xd26bcf6f_b54c_43ff_9f06_d5bf148625f7);

pub const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

const HRESULT_CANCELLED: HRESULT = HRESULT(0x800704C7u32 as i32);
const HRESULT_NOT_FOUND: HRESULT = HRESULT(0x80070490u32 as i32);
const HRESULT_NOT_READY: HRESULT = HRESULT(0x80070015u32 as i32);

static APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();
static COM_SERVER_STARTED: AtomicBool = AtomicBool::new(false);
static BRIDGE_SERVER_STARTED: AtomicBool = AtomicBool::new(false);
static PROXY_MODE: AtomicBool = AtomicBool::new(false);
static SKIP_UV_WHEN_UNLOCKED: AtomicBool = AtomicBool::new(false);
static ACTIVE_CANCEL_TX: OnceLock<Mutex<Option<GUID>>> = OnceLock::new();

pub fn set_skip_uv_when_unlocked(skip: bool) {
    SKIP_UV_WHEN_UNLOCKED.store(skip, Ordering::SeqCst);
}

pub fn get_skip_uv_when_unlocked() -> bool {
    SKIP_UV_WHEN_UNLOCKED.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Win11PasskeyStatusDto {
    pub webauthn_api_version: u32,
    pub plugin_api_supported: bool,
    pub has_package_identity: bool,
    pub is_packaged_msix: bool,
    pub system_registration_ready: bool,
    pub plugin_registered: bool,
    pub plugin_enabled: bool,
    pub vault_passkey_count: usize,
    pub skip_uv_when_unlocked: bool,
    pub status_label: String,
    pub detail: String,
}

// ============================================================================
// Win32 webauthn.dll / pluginauthenticator.idl FFI 精确布局定义（SDK 10.0.26100.0）
// ============================================================================

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
    pwszAuthenticatorName: PCWSTR,
    rclsid: *const GUID,
    pwszPluginRpId: PCWSTR,
    pwszLightThemeLogoSvg: PCWSTR,
    pwszDarkThemeLogoSvg: PCWSTR,
    cbAuthenticatorInfo: u32,
    pbAuthenticatorInfo: *const u8,
    cSupportedRpIds: u32,
    ppwszSupportedRpIds: *const PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE {
    cbOpSignPubKey: u32,
    pbOpSignPubKey: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS {
    cbCredentialId: u32,
    pbCredentialId: *const u8,
    pwszRpId: PCWSTR,
    pwszRpName: PCWSTR,
    cbUserId: u32,
    pbUserId: *const u8,
    pwszUserName: PCWSTR,
    pwszUserDisplayName: PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST {
    hwnd: HWND,
    rguidTransactionId: *const GUID,
    pwszUsername: PCWSTR,
    pwszDisplayHint: PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_OPERATION_REQUEST {
    hWnd: HWND,
    transactionId: GUID,
    cbRequestSignature: u32,
    pbRequestSignature: *mut u8,
    requestType: u32,
    cbEncodedRequest: u32,
    pbEncodedRequest: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_OPERATION_RESPONSE {
    cbEncodedResponse: u32,
    pbEncodedResponse: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST {
    transactionId: GUID,
    cbRequestSignature: u32,
    pbRequestSignature: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_RP_ENTITY_INFORMATION {
    dwVersion: u32,
    pwszId: PCWSTR,
    pwszName: PCWSTR,
    pwszIcon: PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_USER_ENTITY_INFORMATION {
    dwVersion: u32,
    cbId: u32,
    pbId: *mut u8,
    pwszName: PCWSTR,
    pwszIcon: PCWSTR,
    pwszDisplayName: PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
    cCredentialParameters: u32,
    pCredentialParameters: *mut c_void,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CREDENTIAL_EX {
    dwVersion: u32,
    cbId: u32,
    pbId: *mut u8,
    pwszCredentialType: PCWSTR,
    dwTransports: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CREDENTIAL {
    dwVersion: u32,
    cbId: u32,
    pbId: *mut u8,
    pwszCredentialType: PCWSTR,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CREDENTIAL_LIST {
    cCredentials: u32,
    ppCredentials: *mut *mut WEBAUTHN_CREDENTIAL_EX,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_EXTENSIONS {
    cExtensions: u32,
    pExtensions: *mut c_void,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST {
    dwVersion: u32,
    cbRpId: u32,
    pbRpId: *mut u8,
    cbClientDataHash: u32,
    pbClientDataHash: *mut u8,
    pRpInformation: *const WEBAUTHN_RP_ENTITY_INFORMATION,
    pUserInformation: *const WEBAUTHN_USER_ENTITY_INFORMATION,
    WebAuthNCredentialParameters: WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    CredentialList: WEBAUTHN_CREDENTIAL_LIST,
    cbCborExtensionsMap: u32,
    pbCborExtensionsMap: *mut u8,
    pAuthenticatorOptions: *mut c_void,
    fEmptyPinAuth: BOOL,
    cbPinAuth: u32,
    pbPinAuth: *mut u8,
    lHmacSecretExt: i32,
    pHmacSecretMcExtension: *mut c_void,
    lPrfExt: i32,
    cbHmacSecretSaltValues: u32,
    pbHmacSecretSaltValues: *mut u8,
    dwCredProtect: u32,
    dwPinProtocol: u32,
    dwEnterpriseAttestation: u32,
    cbCredBlobExt: u32,
    pbCredBlobExt: *mut u8,
    lLargeBlobKeyExt: i32,
    dwLargeBlobSupport: u32,
    lMinPinLengthExt: i32,
    cbJsonExt: u32,
    pbJsonExt: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST {
    dwVersion: u32,
    pwszRpId: PCWSTR,
    cbRpId: u32,
    pbRpId: *mut u8,
    cbClientDataHash: u32,
    pbClientDataHash: *mut u8,
    CredentialList: WEBAUTHN_CREDENTIAL_LIST,
    cbCborExtensionsMap: u32,
    pbCborExtensionsMap: *mut u8,
    pAuthenticatorOptions: *mut c_void,
    fEmptyPinAuth: BOOL,
    cbPinAuth: u32,
    pbPinAuth: *mut u8,
    pHmacSecretExtension: *mut c_void,
    cbHmacSecretSaltValues: u32,
    pbHmacSecretSaltValues: *mut u8,
    dwPinProtocol: u32,
    lCredBlobExt: i32,
    lLargeBlobKeyExt: i32,
    dwCredLargeBlobOperation: u32,
    cbCredLargeBlobCompressed: u32,
    pbCredLargeBlobCompressed: *mut u8,
    dwCredLargeBlobOriginalSize: u32,
    cbJsonExt: u32,
    pbJsonExt: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CREDENTIAL_ATTESTATION {
    dwVersion: u32,
    pwszFormatType: PCWSTR,
    cbAuthenticatorData: u32,
    pbAuthenticatorData: *mut u8,
    cbAttestation: u32,
    pbAttestation: *mut u8,
    dwAttestationDecodeType: u32,
    pvAttestationDecode: *mut c_void,
    cbAttestationObject: u32,
    pbAttestationObject: *mut u8,
    cbCredentialId: u32,
    pbCredentialId: *mut u8,
    Extensions: WEBAUTHN_EXTENSIONS,
    dwUsedTransport: u32,
    bEpAtt: BOOL,
    bLargeBlobSupported: BOOL,
    bResidentKey: BOOL,
    bPrfEnabled: BOOL,
    cbUnsignedExtensionOutputs: u32,
    pbUnsignedExtensionOutputs: *mut u8,
    pHmacSecret: *mut c_void,
    bThirdPartyPayment: BOOL,
    dwTransports: u32,
    cbClientDataJSON: u32,
    pbClientDataJSON: *mut u8,
    cbRegistrationResponseJSON: u32,
    pbRegistrationResponseJSON: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_ASSERTION {
    dwVersion: u32,
    cbAuthenticatorData: u32,
    pbAuthenticatorData: *mut u8,
    cbSignature: u32,
    pbSignature: *mut u8,
    Credential: WEBAUTHN_CREDENTIAL,
    cbUserId: u32,
    pbUserId: *mut u8,
    Extensions: WEBAUTHN_EXTENSIONS,
    cbCredLargeBlob: u32,
    pbCredLargeBlob: *mut u8,
    dwCredLargeBlobStatus: u32,
    pHmacSecret: *mut c_void,
    dwUsedTransport: u32,
    cbUnsignedExtensionOutputs: u32,
    pbUnsignedExtensionOutputs: *mut u8,
    cbClientDataJSON: u32,
    pbClientDataJSON: *mut u8,
    cbAuthenticationResponseJSON: u32,
    pbAuthenticationResponseJSON: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE {
    WebAuthNAssertion: WEBAUTHN_ASSERTION,
    pUserInformation: *const WEBAUTHN_USER_ENTITY_INFORMATION,
    dwNumberOfCredentials: u32,
    lUserSelected: i32,
    cbLargeBlobKey: u32,
    pbLargeBlobKey: *mut u8,
    cbUnsignedExtensionOutputs: u32,
    pbUnsignedExtensionOutputs: *mut u8,
}

pub fn passkey_log_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir();
    (
        dir.join("litewarden-passkey.log"),
        dir.join("litewarden-passkey.log.old"),
    )
}

fn log_plugin_event(msg: &str) {
    use std::io::Write;
    const MAX_LOG_BYTES: u64 = 512 * 1024;
    let (path, backup) = passkey_log_paths();
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() >= MAX_LOG_BYTES {
            let _ = std::fs::remove_file(&backup);
            let _ = std::fs::rename(&path, &backup);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

/// 若密码库当前处于锁定状态，自动拉起 LiteWarden 主窗口供用户解锁；
/// 返回 `Ok(true)` 表示本次刚刚通过主窗口完成解锁（可跳过二次 Windows Hello PIN），`Ok(false)` 表示原本已解锁
fn ensure_vault_unlocked_for_plugin(
    app: &tauri::AppHandle,
    timeout: std::time::Duration,
) -> Result<bool, HRESULT> {
    let state = app.state::<AppState>();
    if tauri::async_runtime::block_on(is_vault_unlocked(state.inner())) {
        return Ok(false);
    }

    log_plugin_event("Vault locked during plugin operation; surfacing main window for unlock");
    let app_for_ui = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = app_for_ui.get_webview_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
    });

    let started = std::time::Instant::now();
    while started.elapsed() < timeout {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if tauri::async_runtime::block_on(is_vault_unlocked(state.inner())) {
            log_plugin_event("Vault unlocked by user; resuming plugin operation");
            let app_hide = app.clone();
            let _ = app.run_on_main_thread(move || {
                if let Some(win) = app_hide.get_webview_window("main") {
                    let _ = win.hide();
                }
            });
            return Ok(true);
        }
    }

    log_plugin_event("Timed out waiting for user to unlock LiteWarden");
    Err(HRESULT_CANCELLED)
}

fn cbor_write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_write_bytes(out: &mut Vec<u8>, data: &[u8]) {
    cbor_write_head(out, 2, data.len() as u64);
    out.extend_from_slice(data);
}

fn cbor_write_text(out: &mut Vec<u8>, s: &str) {
    cbor_write_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// 按 CTAP2 §6.2 规范编码 authenticatorGetAssertion 响应 CBOR Map（作为 WebAuthNEncodeGetAssertionResponse 的兼容兜底）
fn encode_ctap2_get_assertion_response_cbor(
    cred_id: &[u8],
    auth_data: &[u8],
    sig: &[u8],
    user_handle: &[u8],
    user_name: &str,
    user_display_name: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + auth_data.len() + sig.len() + cred_id.len());
    let has_user = !user_handle.is_empty();
    let map_len = if has_user { 4 } else { 3 };
    cbor_write_head(&mut out, 5, map_len);

    // 1: credential ({ "id": bytes, "type": "public-key" })
    cbor_write_head(&mut out, 0, 1);
    cbor_write_head(&mut out, 5, 2);
    cbor_write_text(&mut out, "id");
    cbor_write_bytes(&mut out, cred_id);
    cbor_write_text(&mut out, "type");
    cbor_write_text(&mut out, "public-key");

    // 2: authData
    cbor_write_head(&mut out, 0, 2);
    cbor_write_bytes(&mut out, auth_data);

    // 3: signature
    cbor_write_head(&mut out, 0, 3);
    cbor_write_bytes(&mut out, sig);

    // 4: user (optional)
    if has_user {
        cbor_write_head(&mut out, 0, 4);
        let mut user_fields = 1u64;
        if !user_name.is_empty() {
            user_fields += 1;
        }
        if !user_display_name.is_empty() {
            user_fields += 1;
        }
        cbor_write_head(&mut out, 5, user_fields);
        cbor_write_text(&mut out, "id");
        cbor_write_bytes(&mut out, user_handle);
        if !user_name.is_empty() {
            cbor_write_text(&mut out, "name");
            cbor_write_text(&mut out, user_name);
        }
        if !user_display_name.is_empty() {
            cbor_write_text(&mut out, "displayName");
            cbor_write_text(&mut out, user_display_name);
        }
    }

    out
}

/// 按 CTAP2 §6.1 规范编码 authenticatorMakeCredential 响应 CBOR Map（作为 WebAuthNEncodeMakeCredentialResponse 的兼容兜底）
fn encode_ctap2_make_credential_response_cbor(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + auth_data.len());
    cbor_write_head(&mut out, 5, 3);
    // 1: fmt ("none")
    cbor_write_head(&mut out, 0, 1);
    cbor_write_text(&mut out, "none");
    // 2: authData
    cbor_write_head(&mut out, 0, 2);
    cbor_write_bytes(&mut out, auth_data);
    // 3: attStmt ({})
    cbor_write_head(&mut out, 0, 3);
    cbor_write_head(&mut out, 5, 0);
    out
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_pcwstr(ptr: PCWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
    }
}

unsafe fn alloc_co_task_bytes(data: &[u8]) -> Result<(*mut u8, u32), HRESULT> {
    if data.is_empty() {
        return Ok((ptr::null_mut(), 0));
    }
    let ptr = unsafe { CoTaskMemAlloc(data.len()) } as *mut u8;
    if ptr.is_null() {
        return Err(E_FAIL);
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
    }
    Ok((ptr, data.len() as u32))
}

// ============================================================================
// 动态加载 webauthn.dll 插件接口（兼容旧版 Windows，不硬链接新符号）
// ============================================================================

struct WebAuthnLib(HMODULE);
impl Drop for WebAuthnLib {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

fn load_webauthn() -> Result<WebAuthnLib, String> {
    unsafe { LoadLibraryW(w!("webauthn.dll")) }
        .map(WebAuthnLib)
        .map_err(|e| format!("无法加载系统 webauthn.dll: {e}"))
}

fn query_plugin_state_internal(hmod: HMODULE) -> (bool, bool) {
    unsafe {
        let Some(proc_state) = GetProcAddress(hmod, s!("WebAuthNPluginGetAuthenticatorState"))
        else {
            return (false, false);
        };
        let get_state: unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT =
            std::mem::transmute(proc_state);
        let mut state_val: i32 = 0;
        let hr = get_state(&CLSID_LITEWARDEN_PASSKEY_PLUGIN, &mut state_val);
        if hr.is_ok() {
            // AuthenticatorState_Disabled = 0, AuthenticatorState_Enabled = 1
            (true, state_val == 1)
        } else {
            (false, false)
        }
    }
}

/// 动态探测 Windows 11 (24H2+) 系统 webauthn.dll 第三方 Passkey 插件接口与 MSIX 包身份就绪度
pub fn inspect_win11_passkey_environment(vault_passkey_count: usize) -> Win11PasskeyStatusDto {
    let mut webauthn_api_version = 0u32;
    let mut plugin_api_supported = false;
    let mut plugin_registered = false;
    let mut plugin_enabled = false;

    unsafe {
        if let Ok(hmod) = LoadLibraryW(w!("webauthn.dll")) {
            if let Some(proc_ver) = GetProcAddress(hmod, s!("WebAuthNGetApiVersionNumber")) {
                let get_ver: unsafe extern "system" fn() -> u32 = std::mem::transmute(proc_ver);
                webauthn_api_version = get_ver();
            }
            plugin_api_supported =
                GetProcAddress(hmod, s!("WebAuthNPluginAddAuthenticator")).is_some();
            if plugin_api_supported {
                let (reg, enabled) = query_plugin_state_internal(hmod);
                plugin_registered = reg;
                plugin_enabled = enabled;
            }
            let _ = FreeLibrary(hmod);
        }
    }

    let has_package_identity = detect_msix_package_identity();
    let is_packaged_msix = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_ascii_lowercase().contains("\\windowsapps\\"))
        .unwrap_or(false);
    let system_registration_ready = plugin_api_supported && has_package_identity;

    let (status_label, detail) = if plugin_registered && plugin_enabled {
        (
            "已注册并启用系统 Passkey 插件".into(),
            format!(
                "LiteWarden 已挂载到 Windows 11 系统 Passkey 提供程序（API v{webauthn_api_version}），可在浏览器与桌面应用中直接使用系统通行密钥弹窗。"
            ),
        )
    } else if plugin_registered {
        (
            "已注册（请在系统设置中启用）".into(),
            "LiteWarden 已注册为系统 Passkey 插件，但当前处于禁用状态，请前往 Windows「设置 → 账户 → 通行密钥 → 高级选项」开启 LiteWarden。".into(),
        )
    } else if system_registration_ready {
        (
            "Win11 系统插件已就绪".into(),
            format!(
                "检测到 webauthn.dll API v{webauthn_api_version} 且已具备稀疏包身份，点击下方「注册到系统」即可在浏览器 Passkey 弹窗中使用。"
            ),
        )
    } else if plugin_api_supported {
        (
            format!("Win11 24H2+ 接口可用（API v{webauthn_api_version}）"),
            "当前系统支持微软原生 Passkey 插件接口，但尚未安装稀疏包身份（需运行一次 packaging/win11-passkey/install-sparse-identity.ps1 注册自签名身份包）。".into(),
        )
    } else {
        (
            "FIDO2 核心已就绪（系统未提供插件 API）".into(),
            format!(
                "当前系统 webauthn.dll（API v{webauthn_api_version}）尚未开放第三方 Passkey 插件接口（需 Windows 11 24H2 及更新版本）。"
            ),
        )
    };

    Win11PasskeyStatusDto {
        webauthn_api_version,
        plugin_api_supported,
        has_package_identity,
        is_packaged_msix,
        system_registration_ready,
        plugin_registered,
        plugin_enabled,
        vault_passkey_count,
        skip_uv_when_unlocked: get_skip_uv_when_unlocked(),
        status_label,
        detail,
    }
}

/// 检测当前进程是否拥有 Windows MSIX / Sparse Package 包身份
pub fn detect_msix_package_identity() -> bool {
    const APPMODEL_ERROR_NO_PACKAGE: i32 = 15700;
    unsafe {
        let Ok(k32) = GetModuleHandleW(w!("kernel32.dll")) else {
            return false;
        };
        let Some(proc_fn) = GetProcAddress(k32, s!("GetCurrentPackageFullName")) else {
            return false;
        };
        let get_pkg: unsafe extern "system" fn(*mut u32, *mut u16) -> i32 =
            std::mem::transmute(proc_fn);
        let mut len = 0u32;
        let rc = get_pkg(&mut len, std::ptr::null_mut());
        rc != APPMODEL_ERROR_NO_PACKAGE && len > 0
    }
}

/// 调用 `WebAuthNPluginAddAuthenticator` 将 LiteWarden 注册为系统级 Passkey 提供程序
pub fn register_win11_passkey_plugin() -> Result<String, String> {
    if !detect_msix_package_identity() {
        return Err(
            "当前进程尚未具备 Windows Package Identity，请先点击「一键生成本机自签名并启用」后重启 LiteWarden".into(),
        );
    }

    let lib = load_webauthn()?;
    let cbor_info = build_ctap2_authenticator_get_info_cbor().map_err(|e| e.to_string())?;
    let name_w = to_wide_null("LiteWarden");
    let rp_id_w = to_wide_null("litewarden.local");

    unsafe {
        let proc_add = GetProcAddress(lib.0, s!("WebAuthNPluginAddAuthenticator"))
            .ok_or_else(|| "当前系统 webauthn.dll 不支持 WebAuthNPluginAddAuthenticator".to_string())?;
        let add_fn: unsafe extern "system" fn(
            *const WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
            *mut *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
        ) -> HRESULT = std::mem::transmute(proc_add);

        let free_fn_opt = GetProcAddress(lib.0, s!("WebAuthNPluginFreeAddAuthenticatorResponse"))
            .map(|p| {
                std::mem::transmute::<_, unsafe extern "system" fn(*mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE)>(p)
            });

        // 优先不传 SVG（部分 Win11 版本对 SVG 1.1 Base64 校验极严会导致 0x80090027），若仍报参数错则补全 pwszPluginRpId 重试
        let attempts = [
            WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
                pwszAuthenticatorName: PCWSTR(name_w.as_ptr()),
                rclsid: &CLSID_LITEWARDEN_PASSKEY_PLUGIN,
                pwszPluginRpId: PCWSTR::null(),
                pwszLightThemeLogoSvg: PCWSTR::null(),
                pwszDarkThemeLogoSvg: PCWSTR::null(),
                cbAuthenticatorInfo: cbor_info.len() as u32,
                pbAuthenticatorInfo: cbor_info.as_ptr(),
                cSupportedRpIds: 0,
                ppwszSupportedRpIds: ptr::null(),
            },
            WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
                pwszAuthenticatorName: PCWSTR(name_w.as_ptr()),
                rclsid: &CLSID_LITEWARDEN_PASSKEY_PLUGIN,
                pwszPluginRpId: PCWSTR(rp_id_w.as_ptr()),
                pwszLightThemeLogoSvg: PCWSTR::null(),
                pwszDarkThemeLogoSvg: PCWSTR::null(),
                cbAuthenticatorInfo: cbor_info.len() as u32,
                pbAuthenticatorInfo: cbor_info.as_ptr(),
                cSupportedRpIds: 0,
                ppwszSupportedRpIds: ptr::null(),
            },
        ];

        let mut last_hr = S_OK;
        for opts in &attempts {
            let mut resp: *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE = ptr::null_mut();
            let hr = add_fn(opts, &mut resp);
            if !resp.is_null() {
                if let Some(free_fn) = free_fn_opt {
                    free_fn(resp);
                }
            }
            if hr.is_ok() {
                return Ok("已成功注册为 Windows 11 系统 Passkey 提供程序".into());
            }
            last_hr = hr;
        }

        Err(format!(
            "WebAuthNPluginAddAuthenticator 调用失败 (HRESULT: 0x{:08X})",
            last_hr.0 as u32
        ))
    }
}

/// 在当前用户本机自动生成个人专属自签名证书与稀疏包身份（无需依赖开发者证书）
pub fn provision_local_passkey_identity(data_dir: &Path) -> Result<String, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| "无法解析当前程序目录".to_string())?;
    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("litewarden.exe");

    let stage_dir = data_dir.join("passkey-identity");
    let assets_dir = stage_dir.join("Assets");
    std::fs::create_dir_all(&assets_dir)
        .map_err(|e| format!("创建本地身份目录失败: {e}"))?;

    // 生成符合 AppxManifest 要求的极简纯色 PNG（直接嵌入 1x1 / 44x44 合法 PNG，无需外部资源）
    let icon_png = include_bytes!("../../../icons/icon.png");
    for name in ["Square44x44Logo.png", "Square150x150Logo.png", "StoreLogo.png"] {
        std::fs::write(assets_dir.join(name), icon_png)
            .map_err(|e| format!("写入图标 {name} 失败: {e}"))?;
    }

    let user_label = std::env::var("USERNAME")
        .ok()
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "User".into());
    let publisher = format!("CN=LiteWarden Local {user_label}");

    let manifest = format!(
        r##"<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"
  IgnorableNamespaces="uap uap10 rescap com">
  <Identity
    Name="com.litewarden.app"
    Publisher="{publisher}"
    Version="0.1.0.0"
    ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>LiteWarden</DisplayName>
    <PublisherDisplayName>LiteWarden Local</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
    <uap10:AllowExternalContent>true</uap10:AllowExternalContent>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.22621.0" MaxVersionTested="10.0.26100.0" />
  </Dependencies>
  <Resources>
    <Resource Language="zh-CN" />
    <Resource Language="en-US" />
  </Resources>
  <Applications>
    <Application
      Id="LiteWardenApp"
      Executable="{exe_name}"
      uap10:TrustLevel="mediumIL"
      uap10:RuntimeBehavior="packagedClassicApp">
      <uap:VisualElements
        DisplayName="LiteWarden"
        Description="LiteWarden Password &amp; Passkey Manager"
        BackgroundColor="#0f172a"
        Square150x150Logo="Assets\Square150x150Logo.png"
        Square44x44Logo="Assets\Square44x44Logo.png" />
      <Extensions>
        <com:Extension Category="windows.comServer">
          <com:ComServer>
            <com:ExeServer Executable="{exe_name}" Arguments="--passkey-plugin" DisplayName="LiteWarden Passkey Plugin">
              <com:Class Id="7A4B9E12-4F2C-4B89-9D1A-8E5F3C102B4D" />
            </com:ExeServer>
          </com:ComServer>
        </com:Extension>
      </Extensions>
    </Application>
  </Applications>
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
</Package>
"##
    );
    let manifest_path = stage_dir.join("AppxManifest.xml");
    std::fs::write(&manifest_path, manifest.as_bytes())
        .map_err(|e| format!("写入 AppxManifest.xml 失败: {e}"))?;

    let ps_script = format!(
        r#"$ErrorActionPreference = 'Stop'
$stage = '{stage}'
$exeDir = '{exe_dir}'
$manifest = '{manifest}'
$subject = '{publisher}'
$msixPath = Join-Path $stage 'LiteWardenLocal.msix'
$cerPath = Join-Path $stage 'LiteWardenLocal.cer'

$sdkBin = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64' -Directory -ErrorAction SilentlyContinue |
  Sort-Object Name -Descending |
  Where-Object {{ (Test-Path (Join-Path $_.FullName 'makeappx.exe')) -and (Test-Path (Join-Path $_.FullName 'signtool.exe')) }} |
  Select-Object -First 1

$existing = Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction SilentlyContinue
if ($existing) {{
  Remove-AppxPackage -Package $existing.PackageFullName
}}

if ($sdkBin) {{
  $cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {{ $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) }} |
    Select-Object -First 1
  if (-not $cert) {{
    $cert = New-SelfSignedCertificate -Type Custom -Subject $subject -KeyUsage DigitalSignature -FriendlyName 'LiteWarden Local SelfSigned' -CertStoreLocation 'Cert:\CurrentUser\My' -TextExtension @('2.5.29.37={{text}}1.3.6.1.5.5.7.3.3', '2.5.29.19={{text}}') -NotAfter (Get-Date).AddYears(5)
  }}
  Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
  $inRoot = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object {{ $_.Thumbprint -eq $cert.Thumbprint }}
  if (-not $inRoot) {{
    $p = Start-Process -FilePath 'certutil.exe' -ArgumentList '-addstore', 'Root', ('"' + $cerPath + '"') -Verb RunAs -Wait -PassThru
    if ($p.ExitCode -ne 0) {{ throw '未授予信任本机自签名证书权限' }}
  }}
  if (Test-Path $msixPath) {{ Remove-Item -Force $msixPath }}
  & (Join-Path $sdkBin.FullName 'makeappx.exe') pack /d $stage /p $msixPath /nv /o | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'makeappx 打包失败' }}
  & (Join-Path $sdkBin.FullName 'signtool.exe') sign /fd SHA256 /sha1 $cert.Thumbprint $msixPath | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'signtool 自签名失败' }}
  Add-AppxPackage -Path $msixPath -ExternalLocation $exeDir
  Write-Output 'SIGNED_MSIX'
}} else {{
  Add-AppxPackage -Register $manifest -ExternalLocation $exeDir
  Write-Output 'DEV_REGISTER'
}}
"#,
        stage = stage_dir.to_string_lossy().replace('\'', "''"),
        exe_dir = exe_dir.to_string_lossy().replace('\'', "''"),
        manifest = manifest_path.to_string_lossy().replace('\'', "''"),
        publisher = publisher.replace('\'', "''"),
    );

    let ps_path = stage_dir.join("provision.ps1");
    std::fs::write(&ps_path, ps_script.as_bytes())
        .map_err(|e| format!("写入本地配置脚本失败: {e}"))?;

    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &ps_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("SIGNED_MSIX") {
            return Ok(format!(
                "已用本机专属证书（{publisher}）完成自签名并安装系统身份，请从开始菜单重新打开 LiteWarden"
            ));
        }
        return Ok("已完成本机系统包身份注册（开发者模式），请从开始菜单重新打开 LiteWarden".into());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("0x80073CFF") || stderr.contains("开发人员模式") || stderr.to_ascii_lowercase().contains("developer") {
        return Err("需要开启 Windows「开发人员模式」（或安装 Windows SDK）才能在本机免签名挂载包身份，请点击下方「打开开发者设置」开启后重试".into());
    }
    Err(format!("本机自动配置失败：{}", stderr.trim()))
}

/// 移除独立绿色版在本机注册的稀疏包身份与自签名证书
pub fn remove_local_passkey_identity(data_dir: &Path) -> Result<String, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    if exe_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("\\windowsapps\\")
    {
        return Err("当前运行的是完整 MSIX 安装版，请通过 Windows「已安装的应用」卸载，或在绿色单文件版中使用移除身份功能。".into());
    }

    let _ = unregister_win11_passkey_plugin();

    let script = r#"
$ErrorActionPreference = 'Stop'
Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction SilentlyContinue | ForEach-Object {
  Remove-AppxPackage -Package $_.PackageFullName -ErrorAction SilentlyContinue
}
Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like 'CN=LiteWarden Local*' } |
  Remove-Item -Force -ErrorAction SilentlyContinue
$rootCerts = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like 'CN=LiteWarden Local*' }
if ($rootCerts) {
  $lines = $rootCerts | ForEach-Object { "certutil.exe -delstore Root $($_.Thumbprint)" }
  $cmd = $lines -join "; "
  $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmd))
  Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand',$encoded -Verb RunAs -Wait
}
"#;

    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .status()
        .map_err(|e| format!("执行 PowerShell 清理失败: {e}"))?;

    if !status.success() {
        return Err("移除本机稀疏包身份或证书未完成（可能取消了 UAC 授权）".into());
    }

    let stage_dir = data_dir.join("passkey-identity");
    if stage_dir.exists() {
        let _ = std::fs::remove_dir_all(&stage_dir);
    }

    Ok("已移除本机稀疏包身份与自签名证书，重新开启时可再次一键生成。".into())
}

/// 启动独立的控制台卸载向导，退出应用后卸载 LiteWarden 程序包并清理全部自签名证书
pub fn launch_uninstall_app_and_certs() -> Result<(), String> {
    use base64::Engine;
    use std::os::windows::process::CommandExt;

    let _ = unregister_win11_passkey_plugin();

    let script = r#"
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = 'LiteWarden 卸载与证书清理工具'

Write-Host '========================================' -ForegroundColor Cyan
Write-Host '  LiteWarden 卸载与证书清理工具' -ForegroundColor Cyan
Write-Host '========================================' -ForegroundColor Cyan
Write-Host ''
Write-Host '正在等待 LiteWarden 主程序退出...' -ForegroundColor Gray
Start-Sleep -Milliseconds 900
Get-Process -Name 'litewarden' -ErrorAction SilentlyContinue | ForEach-Object {
  try { $_.Kill(); $_.WaitForExit(3000) | Out-Null } catch {}
}
schtasks.exe /Delete /TN 'LiteWardenAdminLaunch' /F 2>$null | Out-Null
schtasks.exe /Delete /TN 'LiteWardenAdminAutostart' /F 2>$null | Out-Null

$pkgs = Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction SilentlyContinue
if ($pkgs) {
  foreach ($pkg in $pkgs) {
    Write-Host "[1/3] 正在卸载程序包: $($pkg.PackageFullName) ..." -ForegroundColor Yellow
    Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue
  }
} else {
  Write-Host '[1/3] 未检测到已安装的 LiteWarden 程序包。' -ForegroundColor Gray
}

$myCerts = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like 'CN=LiteWarden*' }
if ($myCerts) {
  foreach ($c in $myCerts) {
    Write-Host "[2/3] 正在移除个人证书: $($c.Subject) ($($c.Thumbprint))" -ForegroundColor Yellow
    Remove-Item $c.PSPath -Force -ErrorAction SilentlyContinue
  }
} else {
  Write-Host '[2/3] CurrentUser\My 中未检测到 LiteWarden 证书。' -ForegroundColor Gray
}

$rootCerts = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like 'CN=LiteWarden*' }
if ($rootCerts) {
  Write-Host '[3/3] 正在请求管理员权限以移除受信任根证书...' -ForegroundColor Yellow
  $lines = $rootCerts | ForEach-Object { "certutil.exe -delstore Root $($_.Thumbprint)" }
  $elevatedScript = "`$ErrorActionPreference='Stop'; " + ($lines -join '; ')
  $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($elevatedScript))
  $proc = Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand',$encoded -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -eq 0) {
    Write-Host '[3/3] 已成功移除 LocalMachine\Root 中的 LiteWarden 证书。' -ForegroundColor Green
  } else {
    Write-Host "[3/3] 移除根证书未完成（退出码: $($proc.ExitCode)）。" -ForegroundColor Red
  }
} else {
  Write-Host '[3/3] LocalMachine\Root 中未检测到 LiteWarden 证书。' -ForegroundColor Gray
}

Write-Host ''
$remPkg = [bool](Get-AppxPackage -Name 'com.litewarden.app' -ErrorAction SilentlyContinue)
$remMy = (Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like 'CN=LiteWarden*' }).Count
$remRoot = (Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like 'CN=LiteWarden*' }).Count
if (-not $remPkg -and $remMy -eq 0 -and $remRoot -eq 0) {
  Write-Host '清理完成！所有 LiteWarden 程序包与自签名证书均已移除。' -ForegroundColor Green
} else {
  Write-Host "仍有残留（程序包=$remPkg, 个人证书=$remMy, 根证书=$remRoot），请确认 UAC 授权后重试。" -ForegroundColor Red
}
Write-Host ''
Read-Host '按回车键关闭此窗口'
"#;

    let mut utf16le = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16le);

    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
        .creation_flags(CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(|e| format!("无法启动卸载向导窗口: {e}"))?;

    Ok(())
}

pub fn open_windows_developer_settings() -> Result<(), String> {
    let wide = to_wide_null("ms-settings:developers");
    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(wide.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (ret.0 as isize) <= 32 {
        return Err("无法打开 Windows 开发者设置页面".into());
    }
    Ok(())
}

pub fn open_windows_passkey_settings() -> Result<(), String> {
    let wide = to_wide_null("ms-settings:passkeys-advancedoptions");
    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(wide.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (ret.0 as isize) <= 32 {
        return Err("无法打开 Windows 通行密钥高级选项页面".into());
    }
    Ok(())
}

/// 调用 `WebAuthNPluginRemoveAuthenticator` 注销系统级 Passkey 提供程序
pub fn unregister_win11_passkey_plugin() -> Result<(), String> {
    let lib = load_webauthn()?;
    unsafe {
        let proc_rm = GetProcAddress(lib.0, s!("WebAuthNPluginRemoveAuthenticator"))
            .ok_or_else(|| "当前系统不支持 WebAuthNPluginRemoveAuthenticator".to_string())?;
        let rm_fn: unsafe extern "system" fn(*const GUID) -> HRESULT = std::mem::transmute(proc_rm);
        let hr = rm_fn(&CLSID_LITEWARDEN_PASSKEY_PLUGIN);
        if hr.is_err() {
            return Err(format!(
                "WebAuthNPluginRemoveAuthenticator 调用失败 (HRESULT: 0x{:08X})",
                hr.0 as u32
            ));
        }
    }
    Ok(())
}

/// 将当前密码库中的通行密钥元数据同步到 Windows 11 系统自动填充缓存
pub fn sync_win11_passkey_credentials(creds: &[PluginCredentialMeta]) -> Result<usize, String> {
    let lib = load_webauthn()?;
    unsafe {
        let (registered, _) = query_plugin_state_internal(lib.0);
        if !registered {
            return Ok(0);
        }

        if let Some(proc_rm_all) =
            GetProcAddress(lib.0, s!("WebAuthNPluginAuthenticatorRemoveAllCredentials"))
        {
            let rm_all_fn: unsafe extern "system" fn(*const GUID) -> HRESULT =
                std::mem::transmute(proc_rm_all);
            let _ = rm_all_fn(&CLSID_LITEWARDEN_PASSKEY_PLUGIN);
        }

        if creds.is_empty() {
            return Ok(0);
        }

        let proc_add = GetProcAddress(lib.0, s!("WebAuthNPluginAuthenticatorAddCredentials"))
            .ok_or_else(|| "当前系统不支持 WebAuthNPluginAuthenticatorAddCredentials".to_string())?;
        let add_creds_fn: unsafe extern "system" fn(
            *const GUID,
            u32,
            *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
        ) -> HRESULT = std::mem::transmute(proc_add);

        struct WideKeep {
            rp_id: Vec<u16>,
            rp_name: Vec<u16>,
            user_name: Vec<u16>,
            user_display: Vec<u16>,
        }
        let mut keepers = Vec::with_capacity(creds.len());
        let mut details = Vec::with_capacity(creds.len());
        for c in creds {
            keepers.push(WideKeep {
                rp_id: to_wide_null(&c.rp_id),
                rp_name: to_wide_null(&c.rp_name),
                user_name: to_wide_null(&c.user_name),
                user_display: to_wide_null(&c.user_display_name),
            });
        }
        for (c, k) in creds.iter().zip(keepers.iter()) {
            details.push(WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS {
                cbCredentialId: c.credential_id_bytes.len() as u32,
                pbCredentialId: c.credential_id_bytes.as_ptr(),
                pwszRpId: PCWSTR(k.rp_id.as_ptr()),
                pwszRpName: PCWSTR(k.rp_name.as_ptr()),
                cbUserId: c.user_id_bytes.len() as u32,
                pbUserId: c.user_id_bytes.as_ptr(),
                pwszUserName: PCWSTR(k.user_name.as_ptr()),
                pwszUserDisplayName: PCWSTR(k.user_display.as_ptr()),
            });
        }

        let hr = add_creds_fn(
            &CLSID_LITEWARDEN_PASSKEY_PLUGIN,
            details.len() as u32,
            details.as_ptr(),
        );
        if hr.is_err() {
            return Err(format!(
                "同步通行密钥元数据失败 (HRESULT: 0x{:08X})",
                hr.0 as u32
            ));
        }
    }
    Ok(creds.len())
}

fn perform_windows_hello_uv(
    hwnd: HWND,
    tx_id: &GUID,
    username: &str,
    hint: &str,
) -> Result<(), HRESULT> {
    let Ok(lib) = load_webauthn() else {
        return Err(E_FAIL);
    };
    unsafe {
        let Some(proc_uv) = GetProcAddress(lib.0, s!("WebAuthNPluginPerformUserVerification"))
        else {
            // 若系统未提供该方法则跳过
            return Ok(());
        };
        let uv_fn: unsafe extern "system" fn(
            *const WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST,
            *mut u32,
            *mut *mut u8,
        ) -> HRESULT = std::mem::transmute(proc_uv);

        let user_w = to_wide_null(username);
        let hint_w = to_wide_null(hint);
        let req = WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST {
            hwnd,
            rguidTransactionId: tx_id,
            pwszUsername: PCWSTR(user_w.as_ptr()),
            pwszDisplayHint: PCWSTR(hint_w.as_ptr()),
        };

        let mut cb_resp: u32 = 0;
        let mut pb_resp: *mut u8 = ptr::null_mut();
        let hr = uv_fn(&req, &mut cb_resp, &mut pb_resp);
        if !pb_resp.is_null() {
            if let Some(proc_free) =
                GetProcAddress(lib.0, s!("WebAuthNPluginFreeUserVerificationResponse"))
            {
                let free_fn: unsafe extern "system" fn(*mut u8) = std::mem::transmute(proc_free);
                free_fn(pb_resp);
            }
        }
        if hr.is_err() {
            return Err(hr);
        }
    }
    Ok(())
}

// ============================================================================
// IPluginAuthenticator COM 对象实现（手动精确虚表布局）
// ============================================================================

#[repr(C)]
struct IPluginAuthenticatorVtbl {
    query_interface:
        unsafe extern "system" fn(*mut PluginAuthenticatorCom, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut PluginAuthenticatorCom) -> u32,
    release: unsafe extern "system" fn(*mut PluginAuthenticatorCom) -> u32,
    make_credential: unsafe extern "system" fn(
        *mut PluginAuthenticatorCom,
        *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT,
    get_assertion: unsafe extern "system" fn(
        *mut PluginAuthenticatorCom,
        *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT,
    cancel_operation: unsafe extern "system" fn(
        *mut PluginAuthenticatorCom,
        *const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST,
    ) -> HRESULT,
    get_lock_status: unsafe extern "system" fn(*mut PluginAuthenticatorCom, *mut i32) -> HRESULT,
}

#[repr(C)]
struct PluginAuthenticatorCom {
    vtbl: *const IPluginAuthenticatorVtbl,
    ref_count: AtomicU32,
}

static PLUGIN_VTBL: IPluginAuthenticatorVtbl = IPluginAuthenticatorVtbl {
    query_interface: com_query_interface,
    add_ref: com_add_ref,
    release: com_release,
    make_credential: com_make_credential,
    get_assertion: com_get_assertion,
    cancel_operation: com_cancel_operation,
    get_lock_status: com_get_lock_status,
};

impl PluginAuthenticatorCom {
    fn new_raw() -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &PLUGIN_VTBL,
            ref_count: AtomicU32::new(1),
        }))
    }
}

unsafe extern "system" fn com_query_interface(
    this: *mut PluginAuthenticatorCom,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_IPLUGIN_AUTHENTICATOR {
        unsafe {
            *ppv = this as *mut c_void;
            com_add_ref(this);
        }
        return S_OK;
    }
    unsafe {
        *ppv = ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn com_add_ref(this: *mut PluginAuthenticatorCom) -> u32 {
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "system" fn com_release(this: *mut PluginAuthenticatorCom) -> u32 {
    let prev = unsafe { (*this).ref_count.fetch_sub(1, Ordering::Release) };
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        unsafe {
            drop(Box::from_raw(this));
        }
        return 0;
    }
    prev - 1
}

unsafe extern "system" fn com_get_lock_status(
    _this: *mut PluginAuthenticatorCom,
    lock_status: *mut i32,
) -> HRESULT {
    if lock_status.is_null() {
        return E_POINTER;
    }
    let unlocked = if PROXY_MODE.load(Ordering::SeqCst) {
        matches!(
            call_bridge(&BridgeRequest::GetStatus),
            Ok(BridgeResponse::Status { unlocked: true, .. })
        )
    } else {
        APP_HANDLE
            .get()
            .map(|app| tauri::async_runtime::block_on(is_vault_unlocked(app.state::<AppState>().inner())))
            .unwrap_or(false)
    };
    unsafe {
        // PluginLocked = 0, PluginUnlocked = 1
        *lock_status = if unlocked { 1 } else { 0 };
    }
    S_OK
}

unsafe extern "system" fn com_cancel_operation(
    _this: *mut PluginAuthenticatorCom,
    request: *const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST,
) -> HRESULT {
    if !request.is_null() {
        let tx = unsafe { (*request).transactionId };
        if let Ok(mut guard) = ACTIVE_CANCEL_TX.get_or_init(|| Mutex::new(None)).lock() {
            *guard = Some(tx);
        }
    }
    S_OK
}

unsafe extern "system" fn com_get_assertion(
    _this: *mut PluginAuthenticatorCom,
    request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
    response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
) -> HRESULT {
    if request.is_null() || response.is_null() {
        return E_POINTER;
    }
    unsafe {
        (*response).cbEncodedResponse = 0;
        (*response).pbEncodedResponse = ptr::null_mut();
    }

    if !PROXY_MODE.load(Ordering::SeqCst) && APP_HANDLE.get().is_none() {
        return HRESULT_NOT_READY;
    }
    let req = unsafe { &*request };
    if req.pbEncodedRequest.is_null() || req.cbEncodedRequest == 0 {
        return E_INVALIDARG;
    }

    let Ok(lib) = load_webauthn() else {
        return E_FAIL;
    };

    unsafe {
        let Some(proc_dec) = GetProcAddress(lib.0, s!("WebAuthNDecodeGetAssertionRequest")) else {
            return E_FAIL;
        };
        let Some(proc_free_dec) =
            GetProcAddress(lib.0, s!("WebAuthNFreeDecodedGetAssertionRequest"))
        else {
            return E_FAIL;
        };
        let Some(proc_enc) = GetProcAddress(lib.0, s!("WebAuthNEncodeGetAssertionResponse")) else {
            return E_FAIL;
        };

        let dec_fn: unsafe extern "system" fn(
            u32,
            *const u8,
            *mut *mut WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST,
        ) -> HRESULT = std::mem::transmute(proc_dec);
        let free_dec_fn: unsafe extern "system" fn(*mut WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST) =
            std::mem::transmute(proc_free_dec);
        let enc_fn: unsafe extern "system" fn(
            *const WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE,
            *mut u32,
            *mut *mut u8,
        ) -> HRESULT = std::mem::transmute(proc_enc);

        let mut decoded: *mut WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST = ptr::null_mut();
        let hr = dec_fn(req.cbEncodedRequest, req.pbEncodedRequest, &mut decoded);
        if hr.is_err() || decoded.is_null() {
            return hr;
        }

        let d = &*decoded;
        let rp_id = if !d.pwszRpId.is_null() {
            from_pcwstr(d.pwszRpId)
        } else if !d.pbRpId.is_null() && d.cbRpId > 0 {
            String::from_utf8_lossy(std::slice::from_raw_parts(d.pbRpId, d.cbRpId as usize))
                .into_owned()
        } else {
            String::new()
        };

        let client_data_hash = if !d.pbClientDataHash.is_null() && d.cbClientDataHash == 32 {
            std::slice::from_raw_parts(d.pbClientDataHash, 32).to_vec()
        } else {
            free_dec_fn(decoded);
            return E_INVALIDARG;
        };

        let mut allowed_ids = Vec::new();
        if d.CredentialList.cCredentials > 0 && !d.CredentialList.ppCredentials.is_null() {
            let ptrs = std::slice::from_raw_parts(
                d.CredentialList.ppCredentials,
                d.CredentialList.cCredentials as usize,
            );
            for &cred_ptr in ptrs {
                if !cred_ptr.is_null() {
                    let c = &*cred_ptr;
                    if !c.pbId.is_null() && c.cbId > 0 {
                        allowed_ids.push(std::slice::from_raw_parts(c.pbId, c.cbId as usize).to_vec());
                    }
                }
            }
        }
        free_dec_fn(decoded);

        // 若密码库未解锁，先自动拉起主窗口等待用户解锁，再继续签名
        let (just_unlocked, skip_uv) = match resolve_unlock_and_skip_uv(std::time::Duration::from_secs(90)) {
            Ok(v) => v,
            Err(unlock_hr) => return unlock_hr,
        };

        // 先尝试从内存库签名（检验解锁状态与匹配凭据）
        let assertion = match resolve_sign_passkey(&rp_id, &client_data_hash, &allowed_ids) {
            Ok(a) => a,
            Err(hr) => return hr,
        };

        // 若用户刚刚通过主窗口输入密码/PIN 完成解锁，或开启了「已解锁跳过二次确认」，则不再重复弹出 Windows Hello PIN
        if !just_unlocked && !skip_uv {
            let hint = format!("使用 LiteWarden 通行密钥登录 {rp_id}");
            if let Err(uv_hr) =
                perform_windows_hello_uv(req.hWnd, &req.transactionId, &assertion.user_name, &hint)
            {
                log_plugin_event(&format!(
                    "GetAssertion Windows Hello UV failed rp={rp_id}: hr=0x{:08X}",
                    uv_hr.0 as u32
                ));
                return uv_hr;
            }
        }

        // 构造标准 WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE 并尝试交由 webauthn.dll 编码；
        // 若系统 API 返回错误（如 0x8007000D），则回退到规范 CTAP2 CBOR 编码
        let mut auth_data = assertion.authenticator_data;
        let mut sig = assertion.signature_der;
        let mut cred_id = assertion.credential_id_bytes;
        let mut user_handle = assertion.user_handle_bytes;
        let cred_type_w = to_wide_null("public-key");
        let user_name_w = to_wide_null(&assertion.user_name);
        let user_disp_w = to_wide_null(&assertion.user_display_name);

        let user_info = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: 1,
            cbId: user_handle.len() as u32,
            pbId: if user_handle.is_empty() {
                ptr::null_mut()
            } else {
                user_handle.as_mut_ptr()
            },
            pwszName: PCWSTR(user_name_w.as_ptr()),
            pwszIcon: PCWSTR::null(),
            pwszDisplayName: PCWSTR(user_disp_w.as_ptr()),
        };

        let mut assertion_struct: WEBAUTHN_ASSERTION = std::mem::zeroed();
        assertion_struct.dwVersion = 1;
        assertion_struct.cbAuthenticatorData = auth_data.len() as u32;
        assertion_struct.pbAuthenticatorData = auth_data.as_mut_ptr();
        assertion_struct.cbSignature = sig.len() as u32;
        assertion_struct.pbSignature = sig.as_mut_ptr();
        assertion_struct.Credential = WEBAUTHN_CREDENTIAL {
            dwVersion: 1,
            cbId: cred_id.len() as u32,
            pbId: cred_id.as_mut_ptr(),
            pwszCredentialType: PCWSTR(cred_type_w.as_ptr()),
        };
        assertion_struct.cbUserId = user_handle.len() as u32;
        assertion_struct.pbUserId = if user_handle.is_empty() {
            ptr::null_mut()
        } else {
            user_handle.as_mut_ptr()
        };

        let resp_struct = WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE {
            WebAuthNAssertion: assertion_struct,
            pUserInformation: &user_info,
            dwNumberOfCredentials: 1,
            lUserSelected: 1,
            cbLargeBlobKey: 0,
            pbLargeBlobKey: ptr::null_mut(),
            cbUnsignedExtensionOutputs: 0,
            pbUnsignedExtensionOutputs: ptr::null_mut(),
        };

        let mut cb_out: u32 = 0;
        let mut pb_out: *mut u8 = ptr::null_mut();
        let enc_hr = enc_fn(&resp_struct, &mut cb_out, &mut pb_out);
        let fallback_cbor;
        let encoded_slice = if enc_hr.is_ok() && !pb_out.is_null() && cb_out > 0 {
            log_plugin_event(&format!(
                "GetAssertion encoded via webauthn.dll rp={rp_id} bytes={cb_out}"
            ));
            std::slice::from_raw_parts(pb_out, cb_out as usize)
        } else {
            log_plugin_event(&format!(
                "GetAssertion WebAuthNEncodeGetAssertionResponse hr=0x{:08X}, using CTAP2 CBOR fallback rp={rp_id}",
                enc_hr.0 as u32
            ));
            fallback_cbor = encode_ctap2_get_assertion_response_cbor(
                &cred_id,
                &auth_data,
                &sig,
                &user_handle,
                &assertion.user_name,
                &assertion.user_display_name,
            );
            &fallback_cbor
        };
        let copied = alloc_co_task_bytes(encoded_slice);
        match copied {
            Ok((co_ptr, co_len)) => {
                (*response).cbEncodedResponse = co_len;
                (*response).pbEncodedResponse = co_ptr;
                S_OK
            }
            Err(e) => {
                log_plugin_event(&format!(
                    "GetAssertion alloc_co_task_bytes failed rp={rp_id}: hr=0x{:08X}",
                    e.0 as u32
                ));
                e
            }
        }
    }
}

unsafe extern "system" fn com_make_credential(
    _this: *mut PluginAuthenticatorCom,
    request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
    response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
) -> HRESULT {
    if request.is_null() || response.is_null() {
        return E_POINTER;
    }
    unsafe {
        (*response).cbEncodedResponse = 0;
        (*response).pbEncodedResponse = ptr::null_mut();
    }

    if !PROXY_MODE.load(Ordering::SeqCst) && APP_HANDLE.get().is_none() {
        return HRESULT_NOT_READY;
    }
    let req = unsafe { &*request };
    if req.pbEncodedRequest.is_null() || req.cbEncodedRequest == 0 {
        return E_INVALIDARG;
    }

    let Ok(lib) = load_webauthn() else {
        return E_FAIL;
    };

    unsafe {
        let Some(proc_dec) = GetProcAddress(lib.0, s!("WebAuthNDecodeMakeCredentialRequest"))
        else {
            return E_FAIL;
        };
        let Some(proc_free_dec) =
            GetProcAddress(lib.0, s!("WebAuthNFreeDecodedMakeCredentialRequest"))
        else {
            return E_FAIL;
        };
        let Some(proc_enc) = GetProcAddress(lib.0, s!("WebAuthNEncodeMakeCredentialResponse"))
        else {
            return E_FAIL;
        };

        let dec_fn: unsafe extern "system" fn(
            u32,
            *const u8,
            *mut *mut WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST,
        ) -> HRESULT = std::mem::transmute(proc_dec);
        let free_dec_fn: unsafe extern "system" fn(
            *mut WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST,
        ) = std::mem::transmute(proc_free_dec);
        let enc_fn: unsafe extern "system" fn(
            *const WEBAUTHN_CREDENTIAL_ATTESTATION,
            *mut u32,
            *mut *mut u8,
        ) -> HRESULT = std::mem::transmute(proc_enc);

        let mut decoded: *mut WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST = ptr::null_mut();
        let hr = dec_fn(req.cbEncodedRequest, req.pbEncodedRequest, &mut decoded);
        if hr.is_err() || decoded.is_null() {
            return hr;
        }

        let d = &*decoded;
        let rp_id = if !d.pRpInformation.is_null() && !(*d.pRpInformation).pwszId.is_null() {
            from_pcwstr((*d.pRpInformation).pwszId)
        } else if !d.pbRpId.is_null() && d.cbRpId > 0 {
            String::from_utf8_lossy(std::slice::from_raw_parts(d.pbRpId, d.cbRpId as usize))
                .into_owned()
        } else {
            String::new()
        };
        let rp_name = if !d.pRpInformation.is_null() && !(*d.pRpInformation).pwszName.is_null() {
            let s = from_pcwstr((*d.pRpInformation).pwszName);
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        };

        let (user_handle, user_name, user_display_name) = if !d.pUserInformation.is_null() {
            let u = &*d.pUserInformation;
            let uh = if !u.pbId.is_null() && u.cbId > 0 {
                std::slice::from_raw_parts(u.pbId, u.cbId as usize).to_vec()
            } else {
                Vec::new()
            };
            let uname = from_pcwstr(u.pwszName);
            let udisp = {
                let s = from_pcwstr(u.pwszDisplayName);
                if s.is_empty() { None } else { Some(s) }
            };
            (uh, uname, udisp)
        } else {
            (Vec::new(), String::new(), None)
        };

        let client_data_hash = if !d.pbClientDataHash.is_null() && d.cbClientDataHash == 32 {
            std::slice::from_raw_parts(d.pbClientDataHash, 32).to_vec()
        } else {
            free_dec_fn(decoded);
            return E_INVALIDARG;
        };
        free_dec_fn(decoded);

        let (just_unlocked, skip_uv) =
            match resolve_unlock_and_skip_uv(std::time::Duration::from_secs(90)) {
                Ok(v) => v,
                Err(unlock_hr) => return unlock_hr,
            };

        // 若用户刚刚通过主窗口输入密码/PIN 完成解锁，或开启了「已解锁跳过二次确认」，则不再重复弹出 Windows Hello PIN
        if !just_unlocked && !skip_uv {
            let hint = format!("在 LiteWarden 中为 {rp_id} 创建通行密钥");
            if let Err(uv_hr) =
                perform_windows_hello_uv(req.hWnd, &req.transactionId, &user_name, &hint)
            {
                log_plugin_event(&format!(
                    "MakeCredential Windows Hello UV failed rp={rp_id}: hr=0x{:08X}",
                    uv_hr.0 as u32
                ));
                return uv_hr;
            }
        }

        let (mut auth_data, mut att_obj, mut cred_id) = match resolve_create_passkey(
            rp_id.clone(),
            rp_name,
            &user_handle,
            user_name,
            user_display_name,
            &client_data_hash,
        ) {
            Ok(v) => v,
            Err(hr) => return hr,
        };
        let fmt_w = to_wide_null("none");

        let mut att: WEBAUTHN_CREDENTIAL_ATTESTATION = std::mem::zeroed();
        att.dwVersion = 1;
        att.pwszFormatType = PCWSTR(fmt_w.as_ptr());
        att.cbAuthenticatorData = auth_data.len() as u32;
        att.pbAuthenticatorData = auth_data.as_mut_ptr();
        att.cbAttestation = 0;
        att.pbAttestation = ptr::null_mut();
        att.dwAttestationDecodeType = 0;
        att.pvAttestationDecode = ptr::null_mut();
        att.cbAttestationObject = att_obj.len() as u32;
        att.pbAttestationObject = att_obj.as_mut_ptr();
        att.cbCredentialId = cred_id.len() as u32;
        att.pbCredentialId = cred_id.as_mut_ptr();

        let mut cb_out: u32 = 0;
        let mut pb_out: *mut u8 = ptr::null_mut();
        let enc_hr = enc_fn(&att, &mut cb_out, &mut pb_out);
        let fallback_cbor;
        let encoded_slice = if enc_hr.is_ok() && !pb_out.is_null() && cb_out > 0 {
            log_plugin_event(&format!(
                "MakeCredential encoded via webauthn.dll rp={rp_id} bytes={cb_out}"
            ));
            std::slice::from_raw_parts(pb_out, cb_out as usize)
        } else {
            log_plugin_event(&format!(
                "MakeCredential WebAuthNEncodeMakeCredentialResponse hr=0x{:08X}, using CTAP2 CBOR fallback rp={rp_id}",
                enc_hr.0 as u32
            ));
            fallback_cbor = encode_ctap2_make_credential_response_cbor(&auth_data);
            &fallback_cbor
        };
        match alloc_co_task_bytes(encoded_slice) {
            Ok((co_ptr, co_len)) => {
                (*response).cbEncodedResponse = co_len;
                (*response).pbEncodedResponse = co_ptr;
                S_OK
            }
            Err(e) => e,
        }
    }
}

// ============================================================================
// COM 类工厂（手动标准 IClassFactory vtable，用于 CoRegisterClassObject）
// ============================================================================

const IID_ICLASS_FACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);

#[repr(C)]
struct IClassFactoryVtbl {
    query_interface:
        unsafe extern "system" fn(*mut PluginClassFactoryCom, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut PluginClassFactoryCom) -> u32,
    release: unsafe extern "system" fn(*mut PluginClassFactoryCom) -> u32,
    create_instance: unsafe extern "system" fn(
        *mut PluginClassFactoryCom,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut PluginClassFactoryCom, BOOL) -> HRESULT,
}

#[repr(C)]
struct PluginClassFactoryCom {
    vtbl: *const IClassFactoryVtbl,
    ref_count: AtomicU32,
}

static FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: factory_query_interface,
    add_ref: factory_add_ref,
    release: factory_release,
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

impl PluginClassFactoryCom {
    fn new_raw() -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &FACTORY_VTBL,
            ref_count: AtomicU32::new(1),
        }))
    }
}

unsafe extern "system" fn factory_query_interface(
    this: *mut PluginClassFactoryCom,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_ICLASS_FACTORY {
        unsafe {
            *ppv = this as *mut c_void;
            factory_add_ref(this);
        }
        return S_OK;
    }
    unsafe {
        *ppv = ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn factory_add_ref(this: *mut PluginClassFactoryCom) -> u32 {
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "system" fn factory_release(this: *mut PluginClassFactoryCom) -> u32 {
    let prev = unsafe { (*this).ref_count.fetch_sub(1, Ordering::Release) };
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        unsafe {
            drop(Box::from_raw(this));
        }
        return 0;
    }
    prev - 1
}

unsafe extern "system" fn factory_create_instance(
    _this: *mut PluginClassFactoryCom,
    punk_outer: *mut c_void,
    riid: *const GUID,
    ppv_object: *mut *mut c_void,
) -> HRESULT {
    if !punk_outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    if ppv_object.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let instance = PluginAuthenticatorCom::new_raw();
    let hr = unsafe { com_query_interface(instance, riid, ppv_object) };
    unsafe {
        com_release(instance);
    }
    hr
}

unsafe extern "system" fn factory_lock_server(
    _this: *mut PluginClassFactoryCom,
    _flock: BOOL,
) -> HRESULT {
    S_OK
}

/// 启动后台 COM 类工厂线程，在具备 Package Identity 时向 Windows 注册进程外 IPluginAuthenticator 服务
pub fn start_passkey_com_server(app: tauri::AppHandle) {
    let _ = APP_HANDLE.set(app);
    if !detect_msix_package_identity() {
        return;
    }
    if COM_SERVER_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    std::thread::spawn(|| unsafe {
        let hr_init = CoInitializeEx(None, COINIT_MULTITHREADED);
        if hr_init != S_OK && hr_init != S_FALSE {
            return;
        }

        let raw_factory = PluginClassFactoryCom::new_raw();
        let factory = IClassFactory::from_raw(raw_factory as *mut c_void);
        let Ok(_cookie) = CoRegisterClassObject(
            &CLSID_LITEWARDEN_PASSKEY_PLUGIN,
            &factory,
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE,
        ) else {
            return;
        };

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {}
    });
}

struct ResolvedAssertionData {
    authenticator_data: Vec<u8>,
    signature_der: Vec<u8>,
    credential_id_bytes: Vec<u8>,
    user_handle_bytes: Vec<u8>,
    user_name: String,
    user_display_name: String,
}

fn resolve_unlock_and_skip_uv(timeout: std::time::Duration) -> Result<(bool, bool), HRESULT> {
    if PROXY_MODE.load(Ordering::SeqCst) {
        return match call_bridge(&BridgeRequest::EnsureUnlocked {
            timeout_secs: timeout.as_secs(),
        }) {
            Ok(BridgeResponse::Unlocked {
                ok: true,
                just_unlocked,
                skip_uv,
                ..
            }) => Ok((just_unlocked, skip_uv)),
            Ok(BridgeResponse::Unlocked { hr, .. }) => Err(HRESULT(hr)),
            Ok(_) | Err(_) => Err(HRESULT_CANCELLED),
        };
    }

    let Some(app) = APP_HANDLE.get() else {
        return Err(HRESULT_NOT_READY);
    };
    let just_unlocked = ensure_vault_unlocked_for_plugin(app, timeout)?;
    Ok((just_unlocked, get_skip_uv_when_unlocked()))
}

fn resolve_sign_passkey(
    rp_id: &str,
    client_data_hash: &[u8],
    allowed_ids: &[Vec<u8>],
) -> Result<ResolvedAssertionData, HRESULT> {
    if PROXY_MODE.load(Ordering::SeqCst) {
        return match call_bridge(&BridgeRequest::GetAssertion {
            rp_id: rp_id.to_string(),
            client_data_hash: client_data_hash.to_vec(),
            allowed_ids: allowed_ids.to_vec(),
        }) {
            Ok(BridgeResponse::GetAssertionResult {
                ok: true,
                credential_id,
                authenticator_data,
                signature_der,
                user_handle,
                user_name,
                user_display_name,
                ..
            }) => Ok(ResolvedAssertionData {
                authenticator_data,
                signature_der,
                credential_id_bytes: credential_id,
                user_handle_bytes: user_handle,
                user_name,
                user_display_name,
            }),
            Ok(BridgeResponse::GetAssertionResult { hr, error, .. }) => {
                if let Some(e) = error {
                    log_plugin_event(&format!("Proxy GetAssertion failed rp={rp_id}: {e}"));
                }
                Err(HRESULT(hr))
            }
            Ok(_) => {
                log_plugin_event(&format!("Proxy GetAssertion unexpected response rp={rp_id}"));
                Err(HRESULT_NOT_FOUND)
            }
            Err(e) => {
                log_plugin_event(&format!("Proxy GetAssertion bridge error rp={rp_id}: {e:?}"));
                Err(HRESULT_NOT_FOUND)
            }
        };
    }

    let Some(app) = APP_HANDLE.get() else {
        return Err(HRESULT_NOT_READY);
    };
    let state = app.state::<AppState>();
    let assertion = match tauri::async_runtime::block_on(sign_passkey_for_plugin(
        state.inner(),
        rp_id,
        client_data_hash,
        allowed_ids,
    )) {
        Ok(a) => a,
        Err(err) => {
            log_plugin_event(&format!("GetAssertion sign_passkey_for_plugin failed rp={rp_id}: {err}"));
            return Err(HRESULT_NOT_FOUND);
        }
    };
    Ok(ResolvedAssertionData {
        authenticator_data: assertion.authenticator_data,
        signature_der: assertion.signature_der,
        credential_id_bytes: assertion.credential_id_bytes,
        user_handle_bytes: assertion.user_handle_bytes,
        user_name: assertion.user_name,
        user_display_name: assertion.user_display_name,
    })
}

fn resolve_create_passkey(
    rp_id: String,
    rp_name: Option<String>,
    user_handle: &[u8],
    user_name: String,
    user_display_name: Option<String>,
    client_data_hash: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), HRESULT> {
    if PROXY_MODE.load(Ordering::SeqCst) {
        return match call_bridge(&BridgeRequest::MakeCredential {
            rp_id: rp_id.clone(),
            rp_name,
            user_handle: user_handle.to_vec(),
            user_name,
            user_display_name,
            client_data_hash: client_data_hash.to_vec(),
        }) {
            Ok(BridgeResponse::MakeCredentialResult {
                ok: true,
                authenticator_data,
                attestation_object,
                credential_id,
                ..
            }) => Ok((authenticator_data, attestation_object, credential_id)),
            Ok(BridgeResponse::MakeCredentialResult { hr, error, .. }) => {
                if let Some(e) = error {
                    log_plugin_event(&format!("Proxy MakeCredential failed rp={rp_id}: {e}"));
                }
                Err(HRESULT(hr))
            }
            Ok(_) => {
                log_plugin_event(&format!("Proxy MakeCredential unexpected response rp={rp_id}"));
                Err(HRESULT_CANCELLED)
            }
            Err(e) => {
                log_plugin_event(&format!("Proxy MakeCredential bridge error rp={rp_id}: {e:?}"));
                Err(HRESULT_CANCELLED)
            }
        };
    }

    let Some(app) = APP_HANDLE.get() else {
        return Err(HRESULT_NOT_READY);
    };
    let state = app.state::<AppState>();
    let (created_resp, cred_bytes) = match tauri::async_runtime::block_on(
        create_passkey_for_plugin(
            state.inner(),
            rp_id.clone(),
            rp_name,
            user_handle,
            user_name,
            user_display_name,
            client_data_hash,
        ),
    ) {
        Ok(v) => v,
        Err(err) => {
            log_plugin_event(&format!("MakeCredential create_passkey_for_plugin failed rp={rp_id}: {err}"));
            return Err(HRESULT_CANCELLED);
        }
    };

    if let Ok(creds) = tauri::async_runtime::block_on(collect_plugin_passkey_metadata(state.inner())) {
        match sync_win11_passkey_credentials(&creds) {
            Ok(n) => log_plugin_event(&format!("MakeCredential auto-synced {n} credentials to Windows")),
            Err(e) => log_plugin_event(&format!("MakeCredential auto-sync warning: {e}")),
        }
    }
    let _ = app.emit("vault-snapshot-updated", ());
    Ok((
        created_resp.authenticator_data,
        created_resp.attestation_object,
        cred_bytes,
    ))
}

/// 管理员主进程调用：启动仅限当前用户访问的安全命名管道服务，处理来自普通权限代理的 Passkey 请求
pub fn start_passkey_bridge_server(app: tauri::AppHandle) {
    let _ = APP_HANDLE.set(app.clone());
    if !detect_msix_package_identity() {
        return;
    }
    if BRIDGE_SERVER_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    start_bridge_server(move |req| match req {
        BridgeRequest::Ping => BridgeResponse::Pong,
        BridgeRequest::GetStatus => {
            let state = app.state::<AppState>();
            let unlocked = tauri::async_runtime::block_on(is_vault_unlocked(state.inner()));
            BridgeResponse::Status {
                unlocked,
                skip_uv: get_skip_uv_when_unlocked(),
            }
        }
        BridgeRequest::EnsureUnlocked { timeout_secs } => {
            match ensure_vault_unlocked_for_plugin(&app, std::time::Duration::from_secs(timeout_secs)) {
                Ok(just_unlocked) => BridgeResponse::Unlocked {
                    ok: true,
                    just_unlocked,
                    skip_uv: get_skip_uv_when_unlocked(),
                    hr: S_OK.0,
                },
                Err(hr) => BridgeResponse::Unlocked {
                    ok: false,
                    just_unlocked: false,
                    skip_uv: false,
                    hr: hr.0,
                },
            }
        }
        BridgeRequest::MakeCredential {
            rp_id,
            rp_name,
            user_handle,
            user_name,
            user_display_name,
            client_data_hash,
        } => {
            let state = app.state::<AppState>();
            match tauri::async_runtime::block_on(create_passkey_for_plugin(
                state.inner(),
                rp_id,
                rp_name,
                &user_handle,
                user_name,
                user_display_name,
                &client_data_hash,
            )) {
                Ok((created_resp, cred_bytes)) => {
                    if let Ok(creds) =
                        tauri::async_runtime::block_on(collect_plugin_passkey_metadata(state.inner()))
                    {
                        let _ = sync_win11_passkey_credentials(&creds);
                    }
                    let _ = app.emit("vault-snapshot-updated", ());
                    BridgeResponse::MakeCredentialResult {
                        ok: true,
                        hr: S_OK.0,
                        authenticator_data: created_resp.authenticator_data,
                        attestation_object: created_resp.attestation_object,
                        credential_id: cred_bytes,
                        error: None,
                    }
                }
                Err(err) => BridgeResponse::MakeCredentialResult {
                    ok: false,
                    hr: HRESULT_CANCELLED.0,
                    authenticator_data: Vec::new(),
                    attestation_object: Vec::new(),
                    credential_id: Vec::new(),
                    error: Some(err),
                },
            }
        }
        BridgeRequest::GetAssertion {
            rp_id,
            client_data_hash,
            allowed_ids,
        } => {
            let state = app.state::<AppState>();
            match tauri::async_runtime::block_on(sign_passkey_for_plugin(
                state.inner(),
                &rp_id,
                &client_data_hash,
                &allowed_ids,
            )) {
                Ok(a) => BridgeResponse::GetAssertionResult {
                    ok: true,
                    hr: S_OK.0,
                    credential_id: a.credential_id_bytes,
                    authenticator_data: a.authenticator_data,
                    signature_der: a.signature_der,
                    user_handle: a.user_handle_bytes,
                    user_name: a.user_name,
                    user_display_name: a.user_display_name,
                    error: None,
                },
                Err(err) => BridgeResponse::GetAssertionResult {
                    ok: false,
                    hr: HRESULT_NOT_FOUND.0,
                    credential_id: Vec::new(),
                    authenticator_data: Vec::new(),
                    signature_der: Vec::new(),
                    user_handle: Vec::new(),
                    user_name: String::new(),
                    user_display_name: String::new(),
                    error: Some(err),
                },
            }
        }
    });
}

/// 普通权限 `--passkey-plugin` 进程调用：若检测到管理员主进程管道在线，则运行纯 Rust 无 WebView2 轻量 COM 代理
pub fn try_run_headless_passkey_proxy() -> bool {
    if super::window_probe::is_current_process_elevated()
        || !detect_msix_package_identity()
        || !is_bridge_alive()
    {
        return false;
    }

    PROXY_MODE.store(true, Ordering::SeqCst);
    unsafe {
        let hr_init = CoInitializeEx(None, COINIT_MULTITHREADED);
        if hr_init != S_OK && hr_init != S_FALSE {
            return true;
        }
        let raw_factory = PluginClassFactoryCom::new_raw();
        let factory = IClassFactory::from_raw(raw_factory as *mut c_void);
        let Ok(_cookie) = CoRegisterClassObject(
            &CLSID_LITEWARDEN_PASSKEY_PLUGIN,
            &factory,
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE,
        ) else {
            return true;
        };

        // 后台看门狗：若管理员主进程退出或空闲超时且无活跃 COM 对象，自动退出释放
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(30));
            loop {
                std::thread::sleep(std::time::Duration::from_secs(15));
                if !is_bridge_alive() {
                    std::process::exit(0);
                }
            }
        });

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {}
    }
    true
}
