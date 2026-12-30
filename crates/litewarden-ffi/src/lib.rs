use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use litewarden_core::api::{BitwardenClient, ServerEndpoints};
use litewarden_core::crypto::{
    KdfConfig, SymmetricKey, decrypt_bytes, decrypt_rsa_bytes, decrypt_user_key,
    derive_master_key, derive_master_password_hash, encrypt_string,
};
use litewarden_core::error::CoreError;
use url::Url;
use litewarden_core::models::{
    CipherWriteInput, LoginOutcome, RawCipher, RawLogin, RawLoginUri, RawSyncResponse, VaultCard,
    VaultCipher, VaultField, VaultIdentity, VaultSnapshot, VaultUri,
};
use litewarden_core::passkey::{
    CreatePasskeyRequest, SignAssertionRequest, create_passkey, decrypt_passkey_record,
    encrypt_passkey_record, sign_assertion,
};
use litewarden_core::password_gen::{
    PassphraseOptions, PasswordOptions, PinOptions, generate_passphrase, generate_password,
    generate_pin,
};
use litewarden_core::pin::{
    PinPolicy, PinProtectedPayload, seal_user_key_with_pin, unseal_user_key_with_pin,
};
use litewarden_core::store::{StoredAccountMeta, VaultStore};
use litewarden_core::totp::generate_totp_now;
use litewarden_core::vault::{
    build_cipher_update_request, decrypt_sync_response, encrypt_cipher_for_create,
    encrypt_cipher_for_update, encrypt_folder_name,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

const SETTING_PIN_PAYLOAD: &str = "mobile_pin_payload";

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("密码库未解锁")]
    Locked,
    #[error("尚未登录任何账号")]
    NoAccount,
    #[error("认证失败：{msg}")]
    Auth { msg: String },
    #[error("网络或服务器错误：{msg}")]
    Network { msg: String },
    #[error("内部错误：{msg}")]
    Internal { msg: String },
}

impl From<CoreError> for FfiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::VaultLocked => FfiError::Locked,
            CoreError::InvalidCredentials => FfiError::Auth {
                msg: "邮箱或主密码错误".into(),
            },
            CoreError::DecryptionFailed(msg) => FfiError::Auth { msg },
            CoreError::Network(e) => FfiError::Network { msg: e.to_string() },
            CoreError::ApiError { status, message } => FfiError::Network {
                msg: format!("HTTP {status}: {message}"),
            },
            other => FfiError::Internal {
                msg: other.to_string(),
            },
        }
    }
}

// 网络请求复用当前解锁会话的连接池，等待网络时不持有密码库锁。
struct SessionNetwork {
    client: BitwardenClient,
    refresh: Mutex<()>,
    sync: Mutex<()>,
}

struct UnlockedSession {
    network: Option<Arc<SessionNetwork>>,
    meta: StoredAccountMeta,
    user_key: SymmetricKey,
    access_token: Option<String>,
    snapshot: VaultSnapshot,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSavedAccountInfo {
    pub server_url: String,
    pub email: String,
    pub synced_at: Option<String>,
    pub has_pin: bool,
    pub accept_invalid_certs: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTwoFactorChallenge {
    pub providers: Vec<u8>,
    pub email_hint: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiLoginResult {
    Success { snapshot: FfiVaultSnapshot },
    TwoFactorRequired { challenge: FfiTwoFactorChallenge },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAccountSummary {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub server_url: String,
    pub organization_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultUri {
    pub uri: String,
    pub match_type: Option<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultField {
    pub name: String,
    pub value: String,
    pub field_type: u8,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultIdentity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeySummary {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub creation_date: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultCipher {
    pub id: String,
    pub cipher_type: u8,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub name: String,
    pub favorite: bool,
    pub deleted: bool,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub has_totp: bool,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<String>,
    pub uri_entries: Vec<FfiVaultUri>,
    pub passkeys: Vec<FfiPasskeySummary>,
    pub fields: Vec<FfiVaultField>,
    pub card: Option<FfiVaultCard>,
    pub identity: Option<FfiVaultIdentity>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultSnapshot {
    pub profile: FfiAccountSummary,
    pub folders: Vec<FfiVaultFolder>,
    pub ciphers: Vec<FfiVaultCipher>,
    pub synced_at: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCipherWriteInput {
    pub cipher_type: u8,
    pub folder_id: Option<String>,
    pub name: String,
    pub favorite: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<String>,
    pub uri_entries: Option<Vec<FfiVaultUri>>,
    pub fields: Vec<FfiVaultField>,
    pub card: Option<FfiVaultCard>,
    pub identity: Option<FfiVaultIdentity>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTotpCode {
    pub code: String,
    pub next_code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasswordOptions {
    pub length: u32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub exclude_strict_symbols: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPassphraseOptions {
    pub word_count: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPinOptions {
    pub length: u32,
    pub avoid_repeating: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMatchedCipher {
    pub cipher: FfiVaultCipher,
    pub score: i32,
    pub match_reason: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyCandidate {
    pub cipher_id: String,
    pub cipher_name: String,
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCreatePasskeyRequest {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle_b64url: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
    pub challenge_b64url: String,
    pub origin: String,
    pub client_data_hash: Option<Vec<u8>>,
    pub discoverable: bool,
    pub user_verified: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCreatePasskeyResponse {
    pub credential_id_b64url: String,
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub public_key_spki_der: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSignAssertionRequest {
    pub rp_id: String,
    pub challenge_b64url: String,
    pub origin: String,
    pub client_data_hash: Option<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyAssertionResponse {
    pub credential_id_b64url: String,
    pub user_handle_b64url: Option<String>,
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    pub signature_der: Vec<u8>,
}

#[uniffi::export]
pub fn ffi_generate_totp(secret_or_uri: String) -> Result<FfiTotpCode, FfiError> {
    let code = generate_totp_now(&secret_or_uri)?;
    Ok(FfiTotpCode {
        code: code.code,
        next_code: code.next_code,
        period: code.period,
        remaining_secs: code.remaining_secs,
    })
}

#[uniffi::export]
pub fn ffi_generate_password(opts: FfiPasswordOptions) -> String {
    generate_password(&PasswordOptions {
        length: opts.length as usize,
        uppercase: opts.uppercase,
        lowercase: opts.lowercase,
        digits: opts.digits,
        symbols: opts.symbols,
        avoid_ambiguous: opts.avoid_ambiguous,
        exclude_strict_symbols: opts.exclude_strict_symbols,
    })
}

#[uniffi::export]
pub fn ffi_generate_passphrase(opts: FfiPassphraseOptions) -> String {
    generate_passphrase(&PassphraseOptions {
        word_count: opts.word_count as usize,
        separator: opts.separator,
        capitalize: opts.capitalize,
        include_number: opts.include_number,
    })
}

#[uniffi::export]
pub fn ffi_generate_pin(opts: FfiPinOptions) -> String {
    generate_pin(&PinOptions {
        length: opts.length as usize,
        avoid_repeating: opts.avoid_repeating,
    })
}

fn android_web_url(raw: &str) -> Option<Url> {
    let url = if raw.contains("://") {
        Url::parse(raw)
    } else {
        Url::parse(&format!("https://{raw}"))
    }.ok()?;
    (matches!(url.scheme(), "http" | "https") && url.has_host()
        && url.username().is_empty() && url.password().is_none()).then_some(url)
}

fn android_match(
    uri: &str, rule: Option<u8>, pkg: &str, web: bool, target: Option<&Url>,
) -> (i32, &'static str) {
    // Android 只提供主机信息，不能推断路径、前缀或正则匹配。
    if !matches!(rule, None | Some(0 | 1 | 3)) {
        return (0, "");
    }
    if !web {
        return if !pkg.is_empty() && uri.trim_end_matches('/') == format!("androidapp://{pkg}") {
            (1000, "应用包名")
        } else {
            (0, "")
        };
    }
    if rule == Some(3) {
        return (0, "");
    }
    let (Some(page), Some(saved)) = (target, android_web_url(uri)) else {
        return (0, "");
    };
    let (Some(host), Some(other)) = (page.host_str(), saved.host_str()) else {
        return (0, "");
    };
    if page.port() != saved.port() {
        return (0, "");
    }
    if host == other {
        return (900, "精确域名");
    }
    if matches!(rule, None | Some(0)) && page.domain().is_some() && saved.domain().is_some()
        && psl::domain_str(host).is_some_and(|base| psl::domain_str(other) == Some(base))
    {
        return (700, "主域名");
    }
    (0, "")
}

#[derive(Clone)]
struct PendingLogin {
    prelogin: litewarden_core::models::PreloginResponse,
    server: String,
    email: String,
    device_id: String,
}

fn login_error(stage: &str, err: CoreError) -> FfiError {
    match err {
        CoreError::Network(e) => {
            let reason = if e.is_timeout() {
                "请求超时，请检查网络后重试"
            } else if e.is_decode() || e.is_body() {
                "服务器响应传输中断或解压失败，请检查网络后重试"
            } else {
                "无法连接服务器，请检查网络后重试"
            };
            FfiError::Network {
                msg: format!("{stage}失败，{reason}"),
            }
        }
        CoreError::Serialization(_) => FfiError::Network {
            msg: format!("{stage}失败，服务器响应格式异常"),
        },
        CoreError::ApiError { status, .. } if status >= 500 => FfiError::Network {
            msg: format!("{stage}失败（HTTP {status}），服务器异常，请稍后重试"),
        },
        other => other.into(),
    }
}

#[derive(uniffi::Object)]
pub struct MobileVaultEngine {
    db_path: PathBuf,
    pending_login: Mutex<Option<PendingLogin>>,
    login_sync_bytes: AtomicU64,
    runtime: tokio::runtime::Runtime,
    session: Mutex<Option<UnlockedSession>>,
}

#[uniffi::export]
impl MobileVaultEngine {
    #[uniffi::constructor]
    pub fn open(db_path: String) -> Result<Arc<Self>, FfiError> {
        let path = PathBuf::from(db_path);
        let _ = VaultStore::open(&path)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| FfiError::Internal {
                msg: format!("初始化异步运行时失败: {e}"),
            })?;
        Ok(Arc::new(Self {
            db_path: path,
            pending_login: Mutex::new(None),
            login_sync_bytes: AtomicU64::new(0),
            runtime,
            session: Mutex::new(None),
        }))
    }

    pub fn login_sync_bytes(&self) -> u64 {
        self.login_sync_bytes.load(Ordering::Relaxed)
    }

    pub fn has_saved_account(&self) -> Result<bool, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        Ok(store.load_account()?.is_some())
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn get_saved_account_info(&self) -> Result<Option<FfiSavedAccountInfo>, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        let Some((meta, _)) = store.load_account()? else {
            return Ok(None);
        };
        let has_pin = store.get_setting(SETTING_PIN_PAYLOAD)?.is_some();
        Ok(Some(FfiSavedAccountInfo {
            server_url: meta.server_url,
            email: meta.email,
            synced_at: meta.synced_at,
            has_pin,
            accept_invalid_certs: meta.accept_invalid_certs,
        }))
    }

    pub fn get_snapshot(&self) -> Result<FfiVaultSnapshot, FfiError> {
        let guard = self.session.lock().map_err(|_| FfiError::Internal {
            msg: "会话锁异常".into(),
        })?;
        let sess = guard.as_ref().ok_or(FfiError::Locked)?;
        Ok(snapshot_to_ffi(&sess.snapshot))
    }

    pub fn login_password(
        &self,
        server_url: String,
        email: String,
        master_password: String,
        accept_invalid_certs: bool,
        two_factor_provider: Option<u8>,
        two_factor_token: Option<String>,
    ) -> Result<FfiLoginResult, FfiError> {
        self.login_sync_bytes.store(0, Ordering::Relaxed);
        let endpoints = ServerEndpoints::from_input(&server_url)?;
        let client = BitwardenClient::new(endpoints.clone(), accept_invalid_certs)?;
        let email = email.trim().to_lowercase();
        let verifying = two_factor_provider.is_some()
            && two_factor_token
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty());
        // 验证码重试沿用发起挑战的设备，切换账号、服务端或重新登录时重新生成。
        let previous = {
            let mut pending = self.pending_login.lock().map_err(|_| FfiError::Internal {
                msg: "登录状态锁异常".into(),
            })?;
            if !verifying
                || !pending
                    .as_ref()
                    .is_some_and(|p| p.server == endpoints.base_url && p.email == email)
            {
                *pending = None;
            }
            pending.clone()
        };

        enum AuthStep {
            TwoFactor(FfiTwoFactorChallenge),
            Ready {
                meta: StoredAccountMeta,
                user_key: SymmetricKey,
                access_token: String,
                raw_sync: RawSyncResponse,
                raw_sync_json: String,
            },
        }

        let step = self.runtime.block_on(async {
            // 同一次两步验证只复用公开的派生参数和设备标识，不缓存主密码或验证码。
            let (prelogin, device_id) = match previous {
                Some(p) => (p.prelogin, p.device_id),
                None => (
                    client
                        .prelogin(&email)
                        .await
                        .map_err(|e| login_error("预登录", e))?,
                    Uuid::new_v4().to_string(),
                ),
            };
            let kdf = build_kdf_config(
                prelogin.kdf,
                prelogin.kdf_iterations,
                prelogin.kdf_memory,
                prelogin.kdf_parallelism,
            );
            let master_key = derive_master_key(&email, &master_password, kdf)?;
            let password_hash = derive_master_password_hash(&master_key, &master_password);

            match client
                .login(
                    &email,
                    &password_hash,
                    &device_id,
                    two_factor_provider,
                    two_factor_token.as_deref(),
                )
                .await
                .map_err(|e| {
                    login_error(
                        if verifying {
                            "两步验证"
                        } else {
                            "主密码登录"
                        },
                        e,
                    )
                })? {
                LoginOutcome::TwoFactorRequired(c) => {
                    let mut pending =
                        self.pending_login.lock().map_err(|_| FfiError::Internal {
                            msg: "登录状态锁异常".into(),
                        })?;
                    *pending = Some(PendingLogin {
                        server: endpoints.base_url.clone(),
                        email: email.clone(),
                        device_id,
                        prelogin,
                    });
                    Ok::<_, FfiError>(AuthStep::TwoFactor(FfiTwoFactorChallenge {
                        providers: c.providers,
                        email_hint: c.email_hint,
                        message: c.message,
                    }))
                }
                LoginOutcome::Authenticated(token) => {
                    let (raw_sync, raw_sync_json) = client
                        .sync_with_progress(&token.access_token, |bytes| {
                            self.login_sync_bytes.store(bytes as u64, Ordering::Relaxed);
                        })
                        .await
                        .map_err(|e| login_error("登录后同步密码库", e))?;
                    let protected_key = token
                        .key
                        .clone()
                        .or_else(|| raw_sync.profile.key.clone())
                        .ok_or_else(|| FfiError::Auth {
                            msg: "服务端未返回加密主密钥".into(),
                        })?;
                    let user_key = decrypt_user_key(&protected_key, &master_key)?;
                    let now_str = chrono::Utc::now().to_rfc3339();
                    let meta = StoredAccountMeta {
                        server_url: endpoints.base_url.clone(),
                        email: raw_sync.profile.email.clone(),
                        device_id,
                        kdf: token.kdf.unwrap_or(prelogin.kdf),
                        kdf_iterations: token.kdf_iterations.unwrap_or(prelogin.kdf_iterations),
                        kdf_memory: token.kdf_memory.or(prelogin.kdf_memory),
                        kdf_parallelism: token.kdf_parallelism.or(prelogin.kdf_parallelism),
                        protected_key: raw_sync.profile.key.clone().unwrap_or(protected_key),
                        refresh_token: token.refresh_token,
                        api_client_id: None,
                        encrypted_client_secret: None,
                        accept_invalid_certs,
                        synced_at: Some(now_str),
                    };
                    Ok(AuthStep::Ready {
                        meta,
                        user_key,
                        access_token: token.access_token,
                        raw_sync,
                        raw_sync_json,
                    })
                }
            }
        })?;

        match step {
            AuthStep::TwoFactor(challenge) => Ok(FfiLoginResult::TwoFactorRequired { challenge }),
            AuthStep::Ready {
                meta,
                user_key,
                access_token,
                raw_sync,
                raw_sync_json,
            } => {
                if let Ok(mut pending) = self.pending_login.lock() {
                    *pending = None;
                }
                let snapshot = decrypt_sync_response(
                    &raw_sync,
                    &user_key,
                    &meta.server_url,
                    meta.synced_at.clone(),
                )?;
                let store = VaultStore::open(&self.db_path)?;
                store.save_account(&meta, Some(&raw_sync_json))?;
                let _ = store.delete_setting(SETTING_PIN_PAYLOAD);

                let ffi_snap = snapshot_to_ffi(&snapshot);
                let mut guard = self.session.lock().map_err(|_| FfiError::Internal {
                    msg: "会话锁异常".into(),
                })?;
                *guard = Some(UnlockedSession {
                    meta,
                    user_key,
                    network: None,
                    access_token: Some(access_token),
                    snapshot,
                });
                Ok(FfiLoginResult::Success { snapshot: ffi_snap })
            }
        }
    }

    pub fn login_api_key(
        &self,
        server_url: String,
        client_id: String,
        client_secret: String,
        master_password: String,
        accept_invalid_certs: bool,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        self.login_sync_bytes.store(0, Ordering::Relaxed);
        let endpoints = ServerEndpoints::from_input(&server_url)?;
        let client = BitwardenClient::new(endpoints.clone(), accept_invalid_certs)?;
        let device_id = Uuid::new_v4().to_string();

        let (meta, user_key, access_token, raw_sync, raw_sync_json) =
            self.runtime.block_on(async {
                let token = client
                    .login_with_api_key(&client_id, &client_secret, &device_id)
                    .await?;
                let (raw_sync, raw_sync_json) = client
                    .sync_with_progress(&token.access_token, |bytes| {
                        self.login_sync_bytes.store(bytes as u64, Ordering::Relaxed);
                    })
                    .await
                    .map_err(|e| login_error("登录后同步密码库", e))?;
                let email = raw_sync.profile.email.clone();
                let prelogin = client.prelogin(&email).await?;
                let kdf = build_kdf_config(
                    token.kdf.unwrap_or(prelogin.kdf),
                    token.kdf_iterations.unwrap_or(prelogin.kdf_iterations),
                    token.kdf_memory.or(prelogin.kdf_memory),
                    token.kdf_parallelism.or(prelogin.kdf_parallelism),
                );
                let master_key = derive_master_key(&email, &master_password, kdf)?;
                let protected_key = raw_sync
                    .profile
                    .key
                    .clone()
                    .or(token.key.clone())
                    .ok_or_else(|| FfiError::Auth {
                        msg: "服务端未返回加密主密钥".into(),
                    })?;
                let user_key = decrypt_user_key(&protected_key, &master_key)?;
                let enc_secret = encrypt_string(client_secret.trim(), &user_key)?;
                let now_str = chrono::Utc::now().to_rfc3339();
                let meta = StoredAccountMeta {
                    server_url: endpoints.base_url.clone(),
                    email,
                    device_id,
                    kdf: token.kdf.unwrap_or(prelogin.kdf),
                    kdf_iterations: token.kdf_iterations.unwrap_or(prelogin.kdf_iterations),
                    kdf_memory: token.kdf_memory.or(prelogin.kdf_memory),
                    kdf_parallelism: token.kdf_parallelism.or(prelogin.kdf_parallelism),
                    protected_key,
                    refresh_token: token.refresh_token,
                    api_client_id: Some(client_id.trim().to_string()),
                    encrypted_client_secret: Some(enc_secret),
                    accept_invalid_certs,
                    synced_at: Some(now_str),
                };
                Ok::<_, FfiError>((meta, user_key, token.access_token, raw_sync, raw_sync_json))
            })?;

        let snapshot = decrypt_sync_response(
            &raw_sync,
            &user_key,
            &meta.server_url,
            meta.synced_at.clone(),
        )?;
        let store = VaultStore::open(&self.db_path)?;
        store.save_account(&meta, Some(&raw_sync_json))?;
        let _ = store.delete_setting(SETTING_PIN_PAYLOAD);

        let ffi_snap = snapshot_to_ffi(&snapshot);
        let mut guard = self.session.lock().map_err(|_| FfiError::Internal {
            msg: "会话锁异常".into(),
        })?;
        *guard = Some(UnlockedSession {
            meta,
            user_key,
            network: None,
            access_token: Some(access_token),
            snapshot,
        });
        Ok(ffi_snap)
    }

    pub fn unlock_with_master_password(
        &self,
        master_password: String,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        let (meta, raw_sync_opt) = store.load_account()?.ok_or(FfiError::NoAccount)?;
        let kdf = build_kdf_config(
            meta.kdf,
            meta.kdf_iterations,
            meta.kdf_memory,
            meta.kdf_parallelism,
        );
        let master_key = derive_master_key(&meta.email, &master_password, kdf)?;
        let user_key = decrypt_user_key(&meta.protected_key, &master_key)?;
        self.finish_unlock(meta, user_key, raw_sync_opt)
    }

    pub fn unlock_with_pin(&self, pin: String) -> Result<FfiVaultSnapshot, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        let (meta, raw_sync_opt) = store.load_account()?.ok_or(FfiError::NoAccount)?;
        let payload_json = store
            .get_setting(SETTING_PIN_PAYLOAD)?
            .ok_or_else(|| FfiError::Auth {
                msg: "尚未设置 PIN 解锁".into(),
            })?;
        let mut payload: PinProtectedPayload =
            serde_json::from_str(&payload_json).map_err(|e| FfiError::Internal {
                msg: format!("PIN 配置损坏: {e}"),
            })?;

        match unseal_user_key_with_pin(&payload, &pin) {
            Ok(user_key) => {
                if payload.failed_attempts > 0 {
                    payload.failed_attempts = 0;
                    if let Ok(updated) = serde_json::to_string(&payload) {
                        let _ = store.set_setting(SETTING_PIN_PAYLOAD, &updated);
                    }
                }
                self.finish_unlock(meta, user_key, raw_sync_opt)
            }
            Err(err) => {
                payload.failed_attempts = payload.failed_attempts.saturating_add(1);
                if payload.failed_attempts >= payload.policy.max_attempts {
                    let _ = store.delete_setting(SETTING_PIN_PAYLOAD);
                    Err(FfiError::Auth {
                        msg: "PIN 连续输错次数过多，已清除 PIN，请使用主密码解锁".into(),
                    })
                } else {
                    if let Ok(updated) = serde_json::to_string(&payload) {
                        let _ = store.set_setting(SETTING_PIN_PAYLOAD, &updated);
                    }
                    let remain = payload
                        .policy
                        .max_attempts
                        .saturating_sub(payload.failed_attempts);
                    Err(FfiError::Auth {
                        msg: format!("{}（还可尝试 {remain} 次）", err),
                    })
                }
            }
        }
    }

    pub fn unlock_with_raw_user_key(&self, user_key_b64: String) -> Result<FfiVaultSnapshot, FfiError> {
        let mut bytes = Zeroizing::new(BASE64.decode(user_key_b64.trim()).map_err(|e| {
            FfiError::Auth {
                msg: format!("生物识别密钥格式无效: {e}"),
            }
        })?);
        let user_key = SymmetricKey::from_bytes(&bytes)?;
        bytes.zeroize();

        let store = VaultStore::open(&self.db_path)?;
        let (meta, raw_sync_opt) = store.load_account()?.ok_or(FfiError::NoAccount)?;
        self.finish_unlock(meta, user_key, raw_sync_opt)
    }

    pub fn export_user_key_b64(&self) -> Result<String, FfiError> {
        let guard = self.session.lock().map_err(|_| FfiError::Internal {
            msg: "会话锁异常".into(),
        })?;
        let sess = guard.as_ref().ok_or(FfiError::Locked)?;
        let raw = Zeroizing::new(sess.user_key.to_bytes());
        Ok(BASE64.encode(&*raw))
    }

    pub fn setup_pin(&self, pin: String) -> Result<(), FfiError> {
        let user_key = {
            let guard = self.session.lock().map_err(|_| FfiError::Internal {
                msg: "会话锁异常".into(),
            })?;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            sess.user_key.clone()
        };
        let payload = seal_user_key_with_pin(&user_key, &pin, PinPolicy::default())?;
        let json = serde_json::to_string(&payload).map_err(|e| FfiError::Internal {
            msg: e.to_string(),
        })?;
        let store = VaultStore::open(&self.db_path)?;
        store.set_setting(SETTING_PIN_PAYLOAD, &json)?;
        Ok(())
    }

    pub fn clear_pin(&self) -> Result<(), FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        store.delete_setting(SETTING_PIN_PAYLOAD)?;
        Ok(())
    }

    pub fn lock(&self) {
        if let Ok(mut pending) = self.pending_login.lock() {
            *pending = None;
        }
        if let Ok(mut guard) = self.session.lock() {
            *guard = None;
        }
    }

    pub fn logout(&self) -> Result<(), FfiError> {
        self.lock();
        let store = VaultStore::open(&self.db_path)?;
        store.clear_account()?;
        let _ = store.delete_setting(SETTING_PIN_PAYLOAD);
        Ok(())
    }

    pub fn sync_vault(&self) -> Result<FfiVaultSnapshot, FfiError> {
        self.sync_session(&self.session_network()?)
    }

    pub fn create_cipher(&self, input: FfiCipherWriteInput) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (user_key, token) = self.online_credentials(&network)?;
        let core_input = ffi_to_cipher_write_input(input);
        let payload = encrypt_cipher_for_create(&core_input, &user_key)?;
        self.runtime
            .block_on(async { client.create_cipher(&token, &payload).await })?;
        self.sync_session(&network)
    }

    pub fn update_cipher(
        &self,
        cipher_id: String,
        input: FfiCipherWriteInput,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (user_key, token) = self.online_credentials(&network)?;
        let core_input = ffi_to_cipher_write_input(input);
        self.runtime.block_on(async {
            let existing = client.get_cipher(&token, &cipher_id).await?;
            let updated_raw = encrypt_cipher_for_update(&existing, &core_input, &user_key)?;
            let payload = build_cipher_update_request(&updated_raw);
            client.update_cipher(&token, &cipher_id, &payload).await?;
            Ok::<_, FfiError>(())
        })?;
        self.sync_session(&network)
    }

    pub fn soft_delete_cipher(&self, cipher_id: String) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (_user_key, token) = self.online_credentials(&network)?;
        self.runtime
            .block_on(async { client.soft_delete_cipher(&token, &cipher_id).await })?;
        self.sync_session(&network)
    }

    pub fn restore_cipher(&self, cipher_id: String) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (_user_key, token) = self.online_credentials(&network)?;
        self.runtime
            .block_on(async { client.restore_cipher(&token, &cipher_id).await })?;
        self.sync_session(&network)
    }

    pub fn permanent_delete_cipher(&self, cipher_id: String) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (_user_key, token) = self.online_credentials(&network)?;
        self.runtime
            .block_on(async { client.permanent_delete_cipher(&token, &cipher_id).await })?;
        self.sync_session(&network)
    }

    pub fn create_folder(&self, name: String) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (user_key, token) = self.online_credentials(&network)?;
        let enc_name = encrypt_folder_name(&name, &user_key)?;
        self.runtime
            .block_on(async { client.create_folder(&token, &enc_name).await })?;
        self.sync_session(&network)
    }

    pub fn rename_folder(
        &self,
        folder_id: String,
        name: String,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (user_key, token) = self.online_credentials(&network)?;
        let enc_name = encrypt_folder_name(&name, &user_key)?;
        self.runtime
            .block_on(async { client.update_folder(&token, &folder_id, &enc_name).await })?;
        self.sync_session(&network)
    }

    pub fn delete_folder(&self, folder_id: String) -> Result<FfiVaultSnapshot, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (_user_key, token) = self.online_credentials(&network)?;
        self.runtime
            .block_on(async { client.delete_folder(&token, &folder_id).await })?;
        self.sync_session(&network)
    }

    pub fn match_ciphers_for_android(
        &self,
        package_name: Option<String>,
        web_domain: Option<String>,
    ) -> Result<Vec<FfiMatchedCipher>, FfiError> {
        let ciphers = {
            let guard = self.session.lock().map_err(|_| FfiError::Internal {
                msg: "会话锁异常".into(),
            })?;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            sess.snapshot.ciphers.clone()
        };

        let store = VaultStore::open(&self.db_path)?;
        let pkg_str = package_name.as_deref().unwrap_or("").trim();
        let web_str = web_domain.as_deref().unwrap_or("").trim();
        let is_browser = !web_str.is_empty();
        let usage = store
            .get_usage_scores(pkg_str, web_str, is_browser)
            .unwrap_or_default();

        let target = if is_browser {
            android_web_url(web_str)
        } else {
            None
        };

        let mut matched = Vec::new();
        for cipher in &ciphers {
            if cipher.deleted || cipher.cipher_type != 1 {
                continue;
            }
            let mut best_score = 0i32;
            let mut reason = String::new();

            for entry in &cipher.uri_entries {
                let (score, label) = android_match(
                    entry.uri.trim(), entry.match_type, pkg_str, is_browser, target.as_ref(),
                );
                if score > best_score {
                    best_score = score;
                    reason = label.into();
                }
            }

            if best_score > 0 {
                if let Some(u_score) = usage.get(&cipher.id) {
                    best_score += (*u_score as i32) / 10;
                }
                if cipher.favorite {
                    best_score += 20;
                }
                matched.push(FfiMatchedCipher {
                    cipher: cipher_to_ffi(cipher),
                    score: best_score,
                    match_reason: reason,
                });
            }
        }

        matched.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.cipher.name.cmp(&b.cipher.name))
        });
        Ok(matched)
    }

    pub fn record_fill_usage(
        &self,
        package_name: String,
        web_domain: String,
        is_browser: bool,
        cipher_id: String,
    ) -> Result<(), FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        store.record_fill_usage(&package_name, &web_domain, is_browser, &cipher_id)?;
        Ok(())
    }

    pub fn list_passkeys_for_rp(
        &self,
        rp_id: String,
        allow_credential_ids_b64url: Vec<String>,
    ) -> Result<Vec<FfiPasskeyCandidate>, FfiError> {
        let guard = self.session.lock().map_err(|_| FfiError::Internal {
            msg: "会话锁异常".into(),
        })?;
        let sess = guard.as_ref().ok_or(FfiError::Locked)?;
        let rp_lower = rp_id.trim().to_ascii_lowercase();

        let mut out = Vec::new();
        for cipher in &sess.snapshot.ciphers {
            if cipher.deleted || cipher.cipher_type != 1 {
                continue;
            }
            for pk in &cipher.passkeys {
                let pk_rp = pk.rp_id.trim().to_ascii_lowercase();
                let rp_match = pk_rp == rp_lower
                    || rp_lower.ends_with(&format!(".{pk_rp}"))
                    || pk_rp.ends_with(&format!(".{rp_lower}"));
                if !rp_match {
                    continue;
                }
                if !allow_credential_ids_b64url.is_empty()
                    && !allow_credential_ids_b64url
                        .iter()
                        .any(|id| id == &pk.credential_id)
                {
                    continue;
                }
                out.push(FfiPasskeyCandidate {
                    cipher_id: cipher.id.clone(),
                    cipher_name: cipher.name.clone(),
                    credential_id: pk.credential_id.clone(),
                    rp_id: pk.rp_id.clone(),
                    rp_name: pk.rp_name.clone(),
                    user_name: pk.user_name.clone(),
                    user_display_name: pk.user_display_name.clone(),
                });
            }
        }
        Ok(out)
    }

    pub fn create_passkey_and_save(
        &self,
        cipher_id: Option<String>,
        request: FfiCreatePasskeyRequest,
    ) -> Result<FfiCreatePasskeyResponse, FfiError> {
        let network = self.session_network()?;
        let client = &network.client;
        let (user_key, token) = self.online_credentials(&network)?;
        let core_req = CreatePasskeyRequest {
            rp_id: request.rp_id.clone(),
            rp_name: request.rp_name.clone(),
            user_handle_b64url: request.user_handle_b64url.clone(),
            user_name: request.user_name.clone(),
            user_display_name: request.user_display_name.clone(),
            challenge_b64url: request.challenge_b64url.clone(),
            origin: request.origin.clone(),
            client_data_hash: request.client_data_hash.clone(),
            discoverable: request.discoverable,
            user_verified: request.user_verified,
        };
        let (record, resp) = create_passkey(&core_req)?;


        self.runtime.block_on(async {
            if let Some(ref cid) = cipher_id {
                let mut existing = client.get_cipher(&token, cid).await?;
                let cipher_key = resolve_raw_cipher_key(&existing, &user_key)?;
                let enc_pk = encrypt_passkey_record(&record, &cipher_key)?;
                let mut login = existing.login.take().unwrap_or(RawLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                    fido2_credentials: None,
                    extra: HashMap::new(),
                });
                let mut creds = login.fido2_credentials.unwrap_or_default();
                creds.push(enc_pk);
                login.fido2_credentials = Some(creds);
                existing.login = Some(login);
                let payload = build_cipher_update_request(&existing);
                client.update_cipher(&token, cid, &payload).await?;
            } else {
                let new_input = CipherWriteInput {
                    cipher_type: 1,
                    folder_id: None,
                    name: request
                        .rp_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| request.rp_id.clone()),
                    favorite: false,
                    username: Some(request.user_name.clone()),
                    password: None,
                    totp_secret: None,
                    notes: None,
                    uris: vec![format!("https://{}", request.rp_id)],
                    uri_entries: Some(vec![VaultUri {
                        uri: format!("https://{}", request.rp_id),
                        match_type: Some(0),
                    }]),
                    fields: vec![],
                    card: None,
                    identity: None,
                };
                let payload = encrypt_cipher_for_create(&new_input, &user_key)?;
                let created = client.create_cipher(&token, &payload).await?;
                let mut existing = client.get_cipher(&token, &created.id).await?;
                let cipher_key = resolve_raw_cipher_key(&existing, &user_key)?;
                let enc_pk = encrypt_passkey_record(&record, &cipher_key)?;
                let mut login = existing.login.take().unwrap_or(RawLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Some(vec![RawLoginUri {
                        uri: None,
                        match_type: Some(0),
                        extra: HashMap::new(),
                    }]),
                    fido2_credentials: None,
                    extra: HashMap::new(),
                });
                login.fido2_credentials = Some(vec![enc_pk]);
                existing.login = Some(login);
                let upd_payload = build_cipher_update_request(&existing);
                client.update_cipher(&token, &created.id, &upd_payload).await?;
            }
            Ok::<_, FfiError>(())
        })?;

        let _ = self.sync_session(&network)?;
        Ok(FfiCreatePasskeyResponse {
            credential_id_b64url: resp.credential_id_b64url,
            client_data_json: resp.client_data_json,
            authenticator_data: resp.authenticator_data,
            attestation_object: resp.attestation_object,
            public_key_spki_der: resp.public_key_spki_der,
        })
    }

    pub fn sign_passkey_assertion(
        &self,
        cipher_id: String,
        credential_id_b64url: String,
        request: FfiSignAssertionRequest,
    ) -> Result<FfiPasskeyAssertionResponse, FfiError> {
        let user_key = {
            let guard = self.session.lock().map_err(|_| FfiError::Internal {
                msg: "会话锁异常".into(),
            })?;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            sess.user_key.clone()
        };

        let store = VaultStore::open(&self.db_path)?;
        let (_meta, raw_sync_opt) = store.load_account()?.ok_or(FfiError::NoAccount)?;
        let raw_sync_json = raw_sync_opt.ok_or_else(|| FfiError::Internal {
            msg: "本地尚无同步缓存".into(),
        })?;
        let raw_sync: RawSyncResponse =
            serde_json::from_str(&raw_sync_json).map_err(|e| FfiError::Internal {
                msg: e.to_string(),
            })?;

        let raw_cipher = raw_sync
            .ciphers
            .iter()
            .find(|c| c.id == cipher_id)
            .ok_or_else(|| FfiError::Internal {
                msg: "未找到对应通行密钥条目".into(),
            })?;

        let base_key = resolve_cipher_base_key(&raw_sync, raw_cipher, &user_key)?;
        let cipher_key = resolve_raw_cipher_key(raw_cipher, &base_key)?;

        let creds = raw_cipher
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_ref())
            .ok_or_else(|| FfiError::Internal {
                msg: "条目不包含通行密钥".into(),
            })?;

        let mut matched_record = None;
        for raw_cred in creds {
            if let Ok(rec) = decrypt_passkey_record(raw_cred, &cipher_key) {
                if rec.credential_id == credential_id_b64url
                    || URL_SAFE_NO_PAD
                        .encode(litewarden_core::passkey::credential_id_to_bytes(&rec.credential_id))
                        == credential_id_b64url
                {
                    matched_record = Some(rec);
                    break;
                }
            }
        }
        let mut record = matched_record.ok_or_else(|| FfiError::Internal {
            msg: "未找到匹配的 Passkey 凭据".into(),
        })?;

        let core_req = SignAssertionRequest {
            rp_id: request.rp_id,
            challenge_b64url: request.challenge_b64url,
            origin: request.origin,
            client_data_hash: request.client_data_hash,
            user_verified: request.user_verified,
        };
        let assertion = sign_assertion(&mut record, &core_req)?;

        Ok(FfiPasskeyAssertionResponse {
            credential_id_b64url: assertion.credential_id_b64url,
            user_handle_b64url: assertion.user_handle_b64url,
            client_data_json: assertion.client_data_json,
            authenticator_data: assertion.authenticator_data,
            signature_der: assertion.signature_der,
        })
    }

    pub fn get_setting(&self, key: String) -> Result<Option<String>, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        Ok(store.get_setting(&key)?)
    }

    pub fn set_setting(&self, key: String, value: String) -> Result<(), FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        store.set_setting(&key, &value)?;
        Ok(())
    }
}

impl MobileVaultEngine {
    fn finish_unlock(
        &self,
        meta: StoredAccountMeta,
        user_key: SymmetricKey,
        raw_sync_opt: Option<String>,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        let snapshot = if let Some(raw_json) = raw_sync_opt {
            let raw_sync: RawSyncResponse =
                serde_json::from_str(&raw_json).map_err(|e| FfiError::Internal {
                    msg: format!("本地缓存损坏: {e}"),
                })?;
            decrypt_sync_response(&raw_sync, &user_key, &meta.server_url, meta.synced_at.clone())?
        } else {
            VaultSnapshot {
                equivalent_domains: Vec::new(),
                profile: litewarden_core::models::AccountSummary {
                    id: String::new(),
                    email: meta.email.clone(),
                    name: None,
                    server_url: meta.server_url.clone(),
                    organization_count: 0,
                },
                folders: vec![],
                ciphers: vec![],
                synced_at: meta.synced_at.clone(),
            }
        };

        let ffi_snap = snapshot_to_ffi(&snapshot);
        let mut guard = self.session.lock().map_err(|_| FfiError::Internal {
            msg: "会话锁异常".into(),
        })?;
        *guard = Some(UnlockedSession {
            meta,
            user_key,
            network: None,
            access_token: None,
            snapshot,
        });
        Ok(ffi_snap)
    }

    fn session_network(&self) -> Result<Arc<SessionNetwork>, FfiError> {
        let mut guard = self.session.lock().map_err(|_| session_error())?;
        let sess = guard.as_mut().ok_or(FfiError::Locked)?;
        if let Some(network) = &sess.network {
            return Ok(network.clone());
        }
        let endpoints = ServerEndpoints::from_input(&sess.meta.server_url)?;
        let network = Arc::new(SessionNetwork {
            client: BitwardenClient::new(endpoints, sess.meta.accept_invalid_certs)?,
            refresh: Mutex::new(()),
            sync: Mutex::new(()),
        });
        sess.network = Some(network.clone());
        Ok(network)
    }

    // 每次重新解锁都会创建独立的连接池，旧请求不能跨会话读取凭证或写回数据库。
    fn with_session<T>(
        &self,
        network: &Arc<SessionNetwork>,
        action: impl FnOnce(&mut UnlockedSession) -> Result<T, FfiError>,
    ) -> Result<T, FfiError> {
        let mut guard = self.session.lock().map_err(|_| session_error())?;
        let sess = guard.as_mut().ok_or(FfiError::Locked)?;
        if !sess.network.as_ref().is_some_and(|n| Arc::ptr_eq(n, network)) {
            return Err(FfiError::Locked);
        }
        action(sess)
    }

    fn online_credentials(
        &self,
        network: &Arc<SessionNetwork>,
    ) -> Result<(SymmetricKey, String), FfiError> {
        // 刷新令牌可能会轮换，并发请求必须共用一次续期结果。
        let _refresh = network.refresh.lock().map_err(|_| session_error())?;
        let (meta, key, cached) = self.with_session(network, |s| {
            Ok((s.meta.clone(), s.user_key.clone(), s.access_token.clone()))
        })?;
        if let Some(token) = cached {
            return Ok((key, token));
        }
        let client = &network.client;
        let response = self.wait_online(async {
            if let Some(rt) = meta.refresh_token.as_deref().filter(|rt| !rt.is_empty()) {
                match client.refresh_token(rt).await {
                    Ok(token) => return Ok(token),
                    Err(CoreError::ApiError { status: 400 | 401, .. }) => {}
                    Err(err) => return Err(err),
                }
            }
            if let (Some(id), Some(secret)) = (&meta.api_client_id, &meta.encrypted_client_secret) {
                let secret = Zeroizing::new(litewarden_core::crypto::decrypt_string(secret, &key)?);
                client.login_with_api_key(id, &secret, &meta.device_id).await
            } else {
                Err(CoreError::InvalidCredentials)
            }
        })?;
        self.with_session(network, |s| {
            if let Some(rt) = response.refresh_token.filter(|rt| !rt.is_empty()) {
                s.meta.refresh_token = Some(rt);
                VaultStore::open(&self.db_path)?.save_account(&s.meta, None)?;
            }
            s.access_token = Some(response.access_token.clone());
            Ok((key, response.access_token))
        })
    }

    fn wait_online<T>(
        &self,
        request: impl std::future::Future<Output = Result<T, CoreError>>,
    ) -> Result<T, FfiError> {
        self.wait_online_for(22, request)
    }

    fn wait_online_for<T>(
        &self,
        seconds: u64,
        request: impl std::future::Future<Output = Result<T, CoreError>>,
    ) -> Result<T, FfiError> {
        let result = self.runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(seconds), request).await
        });
        match result {
            Err(_) => Err(FfiError::Network {
                msg: "连接服务器超时，请检查网络后重试".into(),
            }),
            Ok(Err(CoreError::InvalidCredentials | CoreError::ApiError { status: 401, .. })) => {
                Err(expired_login())
            }
            Ok(Err(CoreError::Network(_))) => Err(FfiError::Network {
                msg: "无法连接服务器，请检查网络后重试".into(),
            }),
            Ok(Err(CoreError::ApiError { status, .. })) => Err(FfiError::Network {
                msg: format!("服务器请求失败（HTTP {status}）"),
            }),
            Ok(other) => Ok(other?),
        }
    }

    fn sync_session(&self, network: &Arc<SessionNetwork>) -> Result<FfiVaultSnapshot, FfiError> {
        let _sync = network.sync.lock().map_err(|_| session_error())?;
        let (key, token) = self.online_credentials(network)?;
        // 全库下载允许慢速传输，不能套用普通接口的 22 秒总时限。
        let download = |token: &str| self.wait_online_for(1800, network.client.sync_with_json(token));
        let (raw, raw_json) = match download(&token) {
            Err(FfiError::Auth { .. }) => {
                self.with_session(network, |s| {
                    s.access_token = None;
                    Ok(())
                })?;
                let (_, renewed) = self.online_credentials(network)?;
                download(&renewed)?
            }
            result => result?,
        };
        let mut meta = self.with_session(network, |s| Ok(s.meta.clone()))?;
        meta.synced_at = Some(chrono::Utc::now().to_rfc3339());
        let snapshot = decrypt_sync_response(&raw, &key, &meta.server_url, meta.synced_at.clone())?;
        let ffi_snap = snapshot_to_ffi(&snapshot);
        let store = VaultStore::open(&self.db_path)?;
        self.with_session(network, |s| {
            store.save_account(&meta, Some(&raw_json))?;
            s.meta = meta;
            s.snapshot = snapshot;
            Ok(ffi_snap)
        })
    }
}

fn session_error() -> FfiError {
    FfiError::Internal {
        msg: "会话锁异常".into(),
    }
}

fn expired_login() -> FfiError {
    FfiError::Auth {
        msg: "服务器登录已失效，请重新登录后同步。本地密码库仍可使用。".into(),
    }
}

fn build_kdf_config(
    kdf: u8,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> KdfConfig {
    if kdf == 1 {
        KdfConfig::Argon2id {
            iterations: iterations.max(1),
            memory_mib: memory.unwrap_or(64).max(16),
            parallelism: parallelism.unwrap_or(4).max(1),
        }
    } else {
        KdfConfig::Pbkdf2Sha256 {
            iterations: iterations.max(100_000),
        }
    }
}

fn resolve_cipher_base_key(
    raw_sync: &RawSyncResponse,
    raw_cipher: &RawCipher,
    user_key: &SymmetricKey,
) -> Result<SymmetricKey, FfiError> {
    let Some(org_id) = raw_cipher.organization_id.as_deref() else {
        return Ok(user_key.clone());
    };
    let enc_priv = raw_sync
        .profile
        .private_key
        .as_deref()
        .ok_or_else(|| FfiError::Auth {
            msg: "缺少用户私钥，无法解密组织密钥".into(),
        })?;
    let mut priv_der = decrypt_bytes(enc_priv, user_key)?;
    let org = raw_sync
        .profile
        .organizations
        .iter()
        .find(|o| o.id == org_id)
        .and_then(|o| o.key.as_deref())
        .ok_or_else(|| FfiError::Auth {
            msg: "缺少组织加密密钥".into(),
        })?;
    let mut org_key_bytes = decrypt_rsa_bytes(org, &priv_der)?;
    priv_der.zeroize();
    let sym = SymmetricKey::from_bytes(&org_key_bytes)?;
    org_key_bytes.zeroize();
    Ok(sym)
}

fn resolve_raw_cipher_key(
    raw_cipher: &RawCipher,
    base_key: &SymmetricKey,
) -> Result<SymmetricKey, FfiError> {
    match raw_cipher.key.as_deref() {
        Some(enc_key) if !enc_key.is_empty() => {
            let mut bytes = decrypt_bytes(enc_key, base_key)?;
            let sym = SymmetricKey::from_bytes(&bytes)?;
            bytes.zeroize();
            Ok(sym)
        }
        _ => Ok(base_key.clone()),
    }
}

fn snapshot_to_ffi(snap: &VaultSnapshot) -> FfiVaultSnapshot {
    FfiVaultSnapshot {
        profile: FfiAccountSummary {
            id: snap.profile.id.clone(),
            email: snap.profile.email.clone(),
            name: snap.profile.name.clone(),
            server_url: snap.profile.server_url.clone(),
            organization_count: snap.profile.organization_count as u32,
        },
        folders: snap
            .folders
            .iter()
            .map(|f| FfiVaultFolder {
                id: f.id.clone(),
                name: f.name.clone(),
            })
            .collect(),
        ciphers: snap.ciphers.iter().map(cipher_to_ffi).collect(),
        synced_at: snap.synced_at.clone(),
    }
}

fn cipher_to_ffi(c: &VaultCipher) -> FfiVaultCipher {
    FfiVaultCipher {
        id: c.id.clone(),
        cipher_type: c.cipher_type,
        folder_id: c.folder_id.clone(),
        organization_id: c.organization_id.clone(),
        organization_name: c.organization_name.clone(),
        name: c.name.clone(),
        favorite: c.favorite,
        deleted: c.deleted,
        creation_date: c.creation_date.clone(),
        revision_date: c.revision_date.clone(),
        username: c.username.clone(),
        password: c.password.clone(),
        has_totp: c.has_totp,
        totp_secret: c.totp_secret.clone(),
        notes: c.notes.clone(),
        uris: c.uris.clone(),
        uri_entries: c
            .uri_entries
            .iter()
            .map(|u| FfiVaultUri {
                uri: u.uri.clone(),
                match_type: u.match_type,
            })
            .collect(),
        passkeys: c
            .passkeys
            .iter()
            .map(|p| FfiPasskeySummary {
                credential_id: p.credential_id.clone(),
                rp_id: p.rp_id.clone(),
                rp_name: p.rp_name.clone(),
                user_name: p.user_name.clone(),
                user_display_name: p.user_display_name.clone(),
                creation_date: p.creation_date.clone(),
            })
            .collect(),
        fields: c
            .fields
            .iter()
            .map(|f| FfiVaultField {
                name: f.name.clone(),
                value: f.value.clone(),
                field_type: f.field_type,
            })
            .collect(),
        card: c.card.as_ref().map(|card| FfiVaultCard {
            cardholder_name: card.cardholder_name.clone(),
            brand: card.brand.clone(),
            number: card.number.clone(),
            exp_month: card.exp_month.clone(),
            exp_year: card.exp_year.clone(),
            code: card.code.clone(),
        }),
        identity: c.identity.as_ref().map(|id| FfiVaultIdentity {
            title: id.title.clone(),
            first_name: id.first_name.clone(),
            middle_name: id.middle_name.clone(),
            last_name: id.last_name.clone(),
            address1: id.address1.clone(),
            address2: id.address2.clone(),
            address3: id.address3.clone(),
            city: id.city.clone(),
            state: id.state.clone(),
            postal_code: id.postal_code.clone(),
            country: id.country.clone(),
            company: id.company.clone(),
            email: id.email.clone(),
            phone: id.phone.clone(),
            ssn: id.ssn.clone(),
            username: id.username.clone(),
            passport_number: id.passport_number.clone(),
            license_number: id.license_number.clone(),
        }),
    }
}

fn ffi_to_cipher_write_input(input: FfiCipherWriteInput) -> CipherWriteInput {
    CipherWriteInput {
        cipher_type: input.cipher_type,
        folder_id: input.folder_id,
        name: input.name,
        favorite: input.favorite,
        username: input.username,
        password: input.password,
        totp_secret: input.totp_secret,
        notes: input.notes,
        uris: input.uris,
        uri_entries: input.uri_entries.map(|list| {
            list.into_iter()
                .map(|u| VaultUri {
                    uri: u.uri,
                    match_type: u.match_type,
                })
                .collect()
        }),
        fields: input
            .fields
            .into_iter()
            .map(|f| VaultField {
                name: f.name,
                value: f.value,
                field_type: f.field_type,
            })
            .collect(),
        card: input.card.map(|c| VaultCard {
            cardholder_name: c.cardholder_name,
            brand: c.brand,
            number: c.number,
            exp_month: c.exp_month,
            exp_year: c.exp_year,
            code: c.code,
        }),
        identity: input.identity.map(|id| VaultIdentity {
            title: id.title,
            first_name: id.first_name,
            middle_name: id.middle_name,
            last_name: id.last_name,
            address1: id.address1,
            address2: id.address2,
            address3: id.address3,
            city: id.city,
            state: id.state,
            postal_code: id.postal_code,
            country: id.country,
            company: id.company,
            email: id.email,
            phone: id.phone,
            ssn: id.ssn,
            username: id.username,
            passport_number: id.passport_number,
            license_number: id.license_number,
        }),
    }
}

#[cfg(test)]
mod sync_tests;
