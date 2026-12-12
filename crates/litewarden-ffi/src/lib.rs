use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use litewarden_core::api::{BitwardenClient, ServerEndpoints};
use litewarden_core::crypto::{
    KdfConfig, SymmetricKey, decrypt_bytes, decrypt_user_key, derive_master_key,
    derive_master_password_hash,
};
use litewarden_core::error::CoreError;
use litewarden_core::matcher::extract_url_host_and_base;
use litewarden_core::models::{
    CipherWriteInput, LoginOutcome, RawCipher, RawSyncResponse, VaultCard, VaultCipher, VaultField,
    VaultFolder, VaultIdentity, VaultSnapshot, VaultUri,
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
use litewarden_core::totp::generate_totp;
use litewarden_core::vault::{
    build_cipher_update_request, decrypt_sync_response, encrypt_cipher_for_create,
    encrypt_cipher_for_update, encrypt_folder_name,
};
use uuid::Uuid;
use zeroize::Zeroizing;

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
            CoreError::InvalidCredentials => FfiError::Auth {
                msg: "邮箱或主密码错误".into(),
            },
            CoreError::DecryptionFailed(msg) => FfiError::Auth { msg },
            CoreError::Http(e) => FfiError::Network { msg: e.to_string() },
            CoreError::ApiError { status, message } => FfiError::Network {
                msg: format!("HTTP {status}: {message}"),
            },
            other => FfiError::Internal {
                msg: other.to_string(),
            },
        }
    }
}

struct UnlockedSession {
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

#[derive(uniffi::Object)]
pub struct MobileVaultEngine {
    db_path: PathBuf,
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
            runtime,
            session: Mutex::new(None),
        }))
    }

    pub fn has_saved_account(&self) -> Result<bool, FfiError> {
        let store = VaultStore::open(&self.db_path)?;
        Ok(store.load_account()?.is_some())
    }

    pub fn is_unlocked(&self) -> bool {
        self.session
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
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
        let endpoints = ServerEndpoints::from_input(&server_url)?;
        let client = BitwardenClient::new(endpoints.clone(), accept_invalid_certs)?;
        let device_id = Uuid::new_v4().to_string();

        let (meta, user_key, access_token, raw_sync, raw_sync_json) =
            self.runtime.block_on(async {
                let prelogin = client.prelogin(&email).await?;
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
                    .await?
                {
                    LoginOutcome::TwoFactorRequired(challenge) => {
                        Ok::<_, FfiError>(Err(challenge))
                    }
                    LoginOutcome::Authenticated(token) => {
                        let protected_key =
                            token.key.clone().ok_or_else(|| FfiError::Auth {
                                msg: "服务端未返回加密主密钥".into(),
                            })?;
                        let user_key = decrypt_user_key(&protected_key, &master_key)?;
                        let raw_sync = client.sync(&token.access_token).await?;
                        let raw_sync_json = serde_json::to_string(&raw_sync).map_err(|e| {
                            FfiError::Internal {
                                msg: e.to_string(),
                            }
                        })?;
                        let now_str = chrono::Utc::now().to_rfc3339();
                        let meta = StoredAccountMeta {
                            server_url: endpoints.base_url.clone(),
                            email: raw_sync.profile.email.clone(),
                            device_id,
                            kdf: token.kdf.unwrap_or(prelogin.kdf),
                            kdf_iterations: token.kdf_iterations.unwrap_or(prelogin.kdf_iterations),
                            kdf_memory: token.kdf_memory.or(prelogin.kdf_memory),
                            kdf_parallelism: token.kdf_parallelism.or(prelogin.kdf_parallelism),
                            protected_key: raw_sync
                                .profile
                                .key
                                .clone()
                                .unwrap_or(protected_key),
                            refresh_token: token.refresh_token,
                            api_client_id: None,
                            encrypted_client_secret: None,
                            accept_invalid_certs,
                            synced_at: Some(now_str),
                        };
                        Ok(Ok((
                            meta,
                            user_key,
                            token.access_token,
                            raw_sync,
                            raw_sync_json,
                        )))
                    }
                }
            })?;

        // 触发 2FA 时直接返回挑战对象
        let (meta, user_key, access_token, raw_sync, raw_sync_json) = match (
            meta,
            user_key,
            access_token,
            raw_sync,
            raw_sync_json,
        ) {
            _ => unreachable!(),
        };
        let _ = (meta, user_key, access_token, raw_sync, raw_sync_json);
        unreachable!()
    }
}
