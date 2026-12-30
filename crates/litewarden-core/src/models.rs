use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::matcher::DesktopRule;

// ============================================================================
// Bitwarden / Vaultwarden 服务端原始协议模型（保留未知字段透传，防止未来写回丢数据）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSuccessResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub token_type: String,
    pub refresh_token: Option<String>,
    #[serde(rename = "Key")]
    pub key: Option<String>,
    #[serde(rename = "PrivateKey")]
    pub private_key: Option<String>,
    #[serde(rename = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(rename = "KdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(rename = "KdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism")]
    pub kdf_parallelism: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorChallenge {
    pub providers: Vec<u8>,
    pub email_hint: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(TokenSuccessResponse),
    TwoFactorRequired(TwoFactorChallenge),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSyncResponse {
    pub profile: RawProfile,
    #[serde(default)]
    pub folders: Vec<RawFolder>,
    #[serde(default)]
    pub ciphers: Vec<RawCipher>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProfile {
    pub id: String,
    pub name: Option<String>,
    pub email: String,
    pub key: Option<String>,
    pub private_key: Option<String>,
    #[serde(default)]
    pub organizations: Vec<RawOrganization>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawOrganization {
    pub id: String,
    pub name: Option<String>,
    pub key: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFolder {
    pub id: String,
    pub name: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCipher {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    /// Bitwarden 新版条目级独立加密密钥（使用账号/组织对称密钥加密的 64 字节密钥）
    pub key: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    pub deleted_date: Option<String>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub login: Option<RawLogin>,
    #[serde(default)]
    pub card: Option<RawCard>,
    #[serde(default)]
    pub identity: Option<RawIdentity>,
    #[serde(default)]
    pub fields: Option<Vec<RawField>>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<RawLoginUri>>,
    pub fido2_credentials: Option<Vec<RawFido2Credential>>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLoginUri {
    pub uri: Option<String>,
    #[serde(rename = "match")]
    pub match_type: Option<u8>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFido2Credential {
    pub credential_id: Option<String>,
    pub key_type: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    pub key_value: Option<String>,
    pub rp_id: Option<String>,
    pub rp_name: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: Option<String>,
    pub discoverable: Option<String>,
    pub creation_date: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawIdentity {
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
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub field_type: u8,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

// ============================================================================
// 解密后的前端视图模型（仅驻留内存，绝不明文落盘）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshot {
    // 仅本地匹配使用，不随前端 DTO、导出文件传递。
    #[serde(skip)]
    pub equivalent_domains: Vec<Vec<String>>,
    pub profile: AccountSummary,
    pub folders: Vec<VaultFolder>,
    pub ciphers: Vec<VaultCipher>,
    pub synced_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub server_url: String,
    pub organization_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultCipher {
    pub id: String,
    /// 1 = 登录, 2 = 安全笔记, 3 = 卡片, 4 = 身份
    pub cipher_type: u8,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub name: String,
    pub favorite: bool,
    pub deleted: bool,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    pub password_revision_date: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub has_totp: bool,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<String>,
    #[serde(default)]
    pub uri_entries: Vec<VaultUri>,
    pub desktop_rules: Vec<DesktopRule>,
    pub passkeys: Vec<PasskeySummary>,
    pub fields: Vec<VaultField>,
    #[serde(default)]
    pub card: Option<VaultCard>,
    #[serde(default)]
    pub identity: Option<VaultIdentity>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultIdentity {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySummary {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub creation_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultUri {
    pub uri: String,
    /// Bitwarden UriMatchType: None=默认, 0=主域名, 1=域(主机+端口), 2=匹配开头, 3=完全匹配, 4=正则, 5=从不
    #[serde(default)]
    pub match_type: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultField {
    pub name: String,
    pub value: String,
    /// 0 = 文本, 1 = 隐藏, 2 = 布尔
    pub field_type: u8,
}

/// 前端提交的新建 / 编辑条目明文载荷（后端使用条目密钥/用户密钥无损加密后再同步）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherWriteInput {
    /// 1 = 登录, 2 = 安全笔记, 3 = 卡片, 4 = 身份
    pub cipher_type: u8,
    pub folder_id: Option<String>,
    pub name: String,
    pub favorite: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<String>,
    /// 若提供，则优先使用带 matchType 的结构化 URI 列表（兼容旧版仅传 uris 的调用）
    #[serde(default)]
    pub uri_entries: Option<Vec<VaultUri>>,
    pub fields: Vec<VaultField>,
    #[serde(default)]
    pub card: Option<VaultCard>,
    #[serde(default)]
    pub identity: Option<VaultIdentity>,
}
