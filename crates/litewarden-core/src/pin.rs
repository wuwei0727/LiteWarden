use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::crypto::{
    MasterKey, SymmetricKey, decrypt_bytes, encrypt_bytes, stretch_master_key,
};
use crate::error::{CoreError, CoreResult};

/// PIN 解锁安全策略
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PinPolicy {
    /// 允许连续输错的最大次数（达到后自动清除 PIN，强制改用主密码）
    pub max_attempts: u32,
    /// 重启软件后是否必须先用主密码解锁（true = PIN 仅驻留内存，重启失效；false = DPAPI 加密持久化）
    pub require_master_on_restart: bool,
    /// 允许的最短 PIN 长度（4..=32）
    pub min_length: u32,
}

impl Default for PinPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            require_master_on_restart: false,
            min_length: 4,
        }
    }
}

/// 经 Argon2id 封装后的 PIN 载荷（不含任何明文主密码或明文 PIN）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinProtectedPayload {
    pub salt_b64: String,
    pub enc_user_key: String,
    pub failed_attempts: u32,
    pub policy: PinPolicy,
}

fn derive_pin_wrapping_key(pin: &str, salt: &[u8]) -> CoreResult<SymmetricKey> {
    let params = Params::new(16 * 1024, 3, 2, Some(32))
        .map_err(|e| CoreError::DecryptionFailed(format!("PIN Argon2 参数无效: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw = [0u8; 32];
    argon2
        .hash_password_into(pin.as_bytes(), salt, &mut raw)
        .map_err(|e| CoreError::DecryptionFailed(format!("PIN 密钥派生失败: {e}")))?;
    let mk = MasterKey(raw);
    raw.zeroize();
    stretch_master_key(&mk)
}

/// 校验 PIN 是否符合策略要求
pub fn validate_pin(pin: &str, policy: &PinPolicy) -> CoreResult<()> {
    let min_len = policy.min_length.clamp(4, 32) as usize;
    let char_count = pin.chars().count();
    if char_count < min_len {
        return Err(CoreError::EncryptionFailed(format!(
            "PIN 长度至少需要 {min_len} 位"
        )));
    }
    if char_count > 64 {
        return Err(CoreError::EncryptionFailed("PIN 长度不能超过 64 位".into()));
    }
    Ok(())
}

/// 用 PIN 派生密钥封装用户的 64 字节对称密钥
pub fn seal_user_key_with_pin(
    user_key: &SymmetricKey,
    pin: &str,
    policy: PinPolicy,
) -> CoreResult<PinProtectedPayload> {
    validate_pin(pin, &policy)?;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);

    let wrapping_key = derive_pin_wrapping_key(pin, &salt)?;
    let mut raw_user_key = user_key.to_bytes();
    let enc_user_key = encrypt_bytes(&raw_user_key, &wrapping_key);
    raw_user_key.zeroize();

    Ok(PinProtectedPayload {
        salt_b64: BASE64.encode(salt),
        enc_user_key: enc_user_key?,
        failed_attempts: 0,
        policy: PinPolicy {
            max_attempts: policy.max_attempts.clamp(1, 20),
            require_master_on_restart: policy.require_master_on_restart,
            min_length: policy.min_length.clamp(4, 32),
        },
    })
}

/// 用 PIN 解封出用户对称密钥；若密码不对返回 MacMismatch
pub fn unseal_user_key_with_pin(
    payload: &PinProtectedPayload,
    pin: &str,
) -> CoreResult<SymmetricKey> {
    let salt = BASE64
        .decode(&payload.salt_b64)
        .map_err(|e| CoreError::InvalidCipherString(format!("PIN 盐值损坏: {e}")))?;
    let wrapping_key = derive_pin_wrapping_key(pin, &salt)?;
    let mut raw_bytes = decrypt_bytes(&payload.enc_user_key, &wrapping_key)?;
    let user_key = SymmetricKey::from_bytes(&raw_bytes);
    raw_bytes.zeroize();
    user_key
}
