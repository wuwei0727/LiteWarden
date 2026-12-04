use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rsa::{Oaep, RsaPrivateKey, pkcs8::DecodePrivateKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Bitwarden KDF 配置参数
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfConfig {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

/// 32 字节主密钥（释放时自动内存清零）
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

/// Bitwarden 对称密钥（32 字节加密密钥 + 可选 32 字节 MAC 密钥，释放时自动内存清零）
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc_key: [u8; 32],
    pub mac_key: Option<[u8; 32]>,
}

impl SymmetricKey {
    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        match bytes.len() {
            64 => {
                let mut enc_key = [0u8; 32];
                let mut mac_key = [0u8; 32];
                enc_key.copy_from_slice(&bytes[..32]);
                mac_key.copy_from_slice(&bytes[32..64]);
                Ok(Self {
                    enc_key,
                    mac_key: Some(mac_key),
                })
            }
            32 => {
                let mut enc_key = [0u8; 32];
                enc_key.copy_from_slice(bytes);
                Ok(Self {
                    enc_key,
                    mac_key: None,
                })
            }
            other => Err(CoreError::DecryptionFailed(format!(
                "对称密钥长度异常: {other} 字节"
            ))),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.enc_key);
        if let Some(mac) = &self.mac_key {
            out.extend_from_slice(mac);
        }
        out
    }
}

/// 使用原始盐字节按 Bitwarden KDF 规范派生 32 字节密钥（不做小写转换，适用于导出备份等场景）
pub fn derive_master_key_with_salt(
    salt: &[u8],
    master_password: &str,
    kdf: KdfConfig,
) -> CoreResult<MasterKey> {
    let mut key = [0u8; 32];

    match kdf {
        KdfConfig::Pbkdf2Sha256 { iterations } => {
            if iterations == 0 {
                return Err(CoreError::DecryptionFailed("PBKDF2 迭代次数不能为 0".into()));
            }
            pbkdf2_hmac::<Sha256>(
                master_password.as_bytes(),
                salt,
                iterations,
                &mut key,
            );
        }
        KdfConfig::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            // Bitwarden Argon2id 规范：先对盐做 SHA-256 得到 32 字节盐
            let salt_hash = Sha256::digest(salt);
            let memory_kib = memory_mib.saturating_mul(1024);
            let params = Params::new(memory_kib, iterations, parallelism, Some(32))
                .map_err(|e| CoreError::DecryptionFailed(format!("Argon2id 参数无效: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(master_password.as_bytes(), &salt_hash, &mut key)
                .map_err(|e| CoreError::DecryptionFailed(format!("Argon2id 派生失败: {e}")))?;
        }
    }

    Ok(MasterKey(key))
}

/// 按 Bitwarden 规范从邮箱与主密码派生 32 字节 MasterKey
pub fn derive_master_key(email: &str, master_password: &str, kdf: KdfConfig) -> CoreResult<MasterKey> {
    let salt_lower = email.trim().to_lowercase();
    derive_master_key_with_salt(salt_lower.as_bytes(), master_password, kdf)
}

/// 按 Bitwarden 规范计算登录提交用的 Master Password Hash（Base64）
pub fn derive_master_password_hash(master_key: &MasterKey, master_password: &str) -> String {
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(&master_key.0, master_password.as_bytes(), 1, &mut hash);
    let encoded = BASE64.encode(hash);
    hash.zeroize();
    encoded
}

/// 通过 HKDF-Expand（直接使用 MasterKey 作为 PRK）扩展出 64 字节 Stretched Master Key
pub fn stretch_master_key(master_key: &MasterKey) -> CoreResult<SymmetricKey> {
    let hk = Hkdf::<Sha256>::from_prk(&master_key.0)
        .map_err(|_| CoreError::DecryptionFailed("HKDF PRK 初始化失败".into()))?;

    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| CoreError::DecryptionFailed("HKDF 扩展 enc 密钥失败".into()))?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| CoreError::DecryptionFailed("HKDF 扩展 mac 密钥失败".into()))?;

    Ok(SymmetricKey {
        enc_key,
        mac_key: Some(mac_key),
    })
}

/// 解析后的 Bitwarden EncString
#[derive(Debug, Clone)]
pub enum EncString {
    /// Type 0: AesCbc256_B64（旧版无 MAC）
    AesCbc256 { iv: Vec<u8>, ct: Vec<u8> },
    /// Type 2: AesCbc256_HmacSha256_B64（当前主流标准）
    AesCbc256HmacSha256 {
        iv: Vec<u8>,
        ct: Vec<u8>,
        mac: Vec<u8>,
    },
    /// Type 3: Rsa2048_OaepSha256_B64
    RsaOaepSha256 { ct: Vec<u8> },
    /// Type 4: Rsa2048_OaepSha1_B64
    RsaOaepSha1 { ct: Vec<u8> },
}

impl EncString {
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let (enc_type, payload) = raw
            .split_once('.')
            .ok_or_else(|| CoreError::InvalidCipherString("缺少类型前缀".into()))?;

        match enc_type {
            "0" => {
                let parts: Vec<&str> = payload.split('|').collect();
                if parts.len() != 2 {
                    return Err(CoreError::InvalidCipherString("Type 0 段数异常".into()));
                }
                let iv = BASE64
                    .decode(parts[0])
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                let ct = BASE64
                    .decode(parts[1])
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                Ok(Self::AesCbc256 { iv, ct })
            }
            "2" => {
                let parts: Vec<&str> = payload.split('|').collect();
                if parts.len() != 3 {
                    return Err(CoreError::InvalidCipherString("Type 2 段数异常".into()));
                }
                let iv = BASE64
                    .decode(parts[0])
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                let ct = BASE64
                    .decode(parts[1])
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                let mac = BASE64
                    .decode(parts[2])
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                Ok(Self::AesCbc256HmacSha256 { iv, ct, mac })
            }
            "3" => {
                let ct_str = payload.split('|').next().unwrap_or(payload);
                let ct = BASE64
                    .decode(ct_str)
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                Ok(Self::RsaOaepSha256 { ct })
            }
            "4" => {
                let ct_str = payload.split('|').next().unwrap_or(payload);
                let ct = BASE64
                    .decode(ct_str)
                    .map_err(|e| CoreError::InvalidCipherString(e.to_string()))?;
                Ok(Self::RsaOaepSha1 { ct })
            }
            other => Err(CoreError::InvalidCipherString(format!(
                "暂不支持的加密类型: {other}"
            ))),
        }
    }
}

/// 解密对称 EncString（Type 0 或 Type 2），返回原始字节
pub fn decrypt_bytes(enc_str: &str, key: &SymmetricKey) -> CoreResult<Vec<u8>> {
    match EncString::parse(enc_str)? {
        EncString::AesCbc256 { iv, ct } => {
            if iv.len() != 16 {
                return Err(CoreError::InvalidCipherString("IV 长度必须为 16 字节".into()));
            }
            let decryptor = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
                .map_err(|e| CoreError::DecryptionFailed(e.to_string()))?;
            let mut buf = ct;
            let plain = decryptor
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| CoreError::DecryptionFailed("AES-CBC 解密或填充校验失败".into()))?;
            Ok(plain.to_vec())
        }
        EncString::AesCbc256HmacSha256 { iv, ct, mac } => {
            if iv.len() != 16 {
                return Err(CoreError::InvalidCipherString("IV 长度必须为 16 字节".into()));
            }
            let mac_key = key
                .mac_key
                .as_ref()
                .ok_or_else(|| CoreError::DecryptionFailed("缺少 MAC 密钥".into()))?;

            // Encrypt-then-MAC：解密前先用恒定时间比较 HMAC-SHA256
            let mut mac_calc = <HmacSha256 as Mac>::new_from_slice(mac_key)
                .map_err(|e| CoreError::DecryptionFailed(e.to_string()))?;
            mac_calc.update(&iv);
            mac_calc.update(&ct);
            let expected = mac_calc.finalize().into_bytes();

            if expected.as_slice().ct_eq(&mac).unwrap_u8() != 1 {
                return Err(CoreError::MacMismatch);
            }

            let decryptor = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
                .map_err(|e| CoreError::DecryptionFailed(e.to_string()))?;
            let mut buf = ct;
            let plain = decryptor
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| CoreError::DecryptionFailed("AES-CBC 解密或填充校验失败".into()))?;
            Ok(plain.to_vec())
        }
        EncString::RsaOaepSha256 { .. } | EncString::RsaOaepSha1 { .. } => {
            Err(CoreError::DecryptionFailed(
                "RSA 密文请使用 decrypt_rsa_bytes 解密".into(),
            ))
        }
    }
}

/// 解密对称 EncString 为 UTF-8 字符串
pub fn decrypt_string(enc_str: &str, key: &SymmetricKey) -> CoreResult<String> {
    let bytes = decrypt_bytes(enc_str, key)?;
    String::from_utf8(bytes).map_err(|e| CoreError::DecryptionFailed(format!("UTF-8 解码失败: {e}")))
}

/// 解密可选密文字段
pub fn decrypt_optional(enc_str: Option<&str>, key: &SymmetricKey) -> CoreResult<Option<String>> {
    match enc_str {
        Some(s) if !s.is_empty() => Ok(Some(decrypt_string(s, key)?)),
        _ => Ok(None),
    }
}

/// 使用 AES-256-CBC + HMAC-SHA256（Type 2）加密字节并返回 EncString
pub fn encrypt_bytes(plaintext: &[u8], key: &SymmetricKey) -> CoreResult<String> {
    let mac_key = key
        .mac_key
        .as_ref()
        .ok_or_else(|| CoreError::EncryptionFailed("Type 2 加密需要 64 字节对称密钥".into()))?;

    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);

    let encryptor = Aes256CbcEnc::new_from_slices(&key.enc_key, &iv)
        .map_err(|e| CoreError::EncryptionFailed(e.to_string()))?;
    let ct = encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut mac_calc = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|e| CoreError::EncryptionFailed(e.to_string()))?;
    mac_calc.update(&iv);
    mac_calc.update(&ct);
    let mac = mac_calc.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(ct),
        BASE64.encode(mac)
    ))
}

/// 使用 AES-256-CBC + HMAC-SHA256（Type 2）加密字符串
pub fn encrypt_string(plaintext: &str, key: &SymmetricKey) -> CoreResult<String> {
    encrypt_bytes(plaintext.as_bytes(), key)
}

/// 使用解出的用户私钥（PKCS#8 DER）解密组织密钥（Type 3 或 Type 4）
pub fn decrypt_rsa_bytes(enc_str: &str, private_key_der: &[u8]) -> CoreResult<Vec<u8>> {
    let private_key = RsaPrivateKey::from_pkcs8_der(private_key_der)
        .map_err(|e| CoreError::RsaDecryptionFailed(format!("私钥解析失败: {e}")))?;

    match EncString::parse(enc_str)? {
        EncString::RsaOaepSha256 { ct } => private_key
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map_err(|e| CoreError::RsaDecryptionFailed(e.to_string())),
        EncString::RsaOaepSha1 { ct } => private_key
            .decrypt(Oaep::new::<Sha1>(), &ct)
            .map_err(|e| CoreError::RsaDecryptionFailed(e.to_string())),
        _ => Err(CoreError::RsaDecryptionFailed(
            "该密文不是 RSA 类型".into(),
        )),
    }
}

/// 从服务端返回的 Protected Symmetric Key 解出用户的 64 字节 SymmetricKey
pub fn decrypt_user_key(protected_key: &str, master_key: &MasterKey) -> CoreResult<SymmetricKey> {
    let stretched = stretch_master_key(master_key)?;
    let mut raw_user_key = decrypt_bytes(protected_key, &stretched)?;
    let user_key = SymmetricKey::from_bytes(&raw_user_key);
    raw_user_key.zeroize();
    user_key
}
