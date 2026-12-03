use std::collections::HashMap;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ciborium::Value as CborValue;
use p256::ecdsa::{
    DerSignature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{SymmetricKey, decrypt_optional, encrypt_string};
use crate::error::{CoreError, CoreResult};
use crate::models::RawFido2Credential;

/// LiteWarden 软件认证器 AAGUID（16 字节固定标识符，符合 WebAuthn 规范）
pub const LITEWARDEN_AAGUID: [u8; 16] = [
    0x4c, 0x69, 0x74, 0x65, 0x57, 0x61, 0x72, 0x64, 0x65, 0x6e, 0x46, 0x49, 0x44, 0x4f, 0x32, 0x01,
];

/// 解密后的 Bitwarden 兼容通行密钥记录（释放时自动清零私钥材料）
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PasskeyRecord {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    /// PKCS#8 DER 编码的 ECDSA P-256 私钥（Base64URL 无填充或标准 Base64）
    pub key_value: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: u32,
    pub discoverable: bool,
    pub creation_date: Option<String>,
}

/// WebAuthn MakeCredential 创建请求参数（Windows / Android 双端共享）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePasskeyRequest {
    pub rp_id: String,
    pub rp_name: Option<String>,
    /// Base64URL 编码的用户句柄
    pub user_handle_b64url: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
    /// Base64URL 编码的挑战值
    pub challenge_b64url: String,
    pub origin: String,
    /// 若系统侧（如 Win11 WebAuthn / Android CredentialManager）已提供 clientDataHash，可直接传入
    pub client_data_hash: Option<Vec<u8>>,
    pub discoverable: bool,
    pub user_verified: bool,
}

/// WebAuthn MakeCredential 响应载荷
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePasskeyResponse {
    pub credential_id_b64url: String,
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub public_key_spki_der: Vec<u8>,
}

/// WebAuthn GetAssertion 签名请求参数（Windows / Android 双端共享）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignAssertionRequest {
    pub rp_id: String,
    pub challenge_b64url: String,
    pub origin: String,
    /// 若系统侧已计算 clientDataHash（32 字节 SHA-256），优先使用该哈希
    pub client_data_hash: Option<Vec<u8>>,
    pub user_verified: bool,
}

/// WebAuthn GetAssertion 签名响应载荷
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAssertionResponse {
    pub credential_id_b64url: String,
    pub user_handle_b64url: Option<String>,
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    /// W3C WebAuthn 标准 ASN.1 DER 编码的 ECDSA P-256 签名
    pub signature_der: Vec<u8>,
}

/// 本地密码学自检结果（用于在不修改云端数据的前提下验证真实 Passkey 私钥与签名链路）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySelfTestResult {
    pub credential_id: String,
    pub rp_id: String,
    pub algorithm: String,
    pub curve: String,
    pub signature_len: usize,
    pub verified: bool,
    pub message: String,
}

/// 兼容 Bitwarden / Keyguard 的多种编码格式解码私钥字节（Base64URL 无填充、标准 Base64、带空白/填充）
fn decode_flexible_base64(raw: &str) -> CoreResult<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(CoreError::DecryptionFailed("Passkey 私钥内容为空".into()));
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(cleaned.trim_end_matches('=')) {
        return Ok(bytes);
    }
    if let Ok(bytes) = STANDARD.decode(&cleaned) {
        return Ok(bytes);
    }
    // 兼容 URL-safe 字符但未补齐 padding 的场景
    let std_converted = cleaned.replace('-', "+").replace('_', "/");
    let padded = match std_converted.len() % 4 {
        2 => format!("{std_converted}=="),
        3 => format!("{std_converted}="),
        _ => std_converted,
    };
    STANDARD
        .decode(padded)
        .map_err(|e| CoreError::DecryptionFailed(format!("Passkey Base64 解码失败: {e}")))
}

/// 将 Bitwarden 存储的 credentialId（UUID 字符串或 Base64URL）转为 WebAuthn 原始字节
pub fn credential_id_to_bytes(credential_id: &str) -> Vec<u8> {
    let trimmed = credential_id.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return uuid.as_bytes().to_vec();
    }
    if let Ok(decoded) = decode_flexible_base64(trimmed) {
        if !decoded.is_empty() {
            return decoded;
        }
    }
    trimmed.as_bytes().to_vec()
}

/// 从 Bitwarden PKCS#8 DER 私钥加载 P-256 SigningKey（自动清零临时 DER 缓冲）
fn load_p256_signing_key(key_value: &str) -> CoreResult<SigningKey> {
    let mut der = decode_flexible_base64(key_value)?;
    let res = SigningKey::from_pkcs8_der(&der)
        .map_err(|e| CoreError::DecryptionFailed(format!("解析 P-256 PKCS#8 私钥失败: {e}")));
    der.zeroize();
    res
}

/// 按 RFC 8152 / WebAuthn 规范构造 COSE_Key (EC2, ES256 / -7, P-256 / 1)
pub fn encode_cose_p256_public_key(verifying_key: &VerifyingKey) -> CoreResult<Vec<u8>> {
    let point = verifying_key.to_encoded_point(false);
    let x = point
        .x()
        .ok_or_else(|| CoreError::EncryptionFailed("无法提取 P-256 公钥 X 坐标".into()))?;
    let y = point
        .y()
        .ok_or_else(|| CoreError::EncryptionFailed("无法提取 P-256 公钥 Y 坐标".into()))?;

    let cose_map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),   // kty: EC2
        (CborValue::Integer(3.into()), CborValue::Integer((-7).into())), // alg: ES256
        (CborValue::Integer((-1).into()), CborValue::Integer(1.into())), // crv: P-256
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(x.as_slice().to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(y.as_slice().to_vec()),
        ),
    ]);

    let mut buf = Vec::new();
    ciborium::into_writer(&cose_map, &mut buf)
        .map_err(|e| CoreError::EncryptionFailed(format!("COSE 公钥 CBOR 编码失败: {e}")))?;
    Ok(buf)
}

/// 构造 WebAuthn clientDataJSON
pub fn build_client_data_json(kind: &str, challenge_b64url: &str, origin: &str) -> String {
    serde_json::json!({
        "type": kind,
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false
    })
    .to_string()
}

/// 生成符合 Bitwarden `fido2Credentials` 与 W3C WebAuthn 规范的新通行密钥（ECDSA P-256）
pub fn create_passkey(req: &CreatePasskeyRequest) -> CoreResult<(PasskeyRecord, CreatePasskeyResponse)> {
    let rp_id = req.rp_id.trim().to_ascii_lowercase();
    if rp_id.is_empty() {
        return Err(CoreError::Validation("RP ID（网站域名）不能为空".into()));
    }

    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = *signing_key.verifying_key();

    // 导出标准 PKCS#8 DER 私钥，使用 Base64URL 无填充编码（与 Bitwarden 官方客户端完全一致）
    let pkcs8_doc = signing_key
        .to_pkcs8_der()
        .map_err(|e| CoreError::EncryptionFailed(format!("导出 PKCS#8 私钥失败: {e}")))?;
    let key_value = URL_SAFE_NO_PAD.encode(pkcs8_doc.as_bytes());
    drop(pkcs8_doc);

    let spki_doc = p256::pkcs8::EncodePublicKey::to_public_key_der(&verifying_key)
        .map_err(|e| CoreError::EncryptionFailed(format!("导出 SPKI 公钥失败: {e}")))?;
    let public_key_spki_der = spki_doc.as_bytes().to_vec();

    let cred_uuid = Uuid::new_v4();
    let cred_id_bytes = cred_uuid.as_bytes();
    let cred_id_str = cred_uuid.to_string();
    let cred_id_b64url = URL_SAFE_NO_PAD.encode(cred_id_bytes);

    let cose_pub = encode_cose_p256_public_key(&verifying_key)?;

    // flags: UP(0x01) | UV(0x04) | BE(0x08, multi-device backup eligible) | BS(0x10, backed up) | AT(0x40)
    let mut flags: u8 = 0x01 | 0x08 | 0x10 | 0x40;
    if req.user_verified {
        flags |= 0x04;
    }

    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37 + 16 + 2 + cred_id_bytes.len() + cose_pub.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes()); // signCount = 0（同步多端通行密钥标准做法）
    auth_data.extend_from_slice(&LITEWARDEN_AAGUID);
    auth_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id_bytes);
    auth_data.extend_from_slice(&cose_pub);

    let attestation_map = CborValue::Map(vec![
        (
            CborValue::Text("fmt".into()),
            CborValue::Text("none".into()),
        ),
        (
            CborValue::Text("attStmt".into()),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text("authData".into()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    let mut attestation_object = Vec::new();
    ciborium::into_writer(&attestation_map, &mut attestation_object)
        .map_err(|e| CoreError::EncryptionFailed(format!("Attestation CBOR 编码失败: {e}")))?;

    let client_data_json =
        build_client_data_json("webauthn.create", &req.challenge_b64url, &req.origin);

    let record = PasskeyRecord {
        credential_id: cred_id_str,
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        key_value,
        rp_id,
        rp_name: req.rp_name.clone(),
        user_handle: Some(req.user_handle_b64url.clone()),
        user_name: Some(req.user_name.clone()),
        user_display_name: req.user_display_name.clone(),
        counter: 0,
        discoverable: req.discoverable,
        creation_date: Some(chrono::Utc::now().to_rfc3339()),
    };

    let response = CreatePasskeyResponse {
        credential_id_b64url: cred_id_b64url,
        client_data_json,
        authenticator_data: auth_data,
        attestation_object,
        public_key_spki_der,
    };

    Ok((record, response))
}

/// 使用已解密的 Bitwarden Passkey 私钥执行标准 W3C WebAuthn GetAssertion 签名（返回 ASN.1 DER 签名）
pub fn sign_assertion(
    record: &PasskeyRecord,
    req: &SignAssertionRequest,
) -> CoreResult<PasskeyAssertionResponse> {
    let rp_id = req.rp_id.trim().to_ascii_lowercase();
    if rp_id.is_empty() {
        return Err(CoreError::Validation("RP ID 不能为空".into()));
    }
    if !record.rp_id.eq_ignore_ascii_case(&rp_id) {
        return Err(CoreError::Validation(format!(
            "通行密钥 RP ID（{}）与请求站点（{}）不匹配",
            record.rp_id, rp_id
        )));
    }

    let signing_key = load_p256_signing_key(&record.key_value)?;
    let verifying_key = *signing_key.verifying_key();

    let client_data_json =
        build_client_data_json("webauthn.get", &req.challenge_b64url, &req.origin);
    let client_data_hash: Vec<u8> = match &req.client_data_hash {
        Some(h) if h.len() == 32 => h.clone(),
        Some(_) => return Err(CoreError::Validation("clientDataHash 长度必须为 32 字节".into())),
        None => Sha256::digest(client_data_json.as_bytes()).to_vec(),
    };

    // flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10)
    let mut flags: u8 = 0x01 | 0x08 | 0x10;
    if req.user_verified {
        flags |= 0x04;
    }

    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&record.counter.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let signature: DerSignature = signing_key.sign(&signed_payload);
    // 立即自检签名合法性，确保输出的 DER 签名与对应公钥 100% 匹配
    verifying_key
        .verify(&signed_payload, &signature)
        .map_err(|e| CoreError::EncryptionFailed(format!("Passkey 签名自检失败: {e}")))?;

    let cred_bytes = credential_id_to_bytes(&record.credential_id);
    let credential_id_b64url = URL_SAFE_NO_PAD.encode(cred_bytes);

    Ok(PasskeyAssertionResponse {
        credential_id_b64url,
        user_handle_b64url: record.user_handle.clone(),
        client_data_json,
        authenticator_data: auth_data,
        signature_der: signature.as_bytes().to_vec(),
    })
}

/// 将解密后的 PasskeyRecord 加密为 Bitwarden 标准 RawFido2Credential 结构
pub fn encrypt_passkey_record(
    record: &PasskeyRecord,
    key: &SymmetricKey,
) -> CoreResult<RawFido2Credential> {
    let enc_opt = |opt: Option<&str>| -> CoreResult<Option<String>> {
        match opt {
            Some(v) if !v.is_empty() => Ok(Some(encrypt_string(v, key)?)),
            _ => Ok(None),
        }
    };

    Ok(RawFido2Credential {
        credential_id: Some(encrypt_string(&record.credential_id, key)?),
        key_type: Some(encrypt_string(&record.key_type, key)?),
        key_algorithm: Some(encrypt_string(&record.key_algorithm, key)?),
        key_curve: Some(encrypt_string(&record.key_curve, key)?),
        key_value: Some(encrypt_string(&record.key_value, key)?),
        rp_id: Some(encrypt_string(&record.rp_id, key)?),
        rp_name: enc_opt(record.rp_name.as_deref())?,
        user_handle: enc_opt(record.user_handle.as_deref())?,
        user_name: enc_opt(record.user_name.as_deref())?,
        user_display_name: enc_opt(record.user_display_name.as_deref())?,
        counter: Some(encrypt_string(&record.counter.to_string(), key)?),
        discoverable: Some(encrypt_string(
            if record.discoverable { "true" } else { "false" },
            key,
        )?),
        creation_date: record.creation_date.clone(),
        extra: HashMap::new(),
    })
}

/// 将 Bitwarden 加密存储的 RawFido2Credential 完整解密为 PasskeyRecord（含私钥）
pub fn decrypt_passkey_record(
    raw: &RawFido2Credential,
    key: &SymmetricKey,
) -> CoreResult<PasskeyRecord> {
    let credential_id = decrypt_optional(raw.credential_id.as_deref(), key)?
        .ok_or_else(|| CoreError::DecryptionFailed("Passkey 缺少 credentialId".into()))?;
    let key_value = decrypt_optional(raw.key_value.as_deref(), key)?
        .ok_or_else(|| CoreError::DecryptionFailed("Passkey 缺少私钥 keyValue".into()))?;
    let rp_id = decrypt_optional(raw.rp_id.as_deref(), key)?
        .ok_or_else(|| CoreError::DecryptionFailed("Passkey 缺少 rpId".into()))?;
    let key_type = decrypt_optional(raw.key_type.as_deref(), key)?
        .unwrap_or_else(|| "public-key".into());
    let key_algorithm = decrypt_optional(raw.key_algorithm.as_deref(), key)?
        .unwrap_or_else(|| "ECDSA".into());
    let key_curve =
        decrypt_optional(raw.key_curve.as_deref(), key)?.unwrap_or_else(|| "P-256".into());
    let rp_name = decrypt_optional(raw.rp_name.as_deref(), key)?;
    let user_handle = decrypt_optional(raw.user_handle.as_deref(), key)?;
    let user_name = decrypt_optional(raw.user_name.as_deref(), key)?;
    let user_display_name = decrypt_optional(raw.user_display_name.as_deref(), key)?;
    let counter = decrypt_optional(raw.counter.as_deref(), key)?
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let discoverable = decrypt_optional(raw.discoverable.as_deref(), key)?
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    Ok(PasskeyRecord {
        credential_id,
        key_type,
        key_algorithm,
        key_curve,
        key_value,
        rp_id,
        rp_name,
        user_handle,
        user_name,
        user_display_name,
        counter,
        discoverable,
        creation_date: raw.creation_date.clone(),
    })
}

/// 对任意解密后的 PasskeyRecord 执行本地离线 W3C WebAuthn 签名与验签自检（零云端写入）
pub fn self_test_passkey_record(record: &PasskeyRecord) -> CoreResult<PasskeySelfTestResult> {
    let challenge = URL_SAFE_NO_PAD.encode(b"litewarden-local-passkey-selftest-v1");
    let origin = format!("https://{}", record.rp_id);
    let assertion = sign_assertion(
        record,
        &SignAssertionRequest {
            rp_id: record.rp_id.clone(),
            challenge_b64url: challenge,
            origin,
            client_data_hash: None,
            user_verified: true,
        },
    )?;

    Ok(PasskeySelfTestResult {
        credential_id: record.credential_id.clone(),
        rp_id: record.rp_id.clone(),
        algorithm: record.key_algorithm.clone(),
        curve: record.key_curve.clone(),
        signature_len: assertion.signature_der.len(),
        verified: true,
        message: format!(
            "私钥解封与 WebAuthn ES256 签名验签通过（{} · DER 签名 {} 字节）",
            record.rp_id,
            assertion.signature_der.len()
        ),
    })
}

/// 将 Bitwarden 存储的 userHandle（Base64URL 或字符串）还原为原始字节
pub fn user_handle_to_bytes(user_handle: Option<&str>) -> Vec<u8> {
    let Some(raw) = user_handle.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    if let Ok(decoded) = decode_flexible_base64(raw) {
        if !decoded.is_empty() {
            return decoded;
        }
    }
    raw.as_bytes().to_vec()
}

/// 生成 CTAP2 `authenticatorGetInfo`（0x04）CBOR 响应字节，用于向 Win11 `WebAuthNPluginAddAuthenticator` 声明能力
pub fn build_ctap2_authenticator_get_info_cbor() -> CoreResult<Vec<u8>> {
    // 严格遵循 CTAP 2.1 Canonical CBOR 键序（0x01..0x06，Map 键按长度优先/字典序排列）:
    // 0x01: versions
    // 0x02: extensions
    // 0x03: aaguid (16 bytes)
    // 0x04: options { "rk": true, "up": true, "uv": true, "plat": false }
    // 0x05: maxMsgSize (4096)
    // 0x06: pinUvAuthProtocols ([1])
    let info_map = CborValue::Map(vec![
        (
            CborValue::Integer(1.into()),
            CborValue::Array(vec![
                CborValue::Text("FIDO_2_0".into()),
                CborValue::Text("FIDO_2_1".into()),
            ]),
        ),
        (
            CborValue::Integer(2.into()),
            CborValue::Array(vec![CborValue::Text("credProtect".into())]),
        ),
        (
            CborValue::Integer(3.into()),
            CborValue::Bytes(LITEWARDEN_AAGUID.to_vec()),
        ),
        (
            CborValue::Integer(4.into()),
            CborValue::Map(vec![
                (CborValue::Text("rk".into()), CborValue::Bool(true)),
                (CborValue::Text("up".into()), CborValue::Bool(true)),
                (CborValue::Text("uv".into()), CborValue::Bool(true)),
                (CborValue::Text("plat".into()), CborValue::Bool(false)),
            ]),
        ),
        (
            CborValue::Integer(5.into()),
            CborValue::Integer(4096.into()),
        ),
        (
            CborValue::Integer(6.into()),
            CborValue::Array(vec![CborValue::Integer(1.into())]),
        ),
    ]);

    let mut out = Vec::new();
    ciborium::into_writer(&info_map, &mut out)
        .map_err(|e| CoreError::EncryptionFailed(format!("authenticatorGetInfo CBOR 编码失败: {e}")))?;
    Ok(out)
}
