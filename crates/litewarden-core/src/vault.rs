use std::collections::HashMap;
use zeroize::Zeroize;

use crate::crypto::{
    SymmetricKey, decrypt_bytes, decrypt_optional, decrypt_rsa_bytes, decrypt_string,
    encrypt_string,
};
use crate::error::{CoreError, CoreResult};
use crate::matcher::parse_desktop_rule;
use crate::models::{
    AccountSummary, CipherWriteInput, PasskeySummary, RawCard, RawCipher, RawField, RawIdentity,
    RawLogin, RawLoginUri, RawSyncResponse, VaultCard, VaultCipher, VaultField, VaultFolder,
    VaultIdentity, VaultSnapshot, VaultUri,
};

/// 将服务端同步的密文库在内存中完整解密为 VaultSnapshot（兼容个人条目与组织共享只读条目）
pub fn decrypt_sync_response(
    raw: &RawSyncResponse,
    user_key: &SymmetricKey,
    server_url: &str,
    synced_at: Option<String>,
) -> CoreResult<VaultSnapshot> {
    // 1. 若存在用户 RSA 私钥，解出各组织对称密钥（用于只读查看和填充组织共享密码）
    let mut org_keys: HashMap<String, SymmetricKey> = HashMap::new();
    let mut org_names: HashMap<String, String> = HashMap::new();

    if let Some(enc_private_key) = raw.profile.private_key.as_deref() {
        if let Ok(mut private_key_der) = decrypt_bytes(enc_private_key, user_key) {
            for org in &raw.profile.organizations {
                if let Some(name) = &org.name {
                    org_names.insert(org.id.clone(), name.clone());
                }
                if let Some(enc_org_key) = org.key.as_deref() {
                    if let Ok(mut org_key_bytes) = decrypt_rsa_bytes(enc_org_key, &private_key_der)
                    {
                        if let Ok(sym) = SymmetricKey::from_bytes(&org_key_bytes) {
                            org_keys.insert(org.id.clone(), sym);
                        }
                        org_key_bytes.zeroize();
                    }
                }
            }
            private_key_der.zeroize();
        }
    }

    // 2. 解密分组
    let mut folders = Vec::with_capacity(raw.folders.len());
    for folder in &raw.folders {
        let name = folder
            .name
            .as_deref()
            .and_then(|s| decrypt_string(s, user_key).ok())
            .unwrap_or_else(|| "未命名分组".into());
        folders.push(VaultFolder {
            id: folder.id.clone(),
            name,
        });
    }
    folders.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    // 3. 解密密码条目（兼容旧版直接加密与新版 cipher.key 条目级独立密钥）
    let mut ciphers = Vec::with_capacity(raw.ciphers.len());
    for cipher in &raw.ciphers {
        let base_key = match cipher.organization_id.as_deref() {
            Some(org_id) => match org_keys.get(org_id) {
                Some(k) => k,
                None => continue, // 无权解密的组织条目安全跳过
            },
            None => user_key,
        };

        let cipher_key_owned = match cipher.key.as_deref() {
            Some(enc_cipher_key) if !enc_cipher_key.is_empty() => {
                match decrypt_bytes(enc_cipher_key, base_key).and_then(|mut bytes| {
                    let parsed = SymmetricKey::from_bytes(&bytes);
                    bytes.zeroize();
                    parsed
                }) {
                    Ok(k) => Some(k),
                    Err(_) => None,
                }
            }
            _ => None,
        };
        let key = cipher_key_owned.as_ref().unwrap_or(base_key);

        let name = cipher
            .name
            .as_deref()
            .and_then(|s| decrypt_string(s, key).ok())
            .unwrap_or_else(|| "未命名条目".into());
        let notes = decrypt_optional(cipher.notes.as_deref(), key).ok().flatten();

        let mut username = None;
        let mut password = None;
        let mut totp_secret = None;
        let mut uris = Vec::new();
        let mut uri_entries = Vec::new();
        let mut desktop_rules = Vec::new();
        let mut passkeys = Vec::new();

        if let Some(login) = &cipher.login {
            username = decrypt_optional(login.username.as_deref(), key)
                .ok()
                .flatten();
            password = decrypt_optional(login.password.as_deref(), key)
                .ok()
                .flatten();
            totp_secret = decrypt_optional(login.totp.as_deref(), key).ok().flatten();

            if let Some(raw_uris) = &login.uris {
                for u in raw_uris {
                    if let Ok(Some(dec_uri)) = decrypt_optional(u.uri.as_deref(), key) {
                        if let Some(rule) = parse_desktop_rule(&dec_uri) {
                            desktop_rules.push(rule);
                        }
                        uri_entries.push(VaultUri {
                            uri: dec_uri.clone(),
                            match_type: u.match_type,
                        });
                        uris.push(dec_uri);
                    }
                }
            }

            if let Some(raw_fido2) = &login.fido2_credentials {
                for cred in raw_fido2 {
                    let credential_id = decrypt_optional(cred.credential_id.as_deref(), key)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let rp_id = decrypt_optional(cred.rp_id.as_deref(), key)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let rp_name = decrypt_optional(cred.rp_name.as_deref(), key)
                        .ok()
                        .flatten();
                    let user_name = decrypt_optional(cred.user_name.as_deref(), key)
                        .ok()
                        .flatten();
                    let user_display_name =
                        decrypt_optional(cred.user_display_name.as_deref(), key)
                            .ok()
                            .flatten();

                    if !credential_id.is_empty() || !rp_id.is_empty() {
                        passkeys.push(PasskeySummary {
                            credential_id,
                            rp_id,
                            rp_name,
                            user_name,
                            user_display_name,
                            creation_date: cred.creation_date.clone(),
                        });
                    }
                }
            }
        }

        let card = cipher.card.as_ref().map(|c| VaultCard {
            cardholder_name: decrypt_optional(c.cardholder_name.as_deref(), key)
                .ok()
                .flatten(),
            brand: decrypt_optional(c.brand.as_deref(), key).ok().flatten(),
            number: decrypt_optional(c.number.as_deref(), key).ok().flatten(),
            exp_month: decrypt_optional(c.exp_month.as_deref(), key).ok().flatten(),
            exp_year: decrypt_optional(c.exp_year.as_deref(), key).ok().flatten(),
            code: decrypt_optional(c.code.as_deref(), key).ok().flatten(),
        });

        let identity = cipher.identity.as_ref().map(|id| VaultIdentity {
            title: decrypt_optional(id.title.as_deref(), key).ok().flatten(),
            first_name: decrypt_optional(id.first_name.as_deref(), key).ok().flatten(),
            middle_name: decrypt_optional(id.middle_name.as_deref(), key)
                .ok()
                .flatten(),
            last_name: decrypt_optional(id.last_name.as_deref(), key).ok().flatten(),
            address1: decrypt_optional(id.address1.as_deref(), key).ok().flatten(),
            address2: decrypt_optional(id.address2.as_deref(), key).ok().flatten(),
            address3: decrypt_optional(id.address3.as_deref(), key).ok().flatten(),
            city: decrypt_optional(id.city.as_deref(), key).ok().flatten(),
            state: decrypt_optional(id.state.as_deref(), key).ok().flatten(),
            postal_code: decrypt_optional(id.postal_code.as_deref(), key)
                .ok()
                .flatten(),
            country: decrypt_optional(id.country.as_deref(), key).ok().flatten(),
            company: decrypt_optional(id.company.as_deref(), key).ok().flatten(),
            email: decrypt_optional(id.email.as_deref(), key).ok().flatten(),
            phone: decrypt_optional(id.phone.as_deref(), key).ok().flatten(),
            ssn: decrypt_optional(id.ssn.as_deref(), key).ok().flatten(),
            username: decrypt_optional(id.username.as_deref(), key).ok().flatten(),
            passport_number: decrypt_optional(id.passport_number.as_deref(), key)
                .ok()
                .flatten(),
            license_number: decrypt_optional(id.license_number.as_deref(), key)
                .ok()
                .flatten(),
        });

        let mut fields = Vec::new();
        if let Some(raw_fields) = &cipher.fields {
            for f in raw_fields {
                let f_name = decrypt_optional(f.name.as_deref(), key)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let f_value = decrypt_optional(f.value.as_deref(), key)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                fields.push(VaultField {
                    name: f_name,
                    value: f_value,
                    field_type: f.field_type,
                });
            }
        }

        let org_name = cipher
            .organization_id
            .as_ref()
            .and_then(|id| org_names.get(id).cloned());

        let password_revision_date = cipher
            .login
            .as_ref()
            .and_then(|l| l.extra.get("passwordRevisionDate"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        ciphers.push(VaultCipher {
            id: cipher.id.clone(),
            cipher_type: cipher.cipher_type,
            folder_id: cipher.folder_id.clone(),
            organization_id: cipher.organization_id.clone(),
            organization_name: org_name,
            name,
            favorite: cipher.favorite,
            deleted: cipher.deleted_date.is_some(),
            creation_date: cipher.creation_date.clone(),
            revision_date: cipher.revision_date.clone(),
            password_revision_date,
            username,
            password,
            has_totp: totp_secret.as_deref().is_some_and(|s| !s.is_empty()),
            totp_secret,
            notes,
            uris,
            uri_entries,
            desktop_rules,
            passkeys,
            fields,
            card,
            identity,
        });
    }

    ciphers.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(VaultSnapshot {
        equivalent_domains: equivalent_domains(raw.extra.get("domains")),
        profile: AccountSummary {
            id: raw.profile.id.clone(),
            email: raw.profile.email.clone(),
            name: raw.profile.name.clone(),
            server_url: server_url.to_string(),
            organization_count: raw.profile.organizations.len(),
        },
        folders,
        ciphers,
        synced_at,
    })
}

// 只接受同步响应中完整且未排除的组。不跨组传递信任。
fn equivalent_domains(value: Option<&serde_json::Value>) -> Vec<Vec<String>> {
    let Some(data) = value else { return Vec::new(); };
    let custom = data["equivalentDomains"].as_array().into_iter().flatten();
    let global = data["globalEquivalentDomains"].as_array().into_iter().flatten()
        .filter(|group| group["excluded"].as_bool() == Some(false))
        .map(|group| &group["domains"]);
    custom.chain(global).filter_map(|group| {
        let domains = group.as_array()?;
        if domains.len() < 2 { return None; }
        domains.iter().map(|d| d.as_str().map(str::to_ascii_lowercase)).collect()
    }).collect()
}

#[test]
fn sync_uses_enabled_equivalent_domains_only() {
    let data = serde_json::json!({
        "equivalentDomains":[["a.test","B.test"]],
        "globalEquivalentDomains":[
            {"domains":["b.test","c.test"],"excluded":false},
            {"domains":["a.test","d.test"],"excluded":true},
            {"domains":["a.test","e.test"]}]
    });
    assert_eq!(equivalent_domains(Some(&data)), [["a.test","b.test"],["b.test","c.test"]]);
    assert!(equivalent_domains(None).is_empty());
}

fn encrypt_optional_str(value: Option<&str>, key: &SymmetricKey) -> CoreResult<Option<String>> {
    match value {
        Some(s) if !s.is_empty() => Ok(Some(encrypt_string(s, key)?)),
        _ => Ok(None),
    }
}

fn encrypt_optional_trimmed(value: Option<&str>, key: &SymmetricKey) -> CoreResult<Option<String>> {
    match value.map(str::trim) {
        Some(s) if !s.is_empty() => Ok(Some(encrypt_string(s, key)?)),
        _ => Ok(None),
    }
}

fn encrypt_card(
    input: Option<&VaultCard>,
    existing: Option<&RawCard>,
    key: &SymmetricKey,
) -> CoreResult<RawCard> {
    let src = input.cloned().unwrap_or_default();
    Ok(RawCard {
        cardholder_name: encrypt_optional_trimmed(src.cardholder_name.as_deref(), key)?,
        brand: encrypt_optional_trimmed(src.brand.as_deref(), key)?,
        number: encrypt_optional_trimmed(src.number.as_deref(), key)?,
        exp_month: encrypt_optional_trimmed(src.exp_month.as_deref(), key)?,
        exp_year: encrypt_optional_trimmed(src.exp_year.as_deref(), key)?,
        code: encrypt_optional_trimmed(src.code.as_deref(), key)?,
        extra: existing.map(|c| c.extra.clone()).unwrap_or_default(),
    })
}

fn encrypt_identity(
    input: Option<&VaultIdentity>,
    existing: Option<&RawIdentity>,
    key: &SymmetricKey,
) -> CoreResult<RawIdentity> {
    let src = input.cloned().unwrap_or_default();
    Ok(RawIdentity {
        title: encrypt_optional_trimmed(src.title.as_deref(), key)?,
        first_name: encrypt_optional_trimmed(src.first_name.as_deref(), key)?,
        middle_name: encrypt_optional_trimmed(src.middle_name.as_deref(), key)?,
        last_name: encrypt_optional_trimmed(src.last_name.as_deref(), key)?,
        address1: encrypt_optional_trimmed(src.address1.as_deref(), key)?,
        address2: encrypt_optional_trimmed(src.address2.as_deref(), key)?,
        address3: encrypt_optional_trimmed(src.address3.as_deref(), key)?,
        city: encrypt_optional_trimmed(src.city.as_deref(), key)?,
        state: encrypt_optional_trimmed(src.state.as_deref(), key)?,
        postal_code: encrypt_optional_trimmed(src.postal_code.as_deref(), key)?,
        country: encrypt_optional_trimmed(src.country.as_deref(), key)?,
        company: encrypt_optional_trimmed(src.company.as_deref(), key)?,
        email: encrypt_optional_trimmed(src.email.as_deref(), key)?,
        phone: encrypt_optional_trimmed(src.phone.as_deref(), key)?,
        ssn: encrypt_optional_trimmed(src.ssn.as_deref(), key)?,
        username: encrypt_optional_trimmed(src.username.as_deref(), key)?,
        passport_number: encrypt_optional_trimmed(src.passport_number.as_deref(), key)?,
        license_number: encrypt_optional_trimmed(src.license_number.as_deref(), key)?,
        extra: existing.map(|i| i.extra.clone()).unwrap_or_default(),
    })
}

fn encrypt_fields(fields: &[VaultField], key: &SymmetricKey) -> CoreResult<Option<Vec<RawField>>> {
    let mut out = Vec::new();
    for f in fields {
        let name_trimmed = f.name.trim();
        if name_trimmed.is_empty() && f.value.is_empty() {
            continue;
        }
        out.push(RawField {
            name: encrypt_optional_str(Some(name_trimmed), key)?,
            value: encrypt_optional_str(Some(f.value.as_str()), key)?,
            field_type: f.field_type,
            extra: HashMap::new(),
        });
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

/// 加密分组名称（用于 POST /api/folders 与 PUT /api/folders/{id}）
pub fn encrypt_folder_name(name: &str, user_key: &SymmetricKey) -> CoreResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Validation("分组名称不能为空".into()));
    }
    encrypt_string(trimmed, user_key)
}

/// 构造新建条目密文请求体（支持登录 type=1、安全笔记 type=2、卡片 type=3、身份 type=4）
pub fn encrypt_cipher_for_create(
    input: &CipherWriteInput,
    user_key: &SymmetricKey,
) -> CoreResult<serde_json::Value> {
    let name_trimmed = input.name.trim();
    if name_trimmed.is_empty() {
        return Err(CoreError::Validation("条目名称不能为空".into()));
    }
    if !matches!(input.cipher_type, 1 | 2 | 3 | 4) {
        return Err(CoreError::Validation(
            "当前仅支持创建登录、安全笔记、卡片或身份条目".into(),
        ));
    }

    let enc_name = encrypt_string(name_trimmed, user_key)?;
    let enc_notes = encrypt_optional_str(input.notes.as_deref(), user_key)?;
    let enc_fields = encrypt_fields(&input.fields, user_key)?;
    let folder_id = input
        .folder_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut body = serde_json::Map::new();
    body.insert("type".into(), serde_json::json!(input.cipher_type));
    body.insert("organizationId".into(), serde_json::Value::Null);
    body.insert("folderId".into(), serde_json::json!(folder_id));
    body.insert("name".into(), serde_json::json!(enc_name));
    body.insert("notes".into(), serde_json::json!(enc_notes));
    body.insert("favorite".into(), serde_json::json!(input.favorite));
    body.insert("reprompt".into(), serde_json::json!(0));
    body.insert("fields".into(), serde_json::json!(enc_fields));

    if input.cipher_type == 1 {
        let mut raw_uris = Vec::new();
        if let Some(entries) = &input.uri_entries {
            for entry in entries {
                let trimmed = entry.uri.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                let is_desktop_rule =
                    lower.starts_with("litewarden://") || lower.starts_with("wardtype://");
                let normalized_match = entry.match_type.filter(|m| *m <= 5);
                raw_uris.push(RawLoginUri {
                    uri: Some(encrypt_string(trimmed, user_key)?),
                    // 桌面规则默认设为 Bitwarden UriMatchType::Never (5)，避免官方扩展与手机端误参与网页匹配
                    match_type: if is_desktop_rule {
                        Some(5)
                    } else {
                        normalized_match
                    },
                    extra: HashMap::new(),
                });
            }
        } else {
            for u in &input.uris {
                let trimmed = u.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                let is_desktop_rule =
                    lower.starts_with("litewarden://") || lower.starts_with("wardtype://");
                raw_uris.push(RawLoginUri {
                    uri: Some(encrypt_string(trimmed, user_key)?),
                    // 桌面规则默认设为 Bitwarden UriMatchType::Never (5)，避免官方扩展与手机端误参与网页匹配
                    match_type: if is_desktop_rule { Some(5) } else { None },
                    extra: HashMap::new(),
                });
            }
        }
        let login = RawLogin {
            username: encrypt_optional_str(input.username.as_deref(), user_key)?,
            password: encrypt_optional_str(input.password.as_deref(), user_key)?,
            totp: encrypt_optional_str(input.totp_secret.as_deref(), user_key)?,
            uris: if raw_uris.is_empty() {
                None
            } else {
                Some(raw_uris)
            },
            fido2_credentials: None,
            extra: HashMap::new(),
        };
        body.insert("login".into(), serde_json::to_value(login)?);
    } else if input.cipher_type == 3 {
        let card = encrypt_card(input.card.as_ref(), None, user_key)?;
        body.insert("card".into(), serde_json::to_value(card)?);
    } else if input.cipher_type == 4 {
        let identity = encrypt_identity(input.identity.as_ref(), None, user_key)?;
        body.insert("identity".into(), serde_json::to_value(identity)?);
    } else {
        body.insert("secureNote".into(), serde_json::json!({ "type": 0 }));
    }

    Ok(serde_json::Value::Object(body))
}

/// 在保留原有未知字段、条目级独立密钥（cipher.key）、Passkey（fido2Credentials）、密码历史、附件与 URI 匹配策略的前提下无损加密更新条目
pub fn encrypt_cipher_for_update(
    existing: &RawCipher,
    input: &CipherWriteInput,
    user_key: &SymmetricKey,
) -> CoreResult<RawCipher> {
    if existing.organization_id.is_some() {
        return Err(CoreError::Validation(
            "组织共享条目当前处于只读保护模式，暂不支持修改".into(),
        ));
    }

    let name_trimmed = input.name.trim();
    if name_trimmed.is_empty() {
        return Err(CoreError::Validation("条目名称不能为空".into()));
    }

    // 关键：若原条目启用了条目级独立密钥 cipher.key，必须继续用该 cipher_key 加密，防止破坏 Passkey 与历史记录
    let cipher_key_owned = match existing.key.as_deref() {
        Some(enc_cipher_key) if !enc_cipher_key.is_empty() => {
            let mut bytes = decrypt_bytes(enc_cipher_key, user_key)?;
            let parsed = SymmetricKey::from_bytes(&bytes);
            bytes.zeroize();
            Some(parsed?)
        }
        _ => None,
    };
    let key = cipher_key_owned.as_ref().unwrap_or(user_key);

    let mut updated = existing.clone();
    updated.folder_id = input
        .folder_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    updated.favorite = input.favorite;
    updated.name = Some(encrypt_string(name_trimmed, key)?);
    updated.notes = encrypt_optional_str(input.notes.as_deref(), key)?;
    updated.fields = encrypt_fields(&input.fields, key)?;

    if updated.cipher_type == 1 {
        let existing_login = existing.login.clone();
        // 为原有 URI 保留其原始 match_type 与未知 extra 字段
        let mut preserved_uri_meta: HashMap<String, (Option<u8>, HashMap<String, serde_json::Value>)> =
            HashMap::new();
        if let Some(ref old_login) = existing_login {
            if let Some(ref old_uris) = old_login.uris {
                for raw_u in old_uris {
                    if let Ok(Some(dec)) = decrypt_optional(raw_u.uri.as_deref(), key) {
                        preserved_uri_meta
                            .entry(dec)
                            .or_insert_with(|| (raw_u.match_type, raw_u.extra.clone()));
                    }
                }
            }
        }

        let mut new_raw_uris = Vec::new();
        if let Some(entries) = &input.uri_entries {
            for entry in entries {
                let trimmed = entry.uri.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                let is_desktop_rule =
                    lower.starts_with("litewarden://") || lower.starts_with("wardtype://");
                let extra = preserved_uri_meta
                    .get(trimmed)
                    .map(|(_, e)| e.clone())
                    .unwrap_or_default();
                let normalized_match = entry.match_type.filter(|m| *m <= 5);
                let match_type = if is_desktop_rule {
                    Some(5) // Bitwarden UriMatchType::Never（从不）
                } else {
                    normalized_match
                };
                new_raw_uris.push(RawLoginUri {
                    uri: Some(encrypt_string(trimmed, key)?),
                    match_type,
                    extra,
                });
            }
        } else {
            for u in &input.uris {
                let trimmed = u.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                let is_desktop_rule =
                    lower.starts_with("litewarden://") || lower.starts_with("wardtype://");
                let (preserved_match, extra) = preserved_uri_meta
                    .get(trimmed)
                    .cloned()
                    .unwrap_or((None, HashMap::new()));
                let match_type = if is_desktop_rule {
                    Some(5) // Bitwarden UriMatchType::Never（从不）
                } else {
                    preserved_match
                };
                new_raw_uris.push(RawLoginUri {
                    uri: Some(encrypt_string(trimmed, key)?),
                    match_type,
                    extra,
                });
            }
        }

        let mut next_login = existing_login.unwrap_or(RawLogin {
            username: None,
            password: None,
            totp: None,
            uris: None,
            fido2_credentials: None,
            extra: HashMap::new(),
        });
        next_login.username = encrypt_optional_str(input.username.as_deref(), key)?;
        let password = encrypt_optional_str(input.password.as_deref(), key)?;
        next_login.totp = encrypt_optional_str(input.totp_secret.as_deref(), key)?;
        next_login.uris = if new_raw_uris.is_empty() {
            None
        } else {
            Some(new_raw_uris)
        };
        // 保留通行密钥和额外字段，密码变化时更新修改时间
        updated.login = Some(next_login);
        replace_login_password(&mut updated, password, key)?;
    } else if updated.cipher_type == 3 {
        updated.card = Some(encrypt_card(
            input.card.as_ref(),
            existing.card.as_ref(),
            key,
        )?);
    } else if updated.cipher_type == 4 {
        updated.identity = Some(encrypt_identity(
            input.identity.as_ref(),
            existing.identity.as_ref(),
            key,
        )?);
    }

    Ok(updated)
}

/// 构造严格符合 Bitwarden / Vaultwarden `PUT /api/ciphers/{id}` 规范的 CipherRequestModel JSON：
/// - 剔除仅用于响应的只读字段（object、id、data、attachments、permissions、edit、viewPassword、collectionIds 等）
/// - 完整透传并保留 key、reprompt、passwordHistory、fido2Credentials、secureNote、card、identity、sshKey 及 lastKnownRevisionDate
pub fn build_cipher_update_request(raw: &RawCipher) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("type".into(), serde_json::json!(raw.cipher_type));
    body.insert("organizationId".into(), serde_json::json!(raw.organization_id));
    body.insert("folderId".into(), serde_json::json!(raw.folder_id));
    body.insert("name".into(), serde_json::json!(raw.name));
    body.insert("notes".into(), serde_json::json!(raw.notes));
    body.insert("favorite".into(), serde_json::json!(raw.favorite));
    body.insert("key".into(), serde_json::json!(raw.key));
    body.insert(
        "reprompt".into(),
        raw.extra
            .get("reprompt")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(0)),
    );
    if let Some(ref rev) = raw.revision_date {
        body.insert("lastKnownRevisionDate".into(), serde_json::json!(rev));
    }

    if let Some(ref login) = raw.login {
        let mut login_map = serde_json::Map::new();
        login_map.insert("username".into(), serde_json::json!(login.username));
        login_map.insert("password".into(), serde_json::json!(login.password));
        login_map.insert("totp".into(), serde_json::json!(login.totp));
        login_map.insert("uris".into(), serde_json::json!(login.uris));
        login_map.insert(
            "fido2Credentials".into(),
            serde_json::json!(login.fido2_credentials),
        );
        for keep_key in ["autofillOnPageLoad", "passwordRevisionDate"] {
            if let Some(val) = login.extra.get(keep_key) {
                login_map.insert(keep_key.into(), val.clone());
            }
        }
        body.insert("login".into(), serde_json::Value::Object(login_map));
    }

    if let Some(ref card) = raw.card {
        if let Ok(val) = serde_json::to_value(card) {
            body.insert("card".into(), val);
        }
    }

    if let Some(ref identity) = raw.identity {
        if let Ok(val) = serde_json::to_value(identity) {
            body.insert("identity".into(), val);
        }
    }

    for keep_key in ["secureNote", "sshKey", "passwordHistory"] {
        if let Some(val) = raw.extra.get(keep_key) {
            if !val.is_null() {
                body.insert(keep_key.into(), val.clone());
            }
        }
    }

    body.insert("fields".into(), serde_json::json!(raw.fields));
    serde_json::Value::Object(body)
}

/// 旧密码保留原有密文，不随密码库快照分发。
pub fn replace_login_password(raw: &mut RawCipher, next: Option<String>, key: &SymmetricKey) -> CoreResult<()> {
    let login = raw.login.as_mut().ok_or_else(|| CoreError::Validation("缺少登录信息".into()))?;
    let before = decrypt_optional(login.password.as_deref(), key)?.map(zeroize::Zeroizing::new);
    let after = decrypt_optional(next.as_deref(), key)?.map(zeroize::Zeroizing::new);
    if before == after {
        return Ok(());
    }
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    if let Some(old) = login.password.as_ref().filter(|_| before.is_some()) {
        let history = raw.extra.entry("passwordHistory".to_owned()).or_default();
        if history.is_null() {
            *history = serde_json::json!([]);
        }
        let entries = history.as_array_mut().ok_or_else(|| CoreError::Validation("密码历史格式异常".into()))?;
        entries.insert(0, serde_json::json!({"password":old, "lastUsedDate":now}));
        entries.truncate(5);
    }
    login.extra.insert("passwordRevisionDate".into(), now.into());
    login.password = next;
    Ok(())
}
