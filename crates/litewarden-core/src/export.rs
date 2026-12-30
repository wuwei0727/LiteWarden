use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::{KdfConfig, derive_master_key_with_salt, encrypt_string, stretch_master_key};
use crate::error::{CoreError, CoreResult};
use crate::models::{VaultCipher, VaultSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportFormat {
    EncryptedJson,
    PlainJson,
    PlainCsv,
}

pub struct ExportOutput {
    pub content: String,
    pub item_count: usize,
    pub folder_count: usize,
}

fn cipher_uris_json(cipher: &VaultCipher) -> Vec<Value> {
    if !cipher.uri_entries.is_empty() {
        return cipher
            .uri_entries
            .iter()
            .map(|entry| {
                json!({
                    "match": entry.match_type,
                    "uri": entry.uri,
                })
            })
            .collect();
    }
    cipher
        .uris
        .iter()
        .map(|u| json!({ "match": Value::Null, "uri": u }))
        .collect()
}

fn cipher_fields_json(cipher: &VaultCipher) -> Vec<Value> {
    cipher
        .fields
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "value": f.value,
                "type": f.field_type,
                "linkedId": Value::Null
            })
        })
        .collect()
}

pub(crate) fn build_plain_json_value(snapshot: &VaultSnapshot, include_deleted: bool) -> (Value, usize) {
    let folders: Vec<Value> = snapshot
        .folders
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "name": f.name,
            })
        })
        .collect();

    let mut items = Vec::new();
    for c in &snapshot.ciphers {
        if !include_deleted && c.deleted {
            continue;
        }
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), json!(c.id));
        obj.insert("organizationId".into(), json!(c.organization_id));
        obj.insert("folderId".into(), json!(c.folder_id));
        obj.insert("type".into(), json!(c.cipher_type));
        obj.insert("reprompt".into(), json!(0));
        obj.insert("name".into(), json!(c.name));
        obj.insert("notes".into(), json!(c.notes));
        obj.insert("favorite".into(), json!(c.favorite));

        let fields = cipher_fields_json(c);
        if !fields.is_empty() {
            obj.insert("fields".into(), Value::Array(fields));
        }

        match c.cipher_type {
            1 => {
                let uris = cipher_uris_json(c);
                obj.insert(
                    "login".into(),
                    json!({
                        "uris": uris,
                        "username": c.username,
                        "password": c.password,
                        "totp": c.totp_secret,
                    }),
                );
            }
            2 => {
                obj.insert("secureNote".into(), json!({ "type": 0 }));
            }
            3 => {
                if let Some(card) = &c.card {
                    obj.insert(
                        "card".into(),
                        json!({
                            "cardholderName": card.cardholder_name,
                            "brand": card.brand,
                            "number": card.number,
                            "expMonth": card.exp_month,
                            "expYear": card.exp_year,
                            "code": card.code,
                        }),
                    );
                }
            }
            4 => {
                if let Some(idn) = &c.identity {
                    obj.insert(
                        "identity".into(),
                        json!({
                            "title": idn.title,
                            "firstName": idn.first_name,
                            "middleName": idn.middle_name,
                            "lastName": idn.last_name,
                            "address1": idn.address1,
                            "address2": idn.address2,
                            "address3": idn.address3,
                            "city": idn.city,
                            "state": idn.state,
                            "postalCode": idn.postal_code,
                            "country": idn.country,
                            "company": idn.company,
                            "email": idn.email,
                            "phone": idn.phone,
                            "ssn": idn.ssn,
                            "username": idn.username,
                            "passportNumber": idn.passport_number,
                            "licenseNumber": idn.license_number,
                        }),
                    );
                }
            }
            _ => {}
        }

        items.push(Value::Object(obj));
    }

    let count = items.len();
    (
        json!({
            "encrypted": false,
            "folders": folders,
            "items": items,
        }),
        count,
    )
}

fn csv_escape(field: &str) -> String {
    let needs_quotes =
        field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r');
    if !needs_quotes {
        return field.to_string();
    }
    let escaped = field.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn build_csv(snapshot: &VaultSnapshot, include_deleted: bool) -> (String, usize) {
    let folder_map: HashMap<&str, &str> = snapshot
        .folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut lines = Vec::new();
    lines.push(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"
            .to_string(),
    );

    let mut count = 0usize;
    for c in &snapshot.ciphers {
        if !include_deleted && c.deleted {
            continue;
        }
        // Bitwarden 标准 CSV 仅原生支持 login 与 note
        if c.cipher_type != 1 && c.cipher_type != 2 {
            continue;
        }
        count += 1;
        let folder_name = c
            .folder_id
            .as_deref()
            .and_then(|id| folder_map.get(id).copied())
            .unwrap_or("");
        let favorite = if c.favorite { "1" } else { "" };
        let type_str = if c.cipher_type == 1 { "login" } else { "note" };
        let notes = c.notes.as_deref().unwrap_or("");
        let fields = c
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.value))
            .collect::<Vec<_>>()
            .join("\n");
        let login_uri = if c.cipher_type == 1 {
            c.uris.join(",")
        } else {
            String::new()
        };
        let login_username = if c.cipher_type == 1 {
            c.username.as_deref().unwrap_or("")
        } else {
            ""
        };
        let login_password = if c.cipher_type == 1 {
            c.password.as_deref().unwrap_or("")
        } else {
            ""
        };
        let login_totp = if c.cipher_type == 1 {
            c.totp_secret.as_deref().unwrap_or("")
        } else {
            ""
        };

        let row = [
            csv_escape(folder_name),
            favorite.to_string(),
            type_str.to_string(),
            csv_escape(&c.name),
            csv_escape(notes),
            csv_escape(&fields),
            "0".to_string(),
            csv_escape(&login_uri),
            csv_escape(login_username),
            csv_escape(login_password),
            csv_escape(login_totp),
        ]
        .join(",");
        lines.push(row);
    }

    (lines.join("\r\n") + "\r\n", count)
}

/// 生成 Bitwarden 兼容格式的本地导出内容（支持加密 JSON、明文 JSON 与明文 CSV）
pub fn build_vault_export(
    snapshot: &VaultSnapshot,
    format: ExportFormat,
    backup_password: Option<&str>,
    include_deleted: bool,
) -> CoreResult<ExportOutput> {
    let folder_count = snapshot.folders.len();
    match format {
        ExportFormat::PlainJson => {
            let (doc, item_count) = build_plain_json_value(snapshot, include_deleted);
            let content = serde_json::to_string_pretty(&doc)?;
            Ok(ExportOutput {
                content,
                item_count,
                folder_count,
            })
        }
        ExportFormat::PlainCsv => {
            let (content, item_count) = build_csv(snapshot, include_deleted);
            Ok(ExportOutput {
                content,
                item_count,
                folder_count,
            })
        }
        ExportFormat::EncryptedJson => {
            let pwd = backup_password.map(str::trim).unwrap_or("");
            if pwd.is_empty() {
                return Err(CoreError::Validation("加密导出必须提供备份密码".into()));
            }
            let (doc, item_count) = build_plain_json_value(snapshot, include_deleted);
            let plain_json = serde_json::to_string(&doc)?;

            let mut salt_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt_bytes);
            let salt = B64.encode(salt_bytes);
            let iterations = 600_000u32;
            let master_key =
                derive_master_key_with_salt(salt.as_bytes(), pwd, KdfConfig::Pbkdf2Sha256 { iterations })?;
            let export_key = stretch_master_key(&master_key)?;
            let validation = encrypt_string(&Uuid::new_v4().to_string(), &export_key)?;
            let encrypted_data = encrypt_string(&plain_json, &export_key)?;

            let wrapper = json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": salt,
                "kdfType": 0,
                "kdfIterations": iterations,
                "encKeyValidation_DO_NOT_EDIT": validation,
                "data": encrypted_data,
            });
            let content = serde_json::to_string_pretty(&wrapper)?;
            Ok(ExportOutput {
                content,
                item_count,
                folder_count,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::decrypt_string;
    use crate::models::{AccountSummary, VaultField, VaultFolder, VaultUri};

    fn sample_snapshot() -> VaultSnapshot {
        VaultSnapshot {
            equivalent_domains: Vec::new(),
            profile: AccountSummary {
                id: "u1".into(),
                email: "alice@example.com".into(),
                name: Some("Alice".into()),
                server_url: "https://vault.example.com".into(),
                organization_count: 0,
            },
            synced_at: None,
            folders: vec![VaultFolder {
                id: "f1".into(),
                name: "工作,常用".into(),
            }],
            ciphers: vec![
                VaultCipher {
                    id: "c1".into(),
                    organization_id: None,
                    organization_name: None,
                    folder_id: Some("f1".into()),
                    cipher_type: 1,
                    name: "GitHub".into(),
                    favorite: true,
                    deleted: false,
                    username: Some("alice".into()),
                    password: Some("s3cr3t,pass".into()),
                    has_totp: true,
                    totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                    notes: Some("Line1\n\"Line2\"".into()),
                    creation_date: None,
                    revision_date: None,
                    password_revision_date: None,
                    uris: vec!["https://github.com".into()],
                    uri_entries: vec![VaultUri {
                        uri: "https://github.com".into(),
                        match_type: Some(0),
                    }],
                    desktop_rules: vec![],
                    passkeys: vec![],
                    fields: vec![VaultField {
                        name: "Token".into(),
                        value: "abc".into(),
                        field_type: 1,
                    }],
                    card: None,
                    identity: None,
                },
                VaultCipher {
                    id: "c2".into(),
                    organization_id: None,
                    organization_name: None,
                    folder_id: None,
                    cipher_type: 1,
                    name: "DeletedItem".into(),
                    favorite: false,
                    deleted: true,
                    username: None,
                    password: None,
                    has_totp: false,
                    totp_secret: None,
                    notes: None,
                    creation_date: None,
                    revision_date: None,
                    password_revision_date: None,
                    uris: vec![],
                    uri_entries: vec![],
                    desktop_rules: vec![],
                    passkeys: vec![],
                    fields: vec![],
                    card: None,
                    identity: None,
                },
            ],
        }
    }

    #[test]
    fn encrypted_json_export_roundtrips() {
        let snap = sample_snapshot();
        let out = build_vault_export(&snap, ExportFormat::EncryptedJson, Some("BackupPass#99"), false)
            .expect("encrypted export");
        assert_eq!(out.item_count, 1);

        let parsed: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(parsed["encrypted"], json!(true));
        assert_eq!(parsed["passwordProtected"], json!(true));

        let salt = parsed["salt"].as_str().unwrap();
        let iters = parsed["kdfIterations"].as_u64().unwrap() as u32;
        let mk = derive_master_key_with_salt(
            salt.as_bytes(),
            "BackupPass#99",
            KdfConfig::Pbkdf2Sha256 { iterations: iters },
        )
        .unwrap();
        let key = stretch_master_key(&mk).unwrap();
        let validation_str =
            decrypt_string(parsed["encKeyValidation_DO_NOT_EDIT"].as_str().unwrap(), &key)
                .unwrap();
        assert!(Uuid::parse_str(&validation_str).is_ok());
        let plain_str = decrypt_string(parsed["data"].as_str().unwrap(), &key).unwrap();
        let plain: Value = serde_json::from_str(&plain_str).unwrap();
        assert_eq!(plain["items"][0]["name"], json!("GitHub"));
        assert_eq!(plain["items"][0]["login"]["password"], json!("s3cr3t,pass"));
    }

    #[test]
    fn csv_export_escapes_commas_and_quotes() {
        let snap = sample_snapshot();
        let out = build_vault_export(&snap, ExportFormat::PlainCsv, None, false).unwrap();
        assert_eq!(out.item_count, 1);
        assert!(out.content.contains("\"工作,常用\""));
        assert!(out.content.contains("\"s3cr3t,pass\""));
        assert!(out.content.contains("\"\"Line2\"\""));
    }

    #[test]
    fn encrypted_file_restore_roundtrip_into_empty_personal_vault() {
        use crate::vault::{decrypt_sync_response, encrypt_cipher_for_create};
        let mut source = sample_snapshot();
        source.ciphers.truncate(1);
        for kind in 2..=4 {
            let mut c = source.ciphers[0].clone();
            c.id = format!("item-{kind}");
            c.cipher_type = kind;
            c.name = format!("Fixture {kind}");
            c.card = (kind == 3).then(|| crate::models::VaultCard {
                number: Some("4242424242424242".into()), ..Default::default()
            });
            c.identity = (kind == 4).then(|| crate::models::VaultIdentity {
                first_name: Some("Example".into()), ..Default::default()
            });
            if kind == 4 {
                c.fields.push(crate::models::VaultField {
                    name: "LW-ID1/居住证/证件号码".into(),
                    value: "demo-id".into(),
                    field_type: 1,
                });
            }
            source.ciphers.push(c);
        }
        let password = "fixture-backup-only";
        let file = std::env::temp_dir().join(format!("lw-{}.json", uuid::Uuid::new_v4()));
        let export = build_vault_export(&source, ExportFormat::EncryptedJson, Some(password), false).unwrap();
        std::fs::write(&file, export.content).unwrap();
        let raw = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(file).unwrap();
        let mut empty = source.clone();
        empty.ciphers.clear();
        let rows = crate::restore::inspect(&raw, password, &empty).unwrap();
        assert_eq!(rows.len(), 4);
        let key = crate::crypto::SymmetricKey { enc_key: [1; 32], mac_key: Some([2; 32]) };
        let mut ciphers = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.status, "新增");
            let mut value = encrypt_cipher_for_create(&row.input, &key).unwrap();
            value["id"] = serde_json::json!(format!("new-{i}"));
            ciphers.push(value);
        }
        let sync = serde_json::from_value(serde_json::json!({
            "profile": {"id":"target","email":"fixture@example.test"}, "ciphers":ciphers
        })).unwrap();
        let restored = decrypt_sync_response(&sync, &key, "https://vault.example.test", None).unwrap();
        assert_eq!(restored.ciphers.len(), 4);
        let by_type = |kind| restored.ciphers.iter().find(|c| c.cipher_type == kind).unwrap();
        assert_eq!(by_type(1).password, source.ciphers[0].password);
        assert_eq!(by_type(1).totp_secret, source.ciphers[0].totp_secret);
        assert_eq!(by_type(1).uris, source.ciphers[0].uris);
        assert_eq!(by_type(2).notes, source.ciphers[1].notes);
        assert_eq!(by_type(3).card.as_ref().unwrap().number.as_deref(), Some("4242424242424242"));
        assert!(by_type(4).fields.iter().any(|f| f.name == "LW-ID1/居住证/证件号码"
            && f.field_type == 1 && f.value == "demo-id"));
        assert_eq!(by_type(4).identity.as_ref().unwrap().first_name.as_deref(), Some("Example"));
        assert!(crate::restore::inspect(&raw, password, &restored).unwrap()
            .iter().all(|row| row.status != "新增"));
    }

    #[test]
    fn protected_restore_checks_all_types_and_conflicts() {
        let mut source = sample_snapshot();
        source.ciphers.truncate(1);
        for kind in 2..=4 {
            let mut c = source.ciphers[0].clone();
            c.id = format!("kind{kind}");
            c.cipher_type = kind;
            c.card = (kind == 3).then(Default::default);
            c.identity = (kind == 4).then(Default::default);
            source.ciphers.push(c);
        }
        let raw = build_vault_export(&source, ExportFormat::EncryptedJson, Some("demo"), false)
            .unwrap()
            .content;
        let mut target = source.clone();
        target.ciphers.truncate(2);
        target.ciphers[0].password = Some("other".into());
        let rows = crate::restore::inspect(&raw, "demo", &target).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.status).collect::<Vec<_>>(),
            ["冲突", "重复", "新增", "新增"]
        );
        assert_eq!(rows[0].input.password, source.ciphers[0].password);
        assert_eq!(
            rows[0].input.uri_entries.as_ref().unwrap()[0].match_type,
            Some(0)
        );
        assert!(rows[2].input.card.is_some() && rows[3].input.identity.is_some());
        assert!(crate::restore::inspect(&raw, "wrong", &target).is_err());
        let mut tampered: Value = serde_json::from_str(&raw).unwrap();
        tampered["data"] = json!("2.invalid");
        assert!(crate::restore::inspect(&tampered.to_string(), "demo", &target).is_err());
        tampered["kdfIterations"] = json!(999999999);
        assert!(crate::restore::inspect(&tampered.to_string(), "demo", &target).is_err());
    }
}
