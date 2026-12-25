use crate::{
    crypto::{KdfConfig, decrypt_string, derive_master_key_with_salt, stretch_master_key},
    models::{CipherWriteInput, VaultSnapshot},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    encrypted: bool,
    password_protected: bool,
    salt: String,
    kdf_type: u32,
    kdf_iterations: u32,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    validation: String,
    data: String,
}

pub struct Entry {
    pub input: CipherWriteInput,
    pub status: &'static str,
}

fn decode(item: &Value) -> Result<CipherWriteInput, String> {
    let invalid = "备份条目格式不完整或类型不支持";
    let kind = item["type"]
        .as_u64()
        .filter(|v| (1..=4).contains(v))
        .ok_or(invalid)?;
    let login = &item["login"];
    if (kind == 1 && !login.is_object())
        || (kind == 3 && !item["card"].is_object())
        || (kind == 4 && !item["identity"].is_object())
    {
        return Err(invalid.into());
    }
    let mut uris = vec![];
    let mut entries = vec![];
    let mut fields = vec![];
    if !login["uris"].is_null() {
        for u in login["uris"].as_array().ok_or(invalid)? {
            uris.push(&u["uri"]);
            entries.push(json!({"uri":u["uri"],"matchType":u["match"]}));
        }
    }
    if !item["fields"].is_null() {
        for f in item["fields"].as_array().ok_or(invalid)? {
            fields.push(json!({"name":f["name"],"value":f["value"],"fieldType":f["type"]}));
        }
    }
    serde_json::from_value(json!({"cipherType":kind,"name":item["name"],"notes":item["notes"],"favorite":item["favorite"].as_bool().unwrap_or(false),"username":login["username"],"password":login["password"],"totpSecret":login["totp"],"uris":uris,"uriEntries":entries,"fields":fields,"card":item["card"],"identity":item["identity"]})).map_err(|_|invalid.into())
}

pub fn inspect(raw: &str, password: &str, snapshot: &VaultSnapshot) -> Result<Vec<Entry>, String> {
    let invalid = "请选择 LiteWarden 导出的密码保护 JSON";
    let envelope: Envelope =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|_| invalid)?;
    if !envelope.encrypted
        || !envelope.password_protected
        || envelope.kdf_type != 0
        || !(100_000..=2_000_000).contains(&envelope.kdf_iterations)
        || envelope.salt.is_empty()
        || envelope.salt.len() > 256
        || !envelope.validation.starts_with("2.")
        || !envelope.data.starts_with("2.")
    {
        return Err(invalid.into());
    }
    let failed = "备份密码错误或文件已损坏";
    let master = derive_master_key_with_salt(
        envelope.salt.as_bytes(),
        password.trim(),
        KdfConfig::Pbkdf2Sha256 {
            iterations: envelope.kdf_iterations,
        },
    )
    .map_err(|_| failed)?;
    let key = stretch_master_key(&master).map_err(|_| failed)?;
    let check = decrypt_string(&envelope.validation, &key).map_err(|_| failed)?;
    uuid::Uuid::parse_str(&check).map_err(|_| failed)?;
    let plain = decrypt_string(&envelope.data, &key).map_err(|_| failed)?;
    let doc: Value = serde_json::from_str(&plain).map_err(|_| failed)?;
    let items = doc["items"].as_array().ok_or(failed)?;
    let (current, _) = crate::export::build_plain_json_value(snapshot, true);
    let mut known = std::collections::HashMap::<String, Vec<&Value>>::new();
    let mut ids = std::collections::HashMap::new();
    for v in current["items"].as_array().unwrap() {
        if let Some(id) = v["id"].as_str() {
            ids.insert(id, v);
        }
        known.entry(identity(v)).or_default().push(v);
    }
    let mut out = Vec::new();
    for v in items {
        let input = decode(v)?;
        let key = identity(v);
        let matched = v["id"]
            .as_str()
            .and_then(|id| ids.get(id).copied())
            .or_else(|| known.get(&key).and_then(|vs| vs.first().copied()));
        let status = match matched {
            None => "新增",
            Some(old)
                if [
                    "type",
                    "name",
                    "login",
                    "notes",
                    "favorite",
                    "fields",
                    "identity",
                    "card",
                    "folderId",
                    "organizationId",
                ]
                .iter()
                .all(|k| old[*k] == v[*k]) =>
            {
                "重复"
            }
            _ => "冲突",
        };
        known.entry(key).or_default().push(v);
        if let Some(id) = v["id"].as_str() {
            ids.insert(id, v);
        }
        out.push(Entry { input, status });
    }
    Ok(out)
}

fn identity(item: &Value) -> String {
    let login = &item["login"];
    let user = login["username"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let uri = login["uris"][0]["uri"].as_str().unwrap_or("").trim();
    let site = url::Url::parse(uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| uri.to_owned());
    let name = if site.is_empty() || user.is_empty() {
        item["name"].as_str().unwrap_or("").trim()
    } else {
        ""
    };
    json!([item["type"], user, site, name]).to_string()
}
