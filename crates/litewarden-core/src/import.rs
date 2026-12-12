use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{CoreError, CoreResult};
use crate::matcher::extract_url_host_and_base;
use crate::models::{CipherWriteInput, VaultCipher, VaultField, VaultUri};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportFormat {
    BrowserCsv,
    BitwardenCsv,
    BitwardenJson,
}

#[derive(Debug, Clone)]
pub struct ParsedImportEntry {
    pub input: CipherWriteInput,
    pub primary_uri: Option<String>,
    pub is_duplicate: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedImportFile {
    pub format: ImportFormat,
    pub entries: Vec<ParsedImportEntry>,
}

/// 轻量级 RFC 4180 CSV 解析器（支持 UTF-8 BOM、双引号转义与字段内换行）
fn parse_csv_rows(raw: &str) -> Vec<Vec<String>> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(ch);
            }
        } else {
            match ch {
                '"' if current_field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    if current_row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    if current_row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                other => current_field.push(other),
            }
        }
    }

    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        if current_row.iter().any(|c| !c.is_empty()) {
            rows.push(current_row);
        }
    }

    rows
}

fn non_empty(s: Option<&String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn derive_name_from_uri(uri: Option<&str>, fallback_idx: usize) -> String {
    if let Some(u) = uri
        && let Some((host, _)) = extract_url_host_and_base(u)
    {
        return host;
    }
    format!("导入条目 #{fallback_idx}")
}

fn build_dedup_key(name: &str, username: Option<&str>, primary_uri: Option<&str>) -> String {
    let user = username.unwrap_or("").trim().to_ascii_lowercase();
    if let Some(uri) = primary_uri
        && let Some((host, _)) = extract_url_host_and_base(uri)
    {
        return format!("host:{host}|user:{user}");
    }
    format!("name:{}|user:{user}", name.trim().to_ascii_lowercase())
}

fn collect_existing_dedup_keys(existing: &[VaultCipher]) -> HashSet<String> {
    let mut keys = HashSet::new();
    for c in existing {
        if c.deleted {
            continue;
        }
        let primary_uri = c.uris.first().map(String::as_str);
        keys.insert(build_dedup_key(&c.name, c.username.as_deref(), primary_uri));
    }
    keys
}

fn parse_csv_import(raw: &str, existing_keys: &HashSet<String>) -> CoreResult<ParsedImportFile> {
    let rows = parse_csv_rows(raw);
    if rows.is_empty() {
        return Err(CoreError::InvalidCipherString("CSV 文件为空".into()));
    }

    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let idx_of = |names: &[&str]| -> Option<usize> {
        names
            .iter()
            .find_map(|n| headers.iter().position(|h| h == n))
    };

    let is_bitwarden_csv = idx_of(&["login_username", "login_password", "login_uri"]).is_some();
    let col_name = idx_of(&["name", "title", "名称"]);
    let col_url = idx_of(&["login_uri", "url", "uri", "website", "网址"]);
    let col_user = idx_of(&["login_username", "username", "user", "account", "用户名", "账号"]);
    let col_pass = idx_of(&["login_password", "password", "pass", "密码"]);
    let col_notes = idx_of(&["notes", "note", "备注"]);
    let col_totp = idx_of(&["login_totp", "totp"]);
    let col_type = idx_of(&["type"]);
    let col_fav = idx_of(&["favorite"]);

    if col_url.is_none() && col_user.is_none() && col_pass.is_none() && col_name.is_none() {
        return Err(CoreError::InvalidCipherString(
            "未识别到有效 CSV 列头（需包含 url / username / password 等常见字段）".into(),
        ));
    }

    let mut entries = Vec::new();
    for (row_idx, row) in rows.iter().skip(1).enumerate() {
        if let Some(t_idx) = col_type
            && let Some(t_val) = non_empty(row.get(t_idx))
            && t_val.eq_ignore_ascii_case("note")
        {
            // Bitwarden CSV 的安全笔记条目
            let name = non_empty(col_name.and_then(|i| row.get(i)))
                .unwrap_or_else(|| format!("安全笔记 #{}", row_idx + 1));
            let notes = non_empty(col_notes.and_then(|i| row.get(i)));
            let favorite = col_fav
                .and_then(|i| row.get(i))
                .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let is_duplicate = existing_keys.contains(&build_dedup_key(&name, None, None));
            entries.push(ParsedImportEntry {
                input: CipherWriteInput {
                    cipher_type: 2,
                    folder_id: None,
                    name,
                    favorite,
                    username: None,
                    password: None,
                    totp_secret: None,
                    notes,
                    uris: vec![],
                    uri_entries: None,
                    fields: vec![],
                    card: None,
                    identity: None,
                },
                primary_uri: None,
                is_duplicate,
            });
            continue;
        }

        let raw_url = non_empty(col_url.and_then(|i| row.get(i)));
        let username = non_empty(col_user.and_then(|i| row.get(i)));
        let password = non_empty(col_pass.and_then(|i| row.get(i)));
        let notes = non_empty(col_notes.and_then(|i| row.get(i)));
        let totp_secret = non_empty(col_totp.and_then(|i| row.get(i)));
        let raw_name = non_empty(col_name.and_then(|i| row.get(i)));

        if raw_name.is_none() && raw_url.is_none() && username.is_none() && password.is_none() {
            continue;
        }

        let uris: Vec<String> = raw_url
            .as_deref()
            .map(|u| {
                u.split([',', '\n'])
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let primary_uri = uris.first().cloned();
        let name = raw_name.unwrap_or_else(|| derive_name_from_uri(primary_uri.as_deref(), row_idx + 1));
        let favorite = col_fav
            .and_then(|i| row.get(i))
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let is_duplicate = existing_keys.contains(&build_dedup_key(
            &name,
            username.as_deref(),
            primary_uri.as_deref(),
        ));

        entries.push(ParsedImportEntry {
            input: CipherWriteInput {
                cipher_type: 1,
                folder_id: None,
                name,
                favorite,
                username,
                password,
                totp_secret,
                notes,
                uris,
                uri_entries: None,
                fields: vec![],
                card: None,
                identity: None,
            },
            primary_uri,
            is_duplicate,
        });
    }

    if entries.is_empty() {
        return Err(CoreError::InvalidCipherString("CSV 文件中没有可导入的条目".into()));
    }

    Ok(ParsedImportFile {
        format: if is_bitwarden_csv {
            ImportFormat::BitwardenCsv
        } else {
            ImportFormat::BrowserCsv
        },
        entries,
    })
}

fn parse_bitwarden_json_import(
    raw: &str,
    existing_keys: &HashSet<String>,
) -> CoreResult<ParsedImportFile> {
    let root: Value = serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(raw))
        .map_err(|e| CoreError::InvalidCipherString(format!("JSON 解析失败: {e}")))?;

    if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(CoreError::InvalidCipherString(
            "暂不支持直接导入加密 JSON，请导出明文 JSON 或浏览器 CSV 后导入".into(),
        ));
    }

    let items = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| CoreError::InvalidCipherString("未在 JSON 中找到 items 列表".into()))?;

    let mut entries = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let cipher_type = item.get("type").and_then(Value::as_u64).unwrap_or(1) as u8;
        if cipher_type != 1 && cipher_type != 2 {
            continue;
        }
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("导入条目 #{}", idx + 1));
        let favorite = item.get("favorite").and_then(Value::as_bool).unwrap_or(false);
        let notes = item
            .get("notes")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let fields: Vec<VaultField> = item
            .get("fields")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| {
                        let fname = f.get("name").and_then(Value::as_str)?.trim().to_string();
                        if fname.is_empty() {
                            return None;
                        }
                        let fval = f
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let ftype = f.get("type").and_then(Value::as_u64).unwrap_or(0) as u8;
                        Some(VaultField {
                            name: fname,
                            value: fval,
                            field_type: ftype,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        if cipher_type == 2 {
            let is_duplicate = existing_keys.contains(&build_dedup_key(&name, None, None));
            entries.push(ParsedImportEntry {
                input: CipherWriteInput {
                    cipher_type: 2,
                    folder_id: None,
                    name,
                    favorite,
                    username: None,
                    password: None,
                    totp_secret: None,
                    notes,
                    uris: vec![],
                    uri_entries: None,
                    fields,
                    card: None,
                    identity: None,
                },
                primary_uri: None,
                is_duplicate,
            });
            continue;
        }

        let login = item.get("login");
        let username = login
            .and_then(|l| l.get("username"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let password = login
            .and_then(|l| l.get("password"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let totp_secret = login
            .and_then(|l| l.get("totp"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut uri_entries = Vec::new();
        let mut uris = Vec::new();
        if let Some(arr) = login.and_then(|l| l.get("uris")).and_then(Value::as_array) {
            for u in arr {
                if let Some(uri_str) = u
                    .get("uri")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let match_type = u.get("match").and_then(Value::as_u64).map(|m| m as u8);
                    uris.push(uri_str.to_string());
                    uri_entries.push(VaultUri {
                        uri: uri_str.to_string(),
                        match_type,
                    });
                }
            }
        }
        let primary_uri = uris.first().cloned();
        let is_duplicate = existing_keys.contains(&build_dedup_key(
            &name,
            username.as_deref(),
            primary_uri.as_deref(),
        ));

        entries.push(ParsedImportEntry {
            input: CipherWriteInput {
                cipher_type: 1,
                folder_id: None,
                name,
                favorite,
                username,
                password,
                totp_secret,
                notes,
                uris,
                uri_entries: if uri_entries.is_empty() {
                    None
                } else {
                    Some(uri_entries)
                },
                fields,
                card: None,
                identity: None,
            },
            primary_uri,
            is_duplicate,
        });
    }

    if entries.is_empty() {
        return Err(CoreError::InvalidCipherString(
            "JSON 文件中没有可导入的登录或安全笔记条目".into(),
        ));
    }

    Ok(ParsedImportFile {
        format: ImportFormat::BitwardenJson,
        entries,
    })
}

/// 自动识别并解析浏览器 CSV / Bitwarden CSV / Bitwarden 明文 JSON，同时比对现存条目去重
pub fn parse_import_content(
    raw: &str,
    existing_ciphers: &[VaultCipher],
) -> CoreResult<ParsedImportFile> {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim_start();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidCipherString("导入文件内容为空".into()));
    }
    let existing_keys = collect_existing_dedup_keys(existing_ciphers);
    if trimmed.starts_with('{') {
        parse_bitwarden_json_import(raw, &existing_keys)
    } else {
        parse_csv_import(raw, &existing_keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_existing(name: &str, username: &str, uri: &str) -> VaultCipher {
        VaultCipher {
            id: "e1".into(),
            cipher_type: 1,
            folder_id: None,
            organization_id: None,
            organization_name: None,
            name: name.into(),
            favorite: false,
            deleted: false,
            creation_date: None,
            revision_date: None,
            password_revision_date: None,
            username: Some(username.into()),
            password: Some("old-pwd".into()),
            has_totp: false,
            totp_secret: None,
            notes: None,
            uris: vec![uri.into()],
            uri_entries: vec![],
            desktop_rules: vec![],
            passkeys: vec![],
            fields: vec![],
            card: None,
            identity: None,
        }
    }

    #[test]
    fn parses_chrome_edge_csv_with_bom_quotes_and_dedup() {
        let csv = "\u{feff}name,url,username,password,note\r\nGitHub,https://github.com/login,alice@example.com,\"p@ss,word\"\"1\",\"line1\nline2\"\r\n,https://news.ycombinator.com/login,bob,secret2,\r\n";
        let existing = vec![make_existing("GitHub", "alice@example.com", "https://github.com")];
        let parsed = parse_import_content(csv, &existing).unwrap();
        assert_eq!(parsed.format, ImportFormat::BrowserCsv);
        assert_eq!(parsed.entries.len(), 2);

        assert_eq!(parsed.entries[0].input.name, "GitHub");
        assert_eq!(parsed.entries[0].input.password.as_deref(), Some("p@ss,word\"1"));
        assert_eq!(parsed.entries[0].input.notes.as_deref(), Some("line1\nline2"));
        assert!(parsed.entries[0].is_duplicate);

        assert_eq!(parsed.entries[1].input.name, "news.ycombinator.com");
        assert!(!parsed.entries[1].is_duplicate);
    }

    #[test]
    fn parses_bitwarden_plain_json_and_rejects_encrypted_json() {
        let json = r#"{
          "encrypted": false,
          "items": [
            {
              "type": 1,
              "name": "Example App",
              "login": {
                "username": "u1",
                "password": "p1",
                "totp": "JBSWY3DPEHPK3PXP",
                "uris": [{"uri": "https://app.example.com", "match": 1}]
              }
            }
          ]
        }"#;
        let parsed = parse_import_content(json, &[]).unwrap();
        assert_eq!(parsed.format, ImportFormat::BitwardenJson);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].input.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            parsed.entries[0].input.uri_entries.as_ref().unwrap()[0].match_type,
            Some(1)
        );

        let enc_json = r#"{"encrypted": true, "data": "2.abc"}"#;
        assert!(parse_import_content(enc_json, &[]).is_err());
    }
}
