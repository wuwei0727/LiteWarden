use super::*;
use windows::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
    TDF_USE_COMMAND_LINKS, TaskDialogIndirect,
};

// 仅用于本机选择器和 Windows 缓存，签名响应仍使用网站注册的原始字段。
pub(crate) fn account_label(
    login: Option<&str>,
    name: Option<&str>,
    display: Option<&str>,
    rp: &str,
) -> String {
    [login, name, display]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| {
            let id = value.split_once("'s ").map_or(*value, |(prefix, _)| prefix);
            !value.is_empty()
                && !value.chars().any(char::is_control)
                && !(id.len() >= 24 && id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        })
        .unwrap_or(rp)
        .to_string()
}

// 同一个账号可以注册多把密钥。仅按 RP 和解码后的凭据 ID 去重。
pub(crate) fn normalize(rows: &mut Vec<PluginCredentialMeta>) {
    let before = rows.len();
    rows.retain(|r| !r.rp_id.is_empty() && !r.credential_id_bytes.is_empty());
    rows.sort_by(|a, b| {
        a.rp_id
            .cmp(&b.rp_id)
            .then(a.credential_id_bytes.cmp(&b.credential_id_bytes))
    });
    rows.dedup_by(|a, b| a.rp_id == b.rp_id && a.credential_id_bytes == b.credential_id_bytes);
    let mut counts = std::collections::HashMap::new();
    for r in rows.iter() {
        *counts.entry((&r.rp_id, &r.user_name)).or_insert(0usize) += 1;
    }
    let repeated: Vec<_> = rows
        .iter()
        .map(|r| counts[&(&r.rp_id, &r.user_name)] > 1)
        .collect();
    let mut index = std::collections::HashMap::new();
    for (r, repeat) in rows.iter_mut().zip(repeated) {
        if repeat {
            let n = index.entry((&r.rp_id, &r.user_name)).or_insert(0usize);
            *n += 1;
            r.user_display_name = format!("{} · 密钥 {n}", r.user_display_name);
        }
    }
    log_plugin_event(&format!("候选整理 总数={before} 有效唯一={}", rows.len()));
}

fn eligible(c: &PluginCredentialMeta, rp: &str, allowed: &[Vec<u8>]) -> bool {
    c.rp_id.eq_ignore_ascii_case(rp)
        && if allowed.is_empty() {
            c.discoverable
        } else {
            allowed.contains(&c.credential_id_bytes)
        }
}

fn choose(rp: &str, rows: &[PluginCredentialMeta]) -> Result<usize, HRESULT> {
    match rows.len() {
        0 => return Err(HRESULT_NOT_FOUND),
        1 => return Ok(0),
        _ => {}
    }
    let title = to_wide_null(&format!("选择用于 {rp} 的通行密钥"));
    let labels: Vec<_> = rows
        .iter()
        .map(|r| {
            let clean = |s: &str| {
                s.chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect::<String>()
                    .replace('&', "&&")
            };
            to_wide_null(&format!(
                "{}\n{}",
                clean(&r.user_name),
                clean(&r.user_display_name)
            ))
        })
        .collect();
    let buttons: Vec<_> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| TASKDIALOG_BUTTON {
            nButtonID: 100 + i as i32,
            pszButtonText: PCWSTR(label.as_ptr()),
        })
        .collect();
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: w!("LiteWarden"),
        pszMainInstruction: PCWSTR(title.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: 2, // IDCANCEL
        ..Default::default()
    };
    let mut button = 0;
    unsafe { TaskDialogIndirect(&config, Some(&mut button), None, None) }.map_err(|e| e.code())?;
    buttons
        .iter()
        .position(|b| b.nButtonID == button)
        .ok_or(HRESULT_CANCELLED)
}

pub(super) async fn sign_selected(
    state: &AppState,
    rp: &str,
    hash: &[u8],
    allowed: &[Vec<u8>],
) -> Result<ResolvedAssertionData, HRESULT> {
    let session = state
        .session
        .lock()
        .await
        .as_ref()
        .ok_or(HRESULT_NOT_READY)?
        .session_id;
    let mut rows = crate::state::plugin_metadata(state, false)
        .await
        .map_err(|_| HRESULT_NOT_READY)?;
    rows.retain(|r| eligible(r, rp, allowed));
    log_plugin_event(&format!(
        "GetAssertion 允许列表={} 匹配={}",
        allowed.len(),
        rows.len()
    ));
    let index = choose(rp, &rows).inspect_err(|hr| {
        log_plugin_event(&format!("GetAssertion 选择未完成 hr=0x{:08X}", hr.0 as u32));
    })?;
    log_plugin_event(&format!(
        "GetAssertion 已选序号={} 手动={}",
        index + 1,
        rows.len() > 1
    ));
    let assertion = sign_passkey_for_plugin(state, rp, hash, &rows[index].credential_id_bytes, session)
        .await
        .map_err(|_| {
            log_plugin_event("GetAssertion 已选凭据不可用或签名失败");
            E_FAIL
        })?;
    Ok(ResolvedAssertionData {
        // PIN 界面与系统选择器共用标签，网站响应保留注册时的名称。
        hello_label: rows[index].user_display_name.clone(),
        authenticator_data: assertion.authenticator_data,
        signature_der: assertion.signature_der,
        credential_id_bytes: assertion.credential_id_bytes,
        user_handle_bytes: assertion.user_handle_bytes,
        user_name: assertion.user_name,
        user_display_name: assertion.user_display_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_label_prefers_linked_login_and_avoids_opaque_identifiers() {
        let opaque = "0123456789abcdef0123456789abcdef's security key";
        assert_eq!(
            account_label(Some(" user@example.org "), Some(opaque), None, "a.test"),
            "user@example.org"
        );
        assert_eq!(
            account_label(None, Some(opaque), Some("Alice"), "a.test"),
            "Alice"
        );
        assert_eq!(account_label(Some(opaque), None, None, "a.test"), "a.test");
    }

    #[test]
    fn unlock_errors_and_session_policy_are_preserved() {
        assert_eq!(
            unlock_result(Err("test".into())),
            Err(HRESULT_COMMUNICATION)
        );
        assert_eq!(unlock_result(Ok(BridgeResponse::Pong)), Err(E_FAIL));
        for hr in [HRESULT_CANCELLED, HRESULT_TIMEOUT, HRESULT_NOT_READY] {
            assert_eq!(
                unlock_result(Ok(BridgeResponse::Unlocked {
                    ok: false,
                    just_unlocked: false,
                    skip_uv: false,
                    hr: hr.0,
                })),
                Err(hr)
            );
        }
        for skip_uv in [true, false] {
            assert_eq!(
                unlock_result(Ok(BridgeResponse::Unlocked {
                    ok: true,
                    just_unlocked: false,
                    skip_uv,
                    hr: 0,
                })),
                Ok((false, skip_uv))
            );
        }
    }

    fn row(rp: &str, user: &str, id: u8) -> PluginCredentialMeta {
        PluginCredentialMeta {
            rp_id: rp.into(),
            rp_name: rp.into(),
            user_name: user.into(),
            user_display_name: user.into(),
            credential_id_bytes: vec![id],
            user_id_bytes: vec![1],
            discoverable: true,
        }
    }
    #[test]
    fn same_account_distinct_keys_and_other_sites_survive() {
        let mut rows = vec![
            row("a.test", "A", 2),
            row("a.test", "A", 1),
            row("a.test", "A", 2),
            row("a.test", "B", 3),
            row("b.test", "A", 2),
        ];
        normalize(&mut rows);
        assert_eq!(rows.len(), 4);
        assert_ne!(rows[0].user_display_name, rows[1].user_display_name);
        assert_eq!(rows[2].user_display_name, "B");
        rows.retain(|r| eligible(r, "A.test", &[vec![2]]));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credential_id_bytes, [2]);
        assert_eq!(choose("a.test", &rows), Ok(0));
        assert_eq!(choose("a.test", &[]), Err(HRESULT_NOT_FOUND));
    }
    #[test]
    fn cache_includes_explicit_only_key_once_without_enabling_discovery() {
        let mut rows: Vec<_> = (1..=13).map(|id| row("a.test", "user", id)).collect();
        rows[12].discoverable = false;
        rows.push(rows[0].clone());
        normalize(&mut rows);
        let written = with_cache_details(&rows, |details| {
            assert_eq!(details.len(), 13);
            for (index, item) in details.iter().enumerate() {
                assert_eq!(item.cbCredentialId, 1);
                assert_eq!(unsafe { *item.pbCredentialId }, index as u8 + 1);
            }
            Ok(())
        });
        assert_eq!(written, Ok(13));
        assert_eq!(
            rows.iter().filter(|r| eligible(r, "a.test", &[])).count(),
            12
        );
        let allowed = [vec![13]];
        assert_eq!(
            rows.iter()
                .filter(|r| eligible(r, "a.test", &allowed))
                .count(),
            1
        );
        assert!(!eligible(&rows[12], "other.test", &allowed));
    }

    #[test]
    fn empty_list_requires_discoverable_credential() {
        let mut c = row("a.test", "A", 2);
        c.discoverable = false;
        assert!(!eligible(&c, "a.test", &[]));
        assert!(!eligible(&c, "a.test", &[vec![1]]));
        assert!(eligible(&c, "a.test", &[vec![2]]));
    }
}
