use super::*;
type Detail = WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS;
type Add = unsafe extern "system" fn(*const GUID, u32, *const Detail) -> HRESULT;
const ID: GUID = CLSID_LITEWARDEN_PASSKEY_PLUGIN;

struct Snapshot {
    data: *mut Detail,
    count: u32,
    free: unsafe extern "system" fn(u32, *mut Detail),
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        if !self.data.is_null() {
            unsafe { (self.free)(self.count, self.data) }
        }
    }
}

unsafe fn snapshot(lib: HMODULE) -> Result<Snapshot, String> {
    unsafe {
        let get: unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut Detail) -> HRESULT =
            std::mem::transmute(
                GetProcAddress(lib, s!("WebAuthNPluginAuthenticatorGetAllCredentials"))
                    .ok_or("系统不支持读取通行密钥缓存")?,
            );
        let free = GetProcAddress(
            lib,
            s!("WebAuthNPluginAuthenticatorFreeCredentialDetailsArray"),
        )
        .ok_or("缺少缓存释放接口")?;
        let mut data = ptr::null_mut();
        let mut count = 0;
        let hr = get(&ID, &mut count, &mut data);
        if hr.is_err() || (count != 0 && data.is_null()) {
            return Err(format!("缓存读取失败 hr=0x{:08X}", hr.0 as u32));
        }
        Ok(Snapshot {
            data,
            count,
            free: std::mem::transmute(free),
        })
    }
}

// 比较整组元数据，顺序改变不触发重写。指针由系统快照或本次同步持有。
unsafe fn keys(rows: &[Detail]) -> Vec<(String, Vec<u8>, Vec<u8>, String, String, String)> {
    let bytes = |p: *const u8, n: u32| {
        if p.is_null() || n == 0 {
            vec![]
        } else {
            unsafe { std::slice::from_raw_parts(p, n as usize).to_vec() }
        }
    };
    let mut out: Vec<_> = rows
        .iter()
        .map(|r| unsafe {
            (
                from_pcwstr(r.pwszRpId),
                bytes(r.pbCredentialId, r.cbCredentialId),
                bytes(r.pbUserId, r.cbUserId),
                from_pcwstr(r.pwszRpName),
                from_pcwstr(r.pwszUserName),
                from_pcwstr(r.pwszUserDisplayName),
            )
        })
        .collect();
    out.sort();
    out
}

fn replace(
    clear: impl FnOnce() -> HRESULT,
    add: impl FnOnce() -> HRESULT,
    restore: impl FnOnce() -> HRESULT,
) -> Result<(), String> {
    let hr = clear();
    if hr.is_err() {
        return Err(format!("缓存清理失败 hr=0x{:08X}", hr.0 as u32));
    }
    let hr = add();
    if hr.is_err() {
        let rollback = restore();
        return Err(format!(
            "缓存写入失败 hr=0x{:08X} 恢复=0x{:08X}",
            hr.0 as u32, rollback.0 as u32
        ));
    }
    Ok(())
}

pub(super) unsafe fn update(lib: HMODULE, rows: &[Detail], add: Add) -> Result<(), String> {
    unsafe {
        let old = snapshot(lib)?;
        let prev = if old.count == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(old.data, old.count as usize)
        };
        let cached = keys(prev);
        let duplicates = cached
            .windows(2)
            .filter(|pair| pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1)
            .count();
        let expected = keys(rows);
        let changed = cached != expected;
        log_plugin_event(&format!(
            "系统缓存 原有={} 重复={duplicates} 目标={} 需更新={changed}",
            prev.len(),
            rows.len()
        ));
        if !changed {
            return Ok(());
        }
        let clear: unsafe extern "system" fn(*const GUID) -> HRESULT = std::mem::transmute(
            GetProcAddress(lib, s!("WebAuthNPluginAuthenticatorRemoveAllCredentials"))
                .ok_or("缺少缓存清理接口")?,
        );
        let write = |items: &[Detail]| {
            if items.is_empty() {
                S_OK
            } else {
                add(&ID, items.len() as u32, items.as_ptr())
            }
        };
        replace(
            || if prev.is_empty() { S_OK } else { clear(&ID) },
            || write(rows),
            || {
                let hr = clear(&ID);
                if hr.is_err() { hr } else { write(prev) }
            },
        )?;
        let current = snapshot(lib)?;
        let actual = if current.count == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(current.data, current.count as usize)
        };
        if keys(actual) != expected {
            return Err(format!(
                "系统缓存回读不一致 目标={} 实际={}",
                rows.len(),
                actual.len()
            ));
        }
        log_plugin_event(&format!("系统缓存回读一致 数量={}", actual.len()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_clear_never_appends() {
        assert!(replace(|| E_FAIL, || panic!(), || panic!()).is_err());
    }
    #[test]
    fn failed_add_restores_snapshot() {
        let mut restored = false;
        assert!(
            replace(
                || S_OK,
                || E_FAIL,
                || {
                    restored = true;
                    S_OK
                }
            )
            .is_err()
        );
        assert!(restored);
    }
    #[test]
    fn assertion_response_has_expected_ctap_shape() {
        let body = encode_ctap2_get_assertion_response_cbor(&[7], &[8], &[9], &[], "", "");
        assert_eq!(
            body,
            b"\xa3\x01\xa2bid\x41\x07dtypejpublic-key\x02\x41\x08\x03\x41\x09".as_slice()
        );
        let user = encode_ctap2_get_assertion_response_cbor(&[7], &[8], &[9], &[10], "", "");
        assert_eq!(user[0], 0xa4);
        assert_eq!(&user[1..body.len()], &body[1..]);
        assert_eq!(&user[body.len()..], b"\x04\xa1bid\x41\x0a");
    }
}
