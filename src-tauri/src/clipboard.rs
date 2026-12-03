use sha2::{Digest, Sha256};
use std::time::Duration;

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::copy_nonoverlapping;
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::core::PCWSTR;

    const CF_UNICODETEXT: u32 = 13;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn alloc_and_copy(bytes: &[u8]) -> Result<HGLOBAL, String> {
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) }
            .map_err(|e| format!("GlobalAlloc 失败: {e}"))?;
        let ptr = unsafe { GlobalLock(hmem) } as *mut u8;
        if ptr.is_null() {
            return Err("GlobalLock 返回空指针".into());
        }
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(hmem);
        }
        Ok(hmem)
    }

    pub fn set_text(text: &str, exclude_history: bool) -> Result<(), String> {
        let wide = to_wide_null(text);
        let byte_len = wide.len() * std::mem::size_of::<u16>();
        let raw_bytes =
            unsafe { std::slice::from_raw_parts(wide.as_ptr() as *const u8, byte_len) };

        unsafe {
            OpenClipboard(None).map_err(|e| format!("无法打开剪贴板: {e}"))?;
            let result = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|e| format!("清空剪贴板失败: {e}"))?;
                let hmem = alloc_and_copy(raw_bytes)?;
                SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0))
                    .map_err(|e| format!("写入剪贴板文本失败: {e}"))?;

                if exclude_history {
                    // 排除 Windows 剪贴板历史（Win+V）与云同步
                    let fmt_history_name = to_wide_null("CanIncludeInClipboardHistory");
                    let fmt_history =
                        RegisterClipboardFormatW(PCWSTR(fmt_history_name.as_ptr()));
                    if fmt_history != 0 {
                        let zero_dword = 0u32.to_ne_bytes();
                        if let Ok(h) = alloc_and_copy(&zero_dword) {
                            let _ = SetClipboardData(fmt_history, HANDLE(h.0));
                        }
                    }

                    let fmt_cloud_name = to_wide_null("CanUploadToCloudClipboard");
                    let fmt_cloud = RegisterClipboardFormatW(PCWSTR(fmt_cloud_name.as_ptr()));
                    if fmt_cloud != 0 {
                        let zero_dword = 0u32.to_ne_bytes();
                        if let Ok(h) = alloc_and_copy(&zero_dword) {
                            let _ = SetClipboardData(fmt_cloud, HANDLE(h.0));
                        }
                    }

                    let fmt_monitor_name =
                        to_wide_null("ExcludeClipboardContentFromMonitorProcessing");
                    let fmt_monitor =
                        RegisterClipboardFormatW(PCWSTR(fmt_monitor_name.as_ptr()));
                    if fmt_monitor != 0 {
                        let one_byte = [1u8; 4];
                        if let Ok(h) = alloc_and_copy(&one_byte) {
                            let _ = SetClipboardData(fmt_monitor, HANDLE(h.0));
                        }
                    }

                    // KeePass / Bitwarden / Ditto / CopyQ / EcoPaste 等主流第三方剪贴板通用忽略标记
                    let fmt_ignore_name = to_wide_null("Clipboard Viewer Ignore");
                    let fmt_ignore =
                        RegisterClipboardFormatW(PCWSTR(fmt_ignore_name.as_ptr()));
                    if fmt_ignore != 0 {
                        let marker = to_wide_null("LiteWarden");
                        let marker_bytes = std::slice::from_raw_parts(
                            marker.as_ptr() as *const u8,
                            marker.len() * std::mem::size_of::<u16>(),
                        );
                        if let Ok(h) = alloc_and_copy(marker_bytes) {
                            let _ = SetClipboardData(fmt_ignore, HANDLE(h.0));
                        }
                    }
                }
                Ok(())
            })();
            let _ = CloseClipboard();
            result
        }
    }

    pub fn get_text() -> Option<String> {
        unsafe {
            if OpenClipboard(None).is_err() {
                return None;
            }
            let out = (|| -> Option<String> {
                let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
                let hglobal = HGLOBAL(handle.0);
                let ptr = GlobalLock(hglobal) as *const u16;
                if ptr.is_null() {
                    return None;
                }
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let text = String::from_utf16_lossy(slice);
                let _ = GlobalUnlock(hglobal);
                Some(text)
            })();
            let _ = CloseClipboard();
            out
        }
    }

    pub fn clear_if_hash_matches(expected_hash: [u8; 32]) {
        if let Some(current) = get_text() {
            let current_hash: [u8; 32] = super::hash_text(&current);
            if current_hash == expected_hash {
                unsafe {
                    if OpenClipboard(None).is_ok() {
                        let _ = EmptyClipboard();
                        let _ = CloseClipboard();
                    }
                }
            }
        }
    }
}

fn hash_text(text: &str) -> [u8; 32] {
    let digest = Sha256::digest(text.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 写入剪贴板（敏感内容自动排除 Windows 剪贴板历史与云同步，并在指定秒数后核对哈希自动清空）
pub fn copy_to_clipboard(text: &str, is_secret: bool, clear_after_secs: Option<u64>) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_impl::set_text(text, is_secret)?;
        if is_secret {
            let secs = clear_after_secs.unwrap_or(30);
            if secs > 0 {
                let expected_hash = hash_text(text);
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    win_impl::clear_if_hash_matches(expected_hash);
                });
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (text, is_secret, clear_after_secs);
        Err("当前平台尚未接入原生剪贴板实现".into())
    }
}
