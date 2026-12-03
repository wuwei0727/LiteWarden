use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDIBits,
};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::UI::Shell::{SHGFI_ICON, SHGFI_LARGEICON, SHFILEINFOW, SHGetFileInfoW};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
use windows::core::PCWSTR;

#[derive(Debug, Clone, Default)]
pub struct AppFileMeta {
    pub product_name: Option<String>,
    pub file_description: Option<String>,
    pub icon_data_url: Option<String>,
}

static META_CACHE: OnceLock<Mutex<HashMap<String, AppFileMeta>>> = OnceLock::new();

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn query_version_string(buf: &[u8], sub_block: &str) -> Option<String> {
    let sub_wide = to_wide_null(sub_block);
    let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            PCWSTR(sub_wide.as_ptr()),
            &mut ptr,
            &mut len,
        )
        .as_bool()
    };
    if !ok || ptr.is_null() || len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = String::from_utf16_lossy(&slice[..end]).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn read_pe_version_strings(exe_path: &str) -> (Option<String>, Option<String>) {
    let path_wide = to_wide_null(exe_path);
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(path_wide.as_ptr()), Some(&mut handle)) };
    if size == 0 {
        return (None, None);
    }

    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            PCWSTR(path_wide.as_ptr()),
            0,
            size,
            buf.as_mut_ptr() as *mut _,
        )
        .is_ok()
    };
    if !ok {
        return (None, None);
    }

    let mut lang_codes: Vec<String> = Vec::new();
    let trans_wide = to_wide_null("\\VarFileInfo\\Translation");
    let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    if unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            PCWSTR(trans_wide.as_ptr()),
            &mut ptr,
            &mut len,
        )
        .as_bool()
    } && !ptr.is_null()
        && len >= 4
    {
        let words = unsafe { std::slice::from_raw_parts(ptr as *const u16, (len as usize) / 2) };
        if words.len() >= 2 {
            lang_codes.push(format!("{:04x}{:04x}", words[0], words[1]));
        }
    }
    // 兜底英文与简体中文常用代码页
    for fallback in ["040904b0", "080404b0", "040904e4"] {
        if !lang_codes.iter().any(|c| c.eq_ignore_ascii_case(fallback)) {
            lang_codes.push(fallback.to_string());
        }
    }

    let mut product_name = None;
    let mut file_description = None;
    for lc in &lang_codes {
        if product_name.is_none() {
            product_name = query_version_string(&buf, &format!("\\StringFileInfo\\{lc}\\ProductName"));
        }
        if file_description.is_none() {
            file_description =
                query_version_string(&buf, &format!("\\StringFileInfo\\{lc}\\FileDescription"));
        }
        if product_name.is_some() && file_description.is_some() {
            break;
        }
    }

    (product_name, file_description)
}

fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
    let path_wide = to_wide_null(exe_path);
    let mut sfi = SHFILEINFOW::default();
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(path_wide.as_ptr()),
            Default::default(),
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || sfi.hIcon.is_invalid() {
        return None;
    }

    let hicon = sfi.hIcon;
    let out = unsafe {
        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        const SIZE: i32 = 32;
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: SIZE,
                biHeight: -SIZE, // Top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let hdc = CreateCompatibleDC(None);
        let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
        let got_color = if !icon_info.hbmColor.is_invalid() {
            GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                SIZE as u32,
                Some(pixels.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            ) > 0
        } else {
            false
        };

        // 如果某些老式图标 alpha 通道全 0，则结合 hbmMask 补透明通道
        if got_color && pixels.chunks_exact(4).all(|px| px[3] == 0) {
            let mut mask_pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
            if !icon_info.hbmMask.is_invalid()
                && GetDIBits(
                    hdc,
                    icon_info.hbmMask,
                    0,
                    SIZE as u32,
                    Some(mask_pixels.as_mut_ptr() as *mut _),
                    &mut bmi,
                    DIB_RGB_COLORS,
                ) > 0
            {
                for (px, m) in pixels.chunks_exact_mut(4).zip(mask_pixels.chunks_exact(4)) {
                    px[3] = if m[0] == 0 { 255 } else { 0 };
                }
            } else {
                for px in pixels.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
        }

        let _ = DeleteDC(hdc);
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor);
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask);
        }
        let _ = DestroyIcon(hicon);

        if !got_color {
            return None;
        }

        // BGRA -> RGBA
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2);
        }

        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, SIZE as u32, SIZE as u32);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&pixels).ok()?;
        }

        Some(format!("data:image/png;base64,{}", BASE64.encode(&png_bytes)))
    };

    out
}

/// 读取并缓存目标 `.exe` 的 PE 产品名、文件描述与 PNG 应用图标（二次读取 0 磁盘开销）
pub fn get_app_file_meta(exe_path: &str) -> AppFileMeta {
    let cache_key = exe_path.trim().to_ascii_lowercase();
    if cache_key.is_empty() {
        return AppFileMeta::default();
    }

    let cache = META_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&cache_key) {
            return hit.clone();
        }
    }

    let (product_name, file_description) = read_pe_version_strings(exe_path);
    let icon_data_url = extract_exe_icon_data_url(exe_path);
    let meta = AppFileMeta {
        product_name,
        file_description,
        icon_data_url,
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(cache_key, meta.clone());
    }

    meta
}
