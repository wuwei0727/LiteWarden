mod capture_windows;

use std::ffi::c_void;
use std::path::PathBuf;

use windows::Win32::Foundation::HGLOBAL;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleBitmap,
    CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC,
    SRCCOPY, SelectObject,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW,
};
use windows::core::w;
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

const CF_DIB_FMT: u32 = 8;
const CF_UNICODETEXT_FMT: u32 = 13;
const CF_HDROP_FMT: u32 = 15;

fn normalize_base32_candidate(s: &str) -> Option<String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() >= 16
        && cleaned
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=')
    {
        Some(cleaned)
    } else {
        None
    }
}

fn pick_totp_payload(candidates: &[String]) -> Result<String, String> {
    if let Some(hit) = candidates.iter().find(|s| {
        let lower = s.trim().to_ascii_lowercase();
        lower.starts_with("otpauth://") || lower.starts_with("steam://")
    }) {
        return Ok(hit.trim().to_string());
    }
    if let Some(cleaned) = candidates.iter().find_map(|s| normalize_base32_candidate(s)) {
        return Ok(cleaned);
    }
    if candidates
        .iter()
        .any(|s| s.trim().to_ascii_lowercase().starts_with("otpauth-migration://"))
    {
        return Err(
            "检测到 Google Authenticator 批量导出二维码（otpauth-migration://），请使用单账号 TOTP 二维码"
                .into(),
        );
    }
    if candidates.is_empty() {
        Err("未检测到二维码，请确保二维码完整清晰地显示在屏幕或图片中".into())
    } else {
        Err("检测到二维码，但内容不是 TOTP 密钥（otpauth:// 或 Base32 密钥）".into())
    }
}

fn scan_luma_pass(width: usize, height: usize, luma: &[u8]) -> Vec<String> {
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
    let mut out = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
        }
    }
    out
}

fn pad_luma_border(width: usize, height: usize, luma: &[u8], pad: usize, fill: u8) -> (usize, usize, Vec<u8>) {
    let nw = width + pad * 2;
    let nh = height + pad * 2;
    let mut out = vec![fill; nw * nh];
    for y in 0..height {
        let dst_start = (y + pad) * nw + pad;
        out[dst_start..dst_start + width].copy_from_slice(&luma[y * width..(y + 1) * width]);
    }
    (nw, nh, out)
}

fn upscale_luma_2x(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let up_w = width * 2;
    let up_h = height * 2;
    let mut upscaled = vec![0u8; up_w * up_h];
    for y in 0..height {
        let src_row = &luma[y * width..(y + 1) * width];
        let dst_row0 = y * 2 * up_w;
        let dst_row1 = (y * 2 + 1) * up_w;
        for (x, &px) in src_row.iter().enumerate() {
            let dx = x * 2;
            upscaled[dst_row0 + dx] = px;
            upscaled[dst_row0 + dx + 1] = px;
            upscaled[dst_row1 + dx] = px;
            upscaled[dst_row1 + dx + 1] = px;
        }
    }
    (up_w, up_h, upscaled)
}

/// 从灰度像素缓冲区解码 TOTP 二维码（兼容反色、零白边紧贴裁剪、高密度小模块与抗锯齿模糊图）
pub fn decode_totp_qr_from_luma(width: usize, height: usize, luma: &[u8]) -> Result<String, String> {
    if width == 0 || height == 0 || luma.len() != width * height {
        return Err("无效的图像尺寸或像素数据".into());
    }

    let mut non_totp_candidates: Vec<String> = Vec::new();
    let mut try_pass = |w: usize, h: usize, buf: &[u8]| -> Option<String> {
        let hits = scan_luma_pass(w, h, buf);
        if let Ok(found) = pick_totp_payload(&hits) {
            return Some(found);
        }
        if non_totp_candidates.is_empty() && !hits.is_empty() {
            non_totp_candidates = hits;
        }
        None
    };

    // 1. 原图
    if let Some(found) = try_pass(width, height, luma) {
        return Ok(found);
    }

    // 2. 反色（深色主题白码黑底）
    let inverted: Vec<u8> = luma.iter().map(|&b| 255u8.saturating_sub(b)).collect();
    if let Some(found) = try_pass(width, height, &inverted) {
        return Ok(found);
    }

    // 3. 补 32px 白色静区（针对紧贴二维码边缘裁剪的截图）
    if width <= 2400 && height <= 2400 {
        let (pw, ph, padded) = pad_luma_border(width, height, luma, 32, 255);
        if let Some(found) = try_pass(pw, ph, &padded) {
            return Ok(found);
        }
        let (ipw, iph, inv_padded) = pad_luma_border(width, height, &inverted, 32, 255);
        if let Some(found) = try_pass(ipw, iph, &inv_padded) {
            return Ok(found);
        }
    }

    // 4. 2x 放大 + 对比度二值化（针对高分屏高密度小模块、窄白边或网页抗锯齿灰底）
    if width <= 3840 && height <= 2160 {
        let (up_w, up_h, upscaled) = upscale_luma_2x(width, height, luma);
        if let Some(found) = try_pass(up_w, up_h, &upscaled) {
            return Ok(found);
        }
        let up_inv: Vec<u8> = upscaled.iter().map(|&b| 255u8.saturating_sub(b)).collect();
        if let Some(found) = try_pass(up_w, up_h, &up_inv) {
            return Ok(found);
        }
        let binarized: Vec<u8> = upscaled
            .iter()
            .map(|&b| if b < 140 { 0 } else { 255 })
            .collect();
        if let Some(found) = try_pass(up_w, up_h, &binarized) {
            return Ok(found);
        }
    }

    pick_totp_payload(&non_totp_candidates)
}

/// 截取当前虚拟桌面（支持多显示器）并识别屏幕上的 TOTP 二维码
pub fn capture_virtual_screen_totp_qr(app: &tauri::AppHandle) -> Result<String, String> {
    let hidden = capture_windows::hide_for_capture(app)?;
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw <= 0 || vh <= 0 {
            return Err("无法获取屏幕尺寸".into());
        }

        let hdc_screen = GetDC(None);
        if hdc_screen.is_invalid() {
            return Err("无法获取屏幕设备上下文".into());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_invalid() {
            let _ = ReleaseDC(None, hdc_screen);
            return Err("无法创建内存绘图上下文".into());
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, vw, vh);
        if hbm.is_invalid() {
            let _ = DeleteDC(hdc_mem);
            let _ = ReleaseDC(None, hdc_screen);
            return Err("无法创建屏幕位图".into());
        }

        let old_obj = SelectObject(hdc_mem, hbm);
        let blt_ok = BitBlt(hdc_mem, 0, 0, vw, vh, hdc_screen, vx, vy, SRCCOPY | CAPTUREBLT).is_ok();
        // 像素已复制到内存，立即恢复窗口，不等耗时的多轮二维码解码。
        drop(hidden);
        let _ = SelectObject(hdc_mem, old_obj);

        let mut bgra = vec![0u8; (vw as usize) * (vh as usize) * 4];
        let mut bi = BITMAPINFO::default();
        bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = vw;
        bi.bmiHeader.biHeight = -vh; // top-down DIB
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB.0;

        let scan_lines = if blt_ok {
            GetDIBits(
                hdc_mem,
                hbm,
                0,
                vh as u32,
                Some(bgra.as_mut_ptr() as *mut c_void),
                &mut bi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        let _ = DeleteObject(hbm);
        let _ = DeleteDC(hdc_mem);
        let _ = ReleaseDC(None, hdc_screen);

        if !blt_ok || scan_lines == 0 {
            return Err("屏幕截图失败，请重试或改用选图/粘贴图片识别".into());
        }

        let mut luma = Vec::with_capacity((vw as usize) * (vh as usize));
        for px in bgra.chunks_exact(4) {
            // BGRA -> Rec.601 灰度
            let y = ((px[2] as u32) * 77 + (px[1] as u32) * 150 + (px[0] as u32) * 29) >> 8;
            luma.push(y as u8);
        }

        let w = vw as usize;
        let h = vh as usize;
        if let Ok(found) = decode_totp_qr_from_luma(w, h, &luma) {
            return Ok(found);
        }

        // 多显示器超宽/超高虚拟桌面兜底：按 1920x1920 重叠瓦片逐块扫描（每块内部可触发 2x 放大与二值化）
        if w > 3840 || h > 2160 {
            let tile_size = 1920usize;
            let step = 1600usize; // 320px 重叠区，防止二维码恰好落在分块边界
            let mut y = 0usize;
            while y < h {
                let th = (h - y).min(tile_size);
                let mut x = 0usize;
                while x < w {
                    let tw = (w - x).min(tile_size);
                    let mut tile = Vec::with_capacity(tw * th);
                    for row in y..(y + th) {
                        let start = row * w + x;
                        tile.extend_from_slice(&luma[start..start + tw]);
                    }
                    if let Ok(found) = decode_totp_qr_from_luma(tw, th, &tile) {
                        return Ok(found);
                    }
                    if x + tw >= w {
                        break;
                    }
                    x += step;
                }
                if y + th >= h {
                    break;
                }
                y += step;
            }
        }

        Err("未检测到二维码，请确保二维码完整清晰地显示在屏幕或图片中".into())
    }
}

fn decode_dib_bytes_to_luma(dib: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    if dib.len() < std::mem::size_of::<BITMAPINFOHEADER>() {
        return Err("剪贴板位图数据头不完整".into());
    }
    let header = unsafe { &*(dib.as_ptr() as *const BITMAPINFOHEADER) };
    let width = header.biWidth.unsigned_abs() as usize;
    let height = header.biHeight.unsigned_abs() as usize;
    let top_down = header.biHeight < 0;
    let bpp = header.biBitCount as usize;
    if width == 0 || height == 0 || (bpp != 24 && bpp != 32) {
        return Err(format!("暂不支持该剪贴板位图色深（{bpp} bpp）"));
    }

    let header_size = (header.biSize as usize).max(std::mem::size_of::<BITMAPINFOHEADER>());
    // BI_BITFIELDS (3) 在 BITMAPINFOHEADER 后额外带 3 个 DWORD 颜色掩码
    let extra_masks = if header.biCompression == 3 && header_size == std::mem::size_of::<BITMAPINFOHEADER>() {
        12
    } else {
        0
    };
    let pixel_offset = header_size + extra_masks;
    let stride = (width * bpp).div_ceil(32) * 4;
    if dib.len() < pixel_offset + stride * height {
        return Err("剪贴板位图数据长度不足".into());
    }

    let pixels = &dib[pixel_offset..];
    let bytes_per_px = bpp / 8;
    let mut luma = Vec::with_capacity(width * height);
    for y in 0..height {
        let src_row = if top_down { y } else { height - 1 - y };
        let row = &pixels[src_row * stride..src_row * stride + width * bytes_per_px];
        for px in row.chunks_exact(bytes_per_px) {
            let b = px[0] as u32;
            let g = px[1] as u32;
            let r = px[2] as u32;
            luma.push(((r * 77 + g * 150 + b * 29) >> 8) as u8);
        }
    }
    Ok((width, height, luma))
}

/// 从 Windows 剪贴板读取截图（支持位图 CF_DIB、浏览器复制的 PNG、文件 CF_HDROP 及文本链接）并识别 TOTP 二维码
pub fn read_clipboard_totp_qr() -> Result<String, String> {
    enum ClipboardPayload {
        File(PathBuf),
        Png(Vec<u8>),
        Dib(Vec<u8>),
        Text(String),
    }

    let payload = unsafe {
        OpenClipboard(None).map_err(|e| format!("无法打开剪贴板: {e}"))?;
        let mut found: Option<ClipboardPayload> = None;

        if IsClipboardFormatAvailable(CF_HDROP_FMT).is_ok() {
            if let Ok(handle) = GetClipboardData(CF_HDROP_FMT) {
                let hdrop = HDROP(handle.0 as *mut c_void);
                let count = DragQueryFileW(hdrop, u32::MAX, None);
                if count > 0 {
                    let len = DragQueryFileW(hdrop, 0, None);
                    if len > 0 {
                        let mut buf = vec![0u16; len as usize + 1];
                        let copied = DragQueryFileW(hdrop, 0, Some(&mut buf));
                        if copied > 0 {
                            let s = String::from_utf16_lossy(&buf[..copied as usize]);
                            found = Some(ClipboardPayload::File(PathBuf::from(s)));
                        }
                    }
                }
            }
        }

        let cf_png = RegisterClipboardFormatW(w!("PNG"));
        if found.is_none() && cf_png != 0 && IsClipboardFormatAvailable(cf_png).is_ok() {
            if let Ok(handle) = GetClipboardData(cf_png) {
                let hglob = HGLOBAL(handle.0 as *mut c_void);
                let size = GlobalSize(hglob);
                let ptr = GlobalLock(hglob) as *const u8;
                if !ptr.is_null() && size > 0 {
                    let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
                    let _ = GlobalUnlock(hglob);
                    found = Some(ClipboardPayload::Png(bytes));
                }
            }
        }

        if found.is_none() && IsClipboardFormatAvailable(CF_DIB_FMT).is_ok() {
            if let Ok(handle) = GetClipboardData(CF_DIB_FMT) {
                let hglob = HGLOBAL(handle.0 as *mut c_void);
                let size = GlobalSize(hglob);
                let ptr = GlobalLock(hglob) as *const u8;
                if !ptr.is_null() && size > 0 {
                    let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
                    let _ = GlobalUnlock(hglob);
                    found = Some(ClipboardPayload::Dib(bytes));
                }
            }
        }

        if found.is_none() && IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_ok() {
            if let Ok(handle) = GetClipboardData(CF_UNICODETEXT_FMT) {
                let hglob = HGLOBAL(handle.0 as *mut c_void);
                let ptr = GlobalLock(hglob) as *const u16;
                if !ptr.is_null() {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 && len < 8192 {
                        len += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                    let _ = GlobalUnlock(hglob);
                    found = Some(ClipboardPayload::Text(s));
                }
            }
        }

        let _ = CloseClipboard();
        found
    };

    match payload {
        Some(ClipboardPayload::File(path)) => {
            let img = image::open(&path)
                .map_err(|e| format!("无法读取剪贴板图片文件（{}）: {e}", path.display()))?;
            let gray = img.to_luma8();
            decode_totp_qr_from_luma(gray.width() as usize, gray.height() as usize, gray.as_raw())
        }
        Some(ClipboardPayload::Png(png_bytes)) => {
            let img = image::load_from_memory(&png_bytes)
                .map_err(|e| format!("无法解码剪贴板 PNG 图片: {e}"))?;
            let gray = img.to_luma8();
            decode_totp_qr_from_luma(gray.width() as usize, gray.height() as usize, gray.as_raw())
        }
        Some(ClipboardPayload::Dib(dib)) => {
            let (w, h, luma) = decode_dib_bytes_to_luma(&dib)?;
            decode_totp_qr_from_luma(w, h, &luma)
        }
        Some(ClipboardPayload::Text(text)) => {
            let trimmed = text.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("otpauth://") || lower.starts_with("steam://") {
                Ok(trimmed.to_string())
            } else if let Some(cleaned) = normalize_base32_candidate(trimmed) {
                Ok(cleaned)
            } else {
                Err("剪贴板里是普通文本，请先截图或复制二维码图片（支持 Snow Shot / Win+Shift+S / 浏览器复制图片）".into())
            }
        }
        None => Err("剪贴板中没有图片或文件，请先截图或复制二维码图片".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pick_totp_payload_variants() {
        let otp = vec!["https://example.com".into(), "otpauth://totp/GitHub:a?secret=JBSWY3DPEHPK3PXP".into()];
        assert_eq!(
            pick_totp_payload(&otp).unwrap(),
            "otpauth://totp/GitHub:a?secret=JBSWY3DPEHPK3PXP"
        );

        let spaced_b32 = vec!["jbsw y3dp-ehpk 3pxp".into()];
        assert_eq!(pick_totp_payload(&spaced_b32).unwrap(), "JBSWY3DPEHPK3PXP");

        let mig = vec!["otpauth-migration://offline?data=abc".into()];
        assert!(pick_totp_payload(&mig).unwrap_err().contains("批量导出"));

        let url_only = vec!["https://github.com".into()];
        assert!(pick_totp_payload(&url_only).unwrap_err().contains("不是 TOTP"));
    }

    #[test]
    fn test_pad_and_upscale_luma() {
        let src = vec![0u8, 255, 255, 0];
        let (pw, ph, padded) = pad_luma_border(2, 2, &src, 2, 255);
        assert_eq!((pw, ph), (6, 6));
        assert_eq!(padded[0], 255);
        assert_eq!(padded[2 * 6 + 2], 0);
        assert_eq!(padded[2 * 6 + 3], 255);

        let (uw, uh, up) = upscale_luma_2x(2, 2, &src);
        assert_eq!((uw, uh), (4, 4));
        assert_eq!(up[0], 0);
        assert_eq!(up[1], 0);
        assert_eq!(up[4], 0);
        assert_eq!(up[2], 255);
    }
}
