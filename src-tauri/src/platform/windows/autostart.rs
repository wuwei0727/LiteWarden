use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::w;

const RUN_SUBKEY: windows::core::PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
#[cfg(debug_assertions)]
const VALUE_NAME: windows::core::PCWSTR = w!("LiteWardenDev");
#[cfg(not(debug_assertions))]
const VALUE_NAME: windows::core::PCWSTR = w!("LiteWarden");

/// 查询当前用户是否已配置开机静默自启（HKCU\...\Run）
pub fn is_autostart_enabled() -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_QUERY_VALUE, &mut hkey).is_err() {
            return false;
        }
        let mut buf_len = 0u32;
        let exists = RegQueryValueExW(hkey, VALUE_NAME, None, None, None, Some(&mut buf_len)).is_ok()
            && buf_len > 2;
        let _ = RegCloseKey(hkey);
        exists
    }
}

/// 启用或取消开机静默自启（启动时附加 --minimized 静默驻留托盘）
pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    unsafe {
        let mut hkey = HKEY::default();
        RegOpenKeyExW(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_SET_VALUE, &mut hkey)
            .ok()
            .map_err(|e| format!("无法打开 Windows 启动项注册表: {e}"))?;

        let result = if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("无法获取程序路径: {e}"))?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            let wide: Vec<u16> = OsStr::new(&cmd)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let bytes = std::slice::from_raw_parts(
                wide.as_ptr() as *const u8,
                wide.len() * std::mem::size_of::<u16>(),
            );
            RegSetValueExW(hkey, VALUE_NAME, 0, REG_SZ, Some(bytes))
                .ok()
                .map_err(|e| format!("写入开机自启项失败: {e}"))
        } else {
            let _ = RegDeleteValueW(hkey, VALUE_NAME);
            Ok(())
        };

        let _ = RegCloseKey(hkey);
        result
    }
}

/// 若已开启普通开机自启，启动时自动将注册表路径刷新为当前最新可执行文件（适配 MSIX 升级换目录）
pub fn refresh_autostart_exe_if_enabled() {
    if is_autostart_enabled() {
        let _ = set_autostart_enabled(true);
    }
}
