use litewarden_core::matcher::TargetWindowInfo;
use litewarden_core::store::VaultStore;

// Only remember the last complete choice for this executable path. Never store input text.
fn profile_key(info: &TargetWindowInfo) -> Option<String> {
    use sha2::{Digest, Sha256};
    let path = info
        .exe_path
        .as_ref()
        .filter(|p| !p.is_empty() && !info.is_browser && !info.is_elevated)?;
    Some(format!(
        "desktop-login:{:x}",
        Sha256::digest(path.to_lowercase().as_bytes())
    ))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Profile {
    cipher: String,
    method: String,
    anchor: Option<[i32; 2]>,
}
fn profile(store: &VaultStore, info: &TargetWindowInfo) -> Option<Profile> {
    serde_json::from_str(&store.get_setting(&profile_key(info)?).ok()??).ok()
}
pub(crate) fn last_choice(store: &VaultStore, info: &TargetWindowInfo) -> Option<String> {
    profile(store, info).map(|p| p.cipher)
}

pub(crate) fn remember(
    store: &VaultStore,
    info: &TargetWindowInfo,
    id: &str,
    method: &str,
    anchor: Option<[i32; 2]>,
) {
    let Some(key) = profile_key(info) else { return };
    let data = Profile {
        cipher: id.into(),
        method: method.into(),
        anchor,
    };
    if let Ok(value) = serde_json::to_string(&data) {
        let _ = store.set_setting(&key, &value);
    }
}
pub(crate) fn forget(store: &VaultStore, info: &TargetWindowInfo, id: &str) {
    if let Some(key) = profile_key(info)
        && profile(store, info).is_some_and(|p| p.cipher == id)
    {
        let _ = store.delete_setting(&key);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use super::*;
    use super::super::quick;
    use crate::platform::windows::window_probe::get_window_title;
    use windows::Win32::Foundation::HWND;
    #[test]
    #[ignore = "需要独立的 LiteWardenDesktopTest 测试窗口和 LW_TEST_HWND"]
    fn native_desktop_login() {
        use windows::Win32::System::Com::*;
        let hwnd = HWND(
            std::env::var("LW_TEST_HWND")
                .unwrap()
                .parse::<isize>()
                .unwrap() as _,
        );
        assert_eq!(get_window_title(hwnd), "LiteWardenDesktopTest:0:0");
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        }
        let uia = super::super::super::browser_url::automation().unwrap();
        let root = unsafe { uia.ElementFromHandle(hwnd) }.unwrap();
        assert_eq!(quick::edits(&uia, &root, false).unwrap().len(), 3);
        let fields = quick::desktop_fields(&uia, &root).unwrap();
        assert_eq!(fields.len(), 2);
        let login = quick::Login {
            account: Some("example"),
            password: Some("demo-test"),
            submit: false,
        };
        assert!(quick::desktop(&uia, &fields, &login, &|| false).unwrap());
        std::thread::sleep(Duration::from_millis(350));
        assert_eq!(get_window_title(hwnd), "LiteWardenDesktopTest:7:9");
    }

    #[test]
    fn learned_choices_are_path_scoped_and_removable() {
        let store = VaultStore::open_in_memory().unwrap();
        let mut target:TargetWindowInfo=serde_json::from_value(serde_json::json!({
            "hwnd":1,"pid":1,"exeName":"demo.exe","exePath":"C:/a/demo.exe","title":"Login","isElevated":false,"isBrowser":false
        })).unwrap();
        remember(&store, &target, "first", "visual", Some([300, 500]));
        assert_eq!(profile(&store, &target).unwrap().anchor, Some([300, 500]));
        target.exe_path = Some("C:/b/demo.exe".into());
        assert!(profile(&store, &target).is_none());
        target.exe_path = Some("C:/a/demo.exe".into());
        forget(&store, &target, "first");
        assert!(profile(&store, &target).is_none());
    }
}
