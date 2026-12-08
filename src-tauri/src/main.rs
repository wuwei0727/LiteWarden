#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    if std::env::var_os("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_none() {
        // 启用 WebView2 后台子进程效率模式（EcoQoS），降低托盘驻留时的内存与能耗
        unsafe {
            std::env::set_var(
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                "--enable-features=UseEcoQoSForBackgroundProcess",
            );
        }
    }
    litewarden_lib::run();
}
