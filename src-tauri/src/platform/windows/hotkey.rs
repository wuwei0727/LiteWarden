use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN,
    RegisterHotKey, UnregisterHotKey, VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN,
    VK_MENU, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetMessageW, KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, LLKHF_INJECTED, MSG,
    PostThreadMessageW, SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_APP,
    WM_HOTKEY, WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

const QUICK_ACCESS_HOTKEY_ID: i32 = 1;
const WM_REBIND_HOTKEY: u32 = WM_APP + 1;
const WM_LL_HOTKEY_TRIGGER: u32 = WM_APP + 2;

const MOD_BIT_CTRL: u32 = 1 << 0;
const MOD_BIT_ALT: u32 = 1 << 1;
const MOD_BIT_SHIFT: u32 = 1 << 2;
const MOD_BIT_WIN: u32 = 1 << 3;

static HOTKEY_REGISTERED: AtomicBool = AtomicBool::new(false);
static HOTKEY_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static TARGET_VK: AtomicU32 = AtomicU32::new(0);
static TARGET_MODS: AtomicU32 = AtomicU32::new(0);
static SWALLOW_KEYUP_VK: AtomicU32 = AtomicU32::new(0);
static LL_TRIGGERED_THIS_PRESS: AtomicBool = AtomicBool::new(false);
static CURRENT_SHORTCUT: OnceLock<Mutex<String>> = OnceLock::new();
static REBIND_SLOT: OnceLock<Mutex<Option<(String, mpsc::Sender<Result<bool, String>>)>>> =
    OnceLock::new();

fn current_shortcut_lock() -> &'static Mutex<String> {
    CURRENT_SHORTCUT.get_or_init(|| Mutex::new("Ctrl + Alt + Space".into()))
}

fn rebind_slot_lock() -> &'static Mutex<Option<(String, mpsc::Sender<Result<bool, String>>)>> {
    REBIND_SLOT.get_or_init(|| Mutex::new(None))
}

pub fn is_hotkey_registered() -> bool {
    HOTKEY_REGISTERED.load(Ordering::SeqCst)
}

pub fn current_shortcut_label() -> String {
    current_shortcut_lock()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "Ctrl + Alt + Space".into())
}

/// 解析快捷键文本（如 "Ctrl + Alt + Space"、"Ctrl + Shift + L"）为 Win32 修饰键与虚拟键码
pub fn parse_shortcut(raw: &str) -> Result<(HOT_KEY_MODIFIERS, u32, String), String> {
    let mut mods = MOD_NOREPEAT;
    let mut has_ctrl = false;
    let mut has_alt = false;
    let mut has_shift = false;
    let mut has_win = false;
    let mut main_key: Option<(u32, String)> = None;

    for part in raw.split('+').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let upper = part.to_ascii_uppercase();
        match upper.as_str() {
            "CTRL" | "CONTROL" => {
                mods |= MOD_CONTROL;
                has_ctrl = true;
            }
            "ALT" | "OPTION" => {
                mods |= MOD_ALT;
                has_alt = true;
            }
            "SHIFT" => {
                mods |= MOD_SHIFT;
                has_shift = true;
            }
            "WIN" | "META" | "SUPER" => {
                mods |= MOD_WIN;
                has_win = true;
            }
            "SPACE" => main_key = Some((0x20, "Space".into())),
            "TAB" => main_key = Some((0x09, "Tab".into())),
            "ENTER" | "RETURN" => main_key = Some((0x0D, "Enter".into())),
            "INSERT" => main_key = Some((0x2D, "Insert".into())),
            "`" | "BACKQUOTE" => main_key = Some((0xC0, "`".into())),
            "\\" | "BACKSLASH" => main_key = Some((0xDC, "\\".into())),
            ";" | "SEMICOLON" => main_key = Some((0xBA, ";".into())),
            "/" | "SLASH" => main_key = Some((0xBF, "/".into())),
            s if s.len() == 1 => {
                let ch = s.chars().next().unwrap();
                if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
                    main_key = Some((ch as u32, ch.to_string()));
                } else {
                    return Err(format!("不支持的主键: {part}"));
                }
            }
            s if s.starts_with('F') => {
                if let Ok(num) = s[1..].parse::<u32>() {
                    if (1..=12).contains(&num) {
                        main_key = Some((0x6F + num, format!("F{num}")));
                        continue;
                    }
                }
                return Err(format!("不支持的功能键: {part}"));
            }
            _ => return Err(format!("不支持的按键: {part}")),
        }
    }

    if !(has_ctrl || has_alt || has_shift || has_win) {
        return Err("全局快捷键至少需要包含 Ctrl / Alt / Shift / Win 中的一个修饰键".into());
    }

    let (vk, key_label) = main_key.ok_or_else(|| "请按下一个主键（例如 Space、L、K、F1 等）".to_string())?;

    let mut normalized_parts: Vec<String> = Vec::new();
    if has_ctrl {
        normalized_parts.push("Ctrl".into());
    }
    if has_alt {
        normalized_parts.push("Alt".into());
    }
    if has_shift {
        normalized_parts.push("Shift".into());
    }
    if has_win {
        normalized_parts.push("Win".into());
    }
    normalized_parts.push(key_label);

    Ok((mods, vk, normalized_parts.join(" + ")))
}

fn mods_to_bitmask(mods: HOT_KEY_MODIFIERS) -> u32 {
    let mut mask = 0u32;
    if (mods.0 & MOD_CONTROL.0) != 0 {
        mask |= MOD_BIT_CTRL;
    }
    if (mods.0 & MOD_ALT.0) != 0 {
        mask |= MOD_BIT_ALT;
    }
    if (mods.0 & MOD_SHIFT.0) != 0 {
        mask |= MOD_BIT_SHIFT;
    }
    if (mods.0 & MOD_WIN.0) != 0 {
        mask |= MOD_BIT_WIN;
    }
    mask
}

#[inline]
unsafe fn is_vk_down(vk: u16) -> bool {
    (unsafe { GetAsyncKeyState(vk as i32) } as u16 & 0x8000) != 0
}

#[inline]
fn is_modifier_vk(vk: u32) -> bool {
    matches!(
        vk as u16,
        v if v == VK_CONTROL.0
            || v == VK_LCONTROL.0
            || v == VK_RCONTROL.0
            || v == VK_MENU.0
            || v == VK_LMENU.0
            || v == VK_RMENU.0
            || v == VK_SHIFT.0
            || v == VK_LSHIFT.0
            || v == VK_RSHIFT.0
            || v == VK_LWIN.0
            || v == VK_RWIN.0
    )
}

/// 低级键盘钩子：抢在输入法（TSF）与目标窗口之前拦截全局快捷键并吞掉按键，避免被输入法误判为中英文切换
unsafe extern "system" fn ll_keyboard_proc(n_code: i32, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
    if n_code >= 0 {
        let kb = unsafe { &*(l_param.0 as *const KBDLLHOOKSTRUCT) };
        if kb.flags.0 & LLKHF_INJECTED.0 == 0
            && super::browser_popup::handle_key(kb.vkCode, w_param.0 as u32)
        {
            return LRESULT(1);
        }
    }
    if n_code >= 0 && HOTKEY_REGISTERED.load(Ordering::Relaxed) {
        let target_vk = TARGET_VK.load(Ordering::Relaxed);
        let target_mods = TARGET_MODS.load(Ordering::Relaxed);
        if target_vk != 0 && target_mods != 0 {
            let kb = unsafe { &*(l_param.0 as *const KBDLLHOOKSTRUCT) };
            // 忽略软件自身或自动化工具注入的模拟按键（如 Auto-Type）
            if (kb.flags.0 & LLKHF_INJECTED.0) == 0 {
                let msg = w_param.0 as u32;
                if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
                    if kb.vkCode == target_vk {
                        let mut active_mods = 0u32;
                        if unsafe { is_vk_down(VK_CONTROL.0) } {
                            active_mods |= MOD_BIT_CTRL;
                        }
                        if unsafe { is_vk_down(VK_MENU.0) } || (kb.flags.0 & LLKHF_ALTDOWN.0) != 0 {
                            active_mods |= MOD_BIT_ALT;
                        }
                        if unsafe { is_vk_down(VK_SHIFT.0) } {
                            active_mods |= MOD_BIT_SHIFT;
                        }
                        if unsafe { is_vk_down(VK_LWIN.0) || is_vk_down(VK_RWIN.0) } {
                            active_mods |= MOD_BIT_WIN;
                        }

                        if active_mods == target_mods {
                            SWALLOW_KEYUP_VK.store(target_vk, Ordering::Relaxed);
                            if !LL_TRIGGERED_THIS_PRESS.swap(true, Ordering::SeqCst) {
                                let tid = HOTKEY_THREAD_ID.load(Ordering::Relaxed);
                                if tid != 0 {
                                    let _ = unsafe {
                                        PostThreadMessageW(
                                            tid,
                                            WM_LL_HOTKEY_TRIGGER,
                                            WPARAM(0),
                                            LPARAM(0),
                                        )
                                    };
                                }
                            }
                            return LRESULT(1);
                        }
                    }
                } else if msg == WM_KEYUP || msg == WM_SYSKEYUP {
                    let swallow_vk = SWALLOW_KEYUP_VK.load(Ordering::Relaxed);
                    if swallow_vk != 0 && kb.vkCode == swallow_vk {
                        SWALLOW_KEYUP_VK.store(0, Ordering::Relaxed);
                        LL_TRIGGERED_THIS_PRESS.store(false, Ordering::SeqCst);
                        return LRESULT(1);
                    }
                    if is_modifier_vk(kb.vkCode) {
                        LL_TRIGGERED_THIS_PRESS.store(false, Ordering::SeqCst);
                    }
                }
            }
        }
    }

    unsafe { CallNextHookEx(None, n_code, w_param, l_param) }
}

unsafe fn register_on_current_thread(shortcut: &str) -> Result<bool, String> {
    let (mods, vk, normalized) = parse_shortcut(shortcut)?;
    let _ = unsafe { UnregisterHotKey(None, QUICK_ACCESS_HOTKEY_ID) };
    let ok = unsafe { RegisterHotKey(None, QUICK_ACCESS_HOTKEY_ID, mods, vk).is_ok() };
    TARGET_MODS.store(mods_to_bitmask(mods), Ordering::SeqCst);
    TARGET_VK.store(vk, Ordering::SeqCst);
    SWALLOW_KEYUP_VK.store(0, Ordering::SeqCst);
    LL_TRIGGERED_THIS_PRESS.store(false, Ordering::SeqCst);
    HOTKEY_REGISTERED.store(ok, Ordering::SeqCst);
    if let Ok(mut guard) = current_shortcut_lock().lock() {
        *guard = normalized;
    }
    Ok(ok)
}

/// 启动后台 Win32 消息循环线程，注册全局快捷键并支持运行时热切换
pub fn start_global_hotkey_listener<F>(initial_shortcut: String, on_trigger: F)
where
    F: Fn() + Send + Sync + 'static,
{
    let callback = Arc::new(on_trigger);
    thread::spawn(move || unsafe {
        let tid = GetCurrentThreadId();
        HOTKEY_THREAD_ID.store(tid, Ordering::SeqCst);

        let registered = register_on_current_thread(&initial_shortcut).unwrap_or(false);
        let ll_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0).ok();
        crate::diag_log::info("quick-access", &format!("全局快捷键注册={} 辅助监听={}", registered, ll_hook.is_some()));
        let mut last_trigger: Option<Instant> = None;

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let is_hotkey_event = msg.message == WM_LL_HOTKEY_TRIGGER
                || (msg.message == WM_HOTKEY && msg.wParam.0 as i32 == QUICK_ACCESS_HOTKEY_ID);
            if is_hotkey_event {
                let debounced = last_trigger
                    .map(|t| t.elapsed() < Duration::from_millis(220))
                    .unwrap_or(false);
                if !debounced {
                    last_trigger = Some(Instant::now());
                    callback();
                }
                let source = if msg.message == WM_HOTKEY { "系统" } else { "辅助监听" };
                crate::diag_log::info("quick-access", &format!("收到快捷键 来源={source} 去重={debounced}"));
            } else if msg.message == WM_REBIND_HOTKEY {
                let pending = rebind_slot_lock().lock().ok().and_then(|mut g| g.take());
                if let Some((new_shortcut, tx)) = pending {
                    let res = register_on_current_thread(&new_shortcut);
                    let _ = tx.send(res);
                }
            }
        }

        if let Some(hook) = ll_hook {
            let _ = UnhookWindowsHookEx(hook);
        }
        let _ = UnregisterHotKey(None, QUICK_ACCESS_HOTKEY_ID);
        HOTKEY_REGISTERED.store(false, Ordering::SeqCst);
    });

    let wait_start = Instant::now();
    while HOTKEY_THREAD_ID.load(Ordering::SeqCst) == 0
        && wait_start.elapsed() < Duration::from_millis(200)
    {
        thread::sleep(Duration::from_millis(10));
    }
}

/// 运行时热修改全局快捷键（无需重启软件）
pub fn update_global_hotkey(new_shortcut: &str) -> Result<(bool, String), String> {
    let (_, _, normalized) = parse_shortcut(new_shortcut)?;
    let tid = HOTKEY_THREAD_ID.load(Ordering::SeqCst);
    if tid == 0 {
        return Err("全局热键监听线程尚未就绪".into());
    }

    let (tx, rx) = mpsc::channel();
    {
        let mut slot = rebind_slot_lock()
            .lock()
            .map_err(|_| "热键切换锁异常".to_string())?;
        *slot = Some((normalized.clone(), tx));
    }

    unsafe {
        PostThreadMessageW(tid, WM_REBIND_HOTKEY, WPARAM(0), LPARAM(0))
            .map_err(|e| format!("通知热键线程失败: {e}"))?;
    }

    let registered = rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| "热键注册响应超时".to_string())??;

    Ok((registered, normalized))
}
