use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use litewarden_core::matcher::{AutoTypeStep, TargetWindowInfo};
use serde::Serialize;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::Ime::ImmGetDefaultIMEWnd;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC, MapVirtualKeyW,
    SendInput, VIRTUAL_KEY, VK_BACK, VK_CAPITAL, VK_CONTROL, VK_END, VK_HOME, VK_LBUTTON,
    VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU, VK_RBUTTON, VK_RCONTROL, VK_RETURN,
    VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT, VK_SPACE, VK_TAB, VkKeyScanW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GUITHREADINFO, GetGUIThreadInfo, GetMessageW, GetWindowThreadProcessId, HHOOK,
    KBDLLHOOKSTRUCT, LLKHF_INJECTED, MSG, MSLLHOOKSTRUCT, PostThreadMessageW, SendMessageW,
    SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_IME_CONTROL,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_QUIT, WM_RBUTTONDOWN, WM_SYSKEYDOWN,
};

use super::window_probe::{restore_focus_control, restore_foreground_window, verify_foreground_matches};

const LLMHF_INJECTED: u32 = 0x0000_0001;
const IMC_GETOPENSTATUS: usize = 0x0005;
const IMC_SETOPENSTATUS: usize = 0x0006;

static ABORT_TYPING: AtomicBool = AtomicBool::new(false);

/// 作用域守卫：自动键入期间临时关闭目标焦点控件的中文 IME 状态，防止英文账号/密码被拼音输入法截胡成汉字
struct ImeEnglishGuard {
    ime_hwnd: isize,
    was_open: bool,
}

impl ImeEnglishGuard {
    fn enter(target_hwnd: isize) -> Self {
        unsafe {
            let root = HWND(target_hwnd as *mut _);
            let tid = GetWindowThreadProcessId(root, None);
            let mut gui = GUITHREADINFO {
                cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
                ..Default::default()
            };
            let focus_hwnd = if tid != 0 && GetGUIThreadInfo(tid, &mut gui).is_ok() {
                if !gui.hwndFocus.0.is_null() {
                    gui.hwndFocus
                } else if !gui.hwndActive.0.is_null() {
                    gui.hwndActive
                } else {
                    root
                }
            } else {
                root
            };

            let ime_hwnd = ImmGetDefaultIMEWnd(focus_hwnd);
            if ime_hwnd.0.is_null() {
                return Self {
                    ime_hwnd: 0,
                    was_open: false,
                };
            }

            let open_res = SendMessageW(ime_hwnd, WM_IME_CONTROL, WPARAM(IMC_GETOPENSTATUS), LPARAM(0));
            let was_open = open_res.0 != 0;
            if was_open {
                let _ = SendMessageW(ime_hwnd, WM_IME_CONTROL, WPARAM(IMC_SETOPENSTATUS), LPARAM(0));
                thread::sleep(Duration::from_millis(20));
            }
            Self {
                ime_hwnd: ime_hwnd.0 as isize,
                was_open,
            }
        }
    }
}

impl Drop for ImeEnglishGuard {
    fn drop(&mut self) {
        if self.ime_hwnd != 0 && self.was_open {
            unsafe {
                let _ = SendMessageW(
                    HWND(self.ime_hwnd as *mut _),
                    WM_IME_CONTROL,
                    WPARAM(IMC_SETOPENSTATUS),
                    LPARAM(1),
                );
            }
        }
    }
}

/// 作用域守卫：硬件扫描码输入期间若 CapsLock 处于开启状态，则临时关闭并在退出时恢复
struct CapsLockOffGuard {
    was_on: bool,
}

impl CapsLockOffGuard {
    fn enter(enable: bool) -> Self {
        if !enable {
            return Self { was_on: false };
        }
        let was_on = unsafe { (GetKeyState(VK_CAPITAL.0 as i32) & 1) != 0 };
        if was_on {
            tap_vk(VK_CAPITAL, false, 12);
            thread::sleep(Duration::from_millis(20));
        }
        Self { was_on }
    }
}

impl Drop for CapsLockOffGuard {
    fn drop(&mut self) {
        if self.was_on {
            tap_vk(VK_CAPITAL, false, 12);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AutoTypeTiming {
    pub char_delay_ms: u64,
    pub tab_delay_ms: u64,
    pub focus_hwnd: isize,
}

impl Default for AutoTypeTiming {
    fn default() -> Self {
        Self {
            char_delay_ms: 11,
            tab_delay_ms: 90,
            focus_hwnd: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoTypeResult {
    pub completed: bool,
    pub aborted_by_user: bool,
    pub totp_copied: bool,
    pub message: String,
}

unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let msg = wparam.0 as u32;
        if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
            let info = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            // 仅响应真实物理按键，忽略我们自己 SendInput 注入的按键
            if (info.flags.0 & LLKHF_INJECTED.0) == 0 {
                ABORT_TYPING.store(true, Ordering::SeqCst);
            }
        }
    }
    unsafe { CallNextHookEx(HHOOK::default(), code, wparam, lparam) }
}

unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let msg = wparam.0 as u32;
        if msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN {
            let info = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            if (info.flags & LLMHF_INJECTED) == 0 {
                ABORT_TYPING.store(true, Ordering::SeqCst);
            }
        }
    }
    unsafe { CallNextHookEx(HHOOK::default(), code, wparam, lparam) }
}

/// 作用域守卫：在自动键入期间临时安装低级键鼠钩子，检测到用户物理操作立即中断，退出时自动卸载
pub(super) struct InterruptGuard {
    hook_thread_id: u32,
    handle: Option<thread::JoinHandle<()>>,
}

impl InterruptGuard {
    pub(super) fn start() -> Self {
        ABORT_TYPING.store(false, Ordering::SeqCst);
        let (ready, started) = std::sync::mpsc::sync_channel(0);
        let handle = thread::spawn(move || unsafe {
            let tid = GetCurrentThreadId();
            let mut msg = MSG::default();
            let _ = windows::Win32::UI::WindowsAndMessaging::PeekMessageW(
                &mut msg, None, 0, 0, windows::Win32::UI::WindowsAndMessaging::PM_NOREMOVE);

            let kb_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0).ok();
            let ms_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), None, 0).ok();

            if kb_hook.is_some() && ms_hook.is_some() && ready.send(tid).is_ok() {
                while GetMessageW(&mut msg, None, 0, 0).0 > 0 {}
            }

            if let Some(h) = kb_hook {
                let _ = UnhookWindowsHookEx(h);
            }
            if let Some(h) = ms_hook {
                let _ = UnhookWindowsHookEx(h);
            }
        });

        Self {
            hook_thread_id: started.recv_timeout(Duration::from_millis(350)).unwrap_or_else(|_| {
                ABORT_TYPING.store(true, Ordering::SeqCst);
                0
            }),
            handle: Some(handle),
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        if self.hook_thread_id == 0 || unsafe {
            PostThreadMessageW(self.hook_thread_id, WM_QUIT, WPARAM(0), LPARAM(0))
        }.is_err() {
            crate::diag_log::warn("autotype", "中断监听未就绪或退出通知投递失败");
            return;
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// 等待触发快捷键与确认键（Ctrl/Alt/Shift/Win/Enter/Space/鼠标左右键）全部物理松开
fn any_trigger_key_pressed() -> bool {
    const KEYS: &[VIRTUAL_KEY] = &[
        VK_CONTROL,
        VK_LCONTROL,
        VK_RCONTROL,
        VK_MENU,
        VK_LMENU,
        VK_RMENU,
        VK_SHIFT,
        VK_LSHIFT,
        VK_RSHIFT,
        VK_LWIN,
        VK_RWIN,
        VK_RETURN,
        VK_SPACE,
        VK_LBUTTON,
        VK_RBUTTON,
    ];
    KEYS.iter()
        .any(|vk| unsafe { (GetAsyncKeyState(vk.0 as i32) as u16 & 0x8000) != 0 })
}

fn wait_trigger_keys_released(timeout: Duration) {
    let start = Instant::now();
    while any_trigger_key_pressed() && start.elapsed() < timeout {
        thread::sleep(Duration::from_millis(15));
    }
}

fn send_vk(vk: VIRTUAL_KEY, key_up: bool, extended: bool) -> bool {
    let scan = unsafe { MapVirtualKeyW(vk.0 as u32, MAPVK_VK_TO_VSC) as u16 };
    let mut flags = KEYBD_EVENT_FLAGS(0);
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) == 1 }
}

pub(super) fn tap_vk(vk: VIRTUAL_KEY, extended: bool, hold_ms: u64) -> bool {
    let d = send_vk(vk, false, extended);
    thread::sleep(Duration::from_millis(hold_ms));
    let u = send_vk(vk, true, extended);
    d && u
}

fn send_unicode_unit(unit: u16) -> bool {
    let down = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: unit,
                dwFlags: KEYEVENTF_UNICODE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let up = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: unit,
                dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe {
        let ok1 = SendInput(&[down], std::mem::size_of::<INPUT>() as i32) == 1;
        thread::sleep(Duration::from_millis(3));
        let ok2 = SendInput(&[up], std::mem::size_of::<INPUT>() as i32) == 1;
        ok1 && ok2
    }
}

/// 尝试使用真实虚拟键码 + 硬件扫描码发送单个 ASCII 字符（兼容拦截 VK_PACKET 的 QQ/游戏/安全输入框）
fn send_ascii_via_scancode(ch: char) -> bool {
    if !ch.is_ascii() || ch.is_ascii_control() {
        return false;
    }
    let mapped = unsafe { VkKeyScanW(ch as u16) };
    if mapped == -1 {
        return false;
    }
    let vk = VIRTUAL_KEY((mapped & 0xFF) as u16);
    let shift_state = (mapped >> 8) & 0xFF;
    // 仅处理无修饰键或单独 Shift 的标准按键；Ctrl/AltGr 组合交回 Unicode 处理
    if (shift_state & !1) != 0 {
        return false;
    }
    let need_shift = (shift_state & 1) != 0;
    if need_shift {
        send_vk(VK_LSHIFT, false, false);
        thread::sleep(Duration::from_millis(6));
    }
    let sent = tap_vk(vk, false, 8);
    if need_shift {
        thread::sleep(Duration::from_millis(6));
        send_vk(VK_LSHIFT, true, false);
    }
    sent
}

/// 清空当前单行输入框：使用 End -> Shift+Home -> Backspace，绝不会在焦点异常时全选整个网页
fn clear_current_input_safely() {
    tap_vk(VK_END, true, 12);
    thread::sleep(Duration::from_millis(20));

    send_vk(VK_LSHIFT, false, false);
    thread::sleep(Duration::from_millis(12));
    tap_vk(VK_HOME, true, 14);
    thread::sleep(Duration::from_millis(12));
    send_vk(VK_LSHIFT, true, false);
    thread::sleep(Duration::from_millis(25));

    tap_vk(VK_BACK, false, 14);
    thread::sleep(Duration::from_millis(35));
}

// 独立原生编辑器可能只转发按键，设置它的 Value 不会更新所属登录界面。
pub(super) fn type_native_password(
    hwnd: isize,
    value: &str,
    clear: bool,
    focused: impl Fn() -> bool,
) -> Result<(), &'static str> {
    let check = || {
        if typing_interrupted() || any_trigger_key_pressed() || !focused() {
            return Err("独立密码编辑器失焦或用户已中断");
        }
        Ok(())
    };
    if value.is_empty() || !value.chars().all(|c| c.is_ascii() && !c.is_control()
        && matches!(unsafe {VkKeyScanW(c as u16)},0..=511)) {
        return Err("密码含当前键盘无法直接输入的字符");
    }
    check()?;
    let _ime = ImeEnglishGuard::enter(hwnd);
    let _caps = CapsLockOffGuard::enter(true);
    check()?;
    if clear {
        clear_current_input_safely();
    }
    for c in value.chars() {
        check()?;
        if !send_ascii_via_scancode(c) {
            return Err("密码按键发送失败");
        }
    }
    check()
}

#[test]
fn native_password_refuses_unverified_focus_and_control_keys() {
    assert!(type_native_password(0, "demo", true, || false).is_err());
    for text in ["", "a\nb", "a\tb", "中文"] {
        assert!(type_native_password(0, text, true, || panic!("invalid input reached focus check")).is_err());
    }
}

pub(super) fn visual_tab(back:bool)->bool {
    if any_trigger_key_pressed() || typing_interrupted(){return false;}
    if back && !send_vk(VK_LSHIFT,false,false){return false;}
    let moved=tap_vk(VK_TAB,false,16);
    (!back || send_vk(VK_LSHIFT,true,false)) && moved
}

pub(super) fn visual_text(text:&str,valid:impl Fn()->bool)->Result<(),&'static str>{
    if text.is_empty() || text.chars().any(char::is_control){return Err("不支持的输入内容");}
    for unit in text.encode_utf16(){
        if typing_interrupted() || any_trigger_key_pressed() || !valid() || !send_unicode_unit(unit){
            return Err("视觉输入焦点已变化或操作被打断");
        }
    }
    Ok(())
}

pub(super) fn typing_interrupted() -> bool {
    ABORT_TYPING.load(Ordering::SeqCst)
}

/// 执行完整的安全自动键入流程：等待松键 -> 恢复焦点并稳定 -> 复核窗口未变 -> 安装中断守卫 -> Unicode 安全键入
pub fn execute_autotype(
    target: &TargetWindowInfo,
    steps: &[AutoTypeStep],
    timing: AutoTypeTiming,
    template: &str,
    clear: bool,
    selection: (&str, uuid::Uuid, bool, bool),
    session_current: &dyn Fn() -> bool,
) -> Result<AutoTypeResult, String> {
    if target.is_elevated {
        return Err(
            "目标窗口正在以管理员权限运行，受 Windows UIPI 限制无法直接键入，请使用安全复制或以管理员身份运行 LiteWarden"
                .into(),
        );
    }

    if steps.is_empty() {
        return Err("没有可键入的内容".into());
    }

    // 1. 先等待用户完全松开回车、修饰键与鼠标键，避免残留按键干扰目标窗口或误触中断保护
    wait_trigger_keys_released(Duration::from_millis(800));

    // 2. 恢复原窗口焦点，并等待目标窗口（含浏览器 iframe / Electron）完成内部输入框光标恢复
    restore_foreground_window(target.hwnd);
    let focus_start = Instant::now();
    while !verify_foreground_matches(target) && focus_start.elapsed() < Duration::from_millis(600) {
        thread::sleep(Duration::from_millis(20));
    }

    if !verify_foreground_matches(target) {
        return Err("未能将焦点安全切回目标窗口，已中止填充以防误填".into());
    }

    // 给目标窗口（尤其是 Chrome/Edge iframe 与 Electron）足够时间恢复输入框焦点，并精确恢复子控件焦点
    thread::sleep(Duration::from_millis(180));
    restore_focus_control(target.hwnd, timing.focus_hwnd);

    if !verify_foreground_matches(target) {
        return Err("目标前台窗口已切换，已中止填充".into());
    }

    let _guard = InterruptGuard::start();
    let cancelled = || typing_interrupted() || !session_current();
    let interrupted = || cancelled() || !verify_foreground_matches(target);
    if super::browser_popup::quick::fill(target, steps, template, clear, selection, &cancelled, &interrupted)? {
        crate::diag_log::info("quick-access", "已通过控件定位完成填充");
        return Ok(AutoTypeResult {
            completed: true,
            aborted_by_user: false,
            totp_copied: false,
            message: "已完成智能填充".into(),
        });
    }

    if interrupted() {
        return Err("操作被打断、密码库忙或目标已变化".into());
    }

    if target.is_browser && !litewarden_core::matcher::is_browser_executable(&target.exe_name) {
        return Err("内嵌网页仅支持可核验目标的控件填充".into());
    }
    crate::diag_log::debug("autotype","使用原有模拟键入序列");
    // 3. 智能自动注入：浏览器走纯 Unicode，桌面软件/游戏走硬件扫描码（非 ASCII 自动回退 Unicode）
    let use_scancode = !target.is_browser;

    // 临时关闭目标窗口中文输入法状态，扫描码模式下额外临时关闭 CapsLock，并启动实时物理键鼠中断保护
    let _ime_guard = ImeEnglishGuard::enter(target.hwnd);
    let _caps_guard = CapsLockOffGuard::enter(use_scancode);

    for step in steps {
        if ABORT_TYPING.load(Ordering::SeqCst) {
            return Ok(AutoTypeResult {
                completed: false,
                aborted_by_user: true,
                totp_copied: false,
                message: "检测到你的手动操作，已立即中止自动填充".into(),
            });
        }
        if !verify_foreground_matches(target) {
            return Ok(AutoTypeResult {
                completed: false,
                aborted_by_user: true,
                totp_copied: false,
                message: "前台窗口发生变化，已安全中止自动填充".into(),
            });
        }

        match step {
            AutoTypeStep::ClearField => {
                clear_current_input_safely();
            }
            AutoTypeStep::Text(text) => {
                if use_scancode {
                    for (idx, ch) in text.chars().enumerate() {
                        if ABORT_TYPING.load(Ordering::SeqCst) {
                            return Ok(AutoTypeResult {
                                completed: false,
                                aborted_by_user: true,
                                totp_copied: false,
                                message: "检测到你的手动操作，已立即中止自动填充".into(),
                            });
                        }
                        if idx % 8 == 0 && !verify_foreground_matches(target) {
                            return Ok(AutoTypeResult {
                                completed: false,
                                aborted_by_user: true,
                                totp_copied: false,
                                message: "前台窗口发生变化，已安全中止自动填充".into(),
                            });
                        }
                        let ok = if !send_ascii_via_scancode(ch) {
                            let mut buf = [0u16; 2];
                            let mut all_ok = true;
                            for unit in ch.encode_utf16(&mut buf) {
                                if !send_unicode_unit(*unit) {
                                    all_ok = false;
                                }
                            }
                            all_ok
                        } else {
                            true
                        };
                        if !ok {
                            return Err(
                                "目标软件拦截了模拟按键输入，请改用「安全复制」后手动粘贴"
                                    .into(),
                            );
                        }
                        if timing.char_delay_ms > 0 {
                            thread::sleep(Duration::from_millis(timing.char_delay_ms));
                        }
                    }
                } else {
                    for (idx, unit) in text.encode_utf16().enumerate() {
                        if ABORT_TYPING.load(Ordering::SeqCst) {
                            return Ok(AutoTypeResult {
                                completed: false,
                                aborted_by_user: true,
                                totp_copied: false,
                                message: "检测到你的手动操作，已立即中止自动填充".into(),
                            });
                        }
                        if idx % 8 == 0 && !verify_foreground_matches(target) {
                            return Ok(AutoTypeResult {
                                completed: false,
                                aborted_by_user: true,
                                totp_copied: false,
                                message: "前台窗口发生变化，已安全中止自动填充".into(),
                            });
                        }
                        if !send_unicode_unit(unit) {
                            return Err(
                                "目标软件拦截了模拟按键输入，请改用「安全复制」后手动粘贴"
                                    .into(),
                            );
                        }
                        if timing.char_delay_ms > 0 {
                            thread::sleep(Duration::from_millis(timing.char_delay_ms));
                        }
                    }
                }
                thread::sleep(Duration::from_millis(30));
            }
            AutoTypeStep::Tab => {
                tap_vk(VK_TAB, false, 15);
                thread::sleep(Duration::from_millis(timing.tab_delay_ms));
            }
            AutoTypeStep::ShiftTab => {
                send_vk(VK_LSHIFT, false, false);
                thread::sleep(Duration::from_millis(12));
                tap_vk(VK_TAB, false, 15);
                thread::sleep(Duration::from_millis(12));
                send_vk(VK_LSHIFT, true, false);
                thread::sleep(Duration::from_millis(timing.tab_delay_ms));
            }
            AutoTypeStep::Enter => {
                tap_vk(VK_RETURN, false, 18);
                thread::sleep(Duration::from_millis(60));
            }
            AutoTypeStep::DelayMs(ms) => {
                let mut remaining = *ms;
                while remaining > 0 {
                    if ABORT_TYPING.load(Ordering::SeqCst) {
                        return Ok(AutoTypeResult {
                            completed: false,
                            aborted_by_user: true,
                            totp_copied: false,
                            message: "检测到你的手动操作，已立即中止自动填充".into(),
                        });
                    }
                    let slice = remaining.min(30);
                    thread::sleep(Duration::from_millis(slice));
                    remaining -= slice;
                }
            }
        }
    }

    Ok(AutoTypeResult {
        completed: true,
        aborted_by_user: false,
        totp_copied: false,
        message: "已完成安全自动填充".into(),
    })
}
