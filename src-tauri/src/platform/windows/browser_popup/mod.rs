pub(crate) mod desktop;
mod visual;
mod identity;
mod layout;
mod probe;
mod focus;
mod login;
pub mod save;
mod search;
mod signup;
mod target;
pub(super) use target::{location_value, web_site};
pub(crate) use target::quick;
mod totp;
pub(crate) use totp::align_quick_matches;

use layout::Layout;
use search::fill_plan;
pub(crate) use search::{quick_scope, rank_quick};

use crate::state::{AppState, BrowserPopupSettings};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};
use target::{Field, FilledInputs, Match, Target};
use tauri::{AppHandle, Emitter, Manager, WebviewWindow, WebviewWindowBuilder};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::System::Com::*;
use windows::Win32::UI::Accessibility::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::implement;

const LABEL: &str = "autofill-popup";
const EVENT: &str = "browser-suggestions";
static SENDER: OnceLock<mpsc::SyncSender<Message>> = OnceLock::new();
static SOURCE_HWND: AtomicIsize = AtomicIsize::new(0);
static ACTIVE_HWND: AtomicIsize = AtomicIsize::new(0);
static ACTIVE_ID: AtomicU32 = AtomicU32::new(0);
static SELECTED: AtomicBool = AtomicBool::new(false);
static ENTER_HELD: AtomicBool = AtomicBool::new(false);
static SWALLOWED: AtomicU32 = AtomicU32::new(0);

// 只记录发起窗口，解锁后重新识别网页，绝不复用之前的输入框或自动填入。
struct UnlockRequest {
    started: Instant,
    browser: isize,
    pid: u32,
}

static UNLOCK_REQUEST: std::sync::Mutex<Option<UnlockRequest>> = std::sync::Mutex::new(None);

fn take_unlock() -> Option<UnlockRequest> {
    UNLOCK_REQUEST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

pub fn cancel_unlock() {
    take_unlock();
}

impl UnlockRequest {
    fn applies(&self, label: &str, now: Instant) -> bool {
        label == "main" && now.duration_since(self.started) < Duration::from_secs(300)
    }
}

pub fn finish_unlock(window: &WebviewWindow) {
    let Some(request) = take_unlock().filter(|r| r.applies(window.label(), Instant::now())) else {
        return;
    };
    let browser = HWND(request.browser as _);
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(browser, Some(&mut pid));
    }
    let foreground = unsafe { GetForegroundWindow() };
    let main_is_active = window.hwnd().is_ok_and(|h| h.0 == foreground.0);
    if window.hide().is_err() {
        crate::diag_log::warn("browser-popup", "解锁成功，主窗口收起失败");
        return;
    }
    if pid == request.pid && pid != 0 {
        if main_is_active && unsafe { GetForegroundWindow() } != browser {
            unsafe {
                let _ = SetForegroundWindow(browser);
            }
        }
        if unsafe { GetForegroundWindow() } == browser {
            post(Message::Focus);
            crate::diag_log::info(
                "browser-popup",
                "解锁成功，已收起主窗口并重新检测浏览器焦点",
            );
            return;
        }
    }
    crate::diag_log::info("browser-popup", "解锁成功，已收起主窗口，原浏览器不在前台");
}

enum Message {
    QuickStep(totp::QuickStep),
    Focus,
    Settings,
    Ready,
    Step(u32, bool),
    PreviewGenerated(u32),
    Generate(u32, litewarden_core::password_gen::PasswordOptions, bool),
    CustomPassword(u32),
    LoginEntry(u32),
    FillEntry(u32, zeroize::Zeroizing<String>),
    ApplySignup(u32, Option<zeroize::Zeroizing<String>>, Option<litewarden_core::password_gen::PasswordOptions>),
    Edited(u32),
    LoginEdit(u32),
    LoginChanged,
    LoginStatusReady,
    Account(u32, String),
    Bundle(u32, String, String),
    ForgetSignup(u32),
    Review(u32),
    ManualSave(u32),
    DismissSave,
    ResumeReview(save::PausedReview),
    PickCode(u32, usize),
    Expand(u32),
    Collapse(u32),
    Choose(u32, Option<usize>, Option<FillMode>, Instant, Option<String>),
    Close(u32),
}

fn post(message: Message) -> bool {
    SENDER.get().is_some_and(|tx| tx.try_send(message).is_ok())
}

// 展开搜索时前台属于 LiteWarden，快捷浮窗仍应关联原浏览器。
pub fn dismiss_for_quick_access(app: &AppHandle, foreground: isize) -> isize {
    let mut target = foreground;
    if let Some(window) = app.get_webview_window(LABEL)
        && let Ok(hwnd) = window.hwnd()
        && unsafe { IsWindowVisible(HWND(hwnd.0)).as_bool() }
    {
        if hwnd.0 as isize == foreground {
            target = SOURCE_HWND.load(Ordering::Acquire);
        }
        post(Message::Close(ACTIVE_ID.load(Ordering::Relaxed)));
        unsafe {
            let _ = ShowWindow(HWND(hwnd.0), SW_HIDE);
        }
    }
    target
}

pub fn settings_changed() {
    post(Message::Settings);
}

#[tauri::command]
pub fn popup_action(
    window: WebviewWindow,
    action: String,
    id: u32,
    index: Option<usize>,
    mode: Option<FillMode>,
    account: Option<String>,
    other: Option<String>,
    password: Option<String>,
    options: Option<litewarden_core::password_gen::PasswordOptions>,
) {
    if window.label() != LABEL {
        return;
    }
    match action.as_str() {
        "ready" => post(Message::Ready),
        "close" => post(Message::Close(id)),
        "preview-generated" => post(Message::PreviewGenerated(id)),
        "generate" => {
            options.is_some_and(|opts| post(Message::Generate(id, opts, index == Some(1))))
        }
        "renew-signup" => options.is_some_and(|opts| post(Message::ApplySignup(id, None, Some(opts)))),
        "bundle" => account.is_some_and(|v| post(Message::Bundle(id, v, other.unwrap_or_default()))),
        "forget-signup" => post(Message::ForgetSignup(id)),
        "account" => account.is_some_and(|v| post(Message::Account(id, v))),
        "login-entry" => post(Message::LoginEntry(id)),
        "fill-entry" => password.is_some_and(|v| post(Message::FillEntry(id, zeroize::Zeroizing::new(v)))),
        "custom-password" => post(Message::CustomPassword(id)),
        "apply-signup" => post(Message::ApplySignup(id, password.map(zeroize::Zeroizing::new), None)),
        "manual-save" => post(Message::ManualSave(id)),
        "review" => post(Message::Review(id)),
        "pick-code" => {
            index.is_some_and(|i| post(Message::PickCode(id, i)))
        }
        "expand" => {
            crate::diag_log::debug("browser-popup", &format!("#{id} 收到展开请求"));
            post(Message::Expand(id))
        }
        "collapse" => post(Message::Collapse(id)),
        "choose" if index.is_some() => post(Message::Choose(id, index, mode, Instant::now(), other)),
        _ => false,
    };
}

// 复用全局热键线程。普通输入只关闭建议，不记录按键，也不拦截浏览器快捷键。
pub(super) fn handle_key(key: u32, message: u32) -> bool {
    let released = message == WM_KEYUP || message == WM_SYSKEYUP;
    if key == VK_RETURN.0 as u32 && consume_held_enter(&ENTER_HELD, released) {
        return true;
    }
    if released {
        if key == VK_TAB.0 as u32 && message == WM_KEYUP {
            let hwnd = unsafe { GetForegroundWindow() };
            if target::browser_surface(hwnd) {
                focus::wake(hwnd, None);
            }
        }
        return key != 0
            && SWALLOWED
                .compare_exchange(key, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
    }
    if key == VK_ESCAPE.0 as u32 && save::escape() && post(Message::DismissSave) {
        SWALLOWED.store(key, Ordering::Relaxed);
        return true;
    }
    login::keyboard_hint(key as u16);
    let hwnd = ACTIVE_HWND.load(Ordering::Acquire);
    if hwnd == 0 || unsafe { GetForegroundWindow().0 as isize } != hwnd {
        return false;
    }
    let id = ACTIVE_ID.load(Ordering::Relaxed);
    let modified = [VK_CONTROL, VK_MENU, VK_SHIFT, VK_LWIN, VK_RWIN]
        .iter()
        .any(|v| unsafe { GetAsyncKeyState(v.0 as i32) < 0 });
    let event = match VIRTUAL_KEY(key as u16) {
        VK_ESCAPE => Message::Close(id),
        VK_UP | VK_DOWN if !modified => Message::Step(id, key == VK_DOWN.0 as u32),
        VK_RETURN if !modified && SELECTED.load(Ordering::Relaxed) => {
            Message::Choose(id, None, None, Instant::now(), None)
        }
        // 截图、录屏等组合键不属于网页输入。普通文字（含 Shift）和粘贴仍关闭建议。
        _ if !dismiss_for_key(key as u16) => return false,
        _ => {
            // 只传递编辑事件，不传键值或文本。Tab 和回车仅关闭浮窗。
            post(if matches!(VIRTUAL_KEY(key as u16), VK_TAB | VK_RETURN) {
                Message::Close(id)
            } else {
                Message::Edited(id)
            });
            return false;
        }
    };
    let navigating = matches!(event, Message::Step(..));
    if !post(event) {
        return false;
    }
    if navigating {
        SELECTED.store(true, Ordering::Relaxed);
    }
    if key == VK_RETURN.0 as u32 {
        ENTER_HELD.store(true, Ordering::Relaxed);
    } else {
        SWALLOWED.store(key, Ordering::Relaxed);
    }
    true
}

// 回车选中后浮窗可能已关闭。独立记录其松开事件，避免方向键覆盖状态。
fn consume_held_enter(held: &AtomicBool, released: bool) -> bool {
    if released {
        held.swap(false, Ordering::Relaxed)
    } else {
        held.load(Ordering::Relaxed)
    }
}

#[test]
fn enter_repeat_ends_on_release() {
    let held = AtomicBool::new(true);
    assert!(consume_held_enter(&held, false));
    assert!(consume_held_enter(&held, false));
    assert!(consume_held_enter(&held, true));
    assert!(!consume_held_enter(&held, false));
    assert!(!consume_held_enter(&held, true));
}

fn dismiss_for_key(key: u16) -> bool {
    let pressed = |v: VIRTUAL_KEY| unsafe { GetAsyncKeyState(v.0 as i32) < 0 };
    let command = [VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN]
        .into_iter()
        .any(pressed);
    is_edit_key(key, command, pressed(VK_CONTROL))
}

fn is_edit_key(key: u16, command: bool, ctrl: bool) -> bool {
    if command {
        return ctrl && matches!(key, 0x56 | 0x58); // Ctrl+V / Ctrl+X
    }
    matches!(key, 0x08 | 0x09 | 0x0D | 0x20 | 0x2D | 0x2E | 0x30..=0x5A | 0x60..=0x6F | 0xBA..=0xE2 | 0xE5 | 0xE7)
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FillMode {
    Both,
    Username,
    Password,
}

#[implement(IUIAutomationFocusChangedEventHandler)]
struct FocusEvents;

impl IUIAutomationFocusChangedEventHandler_Impl for FocusEvents_Impl {
    fn HandleFocusChangedEvent(
        &self,
        _: Option<&IUIAutomationElement>,
    ) -> windows::core::Result<()> {
        probe::notify();
        Ok(())
    }
}

#[derive(Clone, Serialize)]
struct Row {
    #[serde(skip)]
    cipher_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_site: Option<&'static str>,
    #[serde(skip)]
    kind: Match,
    #[serde(rename = "otherPort")]
    other_port: bool,
    smart: bool,
    manual: bool,
    related: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    profile_fields: Vec<&'static str>,
    hosts: Vec<String>,
    #[serde(rename = "hasPassword")]
    has_password: bool,
    #[serde(rename = "hasTotp", skip_serializing_if = "std::ops::Not::not")]
    has_totp: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    follow_password: bool,
    #[serde(rename = "accountAction", skip_serializing_if = "Option::is_none")]
    account_action: Option<&'static str>,
    name: String,
    username: String,
}

#[derive(Clone, Serialize)]
struct Suggestions {
    id: u32,
    site: String,
    destination: Option<String>,
    mode: &'static str,
    expanded: bool,
    generation: u32,
    codes: Vec<Option<(String, u64)>>,
    paired: bool,
    changing: bool,
    code_hint: Option<&'static str>,
    login_account: Option<String>,
    field_label: Option<&'static str>,
    accounts: Option<signup::Accounts>,
    rows: Vec<Row>,
    selected: Option<usize>,
}

impl Suggestions {
    fn needs_mask(&self) -> bool {
        self.mode == "mask-required" || (self.mode == "username" && self.field_label.is_some())
    }

    // 点击指定条目，或方向键选中后按回车。焦点变化本身不产生填充请求。
    fn chosen_index(&self, clicked: Option<usize>) -> Option<usize> {
        let index = clicked.or(self.selected)?;
        (index < self.rows.len() || (index == 0 && self.mode == "locked")).then_some(index)
    }
}

struct Popup {
    target: Target,
    layout: Layout,
    settings: BrowserPopupSettings,
    data: Suggestions,
    signup: signup::Signup,
    otp: totp::Request,
    opened: Instant,
    pending_search: bool,
    focus_gap: Option<Instant>,
    rect_gap: Option<Instant>,
    mask_check: Option<Instant>,
    profile: Option<target::ProfilePlan>,
}

impl Popup {
    fn new(
        app: &AppHandle,
        uia: &IUIAutomation,
        id: u32,
        hwnd: HWND,
        pid: u32,
        trace: &mut Attempt,
        previous: &[(Target, String)],
        cache: Option<&FormCache>,
        masked: Option<&Target>,
        known_logins: &[(Instant, Target)],
        tracked_login: Option<&Target>,
        on_login: impl FnOnce(&Target),
    ) -> Result<Self, &'static str> {
        let state = app.state::<AppState>();
        let settings = state.browser_popup();
        if !settings.enabled {
            return Err("账号建议已关闭");
        }
        if !settings.show_locked
            && state
                .session
                .try_lock()
                .map_err(|_| "密码库正在使用")?
                .is_none()
        {
            return Err("密码库已锁定且未开启锁定提示");
        }
        let history = previous.iter().rev().map(|(target, _)| target).chain(masked);
        let known = known_logins.iter().rev().map(|(_, target)| target).chain(tracked_login);
        let (mut target, blocked) = match Target::capture(uia, hwnd, pid, trace, history, known, cache.map(|c| &c.target)) {
            Ok(target) => (target, false),
            Err(reason) => (trace.blocked_login.take().ok_or(reason)?, true),
        };
        trace.stage("候选匹配")?;
        let host = target.page.host_str().ok_or("网页缺少域名")?;
        let input_host = target.input_page.host_str().ok_or("嵌入页缺少域名")?;
        if settings
            .excluded_hosts
            .iter()
            .any(|s| s == host || s == input_host)
        {
            return Err("站点在排除列表中");
        }
        match target.kind {
            Field::Username | Field::Identity(_) if !settings.username => {
                return Err("账号框建议已关闭");
            }
            Field::Password if !settings.password => return Err("密码框建议已关闭"),
            _ => {}
        }
        // 焦点已进入同一表单的密码框时，只跟踪编辑，绝不显示或填充旧账号框。
        if let Err(reason) = target.refresh_display_rect(uia) {
            if probe::check().is_ok() && settings.password && target.paired_password_focused(uia) {
                on_login(&target);
            }
            return Err(reason);
        }
        if !blocked && target.kind == Field::Password
            && target.registration.is_none()
            && settings.username
            && let Err(reason) = target.pair_username(uia)
        {
            trace.pair_reason = Some(reason);
        }
        target.remember_masked_pair();
        let mut pending_login = Some(on_login);
        if target.kind == Field::Password && target.paired() && target.registration.is_none()
            && let Some(track) = pending_login.take()
        {
            track(&target);
        }
        let mut profile = None;
        let mut accounts = None;
        let mut rows = Vec::new();
        if target.kind == Field::Username { probe::account_stage()?; }
        trace.stage("历史排序")?;
        let (title, usage) = search::Usage::for_popup(app, &target);
        trace.stage("匹配条目")?;
        let guard = state.session.try_lock().map_err(|_| "密码库正在使用")?;
        let mut signup = signup::Signup::default();
        let mut matched_only = false;
        let paired_account = if target.kind == Field::Password && target.login_pair().is_some() {
            target.paired_username.as_deref().filter(|v| !v.trim().is_empty())
        } else { None };
        let mode = if blocked && guard.is_some() {
            trace.pair_reason = Some(target::REVEAL_UNVERIFIED);
            "mask-required"
        } else if let Some(session) = guard.as_ref() {
            let fallback = crate::state::SignupPrefs::default();
            let prefs = session.signup_preferences(&state).unwrap_or(&fallback);
            matched_only = prefs.matched_only;
            if !target.cross_origin_login() && let Some(kind) = target.signup_account(uia) {
                let enabled = match kind {
                    "phone" => prefs.suggest_phone,
                    "email" => prefs.suggest_email,
                    _ => prefs.suggest_name,
                };
                if !enabled { return Err("已关闭该类注册建议"); }
                let mut a = signup::Accounts::build(kind, session, prefs, &target, settings.max_rows);
                if prefs.strong && settings.password && kind != "phone" {
                    a.combo = target.bundle_kind(uia).filter(|other| match other.as_str() {
                        "name" => prefs.suggest_name,
                        "email" => prefs.suggest_email,
                        _ => true,
                    });
                    if let Some(other) = a.combo.as_deref().filter(|v| *v != "single") {
                        let key = if other == "email" { "email" } else { "name" };
                        a.other = signup::Accounts::build(key, session, prefs, &target, settings.max_rows)
                            .values.into_iter().map(|(v,_)| v).collect();
                    }
                }
                if a.values.is_empty() && !(kind == "email" && a.duck || kind == "name" && a.random) {
                    return Err("无可用注册建议");
                }
                accounts = Some(a);
                "username"
            } else if let Field::Identity(k) = target.kind {
                profile = target.profile_plan(uia);
                rows.extend(
                    session
                        .snapshot
                        .ciphers
                        .iter()
                        .filter(|c| c.cipher_type == 4 && !c.deleted)
                        .filter_map(|c| {
                            let value = k.value(c.identity.as_ref()?)?;
                            let mut row = Row::from_cipher(c, Match::Manual, false);
                            row.username = value;
                            if let Some(plan) = &profile {
                                row.profile_fields = plan.labels(c.identity.as_ref()?);
                            }
                            Some(row)
                        }),
                );
                if rows.is_empty() {
                    return Err("身份条目没有此字段");
                }
                "identity"
            } else if target.old_field(uia) {
                rows.extend(
                    session
                        .snapshot
                        .ciphers
                        .iter()
                        .filter(|c| {
                            !c.deleted
                                && c.cipher_type == 1
                                && c.password.as_ref().is_some_and(|s| !s.is_empty())
                                && target.match_kind(c, &title) == Some(Match::Direct)
                        })
                        .map(|c| Row::from_cipher(c, Match::Direct, false)),
                );
                if rows.is_empty() {
                    return Err("旧密码框无直接匹配的登录条目");
                }
                "old"
            } else if target.registration.is_some() {
                let mut resume = false;
                if let Some(draft) = previous
                    .iter()
                    .rev()
                    .find(|(old, _)| target.same_registration(uia, old))
                    .and_then(|(_, id)| session.registrations.iter().find(|r| &r.id == id))
                    .or_else(|| {
                        if target.changing() { return None; }
                        let flow = session.signup_flow.as_ref().filter(|f| f.matches(&target))?;
                        flow.draft.as_ref()?;
                        let account = target.registration_username(uia);
                        let draft = flow.resumable(&session.registrations, &account)?;
                        resume = true;
                        Some(draft)
                    })
                {
                    signup.draft_id = Some(draft.id.clone());
                    if resume {
                        "resume"
                    } else if draft.partial {
                        "partial"
                    } else {
                        "registered"
                    }
                } else if !target.changing() && !prefs.strong {
                    return Err("注册密码建议已关闭");
                } else {
                    "register"
                }
            } else {
                let mut candidates: Vec<_> = session
                    .snapshot
                    .ciphers
                    .iter()
                    .filter(|c| match target.kind {
                        Field::Identity(_) => false,
                        Field::Totp => c.has_totp,
                        Field::Username => c.username.as_ref().is_some_and(|s| !s.is_empty()),
                        Field::Password => c.password.as_ref().is_some_and(|s| !s.is_empty()),
                    })
                    .filter(|c| c.cipher_type == 1 && !c.deleted)
                    .filter_map(|c| {
                        if target.kind == Field::Totp {
                            return Some((c, totp::code_match(c, &target.page, &target.input_page)?));
                        }
                        let kind = search::login_match(&target, c, &title)?;
                        Some((c, kind))
                    })
                    .collect();
                // 在截断候选之前核对网页账号。其他账号仍可通过展开搜索选择。
                if let Some(account) = paired_account {
                    search::retain_login_account(&mut candidates, account);
                }
                trace.matches = Some(candidates.len());
                trace.smart = candidates
                    .iter()
                    .filter(|(_, kind)| matches!(kind, Match::Smart(_)))
                    .count();
                candidates.sort_by_key(|(c, kind)| {
                    let depth = usize::from(*kind == Match::Manual);
                    (*kind != Match::Direct, usage.rank(&c.id), search::search_rank(*kind, depth, c.favorite))
                });
                rows.extend(
                    candidates
                        .into_iter()
                        .take(if target.kind == Field::Totp {
                            usize::MAX
                        } else {
                            settings.max_rows
                        })
                        .map(|(c, kind)| {
                            let mut row = Row::from_cipher(c, kind, false);
                            row.follow_password = trace.pair_reason != Some(target::REVEAL_UNVERIFIED)
                                && totp::offers_password(&target, &settings, c, kind);
                            row.code_site = totp::offer_site(&target, &settings, c, kind);
                            row.set_account_action(target.paired_username.as_deref());
                            row.usage = usage.label(&c.id);
                            row.related = row.manual;
                            row
                        }),
                );
                if target.kind == Field::Totp {
                    if rows.is_empty() {
                        if target.page.origin() != target.input_page.origin() {
                            return Err("嵌入页与外层页面来源不同，停止动态码填充");
                        }
                        totp::log_rejections(&session.snapshot.ciphers, &target.page, &target.input_page);
                        let any_code = session.snapshot.ciphers.iter().any(|c| !c.deleted && c.cipher_type == 1 && c.has_totp);
                        if !any_code {
                            return Err("当前密码库没有配置动态码的登录条目");
                        }
                        if !target.codes.as_ref().is_some_and(|c| c.automatic) {
                            return Err("无匹配且缺少验证器标识");
                        }
                    }
                    "totp"
                } else if target.kind == Field::Password {
                    "password"
                } else if target.paired() && settings.password {
                    "both"
                } else {
                    "username"
                }
            }
        } else if !settings.show_locked {
            return Err("密码库已锁定且未开启锁定提示");
        } else if state
            .open_store()
            .map_err(|_| "无法打开密码库")?
            .has_account()
            .map_err(|_| "无法读取账户状态")?
        {
            "locked"
        } else {
            return Err("尚未登录密码库");
        };
        drop(guard);
        trace.stage("表单跟踪")?;
        // 账号切到密码框时定位可能失效，已配对的登录表单仍需接收编辑事件。
        if matches!(mode, "both" | "password") && let Some(track) = pending_login {
            track(&target);
        }
        let login_account = if mode == "password" { paired_account.map(str::to_owned) } else { None };
        if matches!(mode, "both" | "password" | "username") && accounts.is_none()
            && login_account.is_none() && rows.is_empty()
            && matched_only {
            return Err("仅显示匹配账号");
        }
        trace.stage("布局")?;
        let layout = cache.and_then(|c| c.layout_for(uia, &target))
            .unwrap_or_else(|| target.layout(uia));
        trace.stage("最终校验")?;
        let data = Suggestions {
            id,
            site: site_label(&target.page),
            destination: (target.page.origin() != target.input_page.origin()
                || rows.iter().any(|row| row.smart || row.manual))
            .then(|| site_label(&target.input_page)),
            mode,
            expanded: false,
            generation: 0,
            codes: vec![],
            paired: target.registration_pair(),
            changing: target.changing(),
            code_hint: None,
            login_account,
            field_label: if mode == "username" && accounts.is_none() && settings.password
                && trace.pair_reason == Some(target::REVEAL_UNVERIFIED) {
                Some("仅填账号 · 未能确认登录密码框")
            } else if let Field::Identity(k) = target.kind {
                Some(k.label())
            } else {
                None
            },
            accounts,
            rows,
            selected: None,
        };
        Ok(Self {
            target,
            layout,
            settings,
            data,
            signup,
            otp: totp::Request::default(),
            opened: Instant::now(),
            pending_search: false,
            focus_gap: None,
            rect_gap: None,
            mask_check: None,
            profile,
        })
    }

    fn switch_login(&mut self, state: &AppState, uia: &IUIAutomation, window: &WebviewWindow, id: u32) -> Option<()> {
        if !self.compact_login() || !self.settings.username || !self.settings.password
            || self.data.rows.is_empty() || self.data.rows.iter().any(|r| !r.has_password || r.username.is_empty()) {
            return None;
        }
        self.check_session(state).ok()?;
        let next = self.target.switched_login(uia)?;
        // 有账号时重新匹配完整候选并绑定本次登录的保存提醒。
        if next.paired_username.as_deref().is_some_and(|v| !v.trim().is_empty()) {
            return None;
        }
        let password = next.kind == Field::Password;
        self.layout = next.layout(uia);
        next.validate(uia).ok()?;
        self.data.mode = if password { "password" } else { "both" };
        self.data.login_account = next.paired_username.clone().filter(|s| !s.trim().is_empty());
        for row in &mut self.data.rows { row.set_account_action(next.paired_username.as_deref()); }
        self.data.id = id;
        self.data.selected = None;
        self.focus_gap = None;
        self.rect_gap = None;
        self.target = next;
        self.opened = Instant::now();
        present(window, self)?;
        crate::diag_log::debug("browser-popup", &format!("#{id} 同表单切换，复用登录浮窗"));
        Some(())
    }

    fn validate(&self, state: &AppState, uia: &IUIAutomation) -> Result<(), &'static str> {
        self.check_session(state)?;
        self.target.validate(uia)
    }

    fn check_session(&self, state: &AppState) -> Result<(), &'static str> {
        if self.settings != state.browser_popup() {
            return Err("设置已变化");
        }
        if state
            .session
            .try_lock()
            .map_err(|_| "密码库正在使用")?
            .is_none()
            != (self.data.mode == "locked")
        {
            return Err("锁定状态已变化");
        }
        Ok(())
    }

    fn choose(
        &self,
        app: &AppHandle,
        uia: &IUIAutomation,
        index: usize,
        mode: Option<FillMode>,
        clicked: Instant,
        receipt: &mut Option<target::PasswordReceipt>,
    ) -> Result<(), &'static str> {
        let state = app.state::<AppState>();
        if self.data.mode == "locked" {
            // 打开解锁界面不写入浏览器。点击浮窗时浏览器可能已经失去焦点。
            if index != 0
                || !self.settings.enabled
                || self.settings != state.browser_popup()
                || state
                    .session
                    .try_lock()
                    .map_err(|_| "密码库正在使用")?
                    .is_some()
            {
                return Err("解锁请求状态已变化");
            }
            let mut pid = 0;
            unsafe {
                GetWindowThreadProcessId(self.target.hwnd, Some(&mut pid));
            }
            *UNLOCK_REQUEST.lock().unwrap_or_else(|e| e.into_inner()) = Some(UnlockRequest {
                started: Instant::now(),
                browser: self.target.hwnd.0 as isize,
                pid,
            });
            crate::present_main_window(app);
            let focused = app
                .get_webview_window("main")
                .is_some_and(|w| w.is_focused().unwrap_or(false));
            crate::diag_log::info(
                "browser-popup",
                &format!("#{} 已请求显示解锁界面，主窗口聚焦={focused}", self.data.id),
            );
            return Ok(());
        }
        self.validate(&state, uia)?;
        let row = self.data.rows.get(index).ok_or("条目索引无效")?;
        if self.target.cross_origin_login() && !self.data.expanded
            && !matches!(row.kind, Match::Direct | Match::OuterPage) {
            return Err("嵌入页账号不匹配");
        }
        if let Field::Identity(k) = self.target.kind {
            let input = self
                .target
                .identity_input(uia, k)
                .ok_or("身份字段复核失败")?;
            let guard = state.session.try_lock().map_err(|_| "密码库正在使用")?;
            let c = guard
                .as_ref()
                .ok_or("密码库已锁定")?
                .snapshot
                .ciphers
                .iter()
                .find(|c| c.id == row.cipher_id && c.cipher_type == 4 && !c.deleted)
                .ok_or("身份条目已变化")?;
            let value = c
                .identity
                .as_ref()
                .and_then(|identity| k.value(identity))
                .ok_or("身份字段缺失")?;
            if value != row.username || value.contains('\0') || !self.target.current(uia) {
                return Err("身份字段或焦点已变化");
            }
            if matches!(mode, Some(FillMode::Both)) {
                self.target.fill_profile(uia, self.profile.as_ref().ok_or("无可填表单")?,
                    c.identity.as_ref().ok_or("身份信息不存在")?, &row.profile_fields)?;
            } else {
                input.write(&value).ok_or("浏览器拒绝写入身份字段")?;
            }
            drop(guard);
            state.touch_activity();
            return Ok(());
        }
        let (first, both) = if self.data.mode == "old" {
            (Field::Password, false)
        } else {
            fill_plan(self.data.mode, mode, row).ok_or("条目与填充模式不兼容")?
        };
        let mut write = |kind| {
            let input = if self.data.mode == "old" {
                if kind != Field::Password {
                    return Err("旧密码填充模式不匹配");
                }
                self.target.old_input(uia).ok_or("旧密码框复核失败")?
            } else {
                let written = (both && self.target.kind == Field::Password && kind == Field::Password)
                    .then_some(row.username.as_str());
                self.target.checked_login_input(uia, kind, written)?
            };
            if self.settings != state.browser_popup() {
                return Err("设置已变化");
            }
            let title = if row.smart {
                self.target.title_hint()
            } else {
                String::new()
            };
            let guard = state.session.try_lock().map_err(|_| "密码库正在使用")?;
            let cipher = guard
                .as_ref()
                .ok_or("密码库已锁定")?
                .snapshot
                .ciphers
                .iter()
                .find(|c| {
                    c.id == row.cipher_id
                        && c.username.as_deref().unwrap_or_default() == row.username
                        && c.name == row.name
                        && !c.deleted
                        && c.cipher_type == 1
                })
                .ok_or("条目已删除或账号、名称已变化")?;
            // 搜索结果由用户明确点选，匹配等级只影响排序。
            let allowed = if self.data.expanded {
                true
            } else if row.manual {
                row.related && search::suggest_related(&self.target, cipher)
            } else {
                self.target.match_kind(cipher, &title) == Some(row.kind)
            };
            if !allowed {
                return Err("条目与网页的匹配关系已变化");
            }
            let value = match kind {
                Field::Username => cipher.username.as_deref().ok_or("缺少账号")?,
                Field::Password => cipher.password.as_deref().ok_or("缺少密码")?,
                Field::Totp | Field::Identity(_) => return Err("非登录字段"),
            };
            if value.is_empty() || value.contains('\0') {
                return Err("字段为空或包含无效字符");
            }
            if unsafe { GetForegroundWindow() } != self.target.hwnd {
                return Err("写入前前台窗口已变化");
            }
            // 只向刚复核的元素写入，不模拟 Tab、Enter，也不触碰剪贴板。
            let pending = if kind == Field::Password && self.data.mode != "old" {
                target::PasswordReceipt::new(&self.target, self.data.id, clicked,
                    guard.as_ref().ok_or("密码库已锁定")?.session_id, cipher, &self.settings)
            } else {
                None
            };
            if unsafe { GetForegroundWindow() } != self.target.hwnd {
                return Err("写入前前台窗口已变化");
            }
            let started = Instant::now();
            input.write(value).ok_or(if kind == Field::Username {
                "浏览器拒绝写入账号"
            } else {
                "浏览器拒绝写入密码"
            })?;
            // 部分浏览器异步应用 SetValue。只回读同一账号框，绝不重发写入。
            if both && kind == Field::Username {
                drop(guard);
                let target::WritableInput::Value(pattern) = &input else {
                    return Err("无法核实账号，未填入密码");
                };
                let deadline = Instant::now() + Duration::from_millis(200);
                loop {
                    if unsafe { GetForegroundWindow() } != self.target.hwnd {
                        return Err("账号写入后前台窗口已变化");
                    }
                    if unsafe { pattern.CurrentValue() }.is_ok_and(|v| v == row.username.as_str()) {
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err("账号写入未确认，未填入密码");
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
            if kind == Field::Password && self.data.mode != "old" {
                let id = self.data.id;
                crate::diag_log::debug("browser-popup", &format!(
                    "#{id} 密码写入请求已返回 调用={}ms 点击至返回={}ms",
                    started.elapsed().as_millis(), clicked.elapsed().as_millis()));
                *receipt = pending.map(target::PasswordReceipt::sent);
            }
            Ok(())
        };
        write(first)?;
        state.touch_activity();
        if both {
            write(Field::Password)?;
        }
        Ok(())
    }
}

fn site_label(url: &tauri::Url) -> String {
    url.origin()
        .ascii_serialization()
        .trim_start_matches("https://")
        .to_owned()
}

fn present(window: &WebviewWindow, popup: &Popup) -> Option<()> {
    show_panel(window, &popup.data, &popup.layout, popup.target.rect,
        popup.target.hwnd.0 as isize, Some(popup), false)
}

fn show_panel(
    window: &WebviewWindow, data: &Suggestions, layout: &Layout,
    rect: RECT, source: isize, browser: Option<&Popup>,
    reposition: bool,
) -> Option<()> {
    let max_rows = browser.map_or(data.rows.len(), |p| p.settings.max_rows);
    let registration = browser.is_some_and(|p| p.target.registration.is_some());
    let settings_open = browser.is_some_and(|p| p.signup.settings_open);
    let draft = browser.is_some_and(|p| p.signup.draft_id.is_some());
    if quick::suppressed() {
        return None;
    }

    // 直接读取目标屏幕，避免同步等待 WebView 主线程查询显示器。
    use windows::Win32::Graphics::Gdi::{MonitorFromRect, MONITOR_DEFAULTTONEAREST, MONITORINFO, GetMonitorInfoW};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    let start = Instant::now();
    let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    let (mut dpi, mut y_dpi) = (0, 0);
    unsafe {
        let monitor = MonitorFromRect(&rect, MONITOR_DEFAULTTONEAREST);
        GetMonitorInfoW(monitor, &mut info).ok().ok()?;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut y_dpi).ok()?;
    }
    let work = info.rcWork;
    let scale = |n: i32| (n as f64 * dpi as f64 / 96.0).round() as i32;
    let expanded = data.expanded;
    let login = matches!(data.mode, "username" | "password" | "both" | "locked")
        && data.accounts.is_none();
    let width = if login { scale(320) } else { layout.width().clamp(scale(264), scale(320)) }
        .min(work.right - work.left);
    let rows = max_rows.min(data.rows.len().max(1)) as i32;
    let host = data.destination.as_ref().unwrap_or(&data.site);
    // 与 Compact 的账号标题同步。短域名直接放在账号行，长域名单独换行显示。
    let inline_host = login && !expanded && (data.rows.is_empty() || (host != &data.site && host.len() <= 16));
    let extra = if (registration && !expanded) || inline_host {
        0
    } else if expanded || data.destination.is_some() {
        12 + 16 * host.len().div_ceil(16) as i32
    } else {
        0
    };
    let base = if matches!(data.mode, "identity" | "old") {
        48 + 46 * rows.min(5)
    } else if let Some(accounts) = data.accounts.as_ref().filter(|_| !expanded) {
        104 + 36 * accounts.values.len().min(5) as i32
            + if accounts.combo.is_some() { 76 } else { 0 }
    } else if data.mode == "totp" {
        if expanded { 430 } else { 80 + rows.min(4) * 54 + if data.code_hint.is_some() { 36 } else { 0 } }
    } else if data.mode == "login-entry" || (!expanded && data.mode == "password"
        && data.login_account.is_some() && data.rows.is_empty()) {
        144
    } else if data.mode == "register" && expanded {
        164
    } else if data.mode == "register" || draft {
        // 标题 36 + 主操作 54 + 间距 6 + 底栏 34 + 边框 2，填入后保持原高度。
        if data.mode == "register" && settings_open { 222 } else { 132 }
    } else if expanded {
        98 + rows * 52
    } else if data.mode == "locked" {
        62
    } else {
        88
    };
    let hint_height = if data.mode == "username" && data.needs_mask() && (!data.rows.is_empty() || expanded) { 28 } else { 0 };
    let scope_height = if !expanded && data.rows.iter().any(|row| row.code_site.is_some()) { 18 } else { 0 };
    let height = scale(base + extra + hint_height + scope_height).min(work.bottom - work.top);
    let min_height = if expanded && data.mode != "login-entry" { scale(150 + extra) } else { height };
    let gap = scale(if login { 16 } else { 8 });
    let place = |w, h| layout.position(work, w, h, gap, scale(if login { 264 } else { 224 }));
    let hwnd = HWND(window.hwnd().ok()?.0);
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        super::webview_memory::wake(window);
    }
    let anchored = if data.expanded {
        let mut previous = RECT::default();
        unsafe {
            GetWindowRect(hwnd, &mut previous).ok()?;
        }
        layout.grow(work, previous, scale(320), height, gap)
    } else {
        None
    };
    let initial = anchored.or_else(|| {
        (min_height..=height)
            .rev()
            .step_by(scale(26).max(1) as usize)
            .find_map(|h| place(width, h))
            .or_else(|| place(width, min_height))
    })?;
    let positioned = start.elapsed();
    if !reposition {
        window.emit_to(LABEL, EVENT, &data).ok()?;
    }
    let emitted = start.elapsed();
    unsafe {
        // 无边框窗口仍可能保留系统边缘，按实际客户区校正缩放和偏移。
        let width = initial.right - initial.left;
        let height = initial.bottom - initial.top;
        let mut client = RECT::default();
        let mut outer = RECT::default();
        GetClientRect(hwnd, &mut client).ok()?;
        GetWindowRect(hwnd, &mut outer).ok()?;
        let width = width + (outer.right - outer.left - client.right).max(0);
        let height = height + (outer.bottom - outer.top - client.bottom).max(0);
        // previous 已是含窗口边框的实际宽度，不能再次加宽。
        let placed = if anchored.is_some() {
            layout
                .grow(work, initial, initial.right - initial.left, height, gap)
                .unwrap_or(initial)
        } else {
            place(width, height).unwrap_or(initial)
        };
        let (x, y, width) = (placed.left, placed.top, placed.right - placed.left);
        let height = placed.bottom - placed.top;
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x,
            y,
            width,
            height,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        )
        .ok()?;
    }
    if start.elapsed() >= Duration::from_millis(80) {
        crate::diag_log::debug("browser-popup", &format!(
            "#{} 显示分段 定位={}ms 事件={}ms 窗口={}ms", data.id, positioned.as_millis(),
            (emitted-positioned).as_millis(), (start.elapsed()-emitted).as_millis()));
    }
    if reposition {
        return Some(());
    }
    crate::diagnostics::sample(crate::diagnostics::Event::SuggestionsShown);
    SOURCE_HWND.store(source, Ordering::Release);
    ACTIVE_ID.store(data.id, Ordering::Relaxed);
    SELECTED.store(false, Ordering::Relaxed);
    ACTIVE_HWND.store(
        if data.expanded {
            0
        } else {
            source
        },
        Ordering::Release,
    );
    Some(())
}

fn close(window: &WebviewWindow, active: &mut Option<Popup>) -> Option<Popup> {
    let popup = active.take()?;
    hide_panel(window, popup.data.expanded);
    Some(popup)
}

fn hide_panel(window: &WebviewWindow, expanded: bool) {
    ACTIVE_HWND.store(0, Ordering::Release);
    SELECTED.store(false, Ordering::Relaxed);
    if let Ok(hwnd) = window.hwnd() {
        unsafe {
            let _ = ShowWindow(HWND(hwnd.0), SW_HIDE);
        }
    }
    if expanded {
        let _ = window.set_focusable(false);
    }
    let _ = window.emit_to(LABEL, EVENT, ());
    super::webview_memory::defer(window);
}

fn resume_code_after_quick(paused: &mut bool, suppressed: bool, waiting: bool) -> bool {
    let resume = *paused && !suppressed && waiting;
    *paused = suppressed && waiting;
    resume
}

// SetValue 期间以及返回后，浏览器都可能异步发出多次焦点事件。
// 自动聚焦事件可能先于页面完成切换。复查只在原有的两秒防重复期内进行。
fn signup_focus_retry(at: Instant, now: Instant) -> Option<Instant> {
    [750, 1450].into_iter()
        .map(|ms| at + Duration::from_millis(ms))
        .find(|deadline| *deadline > now)
}

// 在防抖结束后判断真实焦点，其他表单或分步登录的新密码框不受影响。
fn ignore_fill_focus<T>(
    recent: &mut Option<(Instant, T)>,
    now: Instant,
    still_focused: impl FnOnce(&T) -> bool,
) -> bool {
    if recent.as_ref().is_some_and(|(at, inputs)| {
        now.duration_since(*at) < Duration::from_secs(2) && still_focused(inputs)
    }) {
        return true;
    }
    *recent = None;
    false
}

// 常规日志可按已知站点的 SHA-256 前 8 字节查找。详细模式只显示主机和端口。
fn diagnostic_site(url: &tauri::Url, verbose: bool) -> String {
    use sha2::{Digest, Sha256};
    let label = site_label(url);
    if verbose {
        return label;
    }
    let hash = Sha256::digest(label.as_bytes());
    hash[..8].iter().map(|b| format!("{b:02x}")).collect()
}

struct FormCache {
    at: Instant,
    target: Target,
    layout: Layout,
}

// 改密时通常需要在三个框之间停留。固定有效期从首次完整扫描开始，命中不续期。
fn group_lifetime(changing: bool) -> Duration {
    Duration::from_secs(if changing { 20 } else { 4 })
}

impl FormCache {
    fn layout_for(&self, uia: &IUIAutomation, target: &Target) -> Option<Layout> {
        if !target.same_password_group(uia,&self.target)
            && !target.same_login_layout(uia, &self.target) {return None;}
        self.layout.for_field(target.rect)
    }
}

#[derive(Default)]
struct Attempt {
    focused: Option<(IUIAutomationElement, target::Classification)>,
    stage_start: Option<Instant>,
    stage_name: &'static str,
    timings: String,
    reused_group: bool,
    site: Option<String>,
    frame: Option<String>,
    kind: Option<Field>,
    blocked_login: Option<Target>,
    inbox: Option<Target>,
    pair_reason: Option<&'static str>,
    matches: Option<usize>,
    smart: usize,
}

impl Attempt {
    fn stage(&mut self, name: &'static str) -> Result<(), &'static str> {
        if let Some(start) = self.stage_start.replace(Instant::now()) {
            self.timings.push_str(&format!(" {}={}ms",self.stage_name,start.elapsed().as_millis()));
        }
        self.stage_name=name;
        probe::check()
    }

    fn record_site(&mut self, page: &tauri::Url, input: Option<&tauri::Url>) {
        let verbose = crate::diag_log::is_verbose();
        self.site = Some(diagnostic_site(page, verbose));
        self.frame = input
            .filter(|url| url.origin() != page.origin())
            .map(|url| diagnostic_site(url, verbose));
    }

    fn summary(&self) -> String {
        let field = match self.kind {
            Some(Field::Username) => "账号",
            Some(Field::Password) => "密码",
            Some(Field::Identity(k)) => k.label(),
            Some(Field::Totp) => "动态码",
            None => "未识别",
        };
        let mut text = format!(
            "站点={} 输入框={field}",
            self.site.as_deref().unwrap_or("未知")
        );
        if let Some(frame) = &self.frame {
            text.push_str(&format!(" 嵌入页={frame}"));
        }
        if let Some(reason) = self.pair_reason {
            text.push_str(&format!(" 未配对原因={reason}"));
        }
        if let Some(n) = self.matches {
            text.push_str(&format!(" 可填条目={n} 智能推荐={}", self.smart));
        }
        text
    }
}

#[derive(Default)]
struct Diagnostics {
    last: Option<(String, Instant)>,
}

impl Diagnostics {
    fn should_log(&mut self, message: &str, now: Instant) -> bool {
        if self.last.as_ref().is_some_and(|(prev, at)| {
            prev == message && now.duration_since(*at) < Duration::from_secs(1)
        }) {
            return false;
        }
        self.last = Some((message.to_owned(), now));
        true
    }

    fn skipped(&mut self, id: u32, trace: &Attempt, reason: &'static str, elapsed: Duration) {
        let message = format!("{} 未弹出，{reason}", trace.summary());
        if crate::diag_log::is_verbose() || self.should_log(&message, Instant::now()) {
            crate::diag_log::info(
                "browser-popup",
                &format!("#{id} {message} 检测耗时={}ms", elapsed.as_millis()),
            );
        }
    }
}

fn log_close(p: &Popup, reason: &'static str) {
    crate::diag_log::info(
        "browser-popup",
        &format!(
            "#{} 站点={} 已关闭，{reason} 持续={}ms",
            p.data.id,
            diagnostic_site(&p.target.page, crate::diag_log::is_verbose()),
            p.opened.elapsed().as_millis()
        ),
    );
}

fn transient_rect(reason: &str) -> bool {
    matches!(reason, "无法读取输入框位置" | "输入框位置无效")
}

fn detection_retry(reason: &str, attempts: u8, code_probe: bool) -> Option<Duration> {
    if code_probe && !matches!(reason, probe::STALE | probe::TIMEOUT
        | target::DOCUMENT_PENDING | "登录框未关联到前台浏览器文档"
        | "动态码分格尚未就绪" | "等待验证器说明加载") {
        return None;
    }
    probe_retry(reason, attempts)
}

fn probe_retry(reason: &str, attempts: u8) -> Option<Duration> {
    if matches!(reason, focus::SLOW | focus::BUSY | "无法读取焦点控件" | "焦点控件传递失败") {
        return [80, 250, 650, 1200, 2200].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if matches!(reason, probe::STALE | probe::TIMEOUT | target::DOCUMENT_PENDING
        | "明文密码框缺少原登录控件配对或明确注册信息"
        | "登录框未关联到前台浏览器文档" | "无法检查注册表单" | "未识别到浏览器地址栏") {
        return [60, 180, 420].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if reason == "等待验证器说明加载" {
        return [160, 360, 640].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if reason == "未识别为登录账号或密码框" {
        return [240, 700, 1500].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if matches!(reason, "动态码分格尚未就绪" | "焦点不是标准编辑框" | "输入焦点已变化") {
        return [90, 200, 400, 650, 1000, 1500].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if matches!(reason, "建议窗口定位或显示失败" | "已切换到其他编辑框") {
        return [90, 200, 400].get(attempts as usize).copied().map(Duration::from_millis);
    }
    if !transient_rect(reason) && !matches!(reason, "无法读取焦点控件" | "密码库正在使用") {
        return None;
    }
    [100, 220].get(attempts as usize).copied().map(Duration::from_millis)
}

// 跨页续填时草稿 ID 不变，保存提醒只能跟踪最近一次写入的表单。
fn track_registration<T>(
    previous: &mut Vec<(T, String)>,
    target: T,
    draft: &str,
    same_form: impl Fn(&T) -> bool,
) {
    previous.retain(|(old, id)| id != draft && !same_form(old));
    if previous.len() >= 16 {
        previous.remove(0);
    }
    previous.push((target, draft.to_owned()));
}

fn listen(
    app: AppHandle,
    window: WebviewWindow,
    rx: mpsc::Receiver<Message>,
) -> windows::core::Result<()> {
    let uia = super::browser_url::automation()?;
    let handler: IUIAutomationFocusChangedEventHandler = FocusEvents.into();
    let mut subscribed = false;
    let mut ready = false;
    let mut active: Option<Popup> = None;
    focus::watch_browser(app.clone());
    // 快捷窗关闭后的冷却期可能覆盖下一页唯一一次焦点事件，结束时补查一次。
    let mut quick_pending = false;
    let mut quick_paused = false;
    let mut follow: Option<totp::Follow> = None;
    let mut account_step: Option<login::AccountStep> = None;
    let mut receipt: Option<target::PasswordReceipt> = None;
    let mut paused: Option<totp::Paused> = None;
    let mut watch: Option<save::Watch> = None;
    let mut paused_review: Option<save::PausedReview> = None;
    let mut parked = Vec::new();
    let mut save_was_active = false;
    let mut manual: Option<save::ManualReminder> = None;
    let mut change_source: Option<(Target, String, uuid::Uuid, Instant)> = None;
    let mut previous: Vec<(Target, String)> = Vec::new();
    // 显隐切换可能发生在生成草稿之前，只短暂保留最近一个已识别的单格注册控件。
    let mut masked_logins: Vec<(Instant, Target)> = Vec::new();
    let mut form_cache: Option<FormCache> = None;
    let mut masked_signup: Option<(Instant, Target)> = None;
    let mut recent: Option<(Instant, FilledInputs)> = None;
    let mut signup_filled_at = None;
    let mut signup_due = None;
    search::warm_ranking();
    let mut reader = focus::Reader::new();
    let mut due: Option<Instant> = None;
    let mut retry: Option<(HWND, u32, u8)> = None;
    let mut serial = 0u32;
    let mut diagnostics = Diagnostics::default();
    let state = app.state::<AppState>();
    loop {
        let reading = reader.started().is_some();
        if !reading && let Some(check) = receipt.as_mut()
            && check.due() && !check.poll(&state, &uia) {
            receipt = None;
        }
        if !previous.is_empty()
            && let Ok(guard) = state.session.try_lock()
        {
            previous.retain(|(_, id)| {
                guard
                    .as_ref()
                    .is_some_and(|s| s.registrations.iter().any(|r| &r.id == id))
            });
        }
        let settings = state.browser_popup();
        let browser_enabled = ready && settings.enabled;
        if !browser_enabled || !settings.auto_totp || save::active() || quick::suppressed()
            || (!reading && account_step.as_mut().is_some_and(|a| a.finished(&state, &mut follow)))
        {
            account_step = None;
        }
        // 截图、保存窗口和短暂切窗不改变原控件身份。恢复时仍逐一核对窗口、文档、账号框和密码框。
        masked_logins.retain(|(at, _)| browser_enabled && at.elapsed() < Duration::from_secs(180));
        if form_cache.as_ref().is_some_and(|c| !browser_enabled || c.at.elapsed() > group_lifetime(c.target.changing())
            || unsafe { GetForegroundWindow() } != c.target.hwnd) {
            form_cache = None;
        }
        if masked_signup.as_ref().is_some_and(|(at, t)| {
            !browser_enabled || at.elapsed() > Duration::from_secs(30)
                || unsafe { GetForegroundWindow() } != t.hwnd
        }) {
            masked_signup = None;
        }
        let enabled = browser_enabled;
        if enabled != subscribed {
            unsafe {
                if enabled {
                    uia.AddFocusChangedEventHandler(None, &handler)?;
                    crate::diag_log::info("browser-popup", "账号建议已就绪，已注册焦点监听");
                } else {
                    uia.RemoveFocusChangedEventHandler(&handler)?;
                }
            }
            subscribed = enabled;
        }
        if browser_enabled && settings.password {
            save::select_window(&mut manual, &mut parked, &state);
            if save_was_active && !save::active() && !quick::suppressed() {
                due = Some(Instant::now() + Duration::from_millis(120));
            }
        } else {
            parked.clear();
        }
        save_was_active = save::active();
        if !reading && manual.as_mut().is_some_and(|m| {
            !browser_enabled || !settings.password || m.poll(&app, &state)
        }) {
            manual = None;
        }
        if settings.auto_totp && follow.is_none() && !save::active()
            && let Some(m) = manual.as_mut() {
            follow = totp::Follow::from_manual(m, &state, false);
        }
        if paused_review.as_mut().is_some_and(|r| {
            !browser_enabled || save::active() || (!reading && r.poll(&app, &state, &uia))
        }) {
            paused_review = None;
        }
        if let Some(w) = watch.as_mut() {
            if !browser_enabled || !previous.iter().any(|(_, id)| id == &w.id) {
                watch = None;
            } else if let Some((target, _)) = previous.iter().find(|(_, id)| id == &w.id)
                && {
                    // 下一步的注册浮窗仍在使用这份草稿，不能用保存窗口抢走焦点。
                    let resuming = active.as_ref().is_some_and(|p| {
                        p.data.mode == "resume" && p.signup.draft_id.as_ref() == Some(&w.id)
                    });
                    w.poll(|| !resuming && target.registration_left())
                }
            {
                save::offer(&app, &w.id, target.hwnd.0 as isize);
                watch = None;
            }
        }
        if save::active() {
            save::check_foreground(&app, false);
            due = None;
            close(&window, &mut active);
        }
        if let Some(task) = &mut paused {
            let result = if !browser_enabled || save::active() || quick::suppressed() || active.is_some() {
                Err("已有其他操作")
            } else { task.poll(&state, &uia) };
            if !matches!(result, Ok(true)) {
                if let Err(reason) = result {
                    crate::diag_log::info("browser-popup", &format!("动态码恢复取消：{reason}"));
                }
                paused = None;
            }
        }
        if !reading && let Some(f) = &mut follow {
            let check = if !browser_enabled { Err("浏览器建议已关闭") }
                else if save::active() { Err("保存窗口已打开") }
                else { f.check(&uia, &state) };
            if let Err(reason) = check {
                crate::diag_log::info("browser-popup", &format!("登录续填取消：{reason}"));
                follow = None;
            }
        }
        // 快捷窗只查看条目时保留动态码关联。实际选择新条目仍由 QuickStep 替换。
        let suppressed = quick::suppressed();
        let waiting_code = follow.as_ref().is_some_and(|f| f.expects(Field::Totp));
        if resume_code_after_quick(&mut quick_paused, suppressed, waiting_code) {
            crate::diag_log::debug("browser-popup", "快捷窗已释放焦点，重新核验动态码目标");
            due = Some(Instant::now() + Duration::from_millis(120));
            quick_pending = true;
        }
        quick_pending &= follow.is_some();
        let code_probe = due.is_none() && active.is_none()
            && !quick::suppressed() && follow.as_mut().is_some_and(|f| f.take_probe());
        if code_probe {
            due = Some(Instant::now());
        }
        if due.is_none() {
            reader.cancel();
            retry = None;
        }
        let wait = due
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(if active.is_some() || save::active() {
                // 首次失焦提前复核，菜单等长时间停留时仍按正常频率轮询。
                active.as_ref().and_then(|p| p.focus_gap)
                    .map(|start| search::PAGE_BLUR.saturating_sub(start.elapsed()))
                    .filter(|remaining| !remaining.is_zero())
                    .unwrap_or(Duration::from_millis(180))
            } else if !parked.is_empty() || manual.is_some() || watch.is_some() || paused_review.is_some() || follow.is_some() {
                Duration::from_millis(450)
            } else {
                Duration::from_secs(3)
            });
        let wait = if paused.is_some() { wait.min(Duration::from_millis(100)) } else { wait };
        // 密码复核只唤醒监听循环，不提前消费已有的焦点检测定时器。
        let receipt_wait = receipt.as_ref().map(|r| r.wait()).into_iter()
            .chain(account_step.as_ref().map(|a| a.wait())).min().filter(|t| !reading && *t < wait);
        let current = active.as_ref().map(|p| p.data.id);
        let message = rx.recv_timeout(receipt_wait.unwrap_or(wait));
        if receipt_wait.is_some() && matches!(message, Err(mpsc::RecvTimeoutError::Timeout)) {
            continue;
        }
        if matches!(&message, Ok(Message::Focus)) {
            // 同一窗口内复用在途读取，Target::capture 会再检查返回控件的实际键盘焦点。
            if reader.window().is_none() {
                reader.cancel();
            }
            probe::received();
        }
        if paused.is_some() {
            match &message {
                Ok(Message::Focus) | Err(mpsc::RecvTimeoutError::Timeout) => {
                    due = None;
                    retry = None;
                    continue;
                }
                Ok(Message::Settings | Message::QuickStep(_) | Message::Close(_)) => paused = None,
                _ => (),
            }
        }
        if matches!(&message, Ok(Message::LoginStatusReady)) {
            if let Some(m) = manual.as_mut() { m.wake_login(); }
            continue;
        }
        if matches!(&message, Ok(Message::LoginChanged | Message::LoginEdit(_) | Message::Focus))
            && let Some(m) = manual.as_mut()
        {
            m.wake_login();
        }
        // 展开在 expand 内实时复核焦点，避免按过时的失焦状态恢复。
        if let Ok(Message::LoginEntry(id)) = &message
            && current == Some(*id)
            && let Some(p) = active.as_ref()
            && let Err(reason) = p.prepare_click(&state, &uia)
        {
            crate::diag_log::warn("browser-popup", &format!("#{id} 点击取消：{reason}"));
            close(&window, &mut active);
            continue;
        }
        match message {
            Ok(Message::Ready) => ready = true,
            Ok(Message::LoginEdit(id)) => {
                if let Some(m) = &mut manual && let Some(login) = &mut m.login {
                    login.key(id, &m.target);
                }
            }
            Ok(Message::ResumeReview(review)) => paused_review = Some(review),
            Ok(Message::DismissSave) => save::check_foreground(&app, true),
            Ok(Message::QuickStep(step)) => {
                account_step = None;
                retry = None;
                close(&window, &mut active);
                if step.first != Field::Totp { manual = None; }
                search::remember_quick(&state, &step);
                follow = totp::Follow::after_quick(step, &state, &uia);
                quick_pending = follow.is_some();
                due = follow.as_ref().map(|step| {
                    let delay = if step.password_pending() { 180 } else { 350 };
                    Instant::now() + Duration::from_millis(delay)
                });
                if quick_pending {
                    crate::diag_log::debug("quick-access", "已关联下一步登录，等待密码或动态码");
                }
            }
            Ok(Message::Focus) if quick::suppressed() => {
                if !quick_pending {
                    due = None;
                    if follow.take_if(|f| f.password_pending()).is_some() {
                        crate::diag_log::info("browser-popup", "密码续填取消：快捷窗接管焦点");
                    }
                }
                close(&window, &mut active);
            }
            Ok(Message::Focus) if enabled && !save::active() => {
                // 真实焦点变化优先，不能让上一次续填探测吞掉新登录框。
                quick_pending = false;
                retry = None;
                if let Some(p) = active.as_mut() {
                    let Err(reason) = p.poll_visibility(&state, &uia, &window) else {
                        // 同一控件反复派发焦点事件时，不依赖消息队列空闲才能换码。
                        if p.rect_gap.is_none() && p.rollover_due()
                            && p.tick_code(&state, &uia, &window, &mut paused).is_none()
                        {
                            close(&window, &mut active);
                        }
                        due = None;
                        continue;
                    };
                    if reason == "已切换到其他编辑框" {
                        serial = serial.wrapping_add(1);
                        if p.switch_login(&state, &uia, &window, serial).is_some() {
                            due = None;
                            continue;
                        }
                    }
                    p.return_unsent(reason, &mut follow);
                    // 先收起旧浮窗，延迟设置只用于识别下一个输入框。
                    if let Some(old) = close(&window, &mut active) {
                        log_close(&old, reason);
                    }
                }
                let next = Instant::now() + Duration::from_millis(state.browser_popup().delay_ms);
                due = Some(due.map_or(next, |old| old.min(next)));
            }
            Ok(Message::Settings) => {
                account_step = None;
                if let Some(p) = close(&window, &mut active) {
                    log_close(&p, "设置变更");
                }
                if follow.take().is_some() {
                    crate::diag_log::info("browser-popup", "登录续填取消：设置已变化");
                }
                previous.clear();
                paused_review = None;
                masked_signup = None;
                masked_logins.clear();
                change_source = None;
                parked.clear();
                manual = None;
                recent = None;
                due = None;
            }
            Ok(Message::PreviewGenerated(id)) if current == Some(id) => {
                if let Some(p) = active.as_ref()
                    && p.data.mode == "register" && !p.data.expanded
                    && p.validate(&state, &uia).is_ok()
                    && let Some(password) = &p.signup.password
                {
                    let _ = window.emit_to(LABEL, "signup-preview", (id, p.data.generation, password.as_str()));
                }
            }
            Ok(Message::Generate(id, options, settings_open)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.expanded || p.data.mode != "register" || p.check_session(&state).is_err() {
                    continue;
                }
                // 展开或收起选项不应替换刚核对过的密码。
                if p.signup.password.is_none() || p.signup.settings_open == settings_open {
                    p.signup.generate(options);
                    p.data.generation = p.data.generation.wrapping_add(1);
                }
                if p.signup.settings_open != settings_open {
                    p.signup.settings_open = settings_open;
                    if present(&window, p).is_none() {
                        p.signup.settings_open = false;
                        let _ = present(&window, p);
                    }
                } else {
                    let _ = window.emit_to(LABEL, EVENT, &p.data);
                }
            }
            Ok(Message::LoginEntry(id)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.mode != "password" || p.data.expanded || p.data.login_account.is_none()
                    || p.validate(&state, &uia).is_err()
                    || !manual.as_ref().is_some_and(|m| m.matches_entry(p, &uia))
                {
                    close(&window, &mut active);
                    continue;
                }
                due = None;
                serial = serial.wrapping_add(1);
                p.data.id = serial;
                p.data.mode = "login-entry";
                p.data.rows.clear();
                if p.focus_panel(&window).is_err() {
                    close(&window, &mut active);
                }
            }
            Ok(Message::FillEntry(id, secret)) if current == Some(id) => {
                let Some(p) = active.as_ref() else { continue };
                if p.data.mode != "login-entry" || !p.data.expanded || !signup::valid_password(&secret)
                    || p.keep_visible(&state, &uia, &window).is_err()
                {
                    close(&window, &mut active);
                    continue;
                }
                due = None;
                let Some(mut p) = close(&window, &mut active) else { continue };
                let result = p.resume_browser(&uia).and_then(|_| {
                    save::select_window(&mut manual, &mut parked, &state);
                    manual.as_mut().ok_or("登录跟踪已结束")?.fill_entry(&p, &uia, &state, secret)
                });
                match result {
                    Ok(()) => {
                        recent = Some((Instant::now(), p.target.into_filled_inputs(false)));
                        login::log(id, "已从 LiteWarden 填入，等待登录后核对");
                    }
                    Err(reason) => login::log(id, reason),
                }
            }
            Ok(Message::CustomPassword(id)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.mode != "register" || p.data.expanded || p.validate(&state, &uia).is_err() {
                    continue;
                }
                due = None;
                serial = serial.wrapping_add(1);
                p.data.id = serial;
                p.signup = signup::Signup::default();
                if p.focus_panel(&window).is_err() {
                    close(&window, &mut active);
                }
            }
            Ok(Message::ApplySignup(id, password, renew)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.expanded != password.is_some() { continue; }
                if let Some(secret) = password {
                    if p.data.mode != "register" || !signup::valid_password(&secret)
                        || p.keep_visible(&state, &uia, &window).is_err()
                    {
                        close(&window, &mut active);
                        continue;
                    }
                    hide_panel(&window, true);
                    p.data.expanded = false;
                    if p.resume_browser(&uia).is_err() {
                        close(&window, &mut active);
                        continue;
                    }
                    p.signup.password = Some(secret);
                }
                if p.data.mode != "register" && p.signup.draft_id.is_none() {
                    continue;
                }
                if renew.is_some() && p.signup.draft_id.is_none() {
                    continue;
                }
                if p.apply_signup(&state, &uia, change_source.as_ref(), renew)
                    .is_none()
                {
                    crate::diag_log::warn("browser-popup", "注册表单或会话已变化，取消填入");
                    close(&window, &mut active);
                } else {
                    manual = None;
                    if let Some(id) = &p.signup.draft_id {
                        track_registration(&mut previous, p.target.clone(), id, |old| {
                            p.target.same_registration(&uia, old)
                        });
                        watch = (p.data.mode == "registered").then(|| save::Watch::new(id.clone()));
                    }
                    p.layout = p.target.layout(&uia);
                    let _ = present(&window, p);
                }
            }
            Ok(Message::ManualSave(id)) if current == Some(id) => {
                let Some(p) = active.as_ref() else { continue };
                if matches!(p.target.kind, Field::Totp | Field::Identity(_))
                    || p.data.mode == "old"
                    || matches!(p.data.mode, "locked" | "mask-required")
                    || p.validate(&state, &uia).is_err()
                {
                    continue;
                }
                let owner = p.target.hwnd.0 as isize;
                let (username, alias) = p.target.registration_accounts(&uia);
                let site = site_label(&p.target.input_page);
                let Ok(mut guard) = state.session.try_lock() else {
                    continue;
                };
                let Some(session) = guard.as_mut() else {
                    continue;
                };
                let username = p.resolve_username(&uia, session, change_source.as_ref(), username);
                let pending = manual.as_mut().and_then(|m| m.manual_draft(&p.target, &uia, session.session_id));
                let draft = if let Some((id, partial)) = pending {
                    let Some(d) = session.registrations.iter_mut().find(|d| d.id == id && d.site == site)
                    else { continue };
                    d.partial |= partial;
                    d.login_reminder = false;
                    login::log(p.data.id, "手动保存复用本次显式输入草稿");
                    id
                } else {
                    let id = uuid::Uuid::new_v4().to_string();
                    let alternate = signup::alternate_account(session, &p.target, &username, alias);
                    session.registrations.push(crate::state::RegistrationDraft {
                        source: crate::state::DraftSource::Manual,
                        alternate, id: id.clone(), site, username,
                        password: Default::default(), partial: false,
                        manual_change: p.target.changing(), login_reminder: false, edit: None,
                    });
                    login::log(p.data.id, "手动保存未关联显式输入，需补充密码");
                    id
                };
                session.record_drafts(&state);
                manual = None;
                drop(guard);
                if let Some(p) = close(&window, &mut active) {
                    recent = Some((Instant::now(), p.target.into_filled_inputs(false)));
                }
                due = None;
                save::offer(&app, &draft, owner);
            }
            Ok(Message::Review(id)) if current == Some(id) => {
                let Some((draft, owner)) = active
                    .as_ref()
                    .and_then(|p| Some((p.signup.draft_id.clone()?, p.target.hwnd.0 as isize)))
                else {
                    continue;
                };
                if let Some(p) = close(&window, &mut active) {
                    recent = Some((Instant::now(), p.target.into_filled_inputs(false)));
                }
                due = None;
                watch = None;
                save::offer(&app, &draft, owner);
            }
            Ok(Message::Expand(id)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.mode == "totp" && !p.data.expanded {
                    due = None;
                    serial = serial.wrapping_add(1);
                    p.data.id = serial;
                    if let Err(reason) = p.search_codes(&state, &uia, &window) {
                        crate::diag_log::warn("browser-popup", &format!("动态码搜索失败：{reason}"));
                        close(&window, &mut active);
                    }
                    continue;
                }
                if matches!(p.target.kind, Field::Totp | Field::Identity(_))
                    || p.data.mode == "old"
                    || p.data.expanded
                    || matches!(p.data.mode, "locked" | "mask-required")
                    || p.target.registration.is_some()
                {
                    continue;
                }
                due = None;
                serial = serial.wrapping_add(1);
                let compact = p.data.clone();
                p.data.id = serial;
                if let Err(reason) = p.expand(&state, &uia, &window) {
                    crate::diag_log::warn(
                        "browser-popup",
                        &format!("#{serial} 展开失败：{reason}"),
                    );
                    // 只在原页面仍有效时恢复紧凑浮窗，丢弃展开期间排队的点击。
                    serial = serial.wrapping_add(1);
                    p.pending_search = false;
                    p.data = compact;
                    p.data.id = serial;
                    if window.set_focusable(false).is_err()
                        || p.validate(&state, &uia).is_err()
                        || present(&window, p).is_none()
                    {
                        close(&window, &mut active);
                    } else {
                        crate::diag_log::debug(
                            "browser-popup",
                            &format!("#{serial} 已恢复紧凑建议"),
                        );
                    }
                } else {
                    crate::diag_log::debug(
                        "browser-popup",
                        &format!("#{serial} 已展开登录条目搜索"),
                    );
                }
            }
            Ok(Message::Collapse(id)) if current == Some(id) => {
                if active.as_ref().is_some_and(|p| p.data.expanded)
                    && let Some(mut p) = close(&window, &mut active)
                    && p.resume_browser(&uia).is_ok()
                {
                    due = Some(Instant::now());
                }
            }
            Ok(Message::Edited(id)) if current == Some(id) => {
                due = None;
                let Some(p) = close(&window, &mut active) else { continue };
                if p.data.mode == "username" && !p.data.expanded {
                    follow = None;
                    account_step = login::AccountStep::start(&p, &state, &uia);
                    continue;
                }
                if !matches!(p.data.mode, "register" | "registered" | "partial" | "refused" | "resume")
                    || p.data.expanded || p.target.old_field(&uia)
                {
                    continue;
                }
                // 用户在网页改写后，原草稿只供主动找回，不能再当作最终密码自动推荐。
                if p.signup.draft_id.is_some() {
                    if let Ok(mut guard) = state.session.try_lock()
                        && let Some(flow) = guard.as_mut().and_then(|s| s.signup_flow.as_mut())
                        && flow.draft == p.signup.draft_id
                    {
                        flow.draft = None;
                    }
                    watch = None;
                    previous.retain(|(old, _)| !p.target.same_registration(&uia, old));
                }
                if !p.data.changing || p.target.page.origin() != p.target.input_page.origin()
                    || p.validate(&state, &uia).is_err()
                {
                    continue;
                }
                let Ok(guard) = state.session.try_lock() else { continue };
                let Some(session) = guard.as_ref() else { continue };
                let username = p.resolve_username(&uia, session, change_source.as_ref(), String::new());
                manual = Some(save::ManualReminder {
                    login: None,
                    target: p.target,
                    session: session.session_id,
                    username,
                    expires: Instant::now() + Duration::from_secs(180),
                    watch: save::Watch::new(uuid::Uuid::new_v4().to_string()),
                });
            }
            Ok(Message::Close(id)) if current == Some(id) => {
                due = None;
                if let Some(p) = close(&window, &mut active) {
                    log_close(&p, "键盘输入或关闭请求");
                    if p.data.expanded {
                        recent = Some((Instant::now(), p.target.into_filled_inputs(false)));
                    }
                }
            }
            Ok(Message::Step(id, down)) if current == Some(id) => {
                if let Some(p) = active.as_mut() {
                    if p.target.registration.is_some() && !matches!(p.data.mode, "locked" | "old") {
                        continue;
                    }
                    let count = p
                        .data
                        .accounts
                        .as_ref()
                        .map_or(p.data.rows.len(), |a| a.values.len());
                    if count == 0 && p.data.mode != "locked" {
                        post(Message::Expand(id));
                        continue;
                    }
                    let n = count.max(1);
                    p.data.selected = Some(if down {
                        (p.data.selected.unwrap_or(n - 1) + 1) % n
                    } else {
                        (p.data.selected.unwrap_or(0) + n - 1) % n
                    });
                    let _ = window.emit_to(LABEL, EVENT, &p.data);
                }
            }
            Ok(Message::ForgetSignup(id)) if current == Some(id) => {
                if let Ok(mut guard) = state.session.try_lock() && let Some(s) = guard.as_mut() {
                    if let Some(flow) = s.signup_flow.take()
                        && watch.as_ref().is_some_and(|w| Some(&w.id) == flow.draft.as_ref())
                    {
                        watch = None;
                    }
                }
                close(&window, &mut active);
            }
            Ok(Message::Bundle(id, value, other)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                let Some(a) = &p.data.accounts else { continue };
                if p.data.expanded || a.combo.is_none() || p.validate(&state, &uia).is_err() {
                    continue;
                }
                due = None;
                let Some(next) = p.target.start_bundle(&uia, a.kind, &value, &other) else {
                    crate::diag_log::warn("browser-popup", "注册表单变化或已有内容，停止组合填入");
                    close(&window, &mut active);
                    continue;
                };
                if let Ok(mut guard) = state.session.try_lock() && let Some(s) = guard.as_mut() {
                    signup::remember(s, &p.target, a.kind, &value);
                    if !other.is_empty() {
                        signup::remember(s, &p.target, if a.kind == "email" { "name" } else { "email" }, &other);
                    }
                }
                p.target = next;
                p.data.accounts = None;
                p.data.paired = p.target.registration_pair();
                p.data.selected = None;
                p.data.mode = "register";
                p.signup.generate(litewarden_core::password_gen::PasswordOptions { length: 20, ..Default::default() });
                if p.apply_signup(&state, &uia, None, None).is_none() {
                    close(&window, &mut active);
                    continue;
                }
                manual = None;
                if let Some(draft) = &p.signup.draft_id {
                    track_registration(&mut previous, p.target.clone(), draft, |old| {
                        p.target.same_registration(&uia, old)
                    });
                    watch = (p.data.mode == "registered").then(|| save::Watch::new(draft.clone()));
                }
                p.layout = p.target.layout(&uia);
                let _ = present(&window, p);
            }
            Ok(Message::Account(id, value)) if current == Some(id) => {
                let Some(p) = active.as_ref() else { continue };
                let Some(a) = p.data.accounts.as_ref() else {
                    continue;
                };
                if p.data.expanded || !signup::valid(a.kind, &value) {
                    continue;
                }
                due = None;
                let filled = p.validate(&state, &uia).is_ok()
                    && p.target.signup_account(&uia) == Some(a.kind)
                    && (if a.kind == "phone" {
                        p.target.identity_input(&uia, identity::Kind::Phone)
                    } else {
                        p.target.checked_input(&uia, Field::Username).ok()
                    })
                        .and_then(|input| input.write(&value))
                        .is_some();
                if filled {
                    if let Ok(mut guard) = state.session.try_lock() && let Some(s) = guard.as_mut() {
                        signup::remember(s, &p.target, a.kind, &value);
                    }
                    // 用户先生成密码、再选账号时，同步同一表单内尚未编辑的草稿。
                    if let Some((old, draft_id)) = previous
                        .iter()
                        .rev()
                        .find(|(old, _)| old.contains_account(&uia, &p.target))
                    {
                        let (username, alternate) = old.registration_accounts(&uia);
                        if !username.is_empty()
                            && let Ok(mut guard) = state.session.try_lock()
                            && let Some(session) = guard.as_mut()
                            && let Some(draft) = session
                                .registrations
                                .iter_mut()
                                .find(|d| &d.id == draft_id && d.edit.is_none())
                        {
                            draft.username = username;
                            draft.alternate = alternate;
                            session.record_drafts(&state);
                        }
                    }
                    state.touch_activity();
                    if let Some(p) = close(&window, &mut active) {
                        let now = Instant::now();
                        recent = Some((now, p.target.into_filled_inputs(false)));
                        signup_filled_at = Some(now);
                        signup_due = signup_focus_retry(now, now);
                        due = signup_due;
                    }
                } else {
                    close(&window, &mut active);
                    crate::diag_log::warn("browser-popup", "注册账号框已变化或不可写");
                }
            }
            Ok(Message::PickCode(id, i)) if current == Some(id) => {
                let Some(p) = active.as_ref().filter(|p| p.data.expanded && p.data.mode == "totp")
                else { continue };
                if let Err(reason) = p.keep_visible(&state, &uia, &window) {
                    log_close(p, reason);
                    close(&window, &mut active);
                    continue;
                }
                let Some(mut p) = close(&window, &mut active) else { continue };
                due = None;
                if let Err(reason) = p.resume_browser(&uia) {
                    crate::diag_log::warn("browser-popup", &format!("动态码搜索返回失败：{reason}"));
                    continue;
                }
                if p.pick_code(i).is_some()
                    && p.tick_code(&state, &uia, &window, &mut paused).is_some()
                    && present(&window, &p).is_some()
                {
                    active = Some(p);
                }
            }
            Ok(Message::Choose(id, index, mode, clicked, code_site)) if current == Some(id) => {
                account_step = None;
                receipt = None;
                crate::diag_log::debug("browser-popup", &format!("#{id} 选择排队={}ms", clicked.elapsed().as_millis()));
                if let Some(p) = active.as_ref().filter(|p| !p.data.expanded)
                    && let Some(a) = &p.data.accounts
                {
                    if let Some((value, _)) =
                        index.or(p.data.selected).and_then(|i| a.values.get(i))
                    {
                        post(Message::Account(id, value.clone()));
                    }
                    continue;
                }
                let Some(i) = active.as_ref().and_then(|p| p.data.chosen_index(index)) else {
                    continue;
                };
                due = None;
                if let Some(p) = active.as_mut().filter(|p| p.data.mode == "totp") {
                    if p.data.expanded {continue;}
                    p.request_code(i);
                    if p.tick_code(&state, &uia, &window, &mut paused).is_none() {
                        close(&window, &mut active);
                    }
                    continue;
                }
                if follow.take().is_some() {
                    crate::diag_log::debug("browser-popup", "登录续填已由新的填充选择取代");
                }
                // 选择消息可能晚于切换程序的焦点事件，隐藏搜索窗前确认它仍在前台。
                if let Some(p) = active.as_ref().filter(|p| p.data.expanded)
                    && let Err(reason) = p.keep_visible(&state, &uia, &window)
                {
                    log_close(p, reason);
                    close(&window, &mut active);
                    continue;
                }
                if let Some(mut p) = close(&window, &mut active) {
                    log_close(
                        &p,
                        if p.data.mode == "locked" {
                            "请求解锁"
                        } else {
                            "选择条目"
                        },
                    );
                    if p.data.expanded
                        && let Err(reason) = p.resume_browser(&uia)
                    {
                        crate::diag_log::warn(
                            "browser-popup",
                            &format!("#{id} 恢复焦点失败：{reason}"),
                        );
                        continue;
                    }
                    // 点击可能早于失焦通知，隐藏浮窗本身也可能改变焦点。键盘选择仍要求原焦点。
                    if index.is_some() && let Err(reason) = p.prepare_click(&state, &uia) {
                        crate::diag_log::warn("browser-popup", &format!("#{id} 点击取消：{reason}"));
                        continue;
                    }
                    if let Err(reason) = p.choose(&app, &uia, i, mode, clicked, &mut receipt) {
                        crate::diag_log::warn(
                            "browser-popup",
                            &format!(
                                "#{id} 填充失败，展开={} 模式={} 原因={reason}",
                                p.data.expanded, p.data.mode
                            ),
                        );
                    } else if p.data.mode != "locked" {
                        if p.data.mode == "old" {
                            change_source = state.session.try_lock().ok().and_then(|g| {
                                Some((
                                    p.target.clone(),
                                    p.data.rows.get(i)?.cipher_id.clone(),
                                    g.as_ref()?.session_id, Instant::now(),
                                ))
                            });
                        } else if p.data.mode != "identity" {
                            if let Some(m) = &manual && let Some(login) = &m.login {
                                login.stop("已选择自动填充，取消手动登录提醒");
                            }
                            manual = None;
                            crate::diagnostics::sample(crate::diagnostics::Event::FillRequested);
                            p.remember_login(&state, i);
                            if !state.get_hide_on_blur() && matches!(p.data.mode, "username" | "password" | "both")
                                && let Some(qa) = app.get_webview_window("quick-access")
                                && qa.is_visible().unwrap_or(false)
                            {
                                let _ = qa.emit_to("quick-access", "quick-access-target-changed", ());
                            }
                            // 明确提示仅填账号时，不把这次操作当成分步登录授权。
                            follow = if p.data.needs_mask() { None } else { totp::Follow::after_fill(&p, i, mode, &state, code_site.as_deref()) };
                        }
                        let result = if p.data.needs_mask() { "仅填入账号，密码框尚未核验" } else { "填充请求已处理" };
                        crate::diag_log::info("browser-popup", &format!("#{id} {result}"));
                        recent = Some((
                            Instant::now(),
                            p.target.into_filled_inputs(
                                p.data.mode == "both" || p.data.rows.get(i).is_some_and(|row| {
                                    fill_plan(p.data.mode, mode, row).is_some_and(|(_, both)| both)
                                }),
                            ),
                        ));
                    }
                }
            }
            Ok(Message::Choose(id, _, _, _, _)) => {
                crate::diag_log::debug(
                    "browser-popup",
                    &format!("#{id} 点击到达时建议已关闭或已替换"),
                );
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if quick::suppressed() {
                    if quick_pending && follow.is_some() {
                        due = Some(Instant::now() + Duration::from_millis(150));
                    } else {
                        due = None;
                        if follow.take_if(|f| f.password_pending()).is_some() {
                            crate::diag_log::info("browser-popup", "密码续填取消：快捷窗正在操作");
                        }
                    }
                    close(&window, &mut active);
                    continue;
                }
                if let Some(deadline) = due.take() {
                    if Some(deadline) == signup_due && (save::active()
                        || !recent.as_ref().is_some_and(|(at, inputs)| {
                            Some(*at) == signup_filled_at && at.elapsed() < Duration::from_secs(2)
                                && inputs.still_in_window()
                        })) {
                        continue;
                    }
                    if let Some(p) = active.as_mut() {
                        let visible = if enabled {
                            p.poll_visibility(&state, &uia, &window)
                        } else {
                            Err("账号建议已关闭")
                        };
                        if let Err(reason) = visible {
                            p.return_unsent(reason, &mut follow);
                            log_close(p, reason);
                            close(&window, &mut active);
                        } else {
                            continue;
                        }
                    }
                    if !enabled {
                        continue;
                    }
                    serial = serial.wrapping_add(1);
                    let started = reader.started().unwrap_or_else(Instant::now);
                    let mut trace = Attempt {stage_start: Some(started), stage_name:"窗口和异步焦点", ..Default::default()};
                    // 分步注册换页时旧控件可能还报告有焦点。只为本次注册核对实际焦点。
                    let signup = recent.as_ref().is_some_and(|(at, _)| Some(*at) == signup_filled_at);
                    if ignore_fill_focus(&mut recent, Instant::now(), |inputs| {
                        if signup { inputs.is_current_input(&uia) } else { inputs.has_focus() }
                    }) {
                        if signup && let Some(at) = signup_filled_at {
                            signup_due = signup_focus_retry(at, Instant::now());
                            due = signup_due;
                        }
                        diagnostics.skipped(
                            serial,
                            &trace,
                            "刚填充或关闭，暂不重复提示",
                            started.elapsed(),
                        );
                        continue;
                    }
                    let pending_retry = retry.take();
                    let probe_next = std::mem::take(&mut quick_pending) || code_probe;
                    let Some((hwnd, pid)) = reader.window().or_else(|| Target::browser_window(&uia)) else {
                        reader.cancel();
                        if follow.as_ref().is_some_and(|f| f.expects(Field::Totp)) {
                            crate::diag_log::debug("browser-popup", "动态码探测暂未取得浏览器窗口，等待重新核验");
                            continue;
                        }
                        if follow.take().is_some() {
                            crate::diag_log::info("browser-popup", "登录续填取消：未能核验浏览器窗口");
                        }
                        continue;
                    };
                    if !browser_enabled || pending_retry.is_some_and(|(h, p, _)| (h, p) != (hwnd, pid)) {
                        continue;
                    }
                    // 仅重新探测，不重放用户点击、密码续填或动态码写入。
                    let masked = masked_signup.as_ref().map(|(_, t)| t);
                    // 锁库时也能识别同一登录表单。只记控件，不缓存账号内容。
                    let tracked_login = manual.as_ref()
                        .filter(|m| m.login.is_some() && Instant::now() < m.expires)
                        .map(|m| m.target.clone());
                    // 等待期间继续接收关闭、设置和新焦点事件，不阻塞监听线程。
                    let Some(result) = reader.poll(hwnd, pid) else {
                        // 快速 UIA 查询提前收取，慢调用保持 16ms 轮询，避免长时间忙等。
                        let interval = if started.elapsed() < Duration::from_millis(16) { 5 } else { 16 };
                        due = Some(Instant::now() + Duration::from_millis(interval));
                        retry = pending_retry;
                        quick_pending = probe_next;
                        continue;
                    };
                    let (field, classification) = match result {
                        Ok(field) => field,
                        Err(reason) => {
                            let attempt = pending_retry.map_or(0, |(_, _, n)| n);
                            if let Some(delay) = probe_retry(reason, attempt) {
                                retry = Some((hwnd, pid, attempt + 1));
                                due = Some(Instant::now() + delay);
                                quick_pending = probe_next;
                            }
                            diagnostics.skipped(serial, &trace, reason, started.elapsed());
                            continue;
                        }
                    };
                    // 分步登录换页后焦点可能暂留文档。仅聚焦已核验的唯一空密码框，下一轮再检查并写入。
                    if probe_next && classification.resolved.is_err()
                        && let Some(step) = follow.as_ref().filter(|f| f.password_pending())
                    {
                        let _budget = probe::Budget::begin(&uia, started);
                        if step.focus_password(&state, &uia, hwnd, &field) {
                            due = Some(Instant::now() + Duration::from_millis(80));
                            continue;
                        }
                    }
                    if probe_next && follow.as_ref().is_some_and(|f| f.password_pending() && !f.expects(Field::Totp))
                        && classification.resolved != Ok(Field::Password)
                    {
                        continue;
                    }
                    if classification.usual != Ok(Field::Totp)
                        && let Some(step) = follow.as_mut().filter(|f| f.expects(Field::Totp))
                    {
                        if classification.resolved.is_err() && (probe_next || step.take_probe()) {
                            let _budget = probe::Budget::begin(&uia, started);
                            if step.focus_challenge(&state, &uia, hwnd, &field) {
                                crate::diag_log::debug("browser-popup", "已定位唯一验证器输入组，等待焦点复核");
                                // SetFocus 返回成功不代表已获得焦点。复核不能触发无限次聚焦。
                                due = Some(Instant::now() + Duration::from_millis(80));
                                continue;
                            }
                        }
                        if probe_next && !(step.password_pending() && classification.resolved == Ok(Field::Password)) { continue; }
                    }
                    probe::track(hwnd, &field);
                    trace.focused = Some((field, classification));
                    let budget = probe::Budget::begin(&uia, started);
                    let detected = Popup::new(&app, &uia, serial, hwnd, pid, &mut trace, &previous, form_cache.as_ref(), masked, &masked_logins, tracked_login.as_ref(), |target| {
                        if probe::check().is_ok() {
                            save::track_login(&mut manual, &mut parked, serial, target, &uia, &state);
                        }
                    })
                        .and_then(|mut p| {
                            probe::check()?;
                            p.check_session(&state)?;
                            p.target.refresh_display_rect(&uia)?;
                            if p.layout.needs_reposition(p.target.rect) {
                                p.layout = p.target.layout(&uia);
                                p.target.refresh_display_rect(&uia)?;
                            }
                            Ok(p)
                        });
                    // 站点跳转后，邮件页和明确的验证器页使用同一套账号核验。
                    let challenge = trace.inbox.as_ref().or_else(|| {
                        let target = &detected.as_ref().ok()?.target;
                        (target.codes.as_ref()?.automatic && follow.as_ref()?.waiting_for_inbox(target))
                            .then_some(target)
                    });
                    let inbox_step = challenge.and_then(|target| {
                        if !settings.auto_totp || !settings.username
                            || settings.excluded_hosts.iter().any(|h| Some(h.as_str()) == target.page.host_str())
                        { return None; }
                        if follow.as_ref().is_some_and(|f| !f.waiting_for_inbox(target)) { return None; }
                        let expected = follow.as_ref().map(totp::Follow::selected_username);
                        let Some(account) = target.verification_account(&uia, expected) else {
                            crate::diag_log::debug("browser-popup", "验证页未核实唯一完整的登录账号");
                            return None;
                        };
                        let guard = state.session.try_lock().ok()?;
                        let next = totp::Follow::checked_inbox(target, guard.as_ref()?, &account, follow.as_ref());
                        if let Err(reason) = next { crate::diag_log::debug("browser-popup", reason); }
                        next.ok()
                    });
                    let checked = trace.stage("完成");
                    if checked.is_ok() && inbox_step.is_some() {
                        crate::diag_log::debug("browser-popup", "已核对验证步骤账号，保留本次动态码续填");
                        account_step = None;
                        follow = inbox_step;
                    }
                    drop(budget);
                    let detected = checked.and(detected);
                    if started.elapsed() >= Duration::from_millis(250) || trace.reused_group || detected.is_err() && trace.kind.is_some() {
                        crate::diag_log::debug("browser-popup",&format!("#{serial} 识别分段{}",trace.timings));
                    }
                    if detected.as_ref().is_err_and(|reason| probe_retry(reason, 0).is_none()) {
                        form_cache = None;
                    }
                    let attempt = pending_retry.map_or(0, |(_, _, n)| n);
                    // 验证器说明可能晚于输入框挂载。保留本次登录关联，超出次数后仍允许手动点选。
                    let detected = detected.and_then(|p| {
                        // 在判断是否等待验证器说明前关联手动登录，不提前推进保存提醒。
                        if p.data.mode == "totp" && p.settings.auto_totp && follow.is_none()
                            && let Some(m) = manual.as_mut()
                            && m.target.hwnd == p.target.hwnd
                            && m.target.input_page.origin() == p.target.input_page.origin()
                        {
                            follow = totp::Follow::from_manual(m, &state, true);
                        }
                        if p.data.mode == "totp" && p.settings.auto_totp
                            && p.target.codes.as_ref().is_some_and(|c| !c.automatic && !c.contextual)
                            && follow.as_ref().is_some_and(|f| f.expects(Field::Totp))
                            && probe_retry("等待验证器说明加载", attempt).is_some()
                        {
                            return Err("等待验证器说明加载");
                        }
                        Ok(p)
                    });
                    if let Err(reason) = &detected {
                        if let Some(delay) = detection_retry(reason, attempt, code_probe) {
                            retry = Some((hwnd, pid, attempt + 1));
                            due = Some(Instant::now() + delay);
                            quick_pending = probe_next;
                            crate::diag_log::debug("browser-popup",
                                &format!("#{serial} {reason}，{}ms 后重新识别", delay.as_millis()));
                        }
                    }
                    let result = detected.and_then(|mut p| {
                            if probe_next && !follow.as_ref().is_some_and(|f| f.expects(p.target.kind)) {
                                return Ok(None);
                            }
                            if started.elapsed() > Duration::from_millis(1500) {
                                return Err("识别超时，已丢弃过期建议");
                            }
                            if p.data.mode == "password" && p.target.kind == Field::Password
                                && let Some(mut pending) = follow.take_if(|f| f.password_pending())
                            {
                                match pending.fill_password(&p, &state, &uia) {
                                    Ok(has_totp) => {
                                        manual = None;
                                        follow = has_totp.then_some(pending);
                                        recent = Some((
                                            Instant::now(),
                                            p.target.into_filled_inputs(false),
                                        ));
                                        crate::diag_log::info(
                                            "browser-popup",
                                            &format!("#{serial} 分步登录已自动填入密码"),
                                        );
                                        return Ok(None);
                                    }
                                    Err(reason) => crate::diag_log::debug(
                                        "browser-popup",
                                        &format!("#{serial} 分步登录保留手动选择：{reason}"),
                                    ),
                                }
                            }
                            if p.data.mode == "totp" {
                                p.prepare_codes(&state, &mut follow)?;
                                // 不等浮窗显示后的下一轮事件，避免窗口激活及重排打断自动写入。
                                if p.code_ready() && p.tick_code(&state, &uia, &window, &mut paused).is_none() {
                                    return Ok(None);
                                }
                            }
                            let display = Instant::now();
                            present(&window, &p).ok_or("建议窗口定位或显示失败")?;
                            if display.elapsed() > Duration::from_millis(120)
                                && p.target.refresh_display_rect(&uia).is_err() {
                                hide_panel(&window, false);
                                return Err("输入焦点已变化");
                            }
                            Ok(Some(p))
                        });
                    match result {
                        Ok(None) => continue,
                        Ok(Some(p)) => {
                            diagnostics.last = None;
                            crate::diag_log::info(
                                "browser-popup",
                                &format!(
                                    "#{serial} {} 已显示，模式={} 检测耗时={}ms",
                                    trace.summary(),
                                    p.data.accounts.as_ref().map_or(p.data.mode, |a| {
                                        if a.kind == "email" {
                                            "signup-email"
                                        } else {
                                            "signup-name"
                                        }
                                    }),
                                    started.elapsed().as_millis()
                                ),
                            );
                            if let Some(mut login) = p.target.login_pair() {
                                if follow.is_none() && account_step.is_none() {
                                    account_step = login::AccountStep::start(&p, &state, &uia);
                                }
                                login.paired_username = None;
                                // 只复用刚核验的控件与几何信息。命中时不延长缓存寿命。
                                if !form_cache.as_ref().is_some_and(|c| login.same_login_layout(&uia, &c.target)) {
                                    form_cache = Some(FormCache { at: Instant::now(), target: login.clone(), layout: p.layout.clone() });
                                }
                                masked_logins.retain(|(_, old)| !login.same_login(&uia, old));
                                if masked_logins.len() >= 6 { masked_logins.remove(0); }
                                masked_logins.push((Instant::now(), login));
                            }
                            if p.target.registration_pair() && !trace.reused_group {
                                form_cache = Some(FormCache {at:Instant::now(),target:p.target.clone(),layout:p.layout.clone()});
                            }
                            if p.data.mode == "register" && p.target.masked_single_signup() {
                                masked_signup = Some((Instant::now(), p.target.clone()));
                            }
                            active = Some(p);
                        }
                        Err(reason) => {
                            if retry.is_none() && !probe_next && matches!(reason, "输入焦点已变化" | "建议窗口定位或显示失败")
                                && let Some(delay) = probe_retry(reason, attempt) {
                                retry = Some((hwnd, pid, attempt + 1));
                                due = Some(Instant::now() + delay);
                            }
                            diagnostics.skipped(serial, &trace, reason, started.elapsed())
                        }
                    }
                } else if let Some(p) = active.as_mut() {
                    if let Err(reason) = p.poll_visibility(&state, &uia, &window) {
                        if reason == "已切换到其他编辑框" {
                            serial = serial.wrapping_add(1);
                            if p.switch_login(&state, &uia, &window, serial).is_some() { continue; }
                        }
                        if (p.data.expanded || matches!(reason, "已切换到其他编辑框" | "原登录框失焦超时" | "密码已隐藏，重新识别")
                            || p.target.registration.is_some() && probe_retry(reason,0).is_some())
                            && unsafe { GetForegroundWindow() } == p.target.hwnd
                        {
                            due = Some(Instant::now() + Duration::from_millis(p.settings.delay_ms));
                        }
                        p.return_unsent(reason, &mut follow);
                        log_close(p, reason);
                        close(&window, &mut active);
                    } else if let Some(p) = active.as_mut().filter(|p| p.data.mode == "totp" && !p.data.expanded && p.rect_gap.is_none()) {
                        if p.tick_code(&state, &uia, &window, &mut paused).is_none() {
                            if paused.is_none() && unsafe { GetForegroundWindow() } != p.target.hwnd {
                                p.return_unsent("前台窗口已变化", &mut follow);
                            }
                            close(&window, &mut active);
                        }
                    }
                } else {
                    recent = None;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            _ => (),
        }
    }
    Ok(())
}

pub fn start(app: AppHandle) {
    let (tx, rx) = mpsc::sync_channel(32);
    if SENDER.set(tx).is_err() {
        return;
    }
    let window =
        WebviewWindowBuilder::new(&app, LABEL, tauri::WebviewUrl::App("index.html".into()))
            .title("LiteWarden 账号建议")
            .visible(false)
            .focused(false)
            .focusable(false)
            .decorations(false)
            .resizable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .inner_size(300.0, 92.0)
            .build();
    let Ok(window) = window else {
        crate::diag_log::warn("browser-popup", "无法创建账号建议窗口");
        return;
    };
    super::webview_memory::defer(&window);
    std::thread::spawn(move || unsafe {
        if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() {
            return;
        }
        if let Err(e) = listen(app, window, rx) {
            crate::diag_log::warn("browser-popup", &format!("UIA 监听失败: {}", e.code()));
        }
        CoUninitialize();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_watch_follows_latest_form_once() {
        let mut history = vec![];
        track_registration(&mut history, 1, "draft", |_| false);
        track_registration(&mut history, 2, "another", |_| false);
        track_registration(&mut history, 3, "draft", |_| false);
        assert_eq!(history, vec![(2, "another".into()), (3, "draft".into())]);
        let mut watch = save::Watch::new("draft".into());
        let current = history.iter().find(|(_, id)| id == &watch.id).unwrap().0;
        assert!(!watch.observe(current != 3));
        assert!(!watch.observe(current != 3));
        assert!(!watch.observe(true));
        assert!(watch.observe(true));
        track_registration(&mut history, 3, "new", |old| *old == 3);
        assert_eq!(history, vec![(2, "another".into()), (3, "new".into())]);
    }

    #[test]
    fn quick_window_resumes_only_a_still_pending_code_once() {
        let mut paused = false;
        for (suppressed, waiting, resume) in [
            (true, true, false), (true, true, false), (false, true, true),
            (false, true, false), (true, true, false), (true, false, false),
            (false, true, false),
        ] {
            assert_eq!(resume_code_after_quick(&mut paused, suppressed, waiting), resume);
        }
    }

    #[test]
    fn changing_group_survives_pauses_between_fields() {
        for elapsed in [5, 9, 14] {
            let age = Duration::from_secs(elapsed);
            assert!(age < group_lifetime(true));
            assert!(age > group_lifetime(false));
        }
        assert!(group_lifetime(true) < Duration::from_secs(21));
    }

    #[test]
    fn code_probe_reacquires_missing_documents_but_never_retries_mismatches() {
        for reason in [target::DOCUMENT_PENDING, "登录框未关联到前台浏览器文档"] {
            let delays: Vec<_> = (0..5).map(|n| detection_retry(reason, n, true)
                .map(|delay| delay.as_millis())).collect();
            assert_eq!(delays, [Some(60), Some(180), Some(420), None, None]);
        }
        for reason in ["登录页使用 HTTP", "无法读取页面来源", "地址栏与页面不一致",
            "拒绝跨域或来源不明的嵌入登录页", "页面或嵌入页来源已变化"] {
            assert_eq!(detection_retry(reason, 0, true), None);
        }
    }

    #[test]
    fn transient_redraw_retries_are_bounded() {
        for reason in [probe::TIMEOUT,probe::STALE,target::DOCUMENT_PENDING] {
            assert!(probe_retry(reason, 0).is_some());
            assert!(probe_retry(reason, 3).is_none());
        }
        assert!(probe_retry("地址栏与页面不一致",0).is_none());
        assert!(probe_retry("无法读取页面来源",0).is_none());
        assert!(probe_retry("页面或嵌入页来源已变化",0).is_none());
        for reason in ["焦点不是标准编辑框", "输入焦点已变化"] {
            assert!(probe_retry(reason, 5).is_some());
            assert!(probe_retry(reason, 6).is_none());
        }
        for reason in [focus::SLOW,focus::BUSY] {
            assert!(probe_retry(reason,4).is_some());
            assert!(probe_retry(reason,5).is_none());
        }
    }

    #[test]
    fn screenshot_shortcuts_preserve_popup_but_editing_dismisses() {
        for key in [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_SNAPSHOT, VK_F12] {
            assert!(!is_edit_key(key.0, false, false));
        }
        assert!(!is_edit_key(0x53, true, false));
        assert!(!is_edit_key(0x41, true, true));
        assert!(is_edit_key(0x41, false, false));
        assert!(is_edit_key(0x56, true, true));
        assert!(is_edit_key(VK_BACK.0, false, false));
    }

    #[test]
    fn diagnostics_omit_private_url_parts_and_distinguish_sites() {
        let page = tauri::Url::parse("https://example.org:8443/private?token=abc#key").unwrap();
        let frame = tauri::Url::parse("https://login.example.org/private").unwrap();
        assert_eq!(diagnostic_site(&page, true), "example.org:8443");
        assert_eq!(diagnostic_site(&page, false).len(), 16);
        assert_ne!(
            diagnostic_site(&frame, false),
            diagnostic_site(&page, false)
        );
        let mut trace = Attempt::default();
        trace.record_site(&page, Some(&frame));
        assert!(trace.summary().contains("嵌入页="));
        assert!(!trace.summary().contains("private"));
        trace.record_site(&page, Some(&page));
        assert!(trace.frame.is_none());
    }

    #[test]
    fn diagnostics_only_merge_consecutive_repeats_within_one_second() {
        let mut log = Diagnostics::default();
        let now = Instant::now();
        assert!(log.should_log("a", now));
        assert!(!log.should_log("a", now + Duration::from_millis(999)));
        assert!(log.should_log("a", now + Duration::from_secs(1)));
        assert!(log.should_log("b", now + Duration::from_secs(1)));
    }

    #[test]
    fn signup_retry_does_not_extend_suppression_or_reopen_the_original_field() {
        let start = Instant::now();
        let first = signup_focus_retry(start, start).unwrap();
        assert_eq!(signup_focus_retry(start, start + Duration::from_millis(300)), Some(first));
        let last = signup_focus_retry(start, first).unwrap();
        assert!(last < start + Duration::from_secs(2));
        assert_eq!(signup_focus_retry(start, last), None);
        let mut recent = Some((start, 1));
        assert!(ignore_fill_focus(&mut recent, first, |field| *field == 1));
        assert!(!ignore_fill_focus(&mut recent, last, |field| *field == 2));
    }

    #[test]
    fn paired_fill_ignores_repeated_focus_until_leaving_the_form() {
        let filled = Instant::now();
        let mut recent = Some((filled, [1, 2]));
        let mut ignore = |ms, field| {
            ignore_fill_focus(&mut recent, filled + Duration::from_millis(ms), |inputs| {
                inputs.contains(&field)
            })
        };
        assert!(ignore(150, 1));
        assert!(ignore(300, 2));
        assert!(ignore(800, 2));
        assert!(!ignore(900, 3));
        assert!(!ignore(1000, 2));
    }

    #[test]
    fn next_login_step_and_later_refocus_still_show_suggestions() {
        let filled = Instant::now();
        let mut recent = Some((filled, 1));
        assert!(!ignore_fill_focus(&mut recent, filled, |input| *input == 2));
        recent = Some((filled, 2));
        assert!(!ignore_fill_focus(
            &mut recent,
            filled + Duration::from_secs(2),
            |_| true
        ));
        assert!(recent.is_none());
    }

    #[test]
    fn browser_unlock_only_returns_from_main_before_timeout() {
        let now = Instant::now();
        let request = UnlockRequest {
            started: now,
            browser: 1,
            pid: 2,
        };
        assert!(request.applies("main", now + Duration::from_secs(10)));
        assert!(!request.applies("quick-access", now));
        assert!(!request.applies("main", now + Duration::from_secs(300)));
    }

    #[test]
    fn cross_site_click_selects_once_and_enter_requires_a_selection() {
        let row = |kind: Match| Row {
            manual: false,
            related: false,
            usage: None,
            code_site: None,
            profile_fields: vec![],
            hosts: vec![],
            has_password: true,
            has_totp: false,
            follow_password: false,
            account_action: None,
            other_port: kind.other_port(),
            smart: matches!(kind, Match::Smart(_)),
            kind,
            cipher_id: String::new(),
            name: String::new(),
            username: String::new(),
        };
        let mut data = Suggestions {
            id: 3,
            site: "portal.example.org".into(),
            destination: Some("auth.example.net".into()),
            mode: "both",
            expanded: false,
            generation: 0,
            codes: vec![],
            paired: false,
            changing: false,
            code_hint: None,
            login_account: None,
            field_label: None,
            accounts: None,
            rows: vec![row(Match::Direct), row(Match::OuterPage)],
            selected: None,
        };
        assert_eq!(data.chosen_index(None), None);
        assert_eq!(data.chosen_index(Some(0)), Some(0));
        assert_eq!(data.chosen_index(Some(1)), Some(1));
        assert_eq!(data.chosen_index(Some(2)), None);
        data.selected = Some(1);
        assert_eq!(data.chosen_index(None), Some(1));
        assert_eq!(data.chosen_index(Some(0)), Some(0));
    }

    #[test]
    fn destination_shows_port_without_path_or_query() {
        let url = tauri::Url::parse("https://auth.example.net:8443/path?param=value").unwrap();
        assert_eq!(site_label(&url), "auth.example.net:8443");
    }

    #[test]
    fn only_display_fields_cross_the_webview_boundary() {
        let row = Row {
            cipher_id: "internal".into(),
            kind: Match::Direct,
            manual: false,
            related: false,
            usage: None,
            code_site: None,
            profile_fields: vec![],
            hosts: vec![],
            has_password: true,
            has_totp: false,
            follow_password: false,
            account_action: None,
            other_port: false,
            smart: false,
            name: "Example".into(),
            username: "user".into(),
        };
        assert_eq!(
            serde_json::to_value(row).unwrap(),
            serde_json::json!({"name": "Example", "username": "user", "otherPort": false, "smart": false, "manual":false, "related":false, "hosts":[], "hasPassword":true})
        );
    }

    #[test]
    fn popup_settings_survive_reload() {
        let path = std::env::temp_dir().join(format!("lw-popup-{}.db", uuid::Uuid::new_v4()));
        let state = AppState::new(path.clone());
        assert!(!state.browser_popup().show_locked);
        assert!(state.browser_popup().auto_totp);
        assert!(state.browser_popup().follow_password);
        state
            .set_browser_popup(BrowserPopupSettings {
                enabled: false,
                delay_ms: 0,
                max_rows: 99,
                follow_password: false,
                auto_totp: false,
                legacy_desktop_enabled: Some(false),
                excluded_apps: vec![" Test.EXE ".into(), "test.exe".into(), "D:/tools/demo.exe".into()],
                excluded_hosts: vec![" Login.Example.org ".into()],
                ..Default::default()
            })
            .unwrap();
        let saved = AppState::new(path.clone()).browser_popup();
        assert!(!saved.enabled);
        assert!(!saved.desktop_visual);
        assert_eq!(saved.excluded_apps, ["demo.exe", "test.exe"]);
        assert!(!saved.auto_totp);
        assert!(!saved.follow_password);
        assert_eq!((saved.delay_ms, saved.max_rows), (80, 8));
        assert_eq!(saved.excluded_hosts, ["login.example.org"]);
        std::fs::remove_file(path).unwrap();
    }
}

#[tauri::command]
pub async fn autofill_diagnostics(window: WebviewWindow) -> Result<Vec<(String, &'static str, &'static str)>, String> {
    use std::io::{Read, Seek, SeekFrom};
    if window.label() != "main" { return Err("仅限主窗口".into()); }
    let mut file = std::fs::File::open(crate::diag_log::main_log_path()).map_err(|_| "暂无日志")?;
    let size = file.metadata().map_err(|_| "无法获取日志大小")?.len();
    let start = size.saturating_sub(128 * 1024);
    file.seek(SeekFrom::Start(start)).map_err(|_| "无法定位日志")?;
    let mut bytes = Vec::new();
    file.take(size - start).read_to_end(&mut bytes).map_err(|_| "无法读取日志")?;
    Ok(diagnostic_events(&String::from_utf8_lossy(&bytes)))
}

pub(crate) fn diagnostic_events(log: &str) -> Vec<(String, &'static str, &'static str)> {
    let rules = [
        ("单框缺少验证器说明", "未确认验证码用途", "等待页面说明加载，再点击验证器输入框。"),
        ("邻近说明为其他验证方式", "其他验证方式", "短信、邮箱和恢复码不使用验证器动态码。"),
        ("动态码写入前校验取消", "动态码目标变化", "返回原登录页，确认验证码框仍为空。"),
        ("动态码中止", "动态码填入中断", "检查是否出现系统验证窗口，回到原页面核对已填位数。"),
        ("站点在排除列表中", "本站已排除", "检查浏览器自动填充的站点排除设置。"),
        ("密码库已锁定", "密码库锁定", "解锁后重新聚焦输入框。"),
        ("账号框建议已关闭", "账号建议已关闭", "检查浏览器账号建议开关。"),
        ("密码框建议已关闭", "密码建议已关闭", "检查浏览器密码建议开关。"),
        ("同账号有多个动态码", "存在多个动态码", "核对账号后手动选择。"),
        ("独立条目密码不同或为空", "动态码条目与登录不一致", "核对两个条目，确认无误后手动绑定。"),
        ("没有有效登录关联", "未关联本次登录", "从登录页重新选择账号，或手动选择动态码。"),
        ("动态码续填取消", "登录关联已失效", "确认没有切换站点、密码库或超时。"),
        ("自动设置=false", "自动续填已关闭", "在浏览器建议设置中开启动态码自动填充。"),
        ("自动待填=true", "动态码已关联", "正在核对输入框及有效期，请保持窗口在前台。"),
        ("验证器标识=false", "验证器用途不明确", "确认网站需要验证器动态码后，手动选择。"),
        ("自动待填=false", "动态码需要手选", "确认本次登录使用了已绑定动态码的账号，检查是否有多个匹配。"),
        ("已自动填入动态码", "动态码已自动填入", "请在网页确认验证结果。"),
        ("已点选填入动态码", "动态码已手动填入", "请在网页确认验证结果。"),
        ("未弹出，登录页使用 HTTP", "页面未使用 HTTPS", "请通过可信的 HTTPS 地址打开登录页。"),
        (target::DOCUMENT_PENDING, "页面来源暂不可读", "页面切换中，等待重新识别。"),
        ("未弹出，无法读取页面来源", "无法确认页面来源", "等待页面加载完成后重新点击登录框。"),
        ("未弹出，跨子域仅支持手动选择登录信息", "仅支持登录", "请在网站自己的页面注册或修改密码。"),
        ("未弹出，拒绝跨域或来源不明的嵌入登录页", "未通过页面来源校验", "登录框可能跨域或来源不明。请通过官方网站打开独立的 HTTPS 登录页。"),
        ("未弹出，输入焦点已变化", "输入焦点已变化", "重新点击登录框，等待建议出现。"),
        ("未弹出，识别超时", "识别超时", "等待自动重试。若后续没有显示记录，请重新聚焦输入框。"),
        ("未弹出，检测期间焦点已更新", "焦点发生变化", "请让目标窗口保持在前台。"),
        ("未弹出，刚填充或关闭", "重复提示已抑制", "若需重新填入，请稍后重新聚焦。"),
        ("未识别为登录账号或密码框", "字段用途不明确", "确认字段用途，或使用快捷填充。"),
        ("未弹出，焦点不是标准编辑框", "未定位到输入框", "点击可编辑的账号或密码框。"),
        ("填充失败", "填充被中止", "重新核对来源、窗口权限及输入焦点。"),
        ("已显示，模式=register", "密码建议已显示", "选择建议后核对实际填入结果。"),
        ("已显示，模式=", "建议已显示", "若看不到浮窗，请检查前台窗口是否变化。"),
    ];
    let mut rows = Vec::new();
    for line in log.lines().rev() {
        if !line.contains("[browser-popup]") && !line.contains("[desktop-popup]") { continue; }
        let Some(stamp) = line.get(1..20).filter(|s| s.bytes().all(|b| b.is_ascii_digit() || b"- :".contains(&b))) else { continue };
        if let Some(&(_, status, tip)) = rules.iter().find(|(key, ..)| line.contains(key)) {
            if rows.last().is_some_and(|(_, prev, _)| *prev == status) { continue; }
            rows.push((stamp.to_owned(), status, tip));
            if rows.len() == 20 { break; }
        }
    }
    rows
}

#[test]
fn diagnostics_only_returns_fixed_descriptions() {
    let log = "[2026-12-25 10:10:00.000] [INFO] [browser-popup] 站点=private.test 未弹出，识别超时";
    let events = diagnostic_events(&format!("{log}\n{log}"));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, "识别超时");
    assert!(!format!("{events:?}").contains("private"));
    let blocked = diagnostic_events("[2026-12-25 10:10:00.000] [INFO] [browser-popup] 站点=未知 未弹出，拒绝跨域或来源不明的嵌入登录页");
    assert_eq!(blocked[0].1, "未通过页面来源校验");
}

#[tauri::command]
pub async fn signup_preferences(
    window: WebviewWindow,
    state: tauri::State<'_, AppState>,
    prefs: Option<crate::state::SignupPrefs>,
) -> Result<crate::state::SignupPrefs, String> {
    if window.label() != "main" {
        return Err("请在主窗口设置".into());
    }
    let mut guard = state.session.lock().await;
    let session = guard.as_mut().ok_or("请先解锁")?;
    if let Some(mut value) = prefs {
        for (kind, list) in [
            ("email", &value.email),
            ("name", &value.name),
            ("phone", &value.phone),
        ] {
            if list.len() > 30 || list.iter().any(|v| !signup::valid(kind, v)) {
                return Err("请检查常用信息格式，每类最多 30 条".into());
            }
        }
        value.length = value.length.clamp(4, 32);
        let json = serde_json::to_string(&value).map_err(|e| e.to_string())?;
        let encrypted = litewarden_core::crypto::encrypt_string(&json, &session.user_key)
            .map_err(|e| e.to_string())?;
        state
            .open_store()?
            .set_setting(&session.signup_key(), &encrypted)
            .map_err(|e| e.to_string())?;
        session.signup_prefs = value.clone().into();
        session.signup_flow = None;
        drop(guard);
        settings_changed();
        Ok(value)
    } else {
        session.signup_preferences(&state).cloned()
    }
}
