pub(crate) mod desktop;
mod visual;
mod identity;
mod layout;
pub mod save;
mod search;
mod signup;
mod target;
pub(super) use target::{chromium_site, chromium_window};
pub(crate) use target::quick;
mod totp;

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
    Visual(Box<(litewarden_core::matcher::TargetWindowInfo,visual::Form)>),
    QuickStep(totp::QuickStep),
    Focus,
    Settings,
    Ready,
    Step(u32, bool),
    Generate(u32, litewarden_core::password_gen::PasswordOptions, bool),
    CustomPassword(u32),
    ApplySignup(u32, Option<zeroize::Zeroizing<String>>),
    Edited(u32),
    Account(u32, String),
    RenewSignup(u32),
    Review(u32),
    ManualSave(u32),
    DismissSave,
    Expand(u32),
    Collapse(u32),
    Choose(u32, Option<usize>, Option<FillMode>),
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
    password: Option<String>,
    options: Option<litewarden_core::password_gen::PasswordOptions>,
) {
    if window.label() != LABEL {
        return;
    }
    match action.as_str() {
        "ready" => post(Message::Ready),
        "close" => post(Message::Close(id)),
        "generate" => {
            options.is_some_and(|opts| post(Message::Generate(id, opts, index == Some(1))))
        }
        "renew-signup" => post(Message::RenewSignup(id)),
        "account" => account.is_some_and(|v| post(Message::Account(id, v))),
        "custom-password" => post(Message::CustomPassword(id)),
        "apply-signup" => post(Message::ApplySignup(id, password.map(zeroize::Zeroizing::new))),
        "manual-save" => post(Message::ManualSave(id)),
        "review" => post(Message::Review(id)),
        "expand" => post(Message::Expand(id)),
        "collapse" => post(Message::Collapse(id)),
        "choose" if index.is_some() => post(Message::Choose(id, index, mode)),
        _ => false,
    };
}

// 复用全局热键线程。普通输入只关闭建议，不记录按键，也不拦截浏览器快捷键。
pub(super) fn handle_key(key: u32, message: u32) -> bool {
    if message == WM_KEYUP || message == WM_SYSKEYUP {
        return key != 0
            && SWALLOWED
                .compare_exchange(key, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
    }
    if key == VK_ESCAPE.0 as u32 && save::escape() && post(Message::DismissSave) {
        SWALLOWED.store(key, Ordering::Relaxed);
        return true;
    }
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
            Message::Choose(id, None, None)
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
    SWALLOWED.store(key, Ordering::Relaxed);
    true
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
        post(Message::Focus);
        Ok(())
    }
}

#[derive(Clone, Serialize)]
struct Row {
    #[serde(skip)]
    cipher_id: String,
    #[serde(skip)]
    kind: Match,
    #[serde(rename = "otherPort")]
    other_port: bool,
    smart: bool,
    manual: bool,
    related: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<&'static str>,
    hosts: Vec<String>,
    #[serde(rename = "hasPassword")]
    has_password: bool,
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
    waiting: Option<usize>,
    paired: bool,
    changing: bool,
    field_label: Option<&'static str>,
    accounts: Option<signup::Accounts>,
    rows: Vec<Row>,
    selected: Option<usize>,
}

impl Suggestions {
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
    focus_gap: Option<Instant>,
    rect_gap: Option<Instant>,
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
        masked: Option<&Target>,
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
        let mut target = Target::capture(uia, hwnd, pid, trace, history)?;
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
        if target.kind == Field::Password
            && target.registration.is_none()
            && settings.username
            && let Err(reason) = target.pair_username(uia)
        {
            trace.pair_reason = Some(reason);
        }
        let mut accounts = None;
        let mut rows = Vec::new();
        let title = target.title_hint();
        let usage = if matches!(target.kind, Field::Username | Field::Password)
            && target.registration.is_none()
        {
            search::Usage::load(&state, &target)
        } else {
            search::Usage::default()
        };
        let guard = state.session.try_lock().map_err(|_| "密码库正在使用")?;
        let mut signup = signup::Signup::default();
        let mode = if let Some(session) = guard.as_ref() {
            if let Field::Identity(k) = target.kind {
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
                if let Some(draft) = previous
                    .iter()
                    .rev()
                    .find(|(old, _)| target.same_registration(uia, old))
                    .and_then(|(_, id)| session.registrations.iter().find(|r| &r.id == id))
                {
                    signup.draft_id = Some(draft.id.clone());
                    if draft.partial {
                        "partial"
                    } else {
                        "registered"
                    }
                } else {
                    "register"
                }
            } else if let Some(kind) = target.signup_account(uia) {
                accounts = Some(signup::Accounts::ranked(
                    kind,
                    session
                        .snapshot
                        .ciphers
                        .iter()
                        .filter(|c| !c.deleted && c.cipher_type == 1)
                        .filter_map(|c| c.username.as_deref()),
                    settings.max_rows,
                ));
                if kind == "email"
                    && let Some(a) = accounts.as_mut()
                {
                    for c in session
                        .snapshot
                        .ciphers
                        .iter()
                        .filter(|c| !c.deleted && c.cipher_type == 4)
                    {
                        if let Some(v) = c
                            .identity
                            .as_ref()
                            .and_then(|v| v.email.as_deref())
                            .map(str::trim)
                            && signup::valid("email", v)
                            && !a.values.iter().any(|(s, _)| s.eq_ignore_ascii_case(v))
                        {
                            a.values.push((v.to_owned(), 0));
                        }
                    }
                }
                "username"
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
                        let kind = match target.match_kind(c, &title) {
                            kind @ (None | Some(Match::Smart(_))) if target.kind != Field::Totp => {
                                if search::suggest_related(&target, c, usage.label(&c.id).is_some()) {
                                    Match::Manual
                                } else {
                                    kind?
                                }
                            }
                            kind => kind?,
                        };
                        Some((c, kind))
                    })
                    .filter(|(_, kind)| target.kind != Field::Totp || *kind == Match::Direct)
                    .collect();
                trace.matches = Some(candidates.len());
                trace.smart = candidates
                    .iter()
                    .filter(|(_, kind)| matches!(kind, Match::Smart(_)))
                    .count();
                candidates.sort_by_key(|(c, kind)| {
                    let depth = usize::from(*kind == Match::Manual);
                    (usage.rank(&c.id), search::search_rank(*kind, depth, c.favorite))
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
                            row.set_account_action(target.paired_username.as_deref());
                            row.usage = usage.label(&c.id);
                            row.related = row.manual;
                            row
                        }),
                );
                if target.kind == Field::Totp {
                    if rows.is_empty() {
                        return Err("当前 HTTPS 来源没有匹配的动态码");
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
        let layout = target.layout(uia);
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
            waiting: None,
            accounts,
            paired: target.registration_pair(),
            changing: target.changing(),
            field_label: if let Field::Identity(k) = target.kind {
                Some(k.label())
            } else {
                None
            },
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
            focus_gap: None,
            rect_gap: None,
        })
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
            input.write(&value).ok_or("浏览器拒绝写入身份字段")?;
            drop(guard);
            state.touch_activity();
            return Ok(());
        }
        let (first, both) = if self.data.mode == "old" {
            (Field::Password, false)
        } else {
            fill_plan(self.data.mode, mode, row).ok_or("条目与填充模式不兼容")?
        };
        let write = |kind| {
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
            let allowed = if row.manual {
                self.data.expanded
                    || (row.related
                        && search::suggest_related(&self.target, cipher, row.usage.is_some()))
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
            input.write(value).ok_or(if kind == Field::Username {
                "浏览器拒绝写入账号"
            } else {
                "浏览器拒绝写入密码"
            })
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

    let monitor = window
        .monitor_from_point(rect.left as f64, rect.top as f64)
        .ok()??;
    let area = monitor.work_area();
    let work = RECT {
        left: area.position.x,
        top: area.position.y,
        right: area.position.x + area.size.width as i32,
        bottom: area.position.y + area.size.height as i32,
    };
    let scale = |n: i32| (n as f64 * monitor.scale_factor()).round() as i32;
    let width = layout
        .width()
        .clamp(scale(264), scale(320))
        .min(area.size.width as i32);
    let expanded = data.expanded;
    let rows = max_rows.min(data.rows.len().max(1)) as i32;
    let host = data.destination.as_ref().unwrap_or(&data.site);
    let extra = if registration && !expanded {
        0
    } else if expanded || data.destination.is_some() {
        12 + 16 * host.len().div_ceil(16) as i32
    } else {
        0
    };
    let base = if matches!(data.mode, "identity" | "old" | "desktop") {
        48 + 46 * rows.min(5)
    } else if let Some(accounts) = data.accounts.as_ref().filter(|_| !expanded) {
        104 + 36 * accounts.values.len().min(5) as i32
    } else if data.mode == "totp" {
        42 + rows.min(4) * 54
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
    let height = scale(base + extra).min(area.size.height as i32);
    let min_height = if expanded { scale(150 + extra) } else { height };
    let gap = scale(8);
    let place = |w, h| layout.position(work, w, h, gap, scale(224));
    let hwnd = HWND(window.hwnd().ok()?.0);
    let anchored = if expanded {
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
    if !reposition {
        window.emit_to(LABEL, EVENT, &data).ok()?;
    }
    unsafe {
        // 无边框窗口仍可能保留系统边缘，按实际客户区校正缩放和偏移。
        let width = initial.right - initial.left;
        let height = initial.bottom - initial.top;
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            initial.left,
            initial.top,
            width,
            height,
            SWP_NOACTIVATE,
        )
        .ok()?;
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
    if reposition {
        return Some(());
    }
    SOURCE_HWND.store(source, Ordering::Release);
    ACTIVE_ID.store(data.id, Ordering::Relaxed);
    SELECTED.store(false, Ordering::Relaxed);
    ACTIVE_HWND.store(
        if expanded {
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
}

// SetValue 期间以及返回后，浏览器都可能异步发出多次焦点事件。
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

#[derive(Default)]
struct Attempt {
    site: Option<String>,
    frame: Option<String>,
    kind: Option<Field>,
    pair_reason: Option<&'static str>,
    matches: Option<usize>,
    smart: usize,
}

impl Attempt {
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

fn probe_retry(reason: &str, attempts: u8) -> Option<Duration> {
    if !transient_rect(reason) && !matches!(reason, "无法读取焦点控件" | "密码库正在使用") {
        return None;
    }
    [100, 220].get(attempts as usize).copied().map(Duration::from_millis)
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
    let mut desktop_panel = None;
    visual::start(app.clone());
    // 快捷窗关闭后的冷却期可能覆盖下一页唯一一次焦点事件，结束时补查一次。
    let mut quick_pending = false;
    let mut follow: Option<totp::Follow> = None;
    let mut watch: Option<save::Watch> = None;
    let mut manual: Option<save::ManualChange> = None;
    let mut change_source: Option<(Target, String, uuid::Uuid)> = None;
    let mut previous: Vec<(Target, String)> = Vec::new();
    // 显隐切换可能发生在生成草稿之前，只短暂保留最近一个已识别的单格注册控件。
    let mut masked_signup: Option<(Instant, Target)> = None;
    let mut recent: Option<(Instant, FilledInputs)> = None;
    let mut due: Option<Instant> = None;
    let mut retry: Option<(HWND, u32, u8)> = None;
    let mut serial = 0u32;
    let mut diagnostics = Diagnostics::default();
    let state = app.state::<AppState>();
    loop {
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
        if masked_signup.as_ref().is_some_and(|(at, t)| {
            !browser_enabled || at.elapsed() > Duration::from_secs(30)
                || unsafe { GetForegroundWindow() } != t.hwnd
        }) {
            masked_signup = None;
        }
        let enabled = ready && (settings.enabled || settings.desktop_enabled);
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
        if manual.as_mut().is_some_and(|m| {
            !browser_enabled || !settings.password || m.poll(&app, &state)
        }) {
            manual = None;
        }
        if let Some(w) = watch.as_mut() {
            if !browser_enabled || !previous.iter().any(|(_, id)| id == &w.id) {
                watch = None;
            } else if let Some((target, _)) = previous.iter().find(|(_, id)| id == &w.id)
                && w.poll(target)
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
        if follow
            .as_ref()
            .is_some_and(|f| !browser_enabled || save::active() || !f.still_active())
        {
            follow = None;
        }
        quick_pending &= follow.is_some();
        if due.is_none() {
            retry = None;
        }
        let wait = due
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(if active.is_some() || desktop_panel.is_some() || save::active() {
                Duration::from_millis(180)
            } else if manual.is_some() || watch.is_some() || follow.is_some() {
                Duration::from_millis(450)
            } else {
                Duration::from_secs(3)
            });
        let current = active.as_ref().map(|p| p.data.id);
        let message = rx.recv_timeout(wait);
        if desktop::Panel::handle(&mut desktop_panel, &mut recent, &message, &state, &uia, &window) {
            due = None;
            continue;
        }
        if let Ok(Message::Expand(id) | Message::Choose(id, Some(_), _)) = &message
            && current == Some(*id)
            && let Some(p) = active.as_ref()
            && let Err(reason) = p.prepare_click(&state, &uia)
        {
            crate::diag_log::warn("browser-popup", &format!("#{id} 点击取消：{reason}"));
            close(&window, &mut active);
            continue;
        }
        match message {
            Ok(Message::Visual(found)) => {
                if ready && active.is_none() && !quick::suppressed() && !save::active() {
                    due=None;
                    serial=serial.wrapping_add(1);
                    if let Some(panel)=desktop::Panel::from_visual(&state,&uia,&window,serial,*found){
                        desktop_panel=Some(panel);
                    }
                }
            }
            Ok(Message::Ready) => ready = true,
            Ok(Message::DismissSave) => save::check_foreground(&app, true),
            Ok(Message::QuickStep(step)) => {
                retry = None;
                close(&window, &mut active);
                search::remember_quick(&state, &step);
                follow = totp::Follow::after_quick(step, &state, &uia);
                quick_pending = follow.is_some();
                due = follow.as_ref().map(|_| Instant::now() + Duration::from_millis(650));
                if quick_pending {
                    crate::diag_log::debug("quick-access", "已关联下一步登录，等待密码或动态码");
                }
            }
            Ok(Message::Focus) if quick::suppressed() => {
                if !quick_pending {
                    due = None;
                    follow = None;
                }
                close(&window, &mut active);
            }
            Ok(Message::Focus) if enabled && !save::active() => {
                retry = None;
                if let Some(p) = active.as_mut() {
                    if p.poll_visibility(&state, &uia, &window).is_ok() {
                        due = None;
                        continue;
                    }
                    ACTIVE_HWND.store(0, Ordering::Release);
                }
                due = Some(Instant::now() + Duration::from_millis(state.browser_popup().delay_ms));
            }
            Ok(Message::Settings) => {
                if let Some(p) = close(&window, &mut active) {
                    log_close(&p, "设置变更");
                }
                follow = None;
                previous.clear();
                masked_signup = None;
                change_source = None;
                manual = None;
                recent = None;
                due = None;
            }
            Ok(Message::Generate(id, options, settings_open)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.data.expanded || p.data.mode != "register" || p.check_session(&state).is_err() {
                    continue;
                }
                p.signup.generate(options);
                p.data.generation = p.data.generation.wrapping_add(1);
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
            Ok(Message::RenewSignup(id)) if current == Some(id) => {
                let Some(p) = active.as_mut() else { continue };
                if p.signup.draft_id.is_none() || p.validate(&state, &uia).is_err() {
                    continue;
                }
                serial = serial.wrapping_add(1);
                p.data.id = serial;
                p.data.mode = "register";
                p.data.generation = 0;
                p.signup = signup::Signup::default();
                let _ = present(&window, p);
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
            Ok(Message::ApplySignup(id, password)) if current == Some(id) => {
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
                if p.apply_signup(&state, &uia, change_source.as_ref())
                    .is_none()
                {
                    crate::diag_log::warn("browser-popup", "注册表单或会话已变化，取消填入");
                    close(&window, &mut active);
                } else {
                    manual = None;
                    if let Some(id) = &p.signup.draft_id {
                        previous.retain(|(old, _)| !p.target.same_registration(&uia, old));
                        if previous.len() >= 16 {
                            previous.remove(0);
                        }
                        previous.push((p.target.clone(), id.clone()));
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
                    || p.data.mode == "locked"
                    || p.validate(&state, &uia).is_err()
                {
                    continue;
                }
                let owner = p.target.hwnd.0 as isize;
                let username = p.target.registration_username(&uia);
                let site = site_label(&p.target.input_page);
                let Ok(mut guard) = state.session.try_lock() else {
                    continue;
                };
                let Some(session) = guard.as_mut() else {
                    continue;
                };
                let username = p.resolve_username(&uia, session, change_source.as_ref(), username);
                let draft = uuid::Uuid::new_v4().to_string();
                manual = None;
                session.registrations.push(crate::state::RegistrationDraft {
                    id: draft.clone(),
                    site,
                    username,
                    password: Default::default(),
                    partial: false,
                    manual_change: p.target.changing(),
                    edit: None,
                });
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
                if matches!(p.target.kind, Field::Totp | Field::Identity(_))
                    || p.data.mode == "old"
                    || p.data.expanded
                    || p.data.mode == "locked"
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
                if !matches!(p.data.mode, "register" | "registered" | "partial" | "refused")
                    || p.data.expanded || p.target.old_field(&uia)
                {
                    continue;
                }
                // 用户在网页改写后，原草稿只供主动找回，不能再当作最终密码自动推荐。
                if p.signup.draft_id.is_some() {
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
                manual = Some(save::ManualChange {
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
                    && p.target
                        .checked_input(&uia, Field::Username)
                        .ok()
                        .and_then(|input| input.write(&value))
                        .is_some();
                if filled {
                    // 用户先生成密码、再选账号时，同步同一表单内尚未编辑的草稿。
                    if let Some((old, draft_id)) = previous
                        .iter()
                        .rev()
                        .find(|(old, _)| old.contains_account(&uia, &p.target))
                    {
                        let username = old.registration_username(&uia);
                        if !username.is_empty()
                            && let Ok(mut guard) = state.session.try_lock()
                            && let Some(session) = guard.as_mut()
                            && let Some(draft) = session
                                .registrations
                                .iter_mut()
                                .find(|d| &d.id == draft_id && d.edit.is_none())
                        {
                            draft.username = username;
                        }
                    }
                    state.touch_activity();
                    if let Some(p) = close(&window, &mut active) {
                        recent = Some((Instant::now(), p.target.into_filled_inputs(false)));
                    }
                } else {
                    close(&window, &mut active);
                    crate::diag_log::warn("browser-popup", "注册账号框已变化或不可写");
                }
            }
            Ok(Message::Choose(id, index, mode)) if current == Some(id) => {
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
                    p.request_code(i);
                    if p.tick_code(&state, &uia, &window).is_none() {
                        close(&window, &mut active);
                    }
                    continue;
                }
                follow = None;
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
                    if let Err(reason) = p.choose(&app, &uia, i, mode) {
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
                                    g.as_ref()?.session_id,
                                ))
                            });
                        } else if p.data.mode != "identity" {
                            p.remember_login(&state, i);
                            if !state.get_hide_on_blur() && matches!(p.data.mode, "username" | "password" | "both")
                                && let Some(qa) = app.get_webview_window("quick-access")
                                && qa.is_visible().unwrap_or(false)
                            {
                                let _ = qa.emit_to("quick-access", "quick-access-target-changed", ());
                            }
                            follow = totp::Follow::after_fill(&p, i, mode, &state);
                        }
                        crate::diag_log::info("browser-popup", &format!("#{id} 已完成填充"));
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
            Ok(Message::Choose(id, _, _)) => {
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
                        follow = None;
                    }
                    close(&window, &mut active);
                    continue;
                }
                if due.take().is_some() {
                    if let Some(p) = active.as_mut() {
                        let visible = if enabled {
                            p.poll_visibility(&state, &uia, &window)
                        } else {
                            Err("账号建议已关闭")
                        };
                        if let Err(reason) = visible {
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
                    let started = Instant::now();
                    let mut trace = Attempt::default();
                    if ignore_fill_focus(&mut recent, Instant::now(), |inputs| {
                        inputs.has_focus(&uia)
                    }) {
                        diagnostics.skipped(
                            serial,
                            &trace,
                            "刚填充或关闭，暂不重复提示",
                            started.elapsed(),
                        );
                        continue;
                    }
                    let pending_retry = retry.take();
                    let probe_next = std::mem::take(&mut quick_pending);
                    let Some((hwnd, pid)) = Target::browser_window(&uia) else {
                        follow = None;
                        if pending_retry.is_some() { continue; }
                        desktop_panel = desktop::Panel::open(&state, &uia, &window, serial);
                        continue;
                    };
                    if !browser_enabled || pending_retry.is_some_and(|(h, p, _)| (h, p) != (hwnd, pid)) {
                        continue;
                    }
                    // 仅重新探测，不重放用户点击、密码续填或动态码写入。
                    let masked = masked_signup.as_ref().map(|(_, t)| t);
                    let detected = Popup::new(&app, &uia, serial, hwnd, pid, &mut trace, &previous, masked)
                        .and_then(|mut p| {
                            p.check_session(&state)?;
                            p.target.refresh_display_rect(&uia)?;
                            if p.layout.needs_reposition(p.target.rect) {
                                p.layout = p.target.layout(&uia);
                                p.target.refresh_display_rect(&uia)?;
                            }
                            Ok(p)
                        });
                    if let Err(reason) = &detected {
                        let attempt = pending_retry.map_or(0, |(_, _, n)| n);
                        if let Some(delay) = probe_retry(reason, attempt) {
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
                            if p.target.kind == Field::Password
                                && let Some(mut pending) = follow.take_if(|f| f.password_pending())
                            {
                                match pending.fill_password(&p, &state, &uia) {
                                    Ok(has_totp) => {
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
                            }
                            present(&window, &p).ok_or("建议窗口定位或显示失败")?;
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
                            if p.data.mode == "register" && p.target.masked_single_signup() {
                                masked_signup = Some((Instant::now(), p.target.clone()));
                            }
                            active = Some(p);
                        }
                        Err(reason) => {
                            diagnostics.skipped(serial, &trace, reason, started.elapsed())
                        }
                    }
                } else if let Some(p) = active.as_mut() {
                    if let Err(reason) = p.poll_visibility(&state, &uia, &window) {
                        if p.data.expanded && unsafe { GetForegroundWindow() } == p.target.hwnd {
                            due = Some(Instant::now() + Duration::from_millis(p.settings.delay_ms));
                        }
                        log_close(p, reason);
                        close(&window, &mut active);
                    } else if let Some(p) = active.as_mut().filter(|p| p.data.mode == "totp" && p.rect_gap.is_none()) {
                        if p.tick_code(&state, &uia, &window).is_none() {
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
    save::init(&app);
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
            hosts: vec![],
            has_password: true,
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
            waiting: None,
            paired: false,
            changing: false,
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
            hosts: vec![],
            has_password: true,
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
        assert!(state.browser_popup().desktop_show_locked);
        assert!(state.browser_popup().auto_totp);
        assert!(state.browser_popup().follow_password);
        state
            .set_browser_popup(BrowserPopupSettings {
                enabled: false,
                delay_ms: 0,
                max_rows: 99,
                follow_password: false,
                auto_totp: false,
                desktop_enabled: false,
                desktop_show_locked: false,
                excluded_apps: vec![" Test.EXE ".into(), "test.exe".into(), "D:/tools/demo.exe".into()],
                excluded_hosts: vec![" Login.Example.org ".into()],
                ..Default::default()
            })
            .unwrap();
        let saved = AppState::new(path.clone()).browser_popup();
        assert!(!saved.enabled);
        assert!(!saved.desktop_enabled);
        assert!(!saved.desktop_show_locked);
        assert_eq!(saved.excluded_apps, ["demo.exe", "test.exe"]);
        assert!(!saved.auto_totp);
        assert!(!saved.follow_password);
        assert_eq!((saved.delay_ms, saved.max_rows), (80, 8));
        assert_eq!(saved.excluded_hosts, ["login.example.org"]);
        std::fs::remove_file(path).unwrap();
    }
}
