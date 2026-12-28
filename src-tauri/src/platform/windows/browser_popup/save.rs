use super::*;
use crate::state::{DraftSource, RegistrationDraft, RegistrationEdit, create_for_draft, perform_update_cipher};
use litewarden_core::models::{CipherWriteInput, VaultCipher};
use serde_json::{Value, json};
use tauri::Url;

pub(super) struct Watch {
    pub id: String,
    next: Instant,
    changed: bool,
}

impl Watch {
    pub fn new(id: String) -> Self {
        Self {
            id,
            next: Instant::now() + Duration::from_millis(600),
            changed: false,
        }
    }
    fn due(&mut self) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now() + Duration::from_millis(450);
        true
    }

    pub fn poll(&mut self, left: impl FnOnce() -> bool) -> bool {
        self.due() && self.observe(left())
    }

    pub(super) fn observe(&mut self, left: bool) -> bool {
        let stable = left && self.changed;
        self.changed = left;
        stable
    }
}

// 切窗后只跟踪草稿 ID 和来源窗口。登录提醒由 ManualReminder 自行复核。
pub(super) struct PausedReview {
    watch: Watch,
    owner: isize,
    expires: Instant,
}

impl PausedReview {
    pub(super) fn poll(&mut self, app: &AppHandle, state: &AppState, uia: &IUIAutomation) -> bool {
        if Instant::now() >= self.expires { return true; }
        if !self.watch.due() { return false; }
        let site = {
            let Ok(guard) = state.session.try_lock() else { return false };
            let Some(draft) = guard.as_ref().and_then(|s| {
                s.registrations.iter().find(|d| d.id == self.watch.id)
            }) else { return true };
            draft.site.clone()
        };
        let front = unsafe { GetForegroundWindow() };
        if front.0 as isize != self.owner { return false; }
        let Some(Some(url)) = target::web_site(uia, front) else { return false };
        if !review_origin(&url, &site) { return true; }
        offer(app, &self.watch.id, self.owner);
        active()
    }
}

fn review_origin(url: &str, site: &str) -> bool {
    origin(url).is_some_and(|value| value.strip_prefix("https://") == Some(site))
}

// 只保留表单引用和已有账号提示，不读取网页密码。表单消失也可能是用户取消。
pub(super) struct ManualReminder {
    pub login: Option<login::Login>,
    pub target: Target,
    pub session: uuid::Uuid,
    pub username: String,
    pub expires: Instant,
    pub watch: Watch,
}

fn compatible_account(previous: &str, current: &str) -> bool {
    previous.is_empty() || current.is_empty() || previous == current
}

// 只轮询前台窗口，后台保留各自的登录进度。
pub(super) fn select_window(
    slot: &mut Option<ManualReminder>, parked: &mut Vec<ManualReminder>, state: &AppState,
) {
    if active() { return; }
    let front = unsafe { GetForegroundWindow() };
    if slot.as_ref().is_some_and(|m| m.login.is_some() && m.target.hwnd != front)
        && let Some(mut m) = slot.take()
    {
        if let Some(l) = m.login.as_mut() { l.switch_window(true); }
        parked.retain(|other| other.target.hwnd != m.target.hwnd);
        parked.push(m);
    }
    if parked.is_empty() { return; }
    let Ok(guard) = state.session.try_lock() else { return };
    parked.retain(|m| {
        let keep = Instant::now() < m.expires && guard.as_ref().is_some_and(|s| s.session_id == m.session);
        if !keep && let Some(l) = &m.login { l.stop("后台跟踪过期或会话已结束"); }
        keep
    });
    if slot.is_none() && let Some(i) = parked.iter().position(|m| m.target.hwnd == front) {
        let m = parked.remove(i);
        if let Some(l) = &m.login { l.reactivate(&m.target); }
        *slot = Some(m);
    }
    if parked.len() > 6 { parked.remove(0); }
}

pub(super) fn track_login(
    slot: &mut Option<ManualReminder>, parked: &mut Vec<ManualReminder>,
    id: u32, input: &Target, uia: &IUIAutomation, state: &AppState,
) {
    let Some(target) = input.login_pair() else {
        login::log(id, "未启动：账号未配对、非同源或非普通登录");
        return;
    };
    let Some(session) = state.session.try_lock().ok()
        .and_then(|guard| guard.as_ref().map(|s| s.session_id)) else {
        login::log(id, "未启动：密码库忙或已锁定");
        return;
    };
    // 等待焦点事件时前台可能已变。绑定前先取回该窗口的进度，避免重复挂起。
    if unsafe { GetForegroundWindow() } != target.hwnd { return; }
    select_window(slot, parked, state);
    parked.retain(|other| other.target.hwnd != target.hwnd);
    let mut username = target.login_account().unwrap_or_default();
    let mut carry = false;
    let mut same_account = false;
    let mut expires = Instant::now() + Duration::from_secs(180);
    if let Some(old) = slot && let Some(login) = &old.login && login.offered {
        login.stop("重新进入登录表单，独立跟踪本次登录");
        // 已经编辑的草稿保留到用户处理，不能被下一次登录覆盖。
        if let Ok(mut guard) = state.session.try_lock()
            && let Some(s) = guard.as_mut().filter(|s| s.session_id == old.session)
        {
            let before = s.registrations.len();
            s.registrations.retain(|d| d.id != old.watch.id || !d.login_reminder || d.edit.is_some() || !d.password.is_empty());
            if before != s.registrations.len() { s.record_drafts(state); }
        }
        *slot = None;
    }
    if let Some(old) = slot && let Some(login) = &old.login
        && old.session == session && Instant::now() < old.expires
        && old.target.hwnd == target.hwnd
        && old.target.input_page.origin() == target.input_page.origin()
    {
        same_account = !username.is_empty() && old.username == username;
        let compatible = compatible_account(&old.username, &username);
        if compatible && username.is_empty() {
            username.clone_from(&old.username);
        }
        if compatible && old.target.same_login(uia, &target) {
            old.expires = expires.max(old.expires);
            old.username = username;
            old.watch.observe(false);
            login::log(id, "继续跟踪同一登录表单");
            return;
        }
        carry = compatible && login.has_edit();
        if carry { expires = old.expires; }
        login.stop(if compatible { "同源登录控件已替换，重新绑定" } else { "账号已更换，不沿用此前的编辑状态" });
    }
    let mut listener = login::Login::start(uia, id, &target);
    if carry {
        listener.resume_edit();
        if same_account && let Some(old) = slot.as_mut().and_then(|m| m.login.as_mut()) {
            listener.inherit_draft(old, &target);
        }
    }
    let id = listener.draft_id().map(str::to_owned).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    *slot = Some(ManualReminder {
        login: Some(listener), target, session, username,
        expires,
        watch: Watch::new(id),
    });
}

impl ManualReminder {
    pub(super) fn matches_entry(&self, popup: &Popup, uia: &IUIAutomation) -> bool {
        self.login.as_ref().is_some_and(|login| !login.offered)
            && self.target.same_login(uia, &popup.target)
            && popup.data.login_account.as_deref().is_some_and(|a| !a.trim().is_empty() && a == self.username)
    }

    pub(super) fn manual_draft(&mut self, input: &Target, uia: &IUIAutomation, session: uuid::Uuid)
        -> Option<(String, bool)>
    {
        let target = input.login_pair()?;
        if session != self.session || self.username.is_empty() || !self.target.same_login(uia, &target)
            || target.verify_account(uia, &self.username).is_err() {
            return None;
        }
        let login = self.login.as_mut()?;
        login.draft_id()?;
        Some(login.take_draft())
    }

    pub(super) fn fill_entry(
        &mut self, popup: &Popup, uia: &IUIAutomation, state: &AppState,
        secret: zeroize::Zeroizing<String>,
    ) -> Result<(), &'static str> {
        popup.check_session(state)?;
        if !self.matches_entry(popup, uia) || popup.target.login_pair().is_none() {
            return Err("原登录表单已变化");
        }
        popup.target.verify_account(uia, &self.username)?;
        let input = popup.target.checked_login_input(uia, Field::Password, None)?;
        let mut guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard.as_mut().filter(|s| s.session_id == self.session).ok_or("登录会话已变化")?;
        input.write(&secret).ok_or("浏览器拒绝写入密码")?;
        self.record_entry(&mut session.registrations, secret);
        session.record_drafts(state);
        drop(guard);
        // 新订阅只关心填入之后的修改，避免旧订阅的异步写入通知清掉本次密码。
        let mut login = login::Login::start(uia, popup.data.id, &self.target);
        login.filled(self.watch.id.clone(), &self.username);
        self.login = Some(login);
        // 旧监听可能与浮窗共用序号，其 Drop 会撤掉后备信号，替换后再启用。
        if let Some(login) = &self.login { login.reactivate(&self.target); }
        self.expires = Instant::now() + Duration::from_secs(300);
        self.watch.next = Instant::now();
        Ok(())
    }

    fn record_entry(&mut self, drafts: &mut Vec<RegistrationDraft>, secret: zeroize::Zeroizing<String>) {
        // 填入成功就发布到草稿页，手动保存和登录完成时核对同一份。不可覆盖已编辑草稿。
        if drafts.iter().any(|d| d.id == self.watch.id && d.edit.is_some()) {
            self.watch.id = uuid::Uuid::new_v4().to_string();
        }
        drafts.retain(|d| d.id != self.watch.id);
        drafts.push(RegistrationDraft {
            source: DraftSource::LoginEntry,
            alternate: None, id: self.watch.id.clone(), site: site_label(&self.target.input_page),
            username: self.username.clone(), password: secret, partial: false,
            manual_change: false, login_reminder: true, edit: None,
        });
    }

    pub(super) fn wake_login(&mut self) {
        if self.login.is_some() { self.watch.next = Instant::now(); }
    }

    pub fn poll(&mut self, app: &AppHandle, state: &AppState) -> bool {
        let owner = self.target.hwnd.0 as isize;
        let away = unsafe { GetForegroundWindow() }.0 as isize != owner;
        if let Some(login) = &mut self.login {
            if login.offered {
                if active() {
                    // 核对窗本身获得焦点时保持编辑。切窗由 check_foreground 暂存。
                    if !away && !CLOSING.load(Ordering::Acquire)
                        && self.watch.poll(|| login.pause_panel(&self.target))
                    {
                        close_panel(app, false, true);
                    }
                    return false;
                }
                let Ok(guard) = state.session.try_lock() else { return false };
                if !guard.as_ref().is_some_and(|s| s.session_id == self.session &&
                    s.registrations.iter().any(|d| d.id == self.watch.id && d.login_reminder)) {
                    login.stop("核对已结束，不再提示");
                    return true;
                }
            }
            if login.switch_window(away) { self.watch.next = Instant::now(); }
            if active() || Instant::now() >= self.expires {
                login.stop(if active() {
                    "已有核对窗口"
                } else { "跟踪超时" });
                return true;
            }
            // 右键菜单、输入法等临时窗口不应中断跟踪，也不能在其他窗口上提示。
            if away {
                self.watch.observe(false);
                if let Ok(guard) = state.session.try_lock()
                    && guard.as_ref().is_none_or(|s| s.session_id != self.session)
                {
                    login.stop("暂停期间已锁库或切换会话");
                    return true;
                }
                return false;
            }
        } else if Instant::now() >= self.expires || active() || away {
            return true;
        }
        let left = match &mut self.login {
            Some(login) => self.watch.due() && login.left(&self.target, &mut self.username, &mut self.expires),
            None => self.watch.poll(|| self.target.registration_left()),
        };

        let Ok(mut guard) = state.session.try_lock() else { return false };
        let Some(session) = guard.as_mut().filter(|s| s.session_id == self.session) else {
            if let Some(login) = &self.login { login.stop("已锁库或切换会话"); }
            return true;
        };
        if let Some(login) = &self.login && !login.offered {
            if let Some(id) = login.draft_id() {
                // 用户可能已从主窗口保存或丢弃，不能再次创建。
                if !session.registrations.iter().any(|d| d.id == id) { return true; }
            } else {
                let before = session.registrations.len();
                session.registrations.retain(|d| d.id != self.watch.id || d.edit.is_some());
                if before != session.registrations.len() { session.record_drafts(state); }
            }
        }
        if self.login.as_ref().is_some_and(login::Login::ended) { return true; }
        if !left { return false; }
        if unsafe { GetForegroundWindow() }.0 as isize != owner {
            self.watch.observe(false);
            return false;
        }
        if let Some(login) = &mut self.login && login.offered {
            drop(guard);
            login.stop("同源页面复核通过，恢复待核对窗口");
            offer(app, &self.watch.id, owner);
            return false;
        }
        let (draft_id, partial) = self.login.as_mut().map(login::Login::take_draft).unwrap_or_default();
        let existing = session.registrations.iter_mut().find(|d| d.id == draft_id);
        if let Some(login) = &self.login {
            let site = self.target.input_page.origin().ascii_serialization();
            let password = existing.as_ref().map_or("", |d| d.password.as_str());
            if let Some(reason) = skip_login_reminder(&session.snapshot.ciphers, &site, &self.username, password) {
                if existing.is_some_and(|d| d.edit.is_none()) { session.remove_registration(&draft_id); session.record_drafts(state); }
                login.stop(reason);
                return true;
            }
        }
        if let Some(draft) = existing {
            draft.partial |= partial;
        } else {
            session.registrations.push(RegistrationDraft {
                source: if self.login.is_some() { DraftSource::LoginReminder } else { DraftSource::PasswordChange },
                alternate: None, id: self.watch.id.clone(), site: site_label(&self.target.input_page),
                username: std::mem::take(&mut self.username), password: Default::default(),
                partial: false, manual_change: self.login.is_none(),
                login_reminder: self.login.is_some(), edit: None,
            });
        }
        session.record_drafts(state);
        drop(guard);
        if let Some(login) = &mut self.login {
            login.offered = true;
            login.stop("当前页复核通过，发起核对");
        }
        offer(app, &self.watch.id, owner);
        self.login.is_none()
    }
}

const PANEL: &str = "login-save";

// 显示用 Win32 的 SWP_SHOWWINDOW，隐藏也必须直接作用于同一个 HWND。
// WebView 的可见性缓存可能仍为 false，单独调用 hide 会留下空白的置顶窗口。
static OWNER: AtomicIsize = AtomicIsize::new(0);
static CLOSING: AtomicBool = AtomicBool::new(false);
// 首次创建时前端还没有注册事件，保留草稿 ID 到监听就绪。不传递密码。
static PENDING: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn take_pending() -> Option<String> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).take()
}

#[test]
fn first_offer_is_delivered_once_after_listener_is_ready() {
    *PENDING.lock().unwrap() = Some("fixture".to_owned());
    assert_eq!(take_pending().as_deref(), Some("fixture"));
    assert!(take_pending().is_none());
}

pub(super) fn active() -> bool {
    OWNER.load(Ordering::Acquire) != 0
}

pub(super) fn escape() -> bool {
    let owner = OWNER.load(Ordering::Acquire);
    owner != 0 && unsafe { GetForegroundWindow().0 as isize } == owner
}

fn hide_native(hwnd: HWND) -> Result<(), String> {
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
        if IsWindowVisible(hwnd).as_bool() {
            SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_HIDEWINDOW | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            )
            .map_err(|_| "无法隐藏保存浮窗")?;
        }
        if IsWindowVisible(hwnd).as_bool() {
            return Err("保存浮窗仍然可见".into());
        }
    }
    Ok(())
}

fn hide(panel: &WebviewWindow) -> Result<(), String> {
    hide_native(HWND(panel.hwnd().map_err(|_| "无法获取保存浮窗")?.0))?;
    take_pending();
    OWNER.store(0, Ordering::Release);
    super::super::webview_memory::defer(panel);
    Ok(())
}

fn belongs(front: isize, owner: isize, panel: isize) -> bool {
    front != 0 && (front == owner || front == panel)
}

pub(super) fn check_foreground(app: &AppHandle, dismiss: bool) {
    close_panel(app, dismiss, false);
}

fn close_panel(app: &AppHandle, dismiss: bool, force_pause: bool) {
    let owner = OWNER.load(Ordering::Acquire);
    if owner == 0 || CLOSING.load(Ordering::Acquire) {
        return;
    }
    let Some(panel) = app.get_webview_window(PANEL) else {
        return;
    };
    let Ok(hwnd) = panel.hwnd() else { return };
    let front = unsafe { GetForegroundWindow() };
    if !dismiss && !force_pause && belongs(front.0 as isize, owner, hwnd.0 as isize) {
        return;
    }
    if OWNER.load(Ordering::Acquire) != owner {
        return;
    }
    CLOSING.store(true, Ordering::Release);
    let _ = hide_native(HWND(hwnd.0));
    let _ = panel.emit_to(PANEL, if dismiss { "save-dismiss" } else { "save-pause" }, ());
    crate::diag_log::info(
        "browser-popup",
        if dismiss {
            "Esc 收起保存浮窗"
        } else if force_pause {
            "页面发生变化，暂停核对"
        } else {
            "离开来源窗口，收起保存浮窗"
        },
    );
}

fn init(app: &AppHandle) {
    let Ok(panel) =
        WebviewWindowBuilder::new(app, PANEL, tauri::WebviewUrl::App("index.html".into()))
            .title("LiteWarden 保存登录信息")
            .visible(false)
            .focused(false)
            .decorations(false)
            .resizable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .inner_size(408., 460.)
            .build()
    else {
        take_pending();
        OWNER.store(0, Ordering::Release);
        crate::diag_log::warn("browser-popup", "保存浮窗启动失败");
        return;
    };
    let w = panel.clone();
    panel.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let _ = w.emit_to(PANEL, "save-dismiss", ());
        }
    });
}

pub(super) fn offer(app: &AppHandle, id: &str, owner: isize) {
    if owner == 0 || unsafe { GetForegroundWindow().0 as isize } != owner || active() {
        return;
    }
    CLOSING.store(false, Ordering::Release);
    if OWNER
        .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.to_owned());
    if let Some(panel) = app.get_webview_window(PANEL) {
        super::super::webview_memory::wake(&panel);
        if panel.emit_to(PANEL, "save-offer", ()).is_err() {
            crate::diag_log::warn("login-save", "核对窗口消息发送失败");
            take_pending();
            OWNER.store(0, Ordering::Release);
        }
    } else {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || init(&app));
    }
    let id = id.to_owned();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        if pending.as_ref() == Some(&id) {
            *pending = None;
            OWNER.store(0, Ordering::Release);
            crate::diag_log::warn("login-save", "保存浮窗未就绪，已保留草稿");
        }
    });
}

// 固定在浏览器所在显示器的右上方，只有主动点击编辑时才由用户激活。
fn show(panel: &WebviewWindow, height: i32) -> Result<(), String> {
    unsafe {
        let mut rect = RECT::default();
        let _ = GetWindowRect(GetForegroundWindow(), &mut rect);
        let monitor = panel
            .monitor_from_point(
                ((rect.left + rect.right) / 2) as f64,
                ((rect.top + rect.bottom) / 2) as f64,
            )
            .ok()
            .flatten()
            .or_else(|| panel.primary_monitor().ok().flatten())
            .ok_or("无法定位显示器")?;
        let area = monitor.work_area();
        let px = |x: i32| (monitor.scale_factor() * x as f64).round() as i32;
        let width = px(408).min(area.size.width as i32);
        let height = px(height.clamp(190, 680)).min(area.size.height as i32);
        let left = area.position.x;
        let top = area.position.y;
        let x = (rect.right.min(left + area.size.width as i32) - width - px(20)).max(left);
        let y = (rect.top.max(top) + px(82)).min(top + area.size.height as i32 - height);
        let hwnd = HWND(panel.hwnd().map_err(|_| "浮窗已关闭")?.0);
        let flags = SWP_NOACTIVATE | SWP_SHOWWINDOW;
        let visible = IsWindowVisible(hwnd).as_bool();
        let (x, y) = if visible {
            let mut old = RECT::default();
            let _ = GetWindowRect(hwnd, &mut old);
            (
                old.left.clamp(left, left + area.size.width as i32 - width),
                old.top.clamp(top, top + area.size.height as i32 - height),
            )
        } else {
            (x, y)
        };
        let owner = OWNER.load(Ordering::Acquire);
        if owner == 0
            || CLOSING.load(Ordering::Acquire)
            || !belongs(GetForegroundWindow().0 as isize, owner, hwnd.0 as isize)
        {
            return Err("已离开来源窗口".into());
        }
        SetWindowPos(hwnd, HWND_TOPMOST, x, y, width, height, flags)
            .map_err(|_| "无法显示保存浮窗".to_owned())?;
        if !visible {
            crate::diag_log::debug("login-save", "核对窗口已显示");
        }
        Ok(())
    }
}

fn origin(uri: &str) -> Option<String> {
    let u = Url::parse(uri.trim()).ok()?;
    (u.scheme() == "https"
        && u.host().is_some()
        && u.username().is_empty()
        && u.password().is_none())
    .then(|| u.origin().ascii_serialization())
}

fn matches_login(c: &VaultCipher, site: &str, user: &str) -> bool {
    !user.trim().is_empty()
        && c.cipher_type == 1
        && !c.deleted
        && c.organization_id.is_none()
        && c.username.as_deref() == Some(user.trim())
        && c.uris.iter().any(|v| origin(v).as_deref() == Some(site))
}

// 邮箱域名大小写不影响提醒去重。保留本地部分大小写，绝不放宽更新目标匹配。
pub(super) fn reminder_user(user: &str) -> String {
    let user = user.trim();
    match user.split_once('@') {
        Some((local, domain)) if !local.is_empty() && domain.contains('.') && !domain.contains('@') =>
            format!("{local}@{}", domain.to_ascii_lowercase()),
        _ => user.to_owned(),
    }
}

// 只过滤普通登录的自动提醒。手动保存、注册、改密仍按原流程核对。
fn skip_login_reminder(
    ciphers: &[VaultCipher], site: &str, user: &str, password: &str,
) -> Option<&'static str> {
    let key = reminder_user(user);
    for c in ciphers {
        let Some(saved_user) = c.username.as_deref() else { continue };
        if reminder_user(saved_user) != key || !matches_login(c, site, saved_user) { continue; }
        let Some(saved) = c.password.as_deref().filter(|v| !v.is_empty()) else { continue };
        if password.is_empty() {
            return Some("已有同站账号，未取得可比密码，跳过自动更新提醒");
        }
        if saved == password {
            return Some("同站账号密码未变化，跳过自动更新提醒");
        }
    }
    None
}

// 来源和账号已由 matches_login 复核。
fn unchanged_login(current: &VaultCipher, edit: &RegistrationEdit) -> bool {
    current.password.as_deref() == Some(edit.password.as_str())
        && current.name == edit.name.trim()
        && current.folder_id == edit.folder_id
}

fn signup_field(email: &str, name: &str, primary: &str) -> Option<litewarden_core::models::VaultField> {
    let (label, value) = if primary == email { ("注册用户名", name) }
        else if primary == name { ("注册邮箱", email) } else { return None };
    Some(litewarden_core::models::VaultField { name: label.into(), value: value.into(), field_type: 0 })
}

#[test]
fn signup_secondary_follows_primary_only_for_the_original_pair() {
    let pair = |user| signup_field("a@example.org", "fox", user);
    assert_eq!(pair("fox").unwrap().value, "a@example.org");
    assert_eq!(pair("a@example.org").unwrap().value, "fox");
    assert!(pair("changed").is_none());
}

fn details(d: &RegistrationDraft) -> RegistrationEdit {
    d.edit.clone().unwrap_or_else(|| RegistrationEdit {
        name: d.site.trim_start_matches("www.").to_owned(),
        username: d.username.clone(),
        password: d.password.to_string(),
        uri: format!("https://{}", d.site),
        folder_id: None,
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    op: String,
    id: String,
    ids: Option<Vec<String>>,
    edit: Option<RegistrationEdit>,
    height: Option<i32>,
    uri: Option<String>,
    username: Option<String>,
    update: Option<String>,
    revision: Option<String>,
    separate: Option<bool>,
}

// 返回是否需要保留草稿。临时切窗可恢复，明确关闭后只保留已填写的草稿。
fn park_draft(draft: &mut RegistrationDraft, edit: Option<RegistrationEdit>, pause: bool) -> bool {
    if pause {
        draft.edit = edit;
        return true;
    }
    if (draft.manual_change || draft.login_reminder) && edit.as_ref().is_none_or(|e| e.password.is_empty()) {
        return false;
    }
    draft.login_reminder = false;
    draft.edit = edit;
    true
}

fn draft_summary(draft: &RegistrationDraft) -> Value {
    let edit = draft.edit.as_ref();
    json!({
        "id": draft.id,
        "source": draft.source,
        "site": draft.site,
        "username": edit.map_or(&draft.username, |e| &e.username),
        "hasPassword": edit.map_or_else(|| !draft.password.is_empty(), |e| !e.password.is_empty()),
        "partial": draft.partial,
    })
}

fn main_draft_op(op: &str) -> bool {
    matches!(op, "list" | "load" | "lookup" | "stash" | "discard" | "clear" | "save")
}

#[tauri::command]
pub async fn login_save(
    window: WebviewWindow,
    state: tauri::State<'_, AppState>,
    request: Request,
) -> Result<Value, String> {
    let Request {
        op,
        id,
        ids,
        edit,
        height,
        uri,
        username,
        update,
        revision,
        separate,
    } = request;
    if window.label() == "quick-access" && op == "open" {
        offer(
            window.app_handle(),
            &id,
            window.hwnd().map_err(|_| "快捷浮窗已关闭")?.0 as isize,
        );
        return Ok(Value::Null);
    }
    let embedded = window.label() == "main";
    if window.label() != PANEL && !(embedded && main_draft_op(&op)) {
        return Err("此窗口不能执行该草稿操作".into());
    }
    if op == "pending" {
        return Ok(json!(take_pending()));
    }
    if op == "hide" {
        hide(&window)?;
        return Ok(Value::Null);
    }
    // 云端写入期间会释放会话锁，避免主窗口和浮窗重复提交或同时丢弃。
    static WRITE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _write = if matches!(op.as_str(), "save" | "discard" | "clear" | "stash") {
        Some(WRITE.try_lock().map_err(|_| "正在处理草稿，请稍后重试")?)
    } else { None };
    let mut guard = state.session.lock().await;
    let session = guard.as_mut().ok_or("密码库已锁定")?;
    if embedded && op == "list" {
        let warning = session.draft_warning(&state);
        let rows: Vec<_> = session.registrations.iter().rev().map(draft_summary).collect();
        return Ok(json!({ "rows": rows, "warning": warning }));
    }
    if embedded && active() && matches!(op.as_str(), "save" | "discard" | "clear" | "stash") {
        return Err("请先关闭正在核对的保存浮窗，再重试".into());
    }
    if embedded && matches!(op.as_str(), "discard" | "clear") {
        if op == "clear" {
            session.discard_drafts(&state, &ids.ok_or("缺少待清理草稿")?, true)?;
        } else {
            session.discard_drafts(&state, &[id], false)?;
        }
        drop(guard);
        let _ = window.emit_to("quick-access", "registration-saved", ());
        return Ok(Value::Null);
    }
    let draft = session
        .registrations
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or("草稿已失效")?;
    match op.as_str() {
        "show" => {
            drop(guard);
            show(&window, height.unwrap_or(240)).inspect_err(|_| {
                crate::diag_log::warn("login-save", "保存窗口显示失败");
            })?;
            return Ok(Value::Null);
        }
        "load" => {
            // 仅列出原始站点可更新的个人账号，保存时仍按账号、来源和版本复核。
            let site = origin(&format!("https://{}", draft.site));
            let users: std::collections::BTreeSet<_> = session.snapshot.ciphers.iter()
                .filter_map(|c| {
                    let user = c.username.as_deref()?;
                    matches_login(c, site.as_deref()?, user).then_some(user)
                })
                .collect();
            return Ok(json!({"source": draft.source, "signupAccounts": draft.alternate.as_ref().map(|other| [&draft.username, other]), "edit": details(draft), "partial": draft.partial, "manualChange": draft.manual_change,
            "loginReminder": draft.login_reminder, "users": users, "originalOrigin": site,
            "account": session.meta.email, "folders": session.snapshot.folders, "edited": draft.edit.is_some()}));
        }
        "lookup" => {
            let site = origin(&uri.unwrap_or_default()).ok_or("请输入有效的 HTTPS 网址")?;
            let user = username.unwrap_or_default();
            let found: Vec<_> = session.snapshot.ciphers.iter().filter(|c| matches_login(c, &site, &user))
                .map(|c| json!({"id": c.id,"name": c.name,"folderId":c.folder_id,"revision": c.revision_date})).collect();
            return Ok(json!(found));
        }
        "stash" if embedded => {
            draft.edit = Some(edit.ok_or("缺少草稿内容")?);
            session.persist_drafts(&state)?;
            return Ok(Value::Null);
        }
        "park" | "pause" => {
            let pause = op == "pause";
            if draft.login_reminder {
                crate::diag_log::info("login-save", if pause {
                    "暂存待核对内容，返回原站后重新检查"
                } else {
                    "用户已关闭核对，结束本次提醒"
                });
            }
            let owner = OWNER.load(Ordering::Acquire);
            let resume = pause && !draft.login_reminder && owner != 0
                && window.app_handle().get_webview_window("quick-access")
                    .and_then(|w| w.hwnd().ok()).is_none_or(|hwnd| hwnd.0 as isize != owner);
            if !park_draft(draft, edit, pause) {
                session.remove_registration(&id);
            }
            session.persist_drafts(&state)?;
            drop(guard);
            hide(&window)?;
            if resume {
                post(Message::ResumeReview(PausedReview {
                    watch: Watch::new(id),
                    owner,
                    expires: Instant::now() + Duration::from_secs(300),
                }));
            }
            return Ok(Value::Null);
        }
        "save" => (),
        _ => return Err("未知操作".into()),
    }
    let e = edit.ok_or("缺少登录信息")?;
    let site = origin(&e.uri).ok_or("请输入有效的 HTTPS 网址")?;
    if e.name.trim().is_empty() || e.username.trim().is_empty() || e.password.is_empty() {
        return Err("请填写名称、账号和密码".into());
    }
    if e.folder_id
        .as_ref()
        .is_some_and(|f| !session.snapshot.folders.iter().any(|item| &item.id == f))
    {
        return Err("分组已变化，请重新选择".into());
    }
    let mut matches = session
        .snapshot
        .ciphers
        .iter()
        .filter(|c| matches_login(c, &site, &e.username));
    if let Some(key) = &update {
        let current = matches
            .find(|c| &c.id == key)
            .ok_or("匹配已变化，请重新核对")?;
        if revision.is_none() || current.revision_date != revision {
            return Err("条目已变化，请同步后再试".into());
        }
        if draft.login_reminder && unchanged_login(current, &e) {
            session.remove_registration(&id);
            session.persist_drafts(&state)?;
            drop(guard);
            let _ = window.emit_to("quick-access", "registration-saved", ());
            if !embedded { hide(&window)?; }
            return Ok(Value::Null);
        }
    } else if matches.next().is_some() && separate != Some(true) {
        return Err("已有匹配条目，请重新选择".into());
    }
    let mut fields = Vec::new();
    if let Some(other) = &draft.alternate && origin(&format!("https://{}", draft.site)).as_ref() == Some(&site) {
        if let Some(field) = signup_field(&draft.username, other, e.username.trim()) {
            let exists = session.snapshot.ciphers.iter().find(|c| Some(&c.id) == update.as_ref())
                .is_some_and(|c| c.fields.iter().any(|f| f.name == field.name && f.value == field.value));
            if !exists { fields.push(field); }
        }
    }
    let input = CipherWriteInput {
        cipher_type: 1,
        name: e.name.trim().to_owned(),
        folder_id: e.folder_id.clone(),
        username: Some(e.username.trim().to_owned()),
        password: Some(e.password.clone()),
        uris: vec![e.uri.trim().to_owned()],
        uri_entries: None,
        notes: None,
        favorite: false,
        fields,
        totp_secret: None,
        card: None,
        identity: None,
    };
    draft.edit = Some(e);
    drop(guard);
    state.touch_activity();
    let snapshot = if let Some(key) = update {
        perform_update_cipher(
            &state,
            key,
            input,
            revision.as_deref().ok_or("缺少版本")?,
            Some(&id),
        )
        .await?
    } else {
        create_for_draft(&state, input, Some(&id)).await?.snapshot
    };
    let mut guard = state.session.lock().await;
    if let Some(s) = guard.as_mut()
        && s.registrations.iter().any(|r| r.id == id)
    {
        s.remove_registration(&id);
        s.record_drafts(&state);
        let _ = window.emit_to("main", "vault-synced", &snapshot);
        let _ = window.emit_to("quick-access", "registration-saved", ());
    }
    drop(guard);
    if !embedded { hide(&window)?; }
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "独立 Chrome LW-Reveal-83 测试页，虚构账号和密码，不提交登录"]
    fn live_entry_manual_save() {
        use windows::Win32::System::Com::*;
        let raw: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let hwnd = HWND(raw as _);
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap() };
        assert_eq!(unsafe { GetForegroundWindow() }, hwnd);
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let pid = unsafe { uia.ElementFromHandle(hwnd).unwrap().CurrentProcessId().unwrap() } as u32;
        let capture = || {
            let mut t = Target::capture(&uia, hwnd, pid, &mut Default::default(),
                std::iter::empty(), None, None).unwrap();
            assert_eq!(t.page.as_str(), "https://lw-reveal.test/login");
            assert_eq!(t.input_page, t.page);
            t.pair_username(&uia).unwrap();
            t.verify_account(&uia, "demo-user").unwrap();
            t
        };
        let target = capture();
        let session = uuid::Uuid::new_v4();
        let mut tracker = ManualReminder {
            login: None, target, session, username: "demo-user".into(),
            expires: Instant::now() + Duration::from_secs(180), watch: Watch::new("fixture".into()),
        };
        let mut drafts = Vec::new();
        for value in ["Test-Entry-1!", "Test-Entry-2!"] {
            tracker.target.checked_login_input(&uia, Field::Password, None).unwrap().write(value).unwrap();
            tracker.record_entry(&mut drafts, value.to_string().into());
            let mut login = login::Login::start(&uia, 1, &tracker.target);
            login.filled(tracker.watch.id.clone(), &tracker.username);
            tracker.login = Some(login);
            assert_eq!(drafts.len(), 1);
            assert_eq!(draft_summary(&drafts[0])["hasPassword"], true);
        }
        let reopened = capture();
        assert!(tracker.manual_draft(&reopened, &uia, uuid::Uuid::new_v4()).is_none());
        let (id, _) = tracker.manual_draft(&reopened, &uia, session).unwrap();
        assert_eq!(id, drafts[0].id);
        assert_eq!(details(&drafts[0]).password, "Test-Entry-2!");
        assert!(tracker.manual_draft(&reopened, &uia, session).is_none());
    }

    #[test]
    fn main_draft_list_omits_secrets_and_rejects_window_commands() {
        let mut draft = RegistrationDraft {
            source: DraftSource::LoginEntry,
            alternate: None, id: "one".into(), site: "example.test".into(),
            username: "before".into(), password: "fixture".to_string().into(),
            partial: false, manual_change: false, login_reminder: false, edit: None,
        };
        assert_eq!(draft_summary(&draft), json!({
            "id": "one", "source": "loginEntry", "site": "example.test", "username": "before",
            "hasPassword": true, "partial": false
        }));
        let mut edit = details(&draft);
        edit.username = "after".into();
        edit.password.clear();
        draft.edit = Some(edit);
        assert_eq!(draft_summary(&draft)["username"], "after");
        assert_eq!(draft_summary(&draft)["hasPassword"], false);
        for op in ["show", "hide", "park", "pause", "pending", "open"] {
            assert!(!main_draft_op(op));
        }
    }

    #[test]
    fn explicit_entry_keeps_password_through_review_pause() {
        let mut draft = RegistrationDraft {
            source: DraftSource::LoginEntry,
            alternate: None,
            id: "test".into(), site: "example.test".into(), username: "demo".into(),
            password: zeroize::Zeroizing::new(" test value ".into()), partial: false,
            manual_change: false, login_reminder: true, edit: None,
        };
        let edit = details(&draft);
        assert_eq!(edit.uri, "https://example.test");
        assert!(park_draft(&mut draft, Some(edit), true));
        assert_eq!(details(&draft).password, " test value ");
        assert!(draft.login_reminder);
    }

    #[test]
    fn pause_keeps_empty_review_but_explicit_close_never_reoffers() {
        let mut draft = RegistrationDraft {
            source: DraftSource::LoginEntry,
            alternate: None,
            id: "test".into(), site: "example.test".into(), username: "demo".into(),
            password: Default::default(), partial: false, manual_change: false,
            login_reminder: true, edit: None,
        };
        let edit = details(&draft);
        assert!(park_draft(&mut draft, Some(edit.clone()), true));
        assert!(draft.login_reminder);
        assert!(!park_draft(&mut draft, Some(edit.clone()), false));
        let mut filled = edit;
        filled.password = "test-only".into();
        assert!(park_draft(&mut draft, Some(filled), false));
        assert!(!draft.login_reminder);
    }

    #[test]
    fn rebuilding_form_allows_transient_empty_but_not_another_account() {
        assert!(compatible_account("a", ""));
        assert!(compatible_account("", "a"));
        assert!(compatible_account("a", "a"));
        assert!(!compatible_account("a", "A"));
        assert!(!compatible_account("a", "b"));
    }

    #[test]
    fn update_reminder_requires_two_consecutive_absences() {
        let mut watch = Watch::new("demo".into());
        for left in [false, true, false, true] {
            assert!(!watch.observe(left));
        }
        assert!(watch.observe(true));
    }

    #[test]
    #[ignore = "需要独立前台浏览器和 LW_REVIEW_HWND、LW_REVIEW_SITE"]
    fn live_review_origin() {
        use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
        let owner: isize = std::env::var("LW_REVIEW_HWND").unwrap().parse().unwrap();
        let site = std::env::var("LW_REVIEW_SITE").unwrap();
        let front = unsafe { GetForegroundWindow() };
        assert_eq!(front.0 as isize, owner);
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap() };
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let url = target::web_site(&uia, front).flatten().expect("未核实当前网页");
        assert!(review_origin(&url, &site));
        assert!(!review_origin(&url, "unrelated.invalid"));
        drop(uia);
        unsafe { CoUninitialize() };
    }

    #[test]
    fn paused_review_requires_original_https_origin() {
        assert!(review_origin("https://example.org/done", "example.org"));
        for other in ["http://example.org", "https://example.org:8443", "https://example.org.evil.test", "https://other.example.org"] {
            assert!(!review_origin(other, "example.org"));
        }
    }

    #[test]
    fn only_owner_and_its_save_panel_keep_the_prompt() {
        assert!(belongs(1, 1, 2));
        assert!(belongs(2, 1, 2));
        assert!(!belongs(3, 1, 2));
        assert!(!belongs(0, 1, 2));
    }

    #[test]
    #[ignore = "需要 Windows 桌面会话"]
    fn native_hide_after_nonactivating_show() {
        use windows::core::w;
        unsafe {
            let hwnd = CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                w!("STATIC"),
                w!(""),
                WS_POPUP,
                -32000,
                -32000,
                1,
                1,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            for _ in 0..3 {
                SetWindowPos(
                    hwnd,
                    None,
                    -32000,
                    -32000,
                    1,
                    1,
                    SWP_SHOWWINDOW | SWP_NOACTIVATE | SWP_NOZORDER,
                )
                .unwrap();
                assert!(IsWindowVisible(hwnd).as_bool());
                hide_native(hwnd).unwrap();
                assert!(!IsWindowVisible(hwnd).as_bool());
            }
            DestroyWindow(hwnd).unwrap();
        }
    }

    #[test]
    fn reminder_normalizes_only_email_domain() {
        assert_eq!(reminder_user("Demo@EXAMPLE.org"), reminder_user("Demo@example.org"));
        assert_ne!(reminder_user("Demo@example.org"), reminder_user("demo@example.org"));
        assert_ne!(reminder_user("Demo"), reminder_user("demo"));
    }

    #[test]
    fn match_only_live_personal_login_on_exact_account() {
        let mut c: VaultCipher = serde_json::from_value(json!({
            "id":"id", "name":"test", "cipherType":1, "username":"Demo",
            "uris":["https://example.test/login"], "favorite":false, "deleted":false,
            "hasTotp":false, "desktopRules":[], "fields":[], "passkeys":[]
        }))
        .unwrap();
        c.password = Some("example".into());
        let saved = std::slice::from_ref(&c);
        let site = "https://example.test";
        assert!(skip_login_reminder(saved, site, "Demo", "").is_some());
        assert!(skip_login_reminder(saved, site, "Demo", "example").is_some());
        assert!(skip_login_reminder(saved, site, "Demo", "changed").is_none());
        assert!(skip_login_reminder(saved, site, "new", "").is_none());
        assert!(skip_login_reminder(saved, "https://other.test", "Demo", "").is_none());
        let mut edit = RegistrationEdit {
            name: c.name.clone(),
            username: "Demo".into(),
            uri: c.uris[0].clone(),
            password: "example".into(),
            folder_id: None,
        };
        assert!(unchanged_login(&c, &edit));
        edit.folder_id = Some("new".into());
        assert!(!unchanged_login(&c, &edit));
        edit.folder_id = None;
        edit.password = "different".into();
        assert!(!unchanged_login(&c, &edit));
        let valid = |c: &VaultCipher| matches_login(c, "https://example.test", "Demo");
        assert!(valid(&c));
        assert!(!matches_login(&c, "https://example.test", "demo"));
        assert!(!matches_login(&c, "https://example.test", ""));
        assert!(!matches_login(&c, "https://example.test:8443", "Demo"));
        c.deleted = true;
        assert!(!valid(&c));
        c.deleted = false;
        c.organization_id = Some("org".into());
        assert!(!valid(&c));
    }

    #[test]
    fn exact_https_origins_only() {
        assert_eq!(
            origin("https://Example.test:443/signup?x=2"),
            origin("https://example.test")
        );
        assert_ne!(
            origin("https://a.example.test"),
            origin("https://example.test")
        );
        assert_ne!(
            origin("https://example.test:8443"),
            origin("https://example.test")
        );
        assert!(origin("https://user@example.test").is_none());
        assert!(origin("http://example.test").is_none());
    }
}
