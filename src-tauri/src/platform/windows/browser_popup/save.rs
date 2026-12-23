use super::*;
use crate::state::{RegistrationDraft, RegistrationEdit, create_for_draft, update_for_draft};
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
    pub fn poll(&mut self, target: &Target) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now() + Duration::from_millis(450);
        self.observe(target.registration_left())
    }

    fn observe(&mut self, left: bool) -> bool {
        let stable = left && self.changed;
        self.changed = left;
        stable
    }
}

// 只保留表单引用和已有账号提示，不读取网页密码。表单消失也可能是用户取消。
pub(super) struct ManualChange {
    pub target: Target,
    pub session: uuid::Uuid,
    pub username: String,
    pub expires: Instant,
    pub watch: Watch,
}

impl ManualChange {
    pub fn poll(&mut self, app: &AppHandle, state: &AppState) -> bool {
        let owner = self.target.hwnd.0 as isize;
        if Instant::now() >= self.expires || active() || unsafe { GetForegroundWindow() }.0 as isize != owner {
            return true;
        }
        let left = self.watch.poll(&self.target);
        let Ok(mut guard) = state.session.try_lock() else { return false };
        let Some(session) = guard.as_mut().filter(|s| s.session_id == self.session) else {
            return true;
        };
        if !left { return false; }
        session.registrations.push(RegistrationDraft {
            id: self.watch.id.clone(),
            site: site_label(&self.target.input_page),
            username: std::mem::take(&mut self.username),
            password: Default::default(),
            partial: false,
            manual_change: true,
            edit: None,
        });
        drop(guard);
        offer(app, &self.watch.id, owner);
        true
    }
}

const PANEL: &str = "login-save";

// 显示用 Win32 的 SWP_SHOWWINDOW，隐藏也必须直接作用于同一个 HWND。
// WebView 的可见性缓存可能仍为 false，单独调用 hide 会留下空白的置顶窗口。
static OWNER: AtomicIsize = AtomicIsize::new(0);
static CLOSING: AtomicBool = AtomicBool::new(false);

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
    OWNER.store(0, Ordering::Release);
    Ok(())
}

fn belongs(front: isize, owner: isize, panel: isize) -> bool {
    front != 0 && (front == owner || front == panel)
}

pub(super) fn check_foreground(app: &AppHandle, dismiss: bool) {
    let owner = OWNER.load(Ordering::Acquire);
    if owner == 0 || CLOSING.load(Ordering::Acquire) {
        return;
    }
    let Some(panel) = app.get_webview_window(PANEL) else {
        return;
    };
    let Ok(hwnd) = panel.hwnd() else { return };
    let front = unsafe { GetForegroundWindow() };
    if !dismiss && belongs(front.0 as isize, owner, hwnd.0 as isize) {
        return;
    }
    if OWNER.load(Ordering::Acquire) != owner {
        return;
    }
    CLOSING.store(true, Ordering::Release);
    let _ = hide_native(HWND(hwnd.0));
    let _ = panel.emit_to(PANEL, "save-dismiss", ());
    crate::diag_log::info(
        "browser-popup",
        if dismiss {
            "Esc 收起保存浮窗"
        } else {
            "离开来源窗口，收起保存浮窗"
        },
    );
}

pub(super) fn init(app: &AppHandle) {
    let Ok(panel) =
        WebviewWindowBuilder::new(app, PANEL, tauri::WebviewUrl::App("index.html".into()))
            .title("LiteWarden 保存登录信息")
            .visible(false)
            .focused(false)
            .decorations(false)
            .resizable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .inner_size(384., 242.)
            .build()
    else {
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
    if app.emit_to(PANEL, "save-offer", id).is_err() {
        OWNER.store(0, Ordering::Release);
    }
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
        let width = px(390).min(area.size.width as i32);
        let height = px(height.clamp(190, 590)).min(area.size.height as i32);
        let left = area.position.x;
        let top = area.position.y;
        let x = (rect.right.min(left + area.size.width as i32) - width - px(20)).max(left);
        let y = (rect.top.max(top) + px(82)).min(top + area.size.height as i32 - height);
        let hwnd = HWND(panel.hwnd().map_err(|_| "浮窗已关闭")?.0);
        let flags = SWP_NOACTIVATE | SWP_SHOWWINDOW;
        let (x, y) = if IsWindowVisible(hwnd).as_bool() {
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
            .map_err(|_| "无法显示保存浮窗".to_owned())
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
    edit: Option<RegistrationEdit>,
    height: Option<i32>,
    uri: Option<String>,
    username: Option<String>,
    update: Option<String>,
    revision: Option<String>,
    separate: Option<bool>,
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
    if window.label() != PANEL {
        return Err("仅限保存浮窗".into());
    }
    if op == "hide" {
        hide(&window)?;
        return Ok(Value::Null);
    }
    let mut guard = state.session.lock().await;
    let session = guard.as_mut().ok_or("密码库已锁定")?;
    let draft = session
        .registrations
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or("草稿已失效")?;
    match op.as_str() {
        "show" => {
            drop(guard);
            show(&window, height.unwrap_or(240))?;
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
            return Ok(json!({"edit": details(draft), "partial": draft.partial, "manualChange": draft.manual_change,
            "users": users, "originalOrigin": site,
            "account": session.meta.email, "folders": session.snapshot.folders, "edited": draft.edit.is_some()}));
        }
        "lookup" => {
            let site = origin(&uri.unwrap_or_default()).ok_or("请输入有效的 HTTPS 网址")?;
            let user = username.unwrap_or_default();
            let found: Vec<_> = session.snapshot.ciphers.iter().filter(|c| matches_login(c, &site, &user))
                .map(|c| json!({"id": c.id,"name": c.name,"folderId":c.folder_id,"revision": c.revision_date})).collect();
            return Ok(json!(found));
        }
        "park" => {
            if draft.manual_change && edit.as_ref().is_none_or(|e| e.password.is_empty()) {
                session.registrations.retain(|r| r.id != id);
            } else {
                draft.edit = edit;
            }
            drop(guard);
            hide(&window)?;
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
    } else if matches.next().is_some() && separate != Some(true) {
        return Err("已有匹配条目，请重新选择".into());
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
        fields: vec![],
        totp_secret: None,
        card: None,
        identity: None,
    };
    draft.edit = Some(e);
    drop(guard);
    state.touch_activity();
    let snapshot = if let Some(key) = update {
        update_for_draft(
            &state,
            key,
            input,
            Some((&id, revision.as_deref().ok_or("缺少版本")?)),
        )
        .await?
    } else {
        create_for_draft(&state, input, Some(&id)).await?.snapshot
    };
    let mut guard = state.session.lock().await;
    if let Some(s) = guard.as_mut()
        && s.registrations.iter().any(|r| r.id == id)
    {
        s.registrations.retain(|r| r.id != id);
        let _ = window.emit_to("main", "vault-synced", &snapshot);
        let _ = window.emit_to("quick-access", "registration-saved", ());
    }
    drop(guard);
    hide(&window)?;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_reminder_requires_two_consecutive_absences() {
        let mut watch = Watch::new("demo".into());
        for left in [false, true, false, true] {
            assert!(!watch.observe(left));
        }
        assert!(watch.observe(true));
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
    fn match_only_live_personal_login_on_exact_account() {
        let mut c: VaultCipher = serde_json::from_value(json!({
            "id":"id", "name":"test", "cipherType":1, "username":"Demo",
            "uris":["https://example.test/login"], "favorite":false, "deleted":false,
            "hasTotp":false, "desktopRules":[], "fields":[], "passkeys":[]
        }))
        .unwrap();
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
