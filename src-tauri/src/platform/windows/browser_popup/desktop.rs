use super::super::window_probe::{get_window_title, inspect_hwnd, verify_foreground_matches};
use super::*;
use litewarden_core::matcher::{MatchReason, TargetWindowInfo, rank_ciphers_for_window};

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
pub(super) fn hint(state: &AppState, info: &TargetWindowInfo) -> Option<[i32; 2]> {
    profile(&state.open_store().ok()?, info)?.anchor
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

fn explicit(reason: Option<MatchReason>) -> bool {
    matches!(
        reason,
        Some(
            MatchReason::Remembered
                | MatchReason::ExactExe
                | MatchReason::ExactTitle
                | MatchReason::RegexRule
        )
    )
}

fn allowed(settings: &BrowserPopupSettings, exe: &str) -> bool {
    settings.desktop_enabled
        && !exe.is_empty()
        && !settings.excluded_apps.contains(&exe.to_lowercase())
}

fn login_pair(
    uia: &IUIAutomation,
    fields: &[IUIAutomationElement],
    focus: &IUIAutomationElement,
) -> bool {
    let [name, pass] = fields else { return false };
    target::field_kind(name) == Ok(Field::Username)
        && !target::protected_field(name)
        && ((target::field_kind(pass) == Ok(Field::Password) && target::protected_field(pass))
            || quick::custom_password(pass))
        && (target::same(uia, name, focus) || quick::password_focus(uia, pass, focus))
}

fn rows_for(
    state: &AppState,
    info: &TargetWindowInfo,
    locked: bool,
) -> Option<(Option<uuid::Uuid>, Vec<Row>)> {
    if info.is_browser || info.is_elevated { return None; }
    let settings = state.browser_popup();
    let (session, rows) = if locked {
        (None, Vec::new())
    } else {
        let store = state.open_store().ok()?;
        let remembered = store.get_bound_ciphers(&info.exe_name).ok()?;
        let learned = profile(&store, info);
        {
            let guard = state.session.try_lock().ok()?;
            let session = guard.as_ref()?;
            let ciphers = &session.snapshot.ciphers;
            let mut ranked =
                rank_ciphers_for_window(ciphers, Some(info), &remembered, &Default::default());
            let recent = |id: &str| learned.as_ref().is_some_and(|p| p.cipher == id);
            ranked.sort_by_key(|r| !recent(&r.cipher_id));
            let rows = ranked
                .into_iter()
                .filter(|r| explicit(r.reason.clone()) || recent(&r.cipher_id))
                .filter_map(|r| ciphers.iter().find(|c| c.id == r.cipher_id))
                .filter(|c| {
                    !c.deleted
                        && c.cipher_type == 1
                        && c.username.as_ref().is_some_and(|v| !v.is_empty())
                        && c.password.as_ref().is_some_and(|v| !v.is_empty())
                })
                .take(settings.max_rows)
                .map(|c| Row::from_cipher(c, Match::Direct, true))
                .collect::<Vec<_>>();
            (Some(session.session_id), rows)
        }
    };
    if !locked && rows.is_empty() {
        return None;
    }

    Some((session, rows))
}

pub(super) fn eligible(state: &AppState, info: &TargetWindowInfo) -> bool {
    allowed(&state.browser_popup(), &info.exe_name) && rows_for(state, info, false).is_some()
}

pub(super) struct Panel {
    info: TargetWindowInfo,
    session: Option<uuid::Uuid>,
    fields: Vec<IUIAutomationElement>,
    rect: RECT,
    data: Suggestions,
    visual: Option<visual::Form>,
    idle_focus: Option<IUIAutomationElement>,
}

impl Panel {
    pub fn open(
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
        id: u32,
    ) -> Option<Self> {
        let settings = state.browser_popup();
        let locked = state.session.try_lock().ok()?.is_none();
        if !settings.desktop_enabled || (locked && !settings.desktop_show_locked) {
            return None;
        }
        let focus = unsafe { uia.GetFocusedElement() }.ok()?;
        let hwnd = unsafe { GetForegroundWindow() };
        let info = inspect_hwnd(hwnd)?;
        if info.is_browser || info.is_elevated || !allowed(&settings, &info.exe_name) {
            return None;
        }
        let (session, rows) = rows_for(state, &info, locked)?;
        let fields = quick::locate_desktop(uia, &info, &|| {
            !verify_foreground_matches(&info) || quick::suppressed()
        })
        .map_err(|reason| crate::diag_log::debug("desktop-popup", reason))
        .ok()?;
        let idle = !login_pair(uia, &fields, &focus);
        if idle
            && (locked
                || fields.len() != 2
                || quick::custom_password(&fields[1])
                || !login_pair(uia, &fields, &fields[0])
                || unsafe { focus.CurrentControlType() }.ok() == Some(UIA_EditControlTypeId)
                || !unsafe { focus.CurrentProcessId() }.is_ok_and(|id| id as u32 == info.pid))
        {
            crate::diag_log::debug("desktop-popup", "控件配对或焦点不符合桌面登录条件");
            return None;
        }
        let anchor = if idle || target::same(uia, &fields[0], &focus) {
            &fields[0]
        } else {
            &fields[1]
        };
        let rect = unsafe { anchor.CurrentBoundingRectangle() }.ok()?;
        let layout = Layout::new(
            rect,
            None,
            fields
                .iter()
                .filter_map(|e| unsafe { e.CurrentBoundingRectangle() }.ok())
                .collect(),
        );
        Self::show(
            state,
            uia,
            window,
            id,
            info,
            session,
            rows,
            fields,
            rect,
            layout,
            None,
            idle.then_some(focus),
        )
    }

    pub fn from_visual(
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
        id: u32,
        (info, form): (TargetWindowInfo, visual::Form),
    ) -> Option<Self> {
        let (session, rows) = rows_for(state, &info, false)?;
        let rect = form.fields[form.selected];
        let layout = Layout::new(rect, None, form.fields.to_vec());
        Self::show(
            state,
            uia,
            window,
            id,
            info,
            session,
            rows,
            Vec::new(),
            rect,
            layout,
            Some(form),
            None,
        )
    }

    fn show(
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
        id: u32,
        info: TargetWindowInfo,
        session: Option<uuid::Uuid>,
        rows: Vec<Row>,
        fields: Vec<IUIAutomationElement>,
        rect: RECT,
        layout: Layout,
        visual: Option<visual::Form>,
        idle_focus: Option<IUIAutomationElement>,
    ) -> Option<Self> {
        let locked = session.is_none();
        let data = Suggestions {
            id,
            site: info.exe_name.clone(),
            destination: None,
            mode: if locked { "locked" } else { "desktop" },
            expanded: false,
            generation: 0,
            codes: vec![],
            waiting: None,
            reused: false,
            paired: visual.and_then(|f| f.label()).is_none(),
            changing: false,
            code_hint: None,
            remember_code: false,
            login_account: None,
            field_label: visual.and_then(|f| f.label()),
            accounts: None,
            rows,
            selected: None,
        };
        let panel = Self {
            info,
            session,
            fields,
            rect,
            data,
            visual,
            idle_focus,
        };
        if !panel.valid(state, uia, true) {
            return None;
        }
        show_panel(window, &panel.data, &layout, rect, panel.info.hwnd, None, false)?;
        // SWP_NOACTIVATE 保留原控件焦点，用户点击后才允许搜索框接收输入。
        if !locked && window.set_focusable(true).is_err() {
            hide_panel(window, true);
            return None;
        }
        crate::diag_log::debug("desktop-popup", "桌面登录建议已显示");
        Some(panel)
    }

    fn valid(&self, state: &AppState, uia: &IUIAutomation, anchor: bool) -> bool {
        if !self.session_valid(state)
            || (self.visual.is_none() && !verify_foreground_matches(&self.info))
        {
            return false;
        }
        if let Some(form) = self.visual {
            return state.browser_popup().desktop_visual && form.valid(&self.info);
        }
        let Ok(focus) = (unsafe { uia.GetFocusedElement() }) else {
            return false;
        };
        if let Some(idle) = &self.idle_focus {
            return target::same(uia, idle, &focus)
                && login_pair(uia, &self.fields, &self.fields[0])
                && unsafe { self.fields[0].CurrentBoundingRectangle() }.ok() == Some(self.rect);
        }
        let field = if target::same(uia, &self.fields[0], &focus) {
            &self.fields[0]
        } else if quick::password_focus(uia, &self.fields[1], &focus) {
            &self.fields[1]
        } else {
            return false;
        };
        !anchor || unsafe { field.CurrentBoundingRectangle() }.ok() == Some(self.rect)
    }

    fn session_valid(&self, state: &AppState) -> bool {
        if quick::suppressed()
            || save::active()
            || !allowed(&state.browser_popup(), &self.info.exe_name)
            || get_window_title(HWND(self.info.hwnd as _)) != self.info.title
            || !state
                .session
                .try_lock()
                .is_ok_and(|s| s.as_ref().map(|v| v.session_id) == self.session)
            || (self.session.is_none() && !state.browser_popup().desktop_show_locked)
        {
            return false;
        }
        true
    }

    fn fill(&self, state: &AppState, uia: &IUIAutomation, index: Option<usize>) -> Option<()> {
        let row = self.data.rows.get(self.data.chosen_index(index)?)?;
        let remembered = state
            .open_store()
            .ok()?
            .get_bound_ciphers(&self.info.exe_name)
            .ok()?;
        let learned = profile(&state.open_store().ok()?, &self.info);
        let (name, password) = {
            let guard = state.session.try_lock().ok()?;
            let session = guard
                .as_ref()
                .filter(|s| Some(s.session_id) == self.session)?;
            let c = session.snapshot.ciphers.iter().find(|c| {
                c.id == row.cipher_id
                    && !c.deleted
                    && c.cipher_type == 1
                    && c.username.as_deref() == Some(row.username.as_str())
            })?;
            let matched = rank_ciphers_for_window(
                std::slice::from_ref(c),
                Some(&self.info),
                &remembered,
                &Default::default(),
            )
            .into_iter()
            .next()?;
            if !explicit(matched.reason) && !learned.is_some_and(|p| p.cipher == row.cipher_id) {
                return None;
            }
            (c.username.clone()?, c.password.clone()?)
        };
        if password.is_empty() || !self.valid(state, uia, true) {
            return None;
        }
        let login = quick::Login {
            account: Some(&name),
            password: Some(&password),
            submit: false,
        };
        let _guard = super::super::autotype::InterruptGuard::start();
        if let Some(form) = self.visual {
            form.fill(&self.info, &name, &password, || {
                !state.browser_popup().desktop_visual
                    || !allowed(&state.browser_popup(), &self.info.exe_name)
                    || quick::suppressed()
                    || save::active()
                    || !state
                        .session
                        .try_lock()
                        .is_ok_and(|s| s.as_ref().map(|v| v.session_id) == self.session)
            })
            .map_err(|reason| crate::diag_log::warn("desktop-visual", reason))
            .ok()?;
            state.touch_activity();
            return Some(());
        }
        if quick::custom_password(&self.fields[1]) {
            quick::mixed(
                &self.info,
                uia,
                &self.fields[0],
                &self.fields[1],
                &login,
                true,
                &|| {
                    super::super::autotype::typing_interrupted()
                        || quick::suppressed()
                        || save::active()
                        || !allowed(&state.browser_popup(), &self.info.exe_name)
                        || !state
                            .session
                            .try_lock()
                            .is_ok_and(|s| s.as_ref().map(|v| v.session_id) == self.session)
                },
            )
        } else {
            quick::desktop(uia, &self.fields, &login, &|| {
                !self.valid(state, uia, false)
            })
        }
        .map_err(|reason| crate::diag_log::warn("desktop-popup", reason))
        .ok()?
        .then_some(())?;
        state.touch_activity();
        Some(())
    }

    pub fn handle(
        active: &mut Option<Self>,
        recent: &mut Option<(Instant, FilledInputs)>,
        msg: &Result<Message, mpsc::RecvTimeoutError>,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> bool {
        let Some(panel) = active.as_mut() else {
            return false;
        };
        let current = panel.data.id;
        let searching = panel.session.is_some()
            && window.hwnd().is_ok_and(|h| h.0 == unsafe { GetForegroundWindow() }.0);
        let valid = if searching { panel.session_valid(state) } else { panel.valid(state, uia, true) };
        let consumed = match msg {
            Ok(Message::Choose(id, index, _, _)) if *id == current => {
                if searching && valid {
                    unsafe { let _ = SetForegroundWindow(HWND(panel.info.hwnd as _)); }
                }
                hide_panel(window, panel.session.is_some());
                if panel.session.is_none() {
                    if valid && index.unwrap_or(0) == 0 {
                        let hw = HWND(panel.info.hwnd as _);
                        let return_to = unsafe { uia.ElementFromHandle(hw) }
                            .ok()
                            .and_then(|e| quick::owner_of_edit(&e))
                            .unwrap_or(hw);
                        *UNLOCK_REQUEST.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(UnlockRequest {
                                started: Instant::now(),
                                browser: return_to.0 as isize,
                                pid: panel.info.pid,
                            });
                        crate::present_main_window(window.app_handle());
                        crate::diag_log::info("desktop-popup", "已请求解锁，等待返回登录窗口");
                    }
                } else if valid && panel.valid(state, uia, true)
                    && panel.fill(state, uia, *index).is_some() {
                    if panel.data.paired
                        && let Some(row) = panel
                            .data
                            .chosen_index(*index)
                            .and_then(|i| panel.data.rows.get(i))
                        && let Ok(store) = state.open_store()
                    {
                        let method = if panel.visual.is_some() {
                            "visual"
                        } else if quick::custom_password(&panel.fields[1]) {
                            "mixed"
                        } else {
                            "uia"
                        };
                        remember(
                            &store,
                            &panel.info,
                            &row.cipher_id,
                            method,
                            panel.visual.map(|f| f.anchor()),
                        );
                        let _ = store.record_fill_usage(
                            &panel.info.exe_name,
                            "",
                            false,
                            &row.cipher_id,
                        );
                    }
                    if panel.visual.is_none() {
                        *recent = FilledInputs::desktop(panel.info.hwnd, &panel.fields)
                            .map(|f| (Instant::now(), f));
                    }
                    crate::diag_log::info("desktop-popup", "桌面填充操作已执行，结果以客户端为准");
                } else {
                    crate::diag_log::warn("desktop-popup", "桌面登录控件或会话已变化，停止填充");
                }
                *active = None;
                return true;
            }
            Ok(Message::Close(id)) if *id == current => true,
            Ok(Message::Step(id, down))
                if *id == current && valid && !panel.data.rows.is_empty() =>
            {
                let n = panel.data.rows.len();
                panel.data.selected = Some(if *down {
                    (panel.data.selected.unwrap_or(n - 1) + 1) % n
                } else {
                    (panel.data.selected.unwrap_or(0) + n - 1) % n
                });
                let _ = window.emit_to(LABEL, EVENT, &panel.data);
                return true;
            }
            Ok(Message::Edited(id)) if *id == current => true,
            Ok(Message::Settings | Message::QuickStep(_)) => false,
            Ok(Message::Focus) | Err(mpsc::RecvTimeoutError::Timeout) if valid => return true,
            _ if valid => return false,
            _ => false,
        };
        hide_panel(window, panel.session.is_some());
        *active = None;
        consumed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(login_pair(&uia, &fields, &fields[0]));
        assert!(login_pair(&uia, &fields, &fields[1]));
        assert!(!login_pair(&uia, &fields, &root));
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
    #[test]
    fn desktop_rules_and_exclusions_are_independent() {
        let mut settings = BrowserPopupSettings {
            enabled: false,
            desktop_enabled: true,
            excluded_apps: vec!["demo.exe".into()],
            ..Default::default()
        };
        assert!(!allowed(&settings, "DEMO.EXE"));
        assert!(allowed(&settings, "other.exe"));
        settings.desktop_enabled = false;
        assert!(!allowed(&settings, "other.exe"));
        assert!(explicit(Some(MatchReason::ExactExe)));
        assert!(explicit(Some(MatchReason::Remembered)));
        assert!(!explicit(Some(MatchReason::SmartGuess)));
        assert!(!explicit(Some(MatchReason::RecentUsed)));
        assert!(!explicit(None));
    }
}
