use super::*;
use litewarden_core::matcher::extract_url_host_and_base;
use litewarden_core::models::VaultCipher;
use std::cmp::Reverse;

// 仅用于展开列表的排序。相同主域名不会将手动条目升级为自动匹配。
fn related_depth(cipher: &VaultCipher, sites: &[(&str, &str)]) -> usize {
    let depth = |raw: &str| {
        let raw = raw.trim();
        if raw.contains("://") && !raw.starts_with("https://") && !raw.starts_with("http://") {
            return 0;
        }
        let Some((host, base)) = extract_url_host_and_base(raw) else {
            return 0;
        };
        sites
            .iter()
            .filter(|(_, domain)| base == *domain)
            .map(|(target, _)| {
                host.rsplit('.')
                    .zip(target.rsplit('.'))
                    .take_while(|(a, b)| a == b)
                    .count()
            })
            .max()
            .unwrap_or(0)
    };
    if !cipher.uri_entries.is_empty() {
        return cipher
            .uri_entries
            .iter()
            .filter(|e| matches!(e.match_type, None | Some(0)))
            .map(|e| depth(&e.uri))
            .max()
            .unwrap_or(0);
    }
    if cipher.uris.is_empty() && !cipher.name.contains(['@', '/', ' ']) {
        return depth(&cipher.name);
    }
    cipher.uris.iter().map(|uri| depth(uri)).max().unwrap_or(0)
}

// 分步登录只接受来自已保存网址的相关性，不能用条目名或历史记录代替。
pub(super) fn related_login_uri(cipher: &VaultCipher, page: &tauri::Url) -> bool {
    if page.scheme() != "https" || (cipher.uri_entries.is_empty() && cipher.uris.is_empty()) {
        return false;
    }
    let Some((host, base)) = extract_url_host_and_base(page.as_str()) else {
        return false;
    };
    page.domain().is_some_and(|d| d.contains('.')) && related_depth(cipher, &[(&host, &base)]) > 0
}

fn search_rank(kind: Match, depth: usize, favorite: bool) -> (u8, Reverse<usize>, Match, bool) {
    let group = match kind {
        Match::Manual | Match::Smart(_) if depth > 0 => 1,
        Match::Smart(_) => 2,
        Match::Manual => 3,
        _ => 0,
    };
    (group, Reverse(depth), kind, !favorite)
}

fn scope(page: &tauri::Url, input: &tauri::Url) -> String {
    format!(
        "{}|{}",
        page.origin().ascii_serialization(),
        input.origin().ascii_serialization()
    )
}

#[derive(Default)]
pub(super) struct Usage(std::collections::HashMap<String, (usize, u64)>);

impl Usage {
    pub(super) fn load(state: &AppState, target: &Target) -> Self {
        let key = scope(&target.page, &target.input_page);
        let rows = state
            .open_store()
            .ok()
            .and_then(|s| s.popup_usage(&key).ok())
            .unwrap_or_default();
        Self(
            rows.into_iter()
                .enumerate()
                .map(|(pos, (id, count))| (id, (pos, count)))
                .collect(),
        )
    }

    pub(super) fn rank(&self, id: &str) -> (u8, Reverse<u64>, usize) {
        match self.0.get(id) {
            Some(&(0, _)) => (0, Reverse(0), 0),
            Some(&(pos, count)) => (1, Reverse(count), pos),
            None => (2, Reverse(0), 0),
        }
    }

    pub(super) fn label(&self, id: &str) -> Option<&'static str> {
        match self.0.get(id) {
            Some((0, _)) => Some("上次使用"),
            Some((_, count)) if *count > 1 => Some("常用"),
            Some(_) => Some("用过"),
            None => None,
        }
    }
}

fn domains(target: &Target) -> Vec<(String, String)> {
    [&target.input_page, &target.page]
        .into_iter()
        .filter(|u| u.domain().is_some_and(|d| d.contains('.')))
        .filter_map(|u| extract_url_host_and_base(u.as_str()))
        .collect()
}

fn related(domains: &[(String, String)], cipher: &VaultCipher) -> usize {
    let sites: Vec<_> = domains
        .iter()
        .map(|(host, base)| (host.as_str(), base.as_str()))
        .collect();
    related_depth(cipher, &sites)
}

pub(super) fn learned_related(target: &Target, cipher: &VaultCipher) -> bool {
    target.page.origin() == target.input_page.origin() && related(&domains(target), cipher) > 0
}

impl Popup {
    pub(super) fn remember_login(&self, state: &AppState, index: usize) {
        if self.data.accounts.is_some()
            || !matches!(self.data.mode, "username" | "password" | "both")
        {
            return;
        }
        let Some(row) = self.data.rows.get(index) else {
            return;
        };
        let key = scope(&self.target.page, &self.target.input_page);
        if state
            .open_store()
            .ok()
            .and_then(|s| s.record_popup_usage(&key, &row.cipher_id).ok())
            .is_none()
        {
            crate::diag_log::warn("browser-popup", "填充已完成，但本地使用记录未能保存");
        }
    }
}

impl Row {
    pub(super) fn set_account_action(&mut self, current: Option<&str>) {
        self.account_action = match current {
            Some(_) if !self.has_password || self.username.trim().is_empty() => None,
            Some("") => Some("fill"),
            Some(value) if value != self.username => Some("switch"),
            _ => None,
        };
    }

    pub(super) fn from_cipher(c: &VaultCipher, kind: Match, searchable: bool) -> Self {
        let mut hosts = Vec::new();
        if searchable {
            let uris = c
                .uris
                .iter()
                .chain(c.uri_entries.iter().map(|entry| &entry.uri));
            for raw in uris {
                let raw = raw.trim();
                let url = if raw.contains("://") {
                    tauri::Url::parse(raw)
                } else {
                    tauri::Url::parse(&format!("https://{raw}"))
                };
                if let Ok(url) = url
                    && matches!(url.scheme(), "https" | "http")
                    && let Some(host) = url.host_str()
                    && !hosts.iter().any(|h| h == host)
                {
                    hosts.push(host.to_owned());
                }
            }
        }
        Self {
            cipher_id: c.id.clone(),
            name: c.name.clone(),
            username: c.username.clone().unwrap_or_default(),
            account_action: None,
            has_password: c.password.as_ref().is_some_and(|v| !v.is_empty()),
            manual: kind == Match::Manual,
            related: false,
            usage: None,
            smart: matches!(kind, Match::Smart(_)),
            other_port: kind.other_port(),
            kind,
            hosts,
        }
    }
}

// 只能在已验证的输入框或同一表单中唯一的配对输入框内写入。
pub(super) fn fill_plan(
    default: &str,
    requested: Option<FillMode>,
    row: &Row,
) -> Option<(Field, bool)> {
    let username = !row.username.is_empty() && matches!(default, "username" | "both");
    let password = row.has_password && matches!(default, "password" | "both");
    if default == "password" && password && !row.username.is_empty()
        && (matches!(requested, Some(FillMode::Both)) && row.account_action.is_some()
            || requested.is_none() && row.account_action == Some("fill"))
    {
        return Some((Field::Username, true));
    }
    match requested {
        Some(FillMode::Both) if username && password => Some((Field::Username, true)),
        Some(FillMode::Username) if username => Some((Field::Username, false)),
        Some(FillMode::Password) if password => Some((Field::Password, false)),
        None if username => Some((Field::Username, password)),
        None if password => Some((Field::Password, false)),
        _ => None,
    }
}

impl Popup {
    pub(super) fn expand(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> Result<(), &'static str> {
        self.validate(state, uia)?;
        let title = self.target.title_hint();
        let usage = Usage::load(state, &self.target);
        let domains = domains(&self.target);
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let mut candidates: Vec<_> = guard
            .as_ref()
            .ok_or("密码库已锁定")?
            .snapshot
            .ciphers
            .iter()
            .filter(|c| !c.deleted && c.cipher_type == 1)
            .map(|c| {
                let kind = self.target.match_kind(c, &title).unwrap_or(Match::Manual);
                let depth = if matches!(kind, Match::Manual | Match::Smart(_)) {
                    related(&domains, c)
                } else {
                    0
                };
                let mut row = Row::from_cipher(c, kind, true);
                row.set_account_action(self.target.paired_username.as_deref());
                row.related = depth > 0;
                row.usage = usage.label(&c.id);
                let disabled = fill_plan(self.data.mode, None, &row).is_none();
                (
                    (
                        disabled,
                        usage.rank(&c.id),
                        search_rank(kind, depth, c.favorite),
                    ),
                    row,
                )
            })
            .collect();
        candidates.sort_by_key(|(rank, _)| *rank);
        self.data.rows = candidates.into_iter().map(|(_, row)| row).collect();
        drop(guard);
        self.data.expanded = true;
        self.data.selected = None;
        ACTIVE_HWND.store(0, Ordering::Release);
        window
            .set_focusable(true)
            .map_err(|_| "无法启用搜索窗口焦点")?;
        present(window, self).ok_or("搜索窗口定位或显示失败")?;
        let hwnd = HWND(window.hwnd().map_err(|_| "无法获取搜索窗口句柄")?.0);
        // 设置可聚焦及前台切换是异步的，仅在原浏览器仍在前台时请求激活。
        let start = Instant::now();
        let mut requested = false;
        let mut retried = false;
        loop {
            let front = unsafe { GetForegroundWindow() };
            if front == hwnd {
                return Ok(());
            }
            if front != self.target.hwnd && !front.0.is_null() {
                return Err("展开时已切换到其他窗口");
            }
            if start.elapsed() >= Duration::from_millis(350) {
                return Err("搜索窗口等待前台焦点超时");
            }
            if front == self.target.hwnd && !requested {
                window.set_focus().map_err(|_| "搜索窗口聚焦请求失败")?;
                requested = true;
            } else if !retried
                && front == self.target.hwnd
                && start.elapsed() >= Duration::from_millis(60)
            {
                retried = true;
                unsafe {
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn compact_login(&self) -> bool {
        !self.data.expanded
            && self.data.accounts.is_none()
            && matches!(self.data.mode, "username" | "password" | "both")
    }

    pub(super) fn prepare_click(
        &self,
        state: &AppState,
        uia: &IUIAutomation,
    ) -> Result<(), &'static str> {
        if self.compact_login() && self.focus_gap.is_some() {
            self.check_session(state)?;
            self.target.restore_clicked_field(uia)?;
        }
        Ok(())
    }

    // 焦点事件和定时复核走同一条路径，失焦时不接管网页方向键或回车。
    pub(super) fn poll_visibility(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> Result<(), &'static str> {
        if self.compact_login() {
            self.check_session(state)?;
            let control = self.target.display_focus(uia)?;
            if let Some(kind) = control {
                ACTIVE_HWND.store(0, Ordering::Release);
                if self.focus_gap.is_none() {
                    crate::diag_log::debug(
                        "browser-popup",
                        &format!("#{} 登录框短暂失焦，控件类型={kind}", self.data.id),
                    );
                }
            }
            if !retain_display(&mut self.focus_gap, Instant::now(), control) {
                return Err("原登录框失焦超时");
            }
        } else {
            self.keep_visible(state, uia, window)?;
        }
        ACTIVE_HWND.store(
            if self.data.expanded || self.focus_gap.is_some() {
                0
            } else {
                self.target.hwnd.0 as isize
            },
            Ordering::Release,
        );
        Ok(())
    }

    // 只有展开搜索时允许浮窗自己持有焦点，切换到其他程序立即收起。
    pub(super) fn keep_visible(
        &self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> Result<(), &'static str> {
        self.check_session(state)?;
        let front = unsafe { GetForegroundWindow() };
        if front == self.target.hwnd {
            if self.data.expanded {
                return Err("已返回网页，收起搜索");
            }
            return self.target.validate(uia);
        }
        let own = window.hwnd().is_ok_and(|h| h.0 == front.0);
        if unsafe {
            IsIconic(self.target.hwnd).as_bool() || !IsWindowVisible(self.target.hwnd).as_bool()
        } {
            return Err("原浏览器已隐藏");
        }
        if !self.data.expanded || !own {
            return Err("已离开原浏览器窗口");
        }
        self.target.validate_source()
    }

    pub(super) fn resume_browser(&mut self, uia: &IUIAutomation) -> Result<(), &'static str> {
        self.target.validate_source()?;
        unsafe {
            if GetForegroundWindow() != self.target.hwnd {
                let _ = SetForegroundWindow(self.target.hwnd);
            }
        }
        // 只观察原控件，连续两次稳定后才更新位置基准。写入本身不重试。
        let mut last = None;
        let mut reason = "输入框位置未稳定";
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(500) {
            let sample = self.target.search_field_rect(uia);
            reason = sample.as_ref().err().copied().unwrap_or("输入框位置未稳定");
            if let Some(rect) = stable_rect(&mut last, sample.ok()) {
                self.target.rect = rect;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        Err(reason)
    }
}

fn retain_display(since: &mut Option<Instant>, now: Instant, control: Option<i32>) -> bool {
    let Some(kind) = control else {
        *since = None;
        return true;
    };
    let elapsed = now.duration_since(*since.get_or_insert(now));
    let list = [
        UIA_ListControlTypeId,
        UIA_ListItemControlTypeId,
        UIA_MenuItemControlTypeId,
        UIA_MenuControlTypeId,
    ]
    .iter()
    .any(|id| id.0 == kind);
    elapsed
        < if list {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(900)
        }
}

fn stable_rect(last: &mut Option<RECT>, sample: Option<RECT>) -> Option<RECT> {
    let previous = std::mem::replace(last, sample);
    sample.filter(|r| Some(*r) == previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_must_stabilize_again_after_interruption_or_movement() {
        let a = RECT {
            right: 100,
            bottom: 30,
            ..RECT::default()
        };
        let b = RECT { top: 1, ..a };
        let mut last = None;
        for sample in [Some(a), None, Some(a), Some(b)] {
            assert_eq!(stable_rect(&mut last, sample), None);
        }
        assert_eq!(stable_rect(&mut last, Some(b)), Some(b));
    }

    #[test]
    fn focus_grace_is_bounded_and_only_resets_on_return() {
        let start = Instant::now();
        let mut gap = None;
        let list = Some(UIA_ListItemControlTypeId.0);
        let at = |ms| start + Duration::from_millis(ms);
        assert!(retain_display(&mut gap, start, Some(0)));
        assert!(retain_display(&mut gap, at(600), Some(0)));
        assert!(!retain_display(&mut gap, at(901), Some(0)));
        assert!(retain_display(&mut gap, at(902), None));
        assert!(retain_display(&mut gap, at(910), list));
        assert!(retain_display(&mut gap, at(5000), list));
        assert!(!retain_display(&mut gap, at(5910), list));
    }

    #[test]
    fn recent_related_then_frequent_then_direct_favorites() {
        let usage = Usage(
            [
                ("recent".into(), (0, 1)),
                ("often".into(), (2, 10)),
                ("once".into(), (1, 1)),
            ]
            .into(),
        );
        let mut entries = [
            ("direct", Match::Direct, 0, false),
            ("related", Match::Manual, 2, true),
            ("favorite", Match::Direct, 0, true),
            ("often", Match::Direct, 0, false),
            ("once", Match::Direct, 0, false),
            ("recent", Match::Manual, 2, false),
            ("other", Match::Manual, 0, true),
        ];
        entries.sort_by_key(|(id, kind, depth, fav)| {
            (usage.rank(id), search_rank(*kind, *depth, *fav))
        });
        assert_eq!(
            entries.map(|e| e.0),
            [
                "recent", "often", "once", "favorite", "direct", "related", "other"
            ]
        );
        assert_eq!(entries[0].1, Match::Manual);
        assert_eq!(usage.label("recent"), Some("上次使用"));
        assert_eq!(usage.label("often"), Some("常用"));
    }

    #[test]
    fn origin_scope_ignores_redirects_and_never_includes_query_data() {
        let url = |v| tauri::Url::parse(v).unwrap();
        let page = url("https://login.example.org/path?token=private#fragment");
        let next = url("https://login.example.org/password");
        assert_eq!(scope(&page, &page), scope(&next, &next));
        assert_eq!(
            scope(&page, &page),
            "https://login.example.org|https://login.example.org"
        );
        assert_ne!(
            scope(&page, &page),
            scope(&page, &url("https://other.example.org"))
        );
    }

    fn example() -> VaultCipher {
        serde_json::from_value(serde_json::json!({
            "id": "internal-id", "cipherType": 1, "name": "示例", "username": "demo",
            "password": "fake-private-password", "notes": "hidden-note",
            "hasTotp": true, "totpSecret": "hidden-totp", "favorite": false, "deleted": false,
            "uris": ["https://login.example.org/path?code=secret", "https://login.example.org", "androidapp://example", "other.example.org"],
            "desktopRules": [], "passkeys": [], "fields": []
        })).unwrap()
    }

    #[test]
    fn related_login_requires_a_saved_site_and_respects_uri_exclusions() {
        let page = tauri::Url::parse("https://accounts.example.org/signin").unwrap();
        let mut cipher = example();
        assert!(related_login_uri(&cipher, &page));
        cipher.uris = vec!["https://notexample.org".into()];
        assert!(!related_login_uri(&cipher, &page));
        cipher.uris.clear();
        cipher.name = "example.org".into();
        assert!(!related_login_uri(&cipher, &page));
        cipher.uri_entries = vec![litewarden_core::models::VaultUri {
            uri: "https://example.org".into(),
            match_type: Some(5),
        }];
        assert!(!related_login_uri(&cipher, &page));
        cipher.uri_entries[0].match_type = Some(0);
        assert!(related_login_uri(&cipher, &page));
    }

    #[test]
    fn related_sites_outrank_unrelated_favorites_only_in_expanded_search() {
        let mut cipher = example();
        let sites = [("app.stage.example.org", "example.org")];
        assert_eq!(related_depth(&cipher, &sites), 2);
        cipher.uris.push("https://api.stage.example.org".into());
        assert_eq!(related_depth(&cipher, &sites), 3);
        let rank = |depth| search_rank(Match::Manual, depth, false);
        assert!(search_rank(Match::Direct, 0, false) < rank(3));
        assert!(rank(3) < rank(2));
        assert!(rank(2) < search_rank(Match::Manual, 0, true));
        cipher.uris = vec![
            "https://fakeexample.org".into(),
            "https://example.org.invalid".into(),
        ];
        assert_eq!(related_depth(&cipher, &sites), 0);
        cipher.uri_entries = vec![litewarden_core::models::VaultUri {
            uri: "https://api.stage.example.org".into(),
            match_type: Some(5),
        }];
        assert_eq!(related_depth(&cipher, &sites), 0);
    }

    #[test]
    fn search_shares_only_hosts_and_display_values() {
        let cipher = example();
        assert!(
            Row::from_cipher(&cipher, Match::Direct, false)
                .hosts
                .is_empty()
        );
        let row = Row::from_cipher(&cipher, Match::Manual, true);
        assert_eq!(row.hosts, ["login.example.org", "other.example.org"]);
        let json = serde_json::to_string(&row).unwrap();
        for sensitive in [
            "internal-id",
            "fake-private-password",
            "hidden-note",
            "hidden-totp",
            "path",
            "secret",
            "androidapp",
        ] {
            assert!(!json.contains(sensitive));
        }
    }

    #[test]
    fn password_focus_respects_the_existing_account() {
        let mut row = Row::from_cipher(&example(), Match::Direct, false);
        let name = row.username.clone();
        let both = Some((Field::Username, true));
        let password = Some((Field::Password, false));
        row.set_account_action(Some(""));
        assert_eq!(fill_plan("password", None, &row), both);
        assert_eq!(fill_plan("password", Some(FillMode::Password), &row), password);
        for current in [None, Some(name.as_str())] {
            row.set_account_action(current);
            assert_eq!(fill_plan("password", None, &row), password);
            assert_eq!(fill_plan("password", Some(FillMode::Both), &row), None);
        }
        row.set_account_action(Some("different@example.test"));
        assert_eq!(fill_plan("password", None, &row), password);
        assert_eq!(fill_plan("password", Some(FillMode::Both), &row), both);
        assert_eq!(fill_plan("password", Some(FillMode::Username), &row), None);
        assert!(!serde_json::to_string(&row).unwrap().contains("different@example.test"));
        row.username.clear();
        row.set_account_action(Some(""));
        assert_eq!(fill_plan("password", None, &row), password);
    }

    #[test]
    fn search_modes_cannot_redirect_password_into_a_username_field() {
        let mut row = Row::from_cipher(&example(), Match::Manual, true);
        assert_eq!(fill_plan("both", None, &row), Some((Field::Username, true)));
        assert_eq!(
            fill_plan("both", Some(FillMode::Username), &row),
            Some((Field::Username, false))
        );
        assert_eq!(
            fill_plan("both", Some(FillMode::Password), &row),
            Some((Field::Password, false))
        );
        assert_eq!(fill_plan("username", Some(FillMode::Password), &row), None);
        assert_eq!(fill_plan("password", Some(FillMode::Username), &row), None);
        assert_eq!(fill_plan("locked", None, &row), None);
        row.has_password = false;
        assert_eq!(
            fill_plan("both", None, &row),
            Some((Field::Username, false))
        );
        assert_eq!(fill_plan("password", None, &row), None);
    }
}
