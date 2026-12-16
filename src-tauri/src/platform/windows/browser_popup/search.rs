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

fn search_rank(kind: Match, depth: usize, favorite: bool) -> (u8, Reverse<usize>, Match, bool) {
    let group = match kind {
        Match::Manual | Match::Smart(_) if depth > 0 => 1,
        Match::Smart(_) => 2,
        Match::Manual => 3,
        _ => 0,
    };
    (group, Reverse(depth), kind, !favorite)
}

impl Row {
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
            has_password: c.password.as_ref().is_some_and(|v| !v.is_empty()),
            manual: kind == Match::Manual,
            related: false,
            smart: matches!(kind, Match::Smart(_)),
            other_port: kind.other_port(),
            kind,
            hosts,
        }
    }
}

// 只能在已验证的输入框或同一表单中唯一的配对密码框内写入。
pub(super) fn fill_plan(
    default: &str,
    requested: Option<FillMode>,
    row: &Row,
) -> Option<(Field, bool)> {
    let username = !row.username.is_empty() && matches!(default, "username" | "both");
    let password = row.has_password && matches!(default, "password" | "both");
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
    ) -> Option<()> {
        self.validate(state, uia).ok()?;
        let title = self.target.title_hint();
        let domains: Vec<_> = [&self.target.input_page, &self.target.page]
            .into_iter()
            .filter(|u| u.domain().is_some_and(|d| d.contains('.')))
            .filter_map(|u| extract_url_host_and_base(u.as_str()))
            .collect();
        let sites: Vec<_> = domains
            .iter()
            .map(|(host, base)| (host.as_str(), base.as_str()))
            .collect();
        let guard = state.session.try_lock().ok()?;
        let mut candidates: Vec<_> = guard
            .as_ref()?
            .snapshot
            .ciphers
            .iter()
            .filter(|c| !c.deleted && c.cipher_type == 1)
            .map(|c| {
                let kind = self.target.match_kind(c, &title).unwrap_or(Match::Manual);
                let depth = if matches!(kind, Match::Manual | Match::Smart(_)) {
                    related_depth(c, &sites)
                } else {
                    0
                };
                let mut row = Row::from_cipher(c, kind, true);
                row.related = depth > 0;
                let disabled = fill_plan(self.data.mode, None, &row).is_none();
                ((disabled, search_rank(kind, depth, c.favorite)), row)
            })
            .collect();
        candidates.sort_by_key(|(rank, _)| *rank);
        self.data.rows = candidates.into_iter().map(|(_, row)| row).collect();
        drop(guard);
        self.data.expanded = true;
        self.data.selected = None;
        ACTIVE_HWND.store(0, Ordering::Release);
        window.set_focusable(true).ok()?;
        present(window, self)?;
        window.set_focus().ok()?;
        let hwnd = HWND(window.hwnd().ok()?.0);
        if unsafe { GetForegroundWindow() } != hwnd {
            unsafe {
                let _ = SetForegroundWindow(hwnd);
            }
        }
        (unsafe { GetForegroundWindow() } == hwnd).then_some(())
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
        self.target.validate_page()
    }

    pub(super) fn resume_browser(&self, uia: &IUIAutomation) -> bool {
        if self.target.validate_page().is_err() {
            return false;
        }
        unsafe {
            if GetForegroundWindow() != self.target.hwnd {
                let _ = SetForegroundWindow(self.target.hwnd);
            }
        }
        // Chromium 异步恢复页面焦点，不主动选择新的输入框。
        for _ in 0..12 {
            if self.target.current(uia) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
