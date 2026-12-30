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

pub(super) fn search_rank(kind: Match, depth: usize, favorite: bool) -> (u8, Reverse<usize>, Match, bool) {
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

// 快捷窗只有顶层地址，不能借用跨域嵌入页或其他端口的历史。
pub(crate) fn quick_scope(target: &litewarden_core::matcher::TargetWindowInfo) -> Option<String> {
    if !target.is_browser { return None; }
    let url = tauri::Url::parse(target.browser_url.as_deref()?).ok()?;
    (url.scheme() == "https" && url.host().is_some()
        && url.username().is_empty() && url.password().is_none()).then(|| scope(&url, &url))
}

pub(crate) fn rank_quick(
    ranked: &mut [litewarden_core::matcher::RankedCandidate],
    rows: Vec<(String, u64)>,
) {
    if rows.is_empty() { return; }
    let usage = Usage::from_rows(rows);
    // 只重排已有推荐，保留原本的匹配限制、序列和同分顺序。
    ranked.sort_by_key(|r| r.reason.map(|_| usage.rank(&r.cipher_id)).unwrap_or((2, Reverse(0), 0)));
}

pub(super) fn remember_quick(state: &AppState, step: &totp::QuickStep) {
    if !state.session.try_lock().is_ok_and(|s| s.as_ref().is_some_and(|s| s.session_id == step.session)) {
        return;
    }
    if let Ok(store) = state.open_store() {
        let _ = store.record_popup_usage(&scope(&step.page, &step.page), &step.id);
    }
}

#[derive(Default)]
pub(super) struct Usage(std::collections::HashMap<String, (usize, u64)>);

struct RankingRequest {
    app: AppHandle,
    hwnd: isize,
    key: Option<String>,
    reply: mpsc::Sender<(String, Usage)>,
}

fn ranking_reader() -> &'static mpsc::SyncSender<RankingRequest> {
    static READER: OnceLock<mpsc::SyncSender<RankingRequest>> = OnceLock::new();
    READER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<RankingRequest>(1);
        let _ = std::thread::Builder::new().name("lw-popup-usage".into()).spawn(move || {
            for job in rx {
                let title = Target::window_title_hint(HWND(job.hwnd as _));
                let usage = job.key.map(|key| Usage::read(&job.app.state::<AppState>(), key))
                    .unwrap_or_default();
                let _ = job.reply.send((title, usage));
            }
        });
        tx
    })
}

pub(super) fn warm_ranking() {
    let _ = ranking_reader();
}

// 标题和历史仅作推荐，超时则保留网址匹配。每个请求独立回传，迟到的结果不会覆盖下一页。
fn ranking_result(rx: mpsc::Receiver<(String, Usage)>) -> (String, Usage) {
    rx.recv_timeout(Duration::from_millis(35)).unwrap_or_else(|_| {
        crate::diag_log::debug("browser-popup", "推荐排序未就绪，使用网址匹配");
        Default::default()
    })
}

impl Usage {
    pub(super) fn for_popup(app: &AppHandle, target: &Target) -> (String, Self) {
        let (reply, rx) = mpsc::channel();
        let history = matches!(target.kind, Field::Username | Field::Password)
            && target.registration.is_none();
        let request = RankingRequest {
            app: app.clone(),
            hwnd: target.hwnd.0 as isize,
            key: history.then(|| scope(&target.page, &target.input_page)),
            reply,
        };
        if ranking_reader().try_send(request).is_err() {
            return Default::default();
        }
        ranking_result(rx)
    }

    fn read(state: &AppState, key: String) -> Self {
        let rows = state
            .open_store()
            .ok()
            .and_then(|s| s.popup_usage(&key).ok())
            .unwrap_or_default();
        Self::from_rows(rows)
    }

    fn from_rows(rows: Vec<(String, u64)>) -> Self {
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

pub(super) fn saved_domain(cipher: &VaultCipher, page: &tauri::Url, siblings: bool) -> bool {
    let Some(host) = page.domain() else { return false };
    if page.scheme() != "https" || !page.username().is_empty() || page.password().is_some() {
        return false;
    }
    let Some(base) = psl::domain_str(host) else { return false };
    let matches = |uri: &str| {
        let raw = uri.trim();
        let saved = if raw.contains("://") {
            tauri::Url::parse(raw)
        } else {
            tauri::Url::parse(&format!("https://{raw}"))
        };
        let Ok(saved) = saved else { return false };
        let Some(parent) = saved.domain() else { return false };
        saved.scheme() == "https"
            && saved.username().is_empty()
            && saved.password().is_none()
            && saved.port() == page.port()
            && psl::domain_str(parent) == Some(base)
            && (siblings || host == parent || host.strip_suffix(parent).is_some_and(|s| s.ends_with('.')))
    };
    if cipher.uri_entries.is_empty() {
        cipher.uris.iter().any(|uri| matches(uri))
    } else {
        cipher.uri_entries.iter().any(|e| {
            matches!(e.match_type, None | Some(0)) && matches(&e.uri)
        })
    }
}

// 嵌入页已通过整条来源链校验。按实际接收页匹配，不能借用外层标题或放宽指定主机规则。
pub(super) fn embedded_match(cipher: &VaultCipher, receiver: &tauri::Url) -> Option<Match> {
    use litewarden_core::matcher::{browser_popup_match, PopupPortMatch};
    if cipher.deleted || cipher.cipher_type != 1 { return None; }
    if browser_popup_match(cipher, receiver) == Some(PopupPortMatch::Same) {
        return Some(Match::Direct);
    }
    saved_domain(cipher, receiver, true).then_some(Match::OuterPage)
}

pub(super) fn suggest_related(target: &Target, cipher: &VaultCipher) -> bool {
    target.page.origin() == target.input_page.origin()
        && saved_domain(cipher, &target.input_page, true)
}

// 收起和展开共用同一个推荐范围，标题和历史记录不能单独产生匹配。
pub(super) fn login_match(target: &Target, c: &VaultCipher, title: &str) -> Option<Match> {
    match target.match_kind(c, title) {
        Some(kind @ (Match::Direct | Match::OuterPage | Match::OtherPort | Match::OuterOtherPort)) => Some(kind),
        _ if suggest_related(target, c) => Some(Match::Manual),
        _ => None,
    }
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
            follow_password: false,
            has_totp: c.has_totp,
            has_password: c.password.as_ref().is_some_and(|v| !v.is_empty()),
            manual: kind == Match::Manual,
            related: false,
            usage: None,
            code_site: None,
            smart: matches!(kind, Match::Smart(_)),
            other_port: kind.other_port(),
            kind,
            profile_fields: vec![],
            hosts,
        }
    }
}

pub(super) fn retain_login_account(candidates: &mut Vec<(&VaultCipher, Match)>, account: &str) {
    let key = save::reminder_user(account);
    candidates.retain(|(cipher, kind)| {
        !matches!(kind, Match::Smart(_) | Match::Manual)
            && cipher.username.as_deref().is_some_and(|name| save::reminder_user(name) == key)
    });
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
        && row.account_action.is_some()
        && matches!(requested, None | Some(FillMode::Both))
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
        self.check_session(state)?;
        if self.compact_login() {
            self.target.prepare_login_search(uia, false)?;
        } else {
            self.target.validate(uia)?;
        }
        let (title, usage) = Usage::for_popup(window.app_handle(), &self.target);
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
                let recommended = login_match(&self.target, c, &title);
                let kind = recommended.unwrap_or(Match::Manual);
                let depth = if matches!(kind, Match::Manual | Match::Smart(_)) {
                    related(&domains, c)
                } else {
                    0
                };
                let mut row = Row::from_cipher(c, kind, true);
                row.follow_password = self.data.mode == "username" && self.data.accounts.is_none()
                    && !self.data.needs_mask() && totp::offers_password(&self.target, &self.settings, c, kind);
                row.code_site = totp::offer_site(&self.target, &self.settings, c, kind);
                row.set_account_action(self.target.paired_username.as_deref());
                row.related = recommended == Some(Match::Manual);
                if recommended.is_some() { row.usage = usage.label(&c.id); }
                let disabled = fill_plan(self.data.mode, None, &row).is_none();
                (
                    (
                        disabled,
                        kind != Match::Direct,
                        recommended.is_none(),
                        recommended.map(|_| usage.rank(&c.id)),
                        search_rank(kind, depth, c.favorite),
                    ),
                    row,
                )
            })
            .collect();
        candidates.sort_by_key(|(rank, _)| *rank);
        self.data.rows = candidates.into_iter().map(|(_, row)| row).collect();
        drop(guard);
        // 排序期间可能已经切窗。展示前重新核对来源。
        self.check_session(state)?;
        if self.compact_login() {
            self.target.prepare_login_search(uia, false)?;
        }
        self.focus_panel(window)
    }

    pub(super) fn focus_panel(&mut self, window: &WebviewWindow) -> Result<(), &'static str> {
        let login = self.compact_login();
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
            // 系统可能拒绝程序化激活。保留列表供用户点选，不阻塞监听线程。
            if wait_for_search_click(login, front == self.target.hwnd, retried) {
                self.pending_search = true;
                crate::diag_log::debug("browser-popup", "搜索列表已显示，等待点击激活");
                return Ok(());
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

    pub(super) fn compact_login(&self) -> bool {
        !self.data.expanded
            && self.data.accounts.is_none()
            && matches!(self.data.mode, "username" | "password" | "both")
    }

    pub(super) fn prepare_click(
        &self,
        state: &AppState,
        uia: &IUIAutomation,
    ) -> Result<(), &'static str> {
        if self.compact_login() {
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
        if self.data.expanded {
            // 仅放宽展示条件。选择条目仍由 keep_visible 要求浮窗持有前台。
            let front = unsafe { GetForegroundWindow() };
            // 前台交接时 Windows 可能暂时返回空句柄。只保留展示，填入仍需 keep_visible。
            if front.0.is_null() {
                self.check_session(state)?;
                let now = Instant::now();
                if now.duration_since(*self.focus_gap.get_or_insert(now)) < PAGE_BLUR {
                    return self.target.validate_source();
                }
                return Err("搜索窗口失焦超时");
            }
            self.focus_gap = None;
            if self.pending_search && front == self.target.hwnd {
                self.check_session(state)?;
                return self.target.prepare_login_search(uia, false);
            }
            self.keep_visible(state, uia, window)?;
            self.pending_search = false;
        } else {
            self.check_session(state)?;
            let control = self.target.display_focus(uia)?;
            // 显隐按钮可能保留输入焦点，不一定再触发 UIA 焦点通知。重新走完整识别，不复用选择。
            if control.is_none()
                && self.data.needs_mask()
                && self.mask_check.is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(350))
            {
                self.mask_check = Some(Instant::now());
                if self.target.login_masked_again(uia) { return Err("密码已隐藏，重新识别"); }
            }
            if control.is_some() && !self.compact_login() {
                return Err("输入焦点已变化");
            }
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
                if control.is_some_and(page_surface) {
                    return Err("焦点已回到网页空白处");
                }
                return Err("原登录框失焦超时");
            }
            if control.is_none() {
                // 重新计算布局也会访问 UIA，布局完成后的复核同样允许短暂读不到坐标。
                let mut next_layout = None;
                let sample = self.target.sample_rect(uia).and_then(|()| {
                    if self.layout.needs_reposition(self.target.rect) {
                        next_layout = Some(self.target.layout(uia));
                        self.target.refresh_display_rect(uia)?;
                    }
                    Ok(())
                });
                if !display_rect_ready(&mut self.rect_gap, Instant::now(), sample)? {
                    ACTIVE_HWND.store(0, Ordering::Release);
                    return Ok(());
                }
                if let Some(layout) = next_layout {
                    self.layout = layout;
                    show_panel(window, &self.data, &self.layout, self.target.rect,
                        self.target.hwnd.0 as isize, Some(self), true)
                        .ok_or("建议窗口重新定位失败")?;
                }
            }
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
        let mut restore = matches!(self.data.mode, "both" | "username" | "password");
        let mut last = None;
        let mut reason = "输入框位置未稳定";
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(500) {
            let sample = self.target.search_field_rect(uia);
            if restore && matches!(sample, Err("原输入框未恢复焦点"))
                && unsafe { GetForegroundWindow() } == self.target.hwnd
            {
                restore = false;
                self.target.prepare_login_search(uia, true)?;
                continue;
            }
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

fn wait_for_search_click(login: bool, original_browser: bool, retried: bool) -> bool {
    login && original_browser && retried
}

#[test]
fn delayed_activation_only_keeps_login_list_over_original_browser() {
    assert!(wait_for_search_click(true, true, true));
    assert!(!wait_for_search_click(true, false, true));
    assert!(!wait_for_search_click(false, true, true));
    assert!(!wait_for_search_click(true, true, false));
}

fn display_rect_ready(
    since: &mut Option<Instant>,
    now: Instant,
    sample: Result<(), &'static str>,
) -> Result<bool, &'static str> {
    match sample {
        Ok(()) => {
            *since = None;
            Ok(true)
        }
        Err(reason) if transient_rect(reason)
            && now.duration_since(*since.get_or_insert(now)) < Duration::from_millis(400) =>
        {
            Ok(false)
        }
        Err(reason) => Err(reason),
    }
}

// 网页空白处通常把焦点交给文档或窗格。只等一次短复核，避免页面重绘时闪退。
pub(super) const PAGE_BLUR: Duration = Duration::from_millis(180);

fn page_surface(kind: i32) -> bool {
    kind == UIA_DocumentControlTypeId.0 || kind == UIA_PaneControlTypeId.0
}

fn retain_display(since: &mut Option<Instant>, now: Instant, control: Option<i32>) -> bool {
    let Some(kind) = control else {
        *since = None;
        return true;
    };
    let elapsed = now.duration_since(*since.get_or_insert(now));
    if page_surface(kind) {
        return elapsed < PAGE_BLUR;
    }
    let list = [
        UIA_ListControlTypeId,
        UIA_ListItemControlTypeId,
        UIA_MenuItemControlTypeId,
        UIA_MenuControlTypeId,
        UIA_ButtonControlTypeId, // 显隐切换后焦点可能停留在按钮上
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
    fn slow_ranking_does_not_replace_next_request() {
        let (late, pending) = mpsc::channel();
        assert!(ranking_result(pending).0.is_empty());
        let (tx, next) = mpsc::channel();
        assert!(late.send(("old".into(), Usage::default())).is_err());
        tx.send(("new".into(), Usage::default())).unwrap();
        assert_eq!(ranking_result(next).0, "new");
    }

    #[test]
    fn motion_is_measured_from_last_layout_not_last_sample() {
        let field = RECT { right: 240, bottom: 40, ..RECT::default() };
        let layout = Layout::new(field, None, vec![]);
        for dy in 0..=8 {
            let rect = RECT { top: dy, bottom: 40 + dy, ..field };
            assert_eq!(layout.needs_reposition(rect), dy > 3);
        }
        assert!(layout.needs_reposition(RECT { left: -10, ..field }));
    }

    #[test]
    fn only_missing_geometry_gets_a_bounded_display_grace_period() {
        let now = Instant::now();
        let mut gap = None;
        let missing = Err("无法读取输入框位置");
        assert_eq!(display_rect_ready(&mut gap, now, missing), Ok(false));
        assert!(display_rect_ready(&mut gap, now, Err("原文档已变化")).is_err());
        assert_eq!(display_rect_ready(&mut gap, now, Ok(())), Ok(true));
        assert_eq!(gap, None);
        assert_eq!(display_rect_ready(&mut gap, now, missing), Ok(false));
        assert!(display_rect_ready(&mut gap, now + Duration::from_millis(400), missing).is_err());
    }

    #[test]
    fn bounded_focus_and_rect_retries_never_retry_source_changes() {
        assert!(probe_retry("输入框位置无效", 0).is_some());
        assert!(probe_retry("无法读取输入框位置", 1).is_some());
        assert!(probe_retry("无法读取输入框位置", 2).is_none());
        for (reason, limit) in [("输入焦点已变化", 6), ("已切换到其他编辑框", 3), ("焦点不是标准编辑框", 6)] {
            assert!(probe_retry(reason, limit - 1).is_some());
            assert!(probe_retry(reason, limit).is_none());
        }
        assert!(probe_retry("地址栏与页面不一致", 0).is_none());
    }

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
    fn page_blur_closes_after_one_check_and_recovers_on_refocus() {
        for kind in [UIA_PaneControlTypeId, UIA_DocumentControlTypeId] {
            let start = Instant::now();
            let mut gap = None;
            let page = Some(kind.0);
            assert!(retain_display(&mut gap, start, page));
            assert!(retain_display(&mut gap, start + Duration::from_millis(120), None));
            assert!(gap.is_none());
            assert!(retain_display(&mut gap, start + PAGE_BLUR, page));
            assert!(!retain_display(&mut gap, start + PAGE_BLUR * 2, page));
        }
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
        let mut eye = None;
        assert!(retain_display(&mut eye, start, Some(UIA_ButtonControlTypeId.0)));
        assert!(retain_display(&mut eye, at(1800), Some(UIA_ButtonControlTypeId.0)));
        assert!(!retain_display(&mut eye, at(5100), Some(UIA_ButtonControlTypeId.0)));
        assert!(retain_display(&mut gap, at(910), list));
        assert!(retain_display(&mut gap, at(5000), list));
        assert!(!retain_display(&mut gap, at(5910), list));
    }

    #[test]
    fn quick_history_preserves_unmatched_and_orders_recommended_accounts() {
        use litewarden_core::matcher::{RankedCandidate, MatchReason};
        let mut ranked = ["a", "b", "c", "excluded"].map(|id| RankedCandidate {
            cipher_id: id.into(),
            score: 900,
            matched_sequence: None,
            reason: (id != "excluded").then_some(MatchReason::DomainMatch),
        });
        rank_quick(&mut ranked, vec![("c".into(), 1), ("b".into(), 4), ("excluded".into(), 9)]);
        assert_eq!(ranked.map(|r| r.cipher_id), ["c", "b", "a", "excluded"]);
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
    fn embedded_login_matches_receiver_and_default_domain_rules_only() {
        let mut cipher = example();
        let receiver = tauri::Url::parse("https://graph.qq.com/connect/").unwrap();
        for (uri, rule, expected) in [
            ("https://graph.qq.com/", Some(1), Some(Match::Direct)),
            ("https://wx.mail.qq.com/", None, Some(Match::OuterPage)),
            ("https://mail.qq.com", Some(0), Some(Match::OuterPage)),
            ("qq.com", None, Some(Match::OuterPage)),
            ("https://mail.qq.com", Some(1), None),
            ("https://mail.qq.com", Some(3), None),
            ("https://graph.qq.com/", Some(5), None),
            ("https://qq.com.example.org", None, None),
            ("http://mail.qq.com", None, None),
            ("https://mail.qq.com:8443", None, None),
        ] {
            cipher.uri_entries = vec![litewarden_core::models::VaultUri { uri: uri.into(), match_type: rule }];
            assert_eq!(embedded_match(&cipher, &receiver), expected, "{uri} {rule:?}");
        }
        cipher.uri_entries.clear();
        cipher.uris = vec!["https://portal.example.co.uk".into()];
        let receiver = tauri::Url::parse("https://id.example.co.uk/").unwrap();
        assert_eq!(embedded_match(&cipher, &receiver), Some(Match::OuterPage));
        cipher.uris = vec!["https://unrelated.co.uk".into()];
        assert_eq!(embedded_match(&cipher, &receiver), None);
    }

    #[test]
    fn first_visit_suggests_siblings_but_keeps_tenants_and_strict_rules_separate() {
        let mut cipher = example();
        for (host, uri, expected) in [
            ("accounts.example.org", "example.org", true),
            ("accounts.example.org", "accounts.example.org", true),
            ("accounts.example.org", "https://example.org/login", true),
            ("accounts.example.org", "https://other.example.org", true),
            ("tenant.github.io", "other.github.io", false),
            ("accounts.example.org", "http://example.org", false),
            ("accounts.example.org", "https://user@example.org", false),
            ("accounts.example.org", "example.org:8443", false),
            ("notexample.org", "example.org", false),
            ("tenant.github.io", "github.io", false),
            ("login.example.co.uk", "co.uk", false),
            ("login.example.co.uk", "example.co.uk", true),
        ] {
            let page = tauri::Url::parse(&format!("https://{host}/login")).unwrap();
            cipher.uris = vec![uri.into()];
            assert_eq!(saved_domain(&cipher, &page, true), expected, "{host} {uri}");
        }
        let page = tauri::Url::parse("https://accounts.example.org").unwrap();
        cipher.uris = vec!["example.org".into()];
        for rule in 0..=5 {
            cipher.uri_entries = vec![litewarden_core::models::VaultUri {
                uri: "example.org".into(),
                match_type: Some(rule),
            }];
            assert_eq!(saved_domain(&cipher, &page, true), rule == 0);
        }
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
    fn typed_account_is_matched_before_truncation_and_never_by_title_alone() {
        let mut a = example();
        a.username = Some("old@example.org".into());
        let mut b = example();
        b.username = Some("new@example.org".into());
        let mut candidates = vec![(&a, Match::Direct), (&b, Match::Direct)];
        retain_login_account(&mut candidates, "new@EXAMPLE.org");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].0.username, b.username);
        retain_login_account(&mut candidates, "another@example.org");
        assert!(candidates.is_empty());
        let mut related = vec![(&b, Match::Manual)];
        retain_login_account(&mut related, "new@example.org");
        assert!(related.is_empty());
    }

    #[test]
    fn password_focus_replaces_a_different_account_unless_password_only() {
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
        assert_eq!(fill_plan("password", None, &row), both);
        assert_eq!(fill_plan("password", Some(FillMode::Password), &row), password);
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
