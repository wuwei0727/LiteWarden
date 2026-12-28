use super::*;
use crate::state::UnlockedSession;
use litewarden_core::models::VaultCipher;
use litewarden_core::{
    matcher::{PopupPortMatch, browser_popup_match},
    totp::{generate_totp_at, totp_now_secs},
};
use uuid::Uuid;

pub(super) const WINDOW: Duration = Duration::from_secs(90);
fn resume_unsent(reason: &str, age: Duration) -> bool {
    age < WINDOW && matches!(reason, "已离开原浏览器窗口" | "原浏览器已隐藏" | "前台窗口已变化" | "页面或嵌入页来源暂不可读")
}

fn should_wait(remaining: u64, period: u64) -> bool {
    remaining <= 5.min(period.saturating_sub(1) / 2)
}

// 按解锁会话和条目隔离。记录完整发送，不推断服务端是否验证成功。
#[derive(Default)]
pub(super) struct RecentCodes {
    sent: std::collections::HashMap<(Uuid, String), u64>,
}

impl RecentCodes {
    fn used(&mut self, session: Uuid, id: &str, now: u64) -> bool {
        self.sent
            .retain(|(owner, _), end| *owner == session && *end > now);
        self.sent.contains_key(&(session, id.to_owned()))
    }

    fn record(
        &mut self,
        session: Uuid,
        id: &str,
        end: u64,
        count: usize,
        result: &Result<(), (&'static str, usize)>,
    ) {
        if count > 0 && (result.is_ok() || matches!(result, Err((_,sent)) if *sent==count)) {
            self.sent.insert((session, id.to_owned()), end);
        }
    }
}

pub(super) struct QuickStep {
    pub username: Option<String>,
    pub id: String,
    pub session: Uuid,
    pub window: isize,
    pub page: tauri::Url,
    pub first: Field,
}

pub(super) struct Follow {
    pub id: String,
    next: Field,
    username: String,
    related: bool,
    bar: IUIAutomationElement,
    session: Uuid,
    window: isize,
    origin: String,
    at: Instant,
    probe: usize,
    resumed: Option<Instant>,
    gap: Option<Instant>,
}

fn same_site(origin: &str, page: &tauri::Url, input: &tauri::Url) -> bool {
    page.scheme() == "https"
        && page.origin() == input.origin()
        && page.origin().ascii_serialization() == origin
}

// 相关条目必须显式选择。只使用已保存的网址，禁止从标题或使用历史推断。
pub(super) fn code_match(
    c: &litewarden_core::models::VaultCipher,
    page: &tauri::Url,
    input: &tauri::Url,
) -> Option<Match> {
    code_scope(c, page, input).ok()
}

fn safe_code_page(page: &tauri::Url, input: &tauri::Url) -> bool {
    page.origin() == input.origin()
        && input.scheme() == "https"
        && [page, input]
            .iter()
            .all(|url| url.username().is_empty() && url.password().is_none())
}

fn code_scope(
    c: &VaultCipher,
    page: &tauri::Url,
    input: &tauri::Url,
) -> Result<Match, &'static str> {
    if c.deleted || c.cipher_type != 1 || !c.has_totp {
        return Err("无可用动态码");
    }
    if !safe_code_page(page, input) {
        return Err("非同源HTTPS");
    }
    match browser_popup_match(c, input) {
        Some(PopupPortMatch::Same) => return Ok(Match::Direct),
        Some(PopupPortMatch::Different) => return Err("端口冲突"),
        None => {}
    }
    if bare_host(c, input) && search::saved_domain(c, input, true) {
        return Ok(Match::Direct);
    }
    if search::saved_domain(c, input, true) {
        return Ok(Match::Manual);
    }
    if exact_passkey(c, input) {
        return Ok(Match::Manual);
    }
    Err(
        if c.uri_entries
            .iter()
            .any(|e| !matches!(e.match_type, None | Some(0)))
        {
            "严格或禁止匹配规则未命中"
        } else if c
            .passkeys
            .iter()
            .any(|k| Some(k.rp_id.as_str()) == input.domain())
        {
            "通行密钥同站但网址或端口冲突"
        } else if !c.passkeys.is_empty() {
            "网址和通行密钥站点均未命中"
        } else {
            "网址未命中且无通行密钥"
        },
    )
}

// 无协议的完整主机名按默认 HTTPS 处理。禁止用标题、父域或相似名称自动关联。
fn bare_host(c: &VaultCipher, page: &tauri::Url) -> bool {
    let Some(host) = page.domain() else {
        return false;
    };
    let exact = |raw: &str| raw.trim().trim_end_matches('/').eq_ignore_ascii_case(host);
    page.scheme() == "https"
        && page.port().is_none()
        && if c.uri_entries.is_empty() {
            c.uris.iter().any(|u| exact(u))
        } else {
            c.uri_entries
                .iter()
                .any(|e| matches!(e.match_type, None | Some(0)) && exact(&e.uri))
        }
}

// 同一条目可同时保存桌面规则、移动端地址、其他站点和通行密钥。
// 仅精确 RP 可作为独立依据，不能覆盖显式限制或同主机的不安全地址。
fn exact_passkey(c: &VaultCipher, page: &tauri::Url) -> bool {
    let Some(host) = page.domain() else {
        return false;
    };
    if page.scheme() != "https"
        || page.port().is_some()
        || !page.username().is_empty()
        || page.password().is_some()
        || !c
            .passkeys
            .iter()
            .any(|k| k.rp_id.eq_ignore_ascii_case(host))
    {
        return false;
    }
    let compatible = |raw: &str| {
        let raw = raw.trim();
        if raw.is_empty() {
            return true;
        }
        let parsed = if raw.contains("://") {
            tauri::Url::parse(raw)
        } else {
            tauri::Url::parse(&format!("https://{raw}"))
        };
        parsed.is_ok_and(|u| {
            u.domain() != Some(host)
                || (u.origin() == page.origin()
                    && u.username().is_empty()
                    && u.password().is_none())
        })
    };
    if c.uri_entries.is_empty() {
        c.uris.iter().all(|u| compatible(u))
    } else {
        c.uri_entries
            .iter()
            .all(|e| matches!(e.match_type, None | Some(0)) && compatible(&e.uri))
    }
}

pub(super) fn log_rejections(all: &[VaultCipher], page: &tauri::Url, input: &tauri::Url) {
    let mut counts = std::collections::BTreeMap::new();
    for c in all
        .iter()
        .filter(|c| c.has_totp && c.cipher_type == 1 && !c.deleted)
    {
        if let Err(reason) = code_scope(c, page, input) {
            *counts.entry(reason).or_insert(0usize) += 1;
        }
    }
    crate::diag_log::info("browser-popup", &format!("动态码候选排除统计 {counts:?}"));
}

// 先确定同站同账号候选数量，再判断是否能自动关联。密码相同不能消除歧义。
enum Independent<'a> {
    None,
    Multiple,
    Unique(&'a VaultCipher),
}

fn independent<'a>(login: &VaultCipher, all: &'a [VaultCipher], page: &tauri::Url) -> Independent<'a> {
    if login.has_totp || login.deleted || login.cipher_type != 1
        || browser_popup_match(login, page) != Some(PopupPortMatch::Same)
        || login.username.as_deref().is_none_or(|v| v.trim().is_empty())
    {
        return Independent::None;
    }
    let mut candidates = all.iter().filter(|c| {
        c.id != login.id && c.username == login.username
            && c.organization_id == login.organization_id
            && code_scope(c, page, page).is_ok()
            && (browser_popup_match(c, page) == Some(PopupPortMatch::Same)
                || bare_host(c, page) || exact_passkey(c, page))
    });
    match (candidates.next(), candidates.next()) {
        (Some(c), None) => Independent::Unique(c),
        (Some(_), Some(_)) => Independent::Multiple,
        _ => Independent::None,
    }
}

fn linked_code<'a>(login: &VaultCipher, all: &'a [VaultCipher], page: &tauri::Url) -> Option<&'a VaultCipher> {
    match independent(login, all, page) {
        Independent::Unique(c) if login.password.as_deref().is_some_and(|p| !p.is_empty())
            && c.password == login.password => Some(c),
        _ => None,
    }
}

fn unique_direct(all: &[VaultCipher], page: &tauri::Url, input: &tauri::Url, id: &str, username: &str) -> bool {
    if id.is_empty() || username.trim().is_empty() {
        return false;
    }
    // 只核对本次登录账号。其他用户名不构成冲突，同名重复条目仍须点选。
    let mut matches = all.iter().filter(|c| {
        c.username.as_deref().is_some_and(|u| u.trim().eq_ignore_ascii_case(username.trim()))
            && code_match(c, page, input) == Some(Match::Direct)
    });
    matches.next().is_some_and(|c| c.id == id && c.username.as_deref() == Some(username))
        && matches.next().is_none()
}

fn auto_code(kind: Match, related_login: bool, enabled: bool, strong: bool) -> bool {
    kind == Match::Direct && !related_login && enabled && strong
}

const PROBES_MS: [u64; 15] = [
    350, 800, 1500, 2500, 4000, 6000, 9000, 13000, 18000, 24000, 32000, 45000, 60000, 75000, 87000,
];

fn pause_for_window(next: Field, elapsed: Duration) -> bool {
    next == Field::Totp && elapsed < WINDOW
}

fn can_wait(next: Field, elapsed: Duration) -> bool {
    next == Field::Totp && elapsed < Duration::from_secs(3)
}

fn probe_elapsed(login: Instant, resumed: Option<Instant>, now: Instant) -> Duration {
    resumed.map_or_else(|| now.duration_since(login), |t| {
        now.duration_since(t) + Duration::from_millis(PROBES_MS[0])
    })
}

fn password_probe_due(cursor: &mut usize, elapsed: Duration) -> bool {
    // 只在用户名已填后的短时间内补查，未获得密码框焦点时绝不移动焦点。
    const TIMES: [u64; 5] = [300, 850, 1600, 3000, 5200];
    if elapsed > Duration::from_secs(6) { return false; }
    let ready = TIMES.partition_point(|ms| Duration::from_millis(*ms) <= elapsed);
    if ready <= *cursor { return false; }
    *cursor = ready;
    true
}

#[test]
fn delayed_password_page_retries_are_bounded_and_do_not_replay() {
    let mut cursor = 0;
    for (ms, due) in [(0,false),(450,true),(500,false),(1700,true),(1750,false),(3100,true),(6200,false)] {
        assert_eq!(password_probe_due(&mut cursor, Duration::from_millis(ms)), due);
    }
}

fn probe_due(cursor: &mut usize, elapsed: Duration) -> bool {
    let ready = PROBES_MS.partition_point(|ms| Duration::from_millis(*ms) <= elapsed);
    if ready <= *cursor {
        return false;
    }
    *cursor = ready;
    true
}

fn next_step(
    first: Field,
    both: bool,
    has_totp: bool,
    settings: &BrowserPopupSettings,
    split_login: bool,
) -> Option<Field> {
    if both || first == Field::Password {
        return has_totp.then_some(Field::Totp);
    }
    (first == Field::Username && split_login && settings.follow_password && settings.password)
        .then_some(Field::Password)
}

// 仅在用户已选定条目且账号写入成功后调用。相关条目只授权密码这一步。
fn allow_follow(kind: Match, next: Field, related_uri: bool) -> bool {
    kind == Match::Direct
        || (next == Field::Password
            && related_uri
            && matches!(kind, Match::Manual | Match::Smart(_)))
}

// 保留本次登录上下文只用于之后的搜索和绑定，不能据此自动选择动态码。
fn can_follow_code(cipher: &VaultCipher, all: &[VaultCipher], direct: bool) -> bool {
    cipher.has_totp
        || (direct
            && cipher
                .username
                .as_ref()
                .is_some_and(|v| !v.trim().is_empty())
            && all
                .iter()
                .any(|c| c.cipher_type == 1 && c.has_totp && !c.deleted))
}

fn quick_next(
    first: Field,
    all: &[VaultCipher],
    cipher: &litewarden_core::models::VaultCipher,
    page: &tauri::Url,
    settings: &BrowserPopupSettings,
) -> Option<(Field, bool)> {
    if !settings.enabled
        || page.scheme() != "https"
        || settings
            .excluded_hosts
            .iter()
            .any(|h| Some(h.as_str()) == page.host_str())
    {
        return None;
    }
    let kind = match browser_popup_match(cipher, page) {
        Some(PopupPortMatch::Same) => Match::Direct,
        Some(_) => return None,
        None => Match::Manual,
    };
    let next = next_step(
        first,
        false,
        can_follow_code(cipher, all, login_scope(cipher, page)),
        settings,
        cipher.password.as_ref().is_some_and(|v| !v.is_empty()),
    )?;
    if !allow_follow(kind, next, search::related_login_uri(cipher, page))
        && !(next == Field::Totp && login_scope(cipher, page))
    {
        return None;
    }
    Some((next, kind != Match::Direct && !(next == Field::Totp && bare_host(cipher, page))))
}

fn manual_login<'a>(all: &'a [VaultCipher], page: &tauri::Url, user: &str) -> Option<&'a VaultCipher> {
    if user.is_empty() || !safe_code_page(page, page) { return None; }
    let mut matching = all.iter().filter(|c| !c.deleted && c.cipher_type == 1
        && c.username.as_deref() == Some(user)
        && (browser_popup_match(c, page) == Some(PopupPortMatch::Same)
            || (bare_host(c, page) && search::saved_domain(c, page, true))));
    let login = matching.next()?;
    (matching.next().is_none() && login.has_totp && code_match(login, page, page) == Some(Match::Direct))
        .then_some(login)
}

impl Follow {
    pub(super) fn from_manual(m: &mut save::ManualReminder, state: &AppState, recheck: bool) -> Option<Self> {
        let target = &m.target;
        if unsafe { GetForegroundWindow() } != target.hwnd || !target.single_page()
            || !safe_code_page(&target.page, &target.input_page) || m.expires <= Instant::now() {
            return None;
        }
        let login = m.login.as_mut()?;
        if !login.ready_for_code(target, recheck) { return None; }
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref().filter(|s| s.session_id == m.session)?;
        let at = login.take_step(&m.username)?;
        let Some(cipher) = manual_login(&session.snapshot.ciphers, &target.input_page, &m.username) else {
            login.stop("手动登录未匹配唯一同站账号及动态码，保留点选");
            return None;
        };
        login.stop("手动登录已核验唯一同站账号，等待动态码");
        Some(Self {
            id: cipher.id.clone(), next: Field::Totp, username: m.username.clone(), related: false,
            bar: target.address_bar_handle(), session: m.session, window: target.hwnd.0 as isize,
            origin: target.input_page.origin().ascii_serialization(), at, probe: 0, resumed: None, gap: None,
        })
    }

    pub fn after_quick(step: QuickStep, state: &AppState, uia: &IUIAutomation) -> Option<Self> {
        let settings = state.browser_popup();
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0 as isize != step.window {
            return None;
        }
        let root = unsafe { uia.ElementFromHandle(hwnd) }.ok()?;
        let bar = target::address_bar(uia, &root)?;
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref().filter(|s| s.session_id == step.session)?;
        let cipher = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| c.id == step.id && !c.deleted && c.cipher_type == 1)?;
        if step.username.is_some() && cipher.username != step.username {
            return None;
        }
        let (next, related) = quick_next(
            step.first,
            &session.snapshot.ciphers,
            cipher,
            &step.page,
            &settings,
        )?;
        Some(Self {
            id: step.id,
            session: step.session,
            window: step.window,
            username: cipher.username.clone().unwrap_or_default(),
            related,
            next,
            bar,
            origin: step.page.origin().ascii_serialization(),
            at: Instant::now(),
            probe: 0,
            resumed: None,
            gap: None,
        })
    }

    pub fn expects(&self, kind: Field) -> bool {
        self.next == kind
    }

    pub fn after_fill(
        p: &Popup,
        index: usize,
        mode: Option<FillMode>,
        state: &AppState,
    ) -> Option<Self> {
        let row = p.data.rows.get(index)?;
        let (first, both) = fill_plan(p.data.mode, mode, row)?;
        if p.target.page.scheme() != "https"
            || p.target.page.origin() != p.target.input_page.origin()
        {
            return None;
        }
        let guard = state.session.try_lock().ok()?;
        let session = guard.as_ref()?;
        let cipher = session.snapshot.ciphers.iter().find(|c| {
            c.id == row.cipher_id
                && !c.deleted
                && c.username.as_deref().unwrap_or_default() == row.username
        })?;
        let next = next_step(
            first,
            both,
            can_follow_code(cipher, &session.snapshot.ciphers, login_scope(cipher, &p.target.input_page)),
            &p.settings,
            p.data.mode == "username"
                && p.data.accounts.is_none()
                && row.has_password
                && p.target.single_page(),
        )?;
        let related = row.kind != Match::Direct && !(next == Field::Totp && bare_host(cipher, &p.target.input_page));
        let manual_code = next == Field::Totp
            && login_scope(cipher, &p.target.input_page);
        if !manual_code
            && !allow_follow(
                row.kind,
                next,
                related && search::related_login_uri(cipher, &p.target.input_page),
            )
        {
            return None;
        }
        crate::diag_log::debug(
            "browser-popup",
            &format!(
                "#{} 已关联登录下一步={next:?} 本次相关账号={related}",
                p.data.id
            ),
        );
        Some(Self {
            id: cipher.id.clone(),
            username: row.username.clone(),
            related,
            next,
            bar: p.target.address_bar_handle(),
            session: session.session_id,
            window: p.target.hwnd.0 as isize,
            origin: p.target.input_page.origin().ascii_serialization(),
            at: Instant::now(),
            probe: 0,
            resumed: None,
            gap: None,
        })
    }

    // 导航期间 UIA 可能暂时读不到原地址栏。丢失时只保留关联，实际写入仍须重新验证页面。
    pub fn check(&mut self, uia: &IUIAutomation) -> Result<(), &'static str> {
        if self.at.elapsed() >= WINDOW {
            return Err("续填已超时");
        }
        let hwnd = unsafe { GetForegroundWindow() };
        let fg = hwnd.0 as isize;
        if fg != self.window {
            if pause_for_window(self.next, self.at.elapsed()) {
                if self.gap.is_none() {
                    crate::diag_log::debug("browser-popup", "动态码续填暂停，等待原窗口返回");
                }
                // 切窗不消耗地址栏恢复时间，也不延长登录关联有效期。
                self.gap = Some(Instant::now());
                return Ok(());
            }
            return Err("已切换前台窗口");
        }
        let origin = tauri::Url::parse(&self.origin).map_err(|_| "原始站点无效")?;
        let read = |bar: &IUIAutomationElement| {
            target::value_pattern(bar)
                .and_then(|p| unsafe { p.CurrentValue().ok() })
                .map(|v| v.to_string())
                .filter(|v| !v.trim().is_empty())
        };
        let mut address = read(&self.bar);
        if address.is_none()
            && fg == self.window
            && self.gap.is_some()
            && let Ok(root) = unsafe { uia.ElementFromHandle(hwnd) }
            && let Some(bar) = target::address_bar(uia, &root)
        {
            address = read(&bar);
            self.bar = bar;
        }
        let status = address
            .as_deref()
            .map(|v| target::address_matches(&origin, v));
        if status == Some(false) {
            return Err("地址栏站点已变化");
        }
        if status.is_none() {
            if self.gap.is_none() {
                crate::diag_log::debug("browser-popup", "续填等待前台窗口或地址栏恢复");
            }
            let elapsed = self.gap.get_or_insert_with(Instant::now).elapsed();
            if !can_wait(self.next, elapsed) {
                return Err("前台窗口或地址栏持续不可读");
            }
        } else if self.gap.take().is_some() {
            self.probe = 0;
            self.resumed = Some(Instant::now());
            crate::diag_log::debug("browser-popup", "续填已重新核对原站点");
        }
        Ok(())
    }

    // 页面异步加载可能没有新的 UIA 焦点事件。只复查焦点，不移动焦点或重放写入。
    pub fn take_probe(&mut self) -> bool {
        if self.next == Field::Password && self.gap.is_none() {
            return password_probe_due(&mut self.probe, self.at.elapsed());
        }
        if self.next != Field::Totp || self.gap.is_some() {
            return false;
        }
        // 恢复后立即探测一次，随后按恢复时间重试。登录关联仍按原始时间过期。
        let elapsed = probe_elapsed(self.at, self.resumed, Instant::now());
        self.at.elapsed() < WINDOW && probe_due(&mut self.probe, elapsed)
    }

    pub fn password_pending(&self) -> bool {
        self.next == Field::Password
    }

    pub fn fill_password(
        &mut self,
        popup: &Popup,
        state: &AppState,
        uia: &IUIAutomation,
    ) -> Result<bool, &'static str> {
        if !self.password_pending()
            || popup.data.mode != "password"
            || !popup.settings.follow_password
        {
            return Err("当前不是分步登录密码页");
        }
        {
            let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
            let session = guard.as_ref().ok_or("密码库已锁定")?;
            if !self.applies(&popup.target, session) {
                return Err("来源、窗口或会话已变化");
            }
        }
        if self.username.trim().is_empty() {
            return Err("原账号不可用");
        }
        popup.target.verify_password_step(uia, &self.username)?;
        popup.validate(state, uia)?;
        let input = popup.target.checked_input(uia, Field::Password)?;
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard.as_ref().ok_or("密码库已锁定")?;
        let cipher = session
            .snapshot
            .ciphers
            .iter()
            .find(|c| {
                c.id == self.id
                    && c.cipher_type == 1
                    && !c.deleted
                    && c.username.as_deref() == Some(self.username.as_str())
            })
            .ok_or("所选条目或账号已变化")?;
        let matched = browser_popup_match(cipher, &popup.target.input_page);
        if matched != Some(PopupPortMatch::Same)
            && !(self.related
                && matched.is_none()
                && search::related_login_uri(cipher, &popup.target.input_page))
        {
            return Err("所选条目与当前登录页不再匹配");
        }
        let password = cipher
            .password
            .as_deref()
            .filter(|v| !v.is_empty() && !v.contains('\0'))
            .ok_or("条目没有可用密码")?;
        if !self.applies(&popup.target, session) || state.browser_popup() != popup.settings {
            return Err("会话已过期或设置已变更");
        }
        popup.target.validate(uia)?;
        input.write_empty_password(password)?;
        let has_totp = can_follow_code(
            cipher,
            &session.snapshot.ciphers,
            login_scope(cipher, &popup.target.input_page),
        ) && login_scope(cipher, &popup.target.input_page);
        let exact_host = bare_host(cipher, &popup.target.input_page);
        drop(guard);
        state.touch_activity();
        self.at = Instant::now();
        self.probe = 0;
        self.resumed = None;
        self.related &= !exact_host;
        self.next = Field::Totp;
        Ok(has_totp)
    }

    pub fn applies(&self, target: &Target, session: &UnlockedSession) -> bool {
        self.at.elapsed() < WINDOW
            && self.session == session.session_id
            && self.window == target.hwnd.0 as isize
            && same_site(&self.origin, &target.page, &target.input_page)
    }
}

// 仅允许 Windows 系统凭据对话框暂时接管前台。不要依赖窗口标题。
fn system_prompt(hwnd: HWND) -> bool {
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    let Some((_, path)) = super::super::window_probe::query_process_image(pid) else {
        return false;
    };
    let Some(root) = std::env::var_os("SystemRoot") else {
        return false;
    };
    let broker = std::path::PathBuf::from(root)
        .join("System32")
        .join("CredentialUIBroker.exe");
    path.eq_ignore_ascii_case(&broker.to_string_lossy())
}

fn deadline(remaining: u64) -> Instant {
    // remaining_secs 向上取整，提前一秒终止，避免在最后一格跨周期。
    Instant::now() + Duration::from_secs(remaining.saturating_sub(1).min(90))
}

pub(super) struct Paused {
    binding: Option<(String, String)>,
    target: Target,
    settings: BrowserPopupSettings,
    session: Uuid,
    cipher: String,
    username: String,
    kind: Match,
    login: Option<String>,
    code: zeroize::Zeroizing<String>,
    sent: usize,
    until: Instant,
    returned: Option<Instant>,
}

#[derive(Debug, PartialEq)]
enum Decision {
    Wait,
    Resume,
    Cancel,
}

fn decision(expired: bool, original: bool, broker: bool, settled: bool) -> Decision {
    if expired || (!original && !broker) {
        Decision::Cancel
    } else if !original || !settled {
        Decision::Wait
    } else {
        Decision::Resume
    }
}

impl Paused {
    // 不抢焦点，不模拟按键。每次重入都重新验证会话、关联条目、当前码和原文档。
    pub fn poll(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        recent: &mut RecentCodes,
    ) -> Result<bool, &'static str> {
        if state.browser_popup() != self.settings {
            return Err("设置变化");
        }
        let now = Instant::now();
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0.is_null() && now < self.until {
            self.returned = None;
            return Ok(true);
        }
        let original = hwnd == self.target.hwnd;
        let broker = !original && system_prompt(hwnd);
        let settled = if original {
            self.returned.get_or_insert(now).elapsed() >= Duration::from_millis(180)
        } else {
            self.returned = None;
            false
        };
        let action = decision(now >= self.until, original, broker, settled);
        if action == Decision::Cancel {
            return Err(if now >= self.until {
                "动态码已到换码边界"
            } else {
                "切换到其他窗口"
            });
        }
        let Ok(guard) = state.session.try_lock() else {
            return Ok(true);
        };
        let session = guard
            .as_ref()
            .filter(|s| s.session_id == self.session)
            .ok_or("密码库已锁定或切换")?;
        if action == Decision::Wait {
            return Ok(true);
        }
        let all = &session.snapshot.ciphers;
        let selected = all
            .iter()
            .find(|c| {
                c.id == self.cipher
                    && c.username.as_deref().unwrap_or_default() == self.username
                    && (self.binding.is_some()
                        || code_match(c, &self.target.page, &self.target.input_page)
                            == Some(self.kind))
            })
            .ok_or("动态码账号或网址变化")?;
        if self.target.codes.as_ref().is_some_and(|c| c.contextual && !c.automatic)
            && !unique_direct(all, &self.target.page, &self.target.input_page, &self.cipher, &self.username)
        {
            return Err("动态码目标已变化");
        }
        if let Some((key, login)) = &self.binding {
            if binding_key(session, login, &self.target.input_page).as_ref() != Some(key) {
                return Err("登录账号变化");
            }
            if bound(state, session, key, login, &self.target.input_page).is_none_or(|c| c.id != self.cipher) {
                return Err("动态码绑定变化");
            }
        } else if let Some(id) = &self.login {
            let login = all.iter().find(|c| &c.id == id).ok_or("原登录条目已变化")?;
            if linked_code(login, all, &self.target.input_page).is_none_or(|c| c.id != selected.id)
            {
                return Err("登录条目关联变化");
            }
        } else if self.kind != Match::Direct {
            return Err("缺少直接登录关联");
        }
        let now = totp_now_secs();
        if recent.used(self.session, &self.cipher, now) {
            return Err("本周期已完整发送");
        }
        let fresh = generate_totp_at(selected.totp_secret.as_deref().ok_or("动态码不可用")?, now)
            .map_err(|_| "动态码不可用")?;
        if fresh.code != *self.code || fresh.remaining_secs <= 1 {
            return Err("动态码已变化或临近过期");
        }
        let result = self.target.write_code(
            uia,
            &fresh.code,
            true,
            self.sent,
            self.until.min(deadline(fresh.remaining_secs)),
        );
        recent.record(
            self.session,
            &self.cipher,
            now.saturating_add(fresh.remaining_secs),
            self.target.code_count(),
            &result,
        );
        match result {
            Ok(()) => {
                drop(guard);
                state.touch_activity();
                crate::diag_log::info("browser-popup", "动态码恢复完成，全部回读一致");
                Ok(false)
            }
            Err((reason, sent)) => {
                if sent < self.target.code_count()
                    && system_prompt(unsafe { GetForegroundWindow() })
                {
                    self.sent = sent;
                    self.returned = None;
                    return Ok(true);
                }
                Err(reason)
            }
        }
    }
}

fn scope_key(server: &str, owner: &str, page: &tauri::Url, id: &str, user: &str) -> String {
    use sha2::{Digest, Sha256};
    let scope = serde_json::to_vec(&(server, owner, page.origin().ascii_serialization(), id, user))
        .unwrap();
    format!("otp_link_{:x}", Sha256::digest(scope))
}

fn login_scope(c: &VaultCipher, page: &tauri::Url) -> bool {
    if !safe_code_page(page, page) || c.deleted || c.cipher_type != 1 {
        return false;
    }
    match browser_popup_match(c, page) {
        Some(PopupPortMatch::Same) => true,
        Some(_) => false,
        None => search::saved_domain(c, page, true) || exact_passkey(c, page),
    }
}

// 没有本次登录记录时，仅向用户提供明确确认的入口，不能自动发送。
fn recovery_login<'a>(otp: &VaultCipher, all: &'a [VaultCipher], page: &tauri::Url) -> Option<&'a VaultCipher> {
    if !binding_allowed(otp) || code_scope(otp, page, page).is_err() {
        return None;
    }
    let mut matches = all.iter().filter(|c| c.username == otp.username
        && c.organization_id == otp.organization_id
        && c.password.as_ref().is_some_and(|v| !v.is_empty())
        && login_scope(c, page));
    let login = matches.next()?;
    (matches.next().is_none() && (!login.has_totp || login.id == otp.id)).then_some(login)
}

fn confirmable(login: &VaultCipher, otp: &VaultCipher, page: &tauri::Url) -> bool {
    binding_allowed(otp) && login_scope(login, page)
        && login.username == otp.username && login.organization_id == otp.organization_id
        && (!login.has_totp || login.id == otp.id)
        && code_scope(otp, page, page).is_ok()
}

fn binding_key(session: &UnlockedSession, id: &str, page: &tauri::Url) -> Option<String> {
    if page.scheme() != "https" {
        return None;
    }
    let login = session.snapshot.ciphers.iter().find(|c| {
        c.id == id && login_scope(c, page)
    })?;
    let user = login.username.as_deref().filter(|v| !v.trim().is_empty())?;
    Some(scope_key(
        &session.meta.server_url,
        &session.meta.email,
        page,
        id,
        user,
    ))
}

fn binding_allowed(c: &VaultCipher) -> bool {
    c.has_totp
        && !c.deleted
        && c.cipher_type == 1
        && c.uri_entries
            .iter()
            .all(|u| matches!(u.match_type, None | Some(0)))
}

// 快捷绑定保留严格的同站同账号限制。搜索页手动绑定沿用原有 ID 格式。
fn binding_value(id: &str, picked: bool) -> String {
    if picked { id.to_owned() } else { format!("same-account:{id}") }
}

fn resolve_binding<'a>(
    saved: &str, login: &VaultCipher, all: &'a [VaultCipher], page: &tauri::Url,
) -> Option<&'a VaultCipher> {
    if !login_scope(login, page) {
        return None;
    }
    let quick = saved.strip_prefix("same-account:");
    let c = all.iter().find(|c| c.id == quick.unwrap_or(saved) && binding_allowed(c))?;
    if login.has_totp && (quick.is_none() || login.id != c.id) {
        return None;
    }
    if quick.is_some() && !confirmable(login, c, page) {
        return None;
    }
    Some(c)
}

fn bound<'a>(
    state: &AppState, session: &'a UnlockedSession, key: &str, source: &str, page: &tauri::Url,
) -> Option<&'a VaultCipher> {
    let saved = state.open_store().ok()?.get_setting(key).ok()??;
    let all = &session.snapshot.ciphers;
    let login = all.iter().find(|c| c.id == source)?;
    resolve_binding(&saved, login, all, page)
}

#[derive(Default)]
pub(super) struct Request {
    unsent: Option<Follow>,
    key: Option<String>,
    bound_id: Option<String>,
    source_login: Option<String>,
    picked: bool,
    bind: bool,
    session: Option<Uuid>,
    pending: Option<(usize, bool)>,
    linked_login: Option<String>,
    refresh: Option<Instant>,
    periods: Vec<u64>,
    generated_at: u64,
}

impl Popup {
    pub fn prepare_codes(
        &mut self,
        state: &AppState,
        follow: &mut Option<Follow>,
    ) -> Result<(), &'static str> {
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard.as_ref().ok_or("密码库已锁定")?;
        if !safe_code_page(&self.target.page, &self.target.input_page) {
            return Err("非同源HTTPS");
        }
        self.otp.session = Some(session.session_id);
        self.data.code_hint = Some("未关联本次登录，请手动选择");
        let unlinked = follow.is_none();
        let preferred = follow.take_if(|f| f.window == self.target.hwnd.0 as isize && f.gap.is_none()).filter(|f| {
            let reason = if f.next != Field::Totp {
                "预期步骤不是动态码"
            } else if f.session != session.session_id {
                "密码库会话已变化"
            } else if self.target.codes.as_ref().and_then(|c| c.readonly_account.as_deref())
                .is_some_and(|value| value.trim() != f.username.trim()) {
                "验证页面账号与本次登录不一致"
            } else if !f.applies(&self.target, session) {
                "已超时或页面来源不同"
            } else {
                return true;
            };
            self.data.code_hint = Some(reason);
            crate::diag_log::info("browser-popup", &format!("动态码续填取消：{reason}"));
            false
        });
        if let Some(f) = preferred {
            if let Some(source) = session.snapshot.ciphers.iter()
                .find(|c| c.id == f.id && c.username.as_ref() == Some(&f.username))
                && self.target.codes.as_ref().is_some_and(|c| c.automatic)
                && let Some(key) = binding_key(session, &f.id, &self.target.input_page)
            {
                if !source.has_totp {
                    self.data.login_account = Some(f.username.clone());
                }
                if let Some(c) = bound(state, session, &key, &f.id, &self.target.input_page) {
                    self.data.rows.retain(|r| r.cipher_id != c.id);
                    self.data
                        .rows
                        .insert(0, Row::from_cipher(c, Match::Manual, false));
                    self.otp.bound_id = Some(c.id.clone());
                    if self.settings.auto_totp {
                        self.otp.pending = Some((0, true));
                    }
                }
                self.otp.source_login = Some(f.id.clone());
                self.otp.key = Some(key);
            }
            if self.otp.bound_id.is_none() {
                let linked = session
                    .snapshot
                    .ciphers
                    .iter()
                    .find(|c| c.id == f.id && c.username.as_deref() == Some(f.username.as_str()))
                    .and_then(|c| {
                        linked_code(c, &session.snapshot.ciphers, &self.target.input_page)
                    });
                let preferred_id = linked.map_or(f.id.as_str(), |c| c.id.as_str());
                if linked.is_some() {
                    crate::diag_log::debug(
                        "browser-popup",
                        "同站同账号密码一致，已关联唯一独立动态码条目",
                    );
                }
                if let Some(pos) = self
                    .data
                    .rows
                    .iter()
                    .position(|r| r.cipher_id == preferred_id && r.username == f.username)
                {
                    self.data.rows[..=pos].rotate_right(1);
                    let row = &self.data.rows[0];
                    if auto_code(
                        if linked.is_some() {
                            Match::Direct
                        } else {
                            row.kind
                        },
                        f.related,
                        self.settings.auto_totp,
                        self.target.codes.as_ref().is_some_and(|c| c.automatic ||
                            (c.contextual && linked.is_none() && unique_direct(
                                &session.snapshot.ciphers, &self.target.page, &self.target.input_page,
                                &f.id, &f.username,
                            ))),
                    ) {
                        self.otp.linked_login = linked.map(|_| f.id.clone());
                        self.otp.pending = Some((0, true));
                    } else {
                        let reason = if !self.settings.auto_totp {
                            "自动填充已关闭"
                        } else if f.related || (linked.is_none() && row.kind != Match::Direct) {
                            "仅相关账号"
                        } else {
                            "缺少验证器标识"
                        };
                        self.data.code_hint = Some(reason);
                        crate::diag_log::info(
                            "browser-popup",
                            &format!("动态码保留点选：{reason}"),
                        );
                    }
                } else {
                    let all = &session.snapshot.ciphers;
                    let candidate = all.iter().find(|c| c.id == f.id && c.username.as_ref() == Some(&f.username))
                        .map(|login| independent(login, all, &self.target.input_page));
                    let hint = match candidate {
                        Some(Independent::Multiple) => "同账号有多个动态码，请选择",
                        Some(Independent::Unique(c)) if self.otp.key.is_some() && binding_allowed(c)
                            && self.data.rows.iter().any(|r| r.cipher_id == c.id) => {
                            self.data.rows.sort_by_key(|r| r.cipher_id != c.id);
                            self.data.remember_code = true;
                            "独立条目密码不同或为空"
                        }
                        _ if f.related => "登录条目仅相关，请手动选择",
                        _ => "未找到可自动关联的动态码",
                    };
                    self.data.code_hint = Some(hint);
                    crate::diag_log::info("browser-popup", &format!("动态码保留点选：{hint}"));
                }
            }
            if matches!(self.otp.pending, Some((_, true))) {
                self.otp.unsent = Some(f);
            }
        } else {
            crate::diag_log::debug("browser-popup", "动态码保留点选：没有有效登录关联");
        }
        if unlinked && self.data.rows.len() == 1 && self.data.rows[0].kind == Match::Direct {
            self.data.code_hint = Some("本站已匹配，未关联本次登录，请点选");
        } else if self.otp.pending.is_none() && self.otp.bound_id.is_none() && !self.data.rows.is_empty()
            && (self.data.rows.len() == 1
                || self.otp.source_login.as_ref() == Some(&self.data.rows[0].cipher_id))
            && self.target.codes.as_ref().is_some_and(|c| c.automatic)
        {
            let all = &session.snapshot.ciphers;
            let page = &self.target.input_page;
            if let Some(otp) = all.iter().find(|c| c.id == self.data.rows[0].cipher_id) {
                let source = match &self.otp.source_login {
                    Some(id) => all.iter().find(|c| &c.id == id),
                    None if unlinked =>
                        recovery_login(otp, all, page),
                    _ => None,
                };
                if let Some(login) = source
                    && confirmable(login, otp, page)
                    && let Some(key) = binding_key(session, &login.id, page)
                {
                    self.otp.source_login = Some(login.id.clone());
                    self.otp.key = Some(key);
                    self.data.remember_code = true;
                    self.data.code_hint = Some("确认绑定到本站");
                }
            }
        }
        if self.otp.pending.is_some() {
            self.data.code_hint = None;
        } else if !self.settings.auto_totp {
            self.data.code_hint = Some("自动填充已关闭");
        } else if self.target.codes.as_ref().is_some_and(|c| c.contextual) {
            self.data.code_hint = Some("未能确认本次登录账号，点击账号填入");
        } else if !self.target.codes.as_ref().is_some_and(|c| c.automatic) {
            self.data.code_hint = Some("未确认网页需要验证器动态码，点击账号填入");
        }
        let direct = self
            .data
            .rows
            .iter()
            .filter(|r| r.kind == Match::Direct)
            .count();
        crate::diag_log::debug(
            "browser-popup",
            &format!(
                "#{} 动态码 直接={} 相关={} 自动待填={} 自动设置={} 验证器标识={}",
                self.data.id,
                direct,
                self.data.rows.len() - direct,
                self.otp.pending.is_some(),
                self.settings.auto_totp,
                self.target.codes.as_ref().is_some_and(|c| c.automatic)
            ),
        );
        self.data.rows.truncate(self.settings.max_rows);
        self.refresh_codes(session).ok_or("动态码不可用")
    }

    fn manual_code_fallback(&mut self, hint: &'static str) {
        self.otp.unsent = None;
        self.otp.pending = None;
        self.otp.bind = false;
        self.data.waiting = None;
        self.data.reused = false;
        self.data.code_hint = Some(hint);
    }

    fn refresh_codes(&mut self, session: &UnlockedSession) -> Option<()> {
        if Some(session.session_id) != self.otp.session {
            return None;
        }
        let mut codes = Vec::new();
        self.otp.periods.clear();
        self.otp.generated_at = totp_now_secs();
        for row in &self.data.rows {
            let c = session.snapshot.ciphers.iter().find(|c| {
                c.id == row.cipher_id
                    && c.username.as_deref().unwrap_or_default() == row.username
                    && !c.deleted
                    && c.cipher_type == 1
                    && c.has_totp
                    && (self.otp.picked
                        || self.otp.bound_id.as_ref() == Some(&c.id)
                        || code_match(c, &self.target.page, &self.target.input_page)
                            == Some(row.kind))
            })?;
            let value = c
                .totp_secret
                .as_deref()
                .and_then(|secret| generate_totp_at(secret, self.otp.generated_at).ok());
            self.otp
                .periods
                .push(value.as_ref().map_or(0, |v| v.period));
            codes.push(value.map(|v| (v.code, v.remaining_secs)));
        }
        if !codes.is_empty() && !codes.iter().any(Option::is_some) {
            return None;
        }
        self.data.codes = codes;
        // 对齐下一秒，避免同一秒内反复生成动态码，写入前仍重新核验。
        let ms = chrono::Utc::now().timestamp_millis().rem_euclid(1000) as u64;
        self.otp.refresh = Some(Instant::now() + Duration::from_millis(1010 - ms));
        Some(())
    }

    // 只退还尚未开始写入的登录关联，不携带旧验证码，也不重置首次登录时间。
    pub fn return_unsent(&mut self, reason: &str, follow: &mut Option<Follow>) {
        if follow.is_some() || self.data.expanded || !matches!(self.otp.pending, Some((_, true))) {
            return;
        }
        if let Some(mut original) = self.otp.unsent.take()
            && resume_unsent(reason, original.at.elapsed())
        {
            original.gap = Some(Instant::now());
            *follow = Some(original);
            crate::diag_log::info("browser-popup", "换码前失焦，保留未写入的登录关联，等待复核");
        }
    }

    pub fn rollover_due(&self) -> bool {
        self.otp.unsent.is_some() && !self.data.expanded
            && self.otp.refresh.is_some_and(|at| Instant::now() >= at)
    }

    pub fn code_ready(&self) -> bool {
        self.data.waiting.is_none()
            && self.otp.pending.is_some_and(|(i, automatic)| {
                automatic
                    && self
                        .data
                        .codes
                        .get(i)
                        .and_then(Option::as_ref)
                        .is_some_and(|(_, remaining)| !should_wait(*remaining, self.otp.periods[i]))
            })
    }

    pub fn search_codes(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
    ) -> Result<(), &'static str> {
        self.validate(state, uia)?;
        let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
        let session = guard
            .as_ref()
            .filter(|s| Some(s.session_id) == self.otp.session)
            .ok_or("会话变化")?;
        self.data.rows = session
            .snapshot
            .ciphers
            .iter()
            .filter(|c| !c.deleted && c.has_totp && c.cipher_type == 1)
            .map(|c| {
                let mut r = Row::from_cipher(c, Match::Manual, true);
                r.related = binding_allowed(c);
                r
            })
            .collect();
        drop(guard);
        self.data.remember_code = false;
        self.data.code_hint = None;
        self.data.codes.clear();
        self.data.waiting = None;
        self.otp.unsent = None;
        self.otp.pending = None;
        self.focus_panel(window)
    }

    pub fn pick_code(&mut self, i: usize, bind: bool) -> Option<()> {
        let mut row = self.data.rows.get(i)?.clone();
        if bind && (!row.related || self.otp.key.is_none()) {
            return None;
        }
        row.related = true;
        self.data.rows = vec![row];
        self.data.expanded = false;
        self.data.selected = None;
        self.otp.picked = true;
        self.request_code(0);
        self.otp.bind = bind;
        Some(())
    }

    pub fn remember_first_code(&mut self, index: usize) -> bool {
        if index != 0 || !self.data.remember_code || self.otp.key.is_none()
            || self.data.waiting.is_some() || self.data.rows.is_empty() {
            return false;
        }
        self.request_code(0);
        self.otp.bind = true;
        true
    }

    pub fn request_code(&mut self, index: usize) {
        self.otp.unsent = None;
        self.otp.bind = false;
        self.data.waiting = None;
        self.data.code_hint = None;
        self.otp.pending = Some((index, false));
    }

    fn pause_code(&self, paused: &mut Option<Paused>, sent: usize, until: Instant) -> bool {
        let Some((index, true)) = self.otp.pending else {
            return false;
        };
        let Some(session) = self.otp.session else {
            return false;
        };
        let Some(row) = self.data.rows.get(index) else {
            return false;
        };
        let Some(Some((code, _))) = self.data.codes.get(index) else {
            return false;
        };
        if sent >= self.target.code_count() || Instant::now() >= until {
            return false;
        }
        let mut hwnd = unsafe { GetForegroundWindow() };
        // Windows 切换前台的瞬间可能没有活动窗口，仅短暂等候确认，不在此期间发送输入。
        if hwnd.0.is_null() {
            std::thread::sleep(Duration::from_millis(40));
            hwnd = unsafe { GetForegroundWindow() };
        }
        if !system_prompt(hwnd) {
            return false;
        }
        *paused = Some(Paused {
            binding: self
                .otp
                .bound_id
                .as_ref()
                .and(self.otp.key.clone().zip(self.otp.source_login.clone())),
            target: self.target.clone(),
            settings: self.settings.clone(),
            session,
            cipher: row.cipher_id.clone(),
            username: row.username.clone(),
            kind: row.kind,
            login: self.otp.linked_login.clone(),
            code: zeroize::Zeroizing::new(code.clone()),
            sent,
            until,
            returned: None,
        });
        crate::diag_log::info(
            "browser-popup",
            &format!("Windows 凭据窗口接管，暂停动态码，已发送格数={sent}"),
        );
        true
    }

    // 等待换码时不阻塞监听。只允许已核验的系统凭据窗口暂停自动写入。
    pub fn tick_code(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
        paused: &mut Option<Paused>,
        recent: &mut RecentCodes,
    ) -> Option<()> {
        if (self.otp.pending.is_none() || self.data.waiting.is_some())
            && self.otp.refresh.is_some_and(|at| Instant::now() < at)
        {
            return Some(());
        }
        if let Err(reason) = self.validate(state, uia) {
            if reason == "前台窗口已变化"
                && self.code_ready()
                && let Some((i, true)) = self.otp.pending
                && let Some(Some((_, remaining))) = self.data.codes.get(i)
                && self.pause_code(paused, 0, deadline(*remaining))
            {
                return None;
            }
            if reason == "密码库正在使用" && self.otp.pending.is_some() {
                return Some(());
            }
            crate::diag_log::debug("browser-popup", &format!("动态码写入前校验取消：{reason}"));
            return None;
        }
        let Ok(guard) = state.session.try_lock() else {
            crate::diag_log::debug("browser-popup", "密码库忙，保留动态码请求");
            return Some(());
        };
        self.refresh_codes(guard.as_ref()?)?;
        if self.otp.unsent.as_ref().is_some_and(|f| f.at.elapsed() >= WINDOW) {
            self.manual_code_fallback("登录关联已过期，请手动选择");
            drop(guard);
            return present(window, self);
        }
        if let Some((index, automatic)) = self.otp.pending {
            let Some((code, remaining)) = self.data.codes.get(index)?.as_ref() else {
                self.manual_code_fallback("当前动态码不可用，请选择其他条目");
                drop(guard);
                return present(window, self);
            };
            let id = &self.data.rows.get(index)?.cipher_id;
            let session = self.otp.session?;
            let used = recent.used(session, id, self.otp.generated_at);
            if used && self.data.waiting != Some(index) {
                crate::diag_log::info("browser-popup", "本周期已完整发送动态码，等待换码");
            }
            self.data.reused = used;
            if !used && !should_wait(*remaining, *self.otp.periods.get(index)?) {
                self.data.waiting = None;
                if automatic && self.target.codes.as_ref().is_some_and(|c| c.contextual && !c.automatic)
                    && !unique_direct(&guard.as_ref()?.snapshot.ciphers, &self.target.page,
                        &self.target.input_page, id, &self.data.rows.get(index)?.username)
                {
                    self.manual_code_fallback("账号匹配已变化，请手动选择");
                    drop(guard);
                    return present(window, self);
                }
                if automatic && let Some(id) = &self.otp.linked_login {
                    let all = &guard.as_ref()?.snapshot.ciphers;
                    let login = all.iter().find(|c| &c.id == id)?;
                    if linked_code(login, all, &self.target.input_page)?.id
                        != self.data.rows.get(index)?.cipher_id
                    {
                        return None;
                    }
                }
                if (self.otp.bind || automatic && self.otp.bound_id.is_some())
                    && binding_key(
                        guard.as_ref()?,
                        self.otp.source_login.as_deref()?,
                        &self.target.input_page,
                    )
                    .as_ref()
                        != self.otp.key.as_ref()
                {
                    crate::diag_log::warn("browser-popup", "绑定的登录账号已变化，停止填入");
                    return None;
                }
                if !self.otp.picked
                    && self.otp.bound_id.as_ref() == Some(&self.data.rows.get(index)?.cipher_id)
                    && bound(state, guard.as_ref()?, self.otp.key.as_deref()?, self.otp.source_login.as_deref()?, &self.target.input_page)?.id
                        != self.data.rows[index].cipher_id
                {
                    return None;
                }
                if self.otp.bind && !self.otp.picked {
                    // 等待换码时密码库可能同步，写入前再次核对用户确认的条目。
                    let all = &guard.as_ref()?.snapshot.ciphers;
                    let source = self.otp.source_login.as_deref()?;
                    let login = all.iter().find(|c| c.id == source)?;
                    let otp = all.iter().find(|c| &c.id == id)?;
                    if !confirmable(login, otp, &self.target.input_page) {
                        return None;
                    }
                }
                self.otp.unsent = None;
                let until = deadline(*remaining);
                let result = self.target.write_code(uia, code, automatic, 0, until);
                recent.record(
                    session,
                    id,
                    self.otp.generated_at.saturating_add(*remaining),
                    self.target.code_count(),
                    &result,
                );
                if result.is_ok() && self.otp.bind {
                    let key = self.otp.key.as_deref()?;
                    let id = &self.data.rows.get(index)?.cipher_id;
                    if guard
                        .as_ref()?
                        .snapshot
                        .ciphers
                        .iter()
                        .any(|c| &c.id == id && binding_allowed(c))
                    {
                        match state
                            .open_store()
                            .and_then(|store| store.set_setting(key, &binding_value(id, self.otp.picked)).map_err(|e| e.to_string()))
                        {
                            Ok(()) => crate::diag_log::info(
                                "browser-popup",
                                "已绑定当前站点登录与动态码条目",
                            ),
                            Err(_) => {
                                crate::diag_log::warn("browser-popup", "已填入但未能保存动态码绑定")
                            }
                        }
                    }
                }
                drop(guard);
                if let Err((stage, sent)) = result {
                    crate::diag_log::warn(
                        "browser-popup",
                        &format!(
                            "#{} 动态码中止 自动={automatic} 已发送格数={sent} 阶段={stage}",
                            self.data.id
                        ),
                    );
                    if automatic && self.pause_code(paused, sent, until) {
                        return None;
                    }
                    if sent == 0 && self.target.current(uia) {
                        self.manual_code_fallback("未填入，请核对输入框后重试");
                        return present(window, self);
                    }
                } else {
                    state.touch_activity();
                    crate::diag_log::info(
                        "browser-popup",
                        if automatic {
                            "已自动填入动态码"
                        } else {
                            "已点选填入动态码"
                        },
                    );
                }
                return None;
            }
            if automatic && self.data.waiting.is_none() {
                crate::diag_log::debug("browser-popup", "自动续填等待下一周期，尚未发送");
            }
            self.data.waiting = Some(index);
        }
        window.emit_to(LABEL, EVENT, &self.data).ok()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rollover_focus_regression() {
        let mut recent = RecentCodes::default();
        let mut session = Uuid::new_v4();
        // 模拟连续多日切换账号、单双框、临近过期失焦、重新解锁。
        for round in 0..10000u64 {
            if round % 200 == 0 { session = Uuid::new_v4(); }
            let start = round * 30;
            let id = (round % 37).to_string();
            let count = if round % 2 == 0 { 1 } else { 6 };
            let age = Duration::from_secs(15);
            assert!(should_wait(5, 30));
            assert!(resume_unsent("已离开原浏览器窗口", age));
            assert!(!should_wait(30, 30));
            assert!(!resume_unsent("用户关闭", age));
            assert!(!resume_unsent("已离开原浏览器窗口", WINDOW + age));
            assert!(!recent.used(session, &id, start + 30));
            recent.record(session, &id, start + 60, count, &Ok(()));
            assert!(recent.used(session, &id, start + 31));
            assert_eq!(recent.sent.len(), 1);
        }
    }

    use super::*;
    #[test]
    fn repeated_login_waits_until_actual_rollover() {
        let mut recent = RecentCodes::default();
        let session = Uuid::new_v4();
        for period in [30u64, 60] {
            let start = period * 100;
            let now = start + 4;
            let id = period.to_string();
            let fixture = format!("otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP&period={period}");
            let first = generate_totp_at(&fixture, now).unwrap();
            let second = generate_totp_at(&fixture, now + 8).unwrap();
            assert_eq!(first.period, period);
            assert!(first.code == second.code);
            assert!(!should_wait(second.remaining_secs, period));
            recent.record(session, &id, now + first.remaining_secs, 1, &Ok(()));
            assert!(recent.used(session, &id, now + 8));
            assert!(!recent.used(session, "other", now + 8));
            assert!(recent.used(session, &id, start + period - 1));
            assert!(!recent.used(session, &id, start + period));
            let next = generate_totp_at(&fixture, start + period).unwrap();
            assert!(next.code == second.next_code);
            assert!(!should_wait(next.remaining_secs, period));
        }
    }

    #[test]
    fn incomplete_or_rejected_write_does_not_consume_cycle() {
        let mut recent = RecentCodes::default();
        let session = Uuid::new_v4();
        for sent in 0..=6 {
            recent.record(session, "id", 30, 6, &Err(("interrupted", sent)));
            assert_eq!(recent.used(session, "id", 10), sent == 6);
        }
        recent.record(session, "single", 30, 1, &Err(("cleared", 1)));
        assert!(recent.used(session, "single", 11));
        assert!(!recent.used(Uuid::new_v4(), "single", 11));
    }

    #[test]
    fn remembered_code_survives_rotation_but_not_account_or_site_changes() {
        let store = litewarden_core::store::VaultStore::open_in_memory().unwrap();
        let page = tauri::Url::parse("https://login.example.org/totp").unwrap();
        let mut login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"login","name":"login","username":"demo","password":"before","cipherType":1,
            "hasTotp":false,"favorite":false,"deleted":false,"uris":["https://login.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let mut otp = login.clone();
        otp.id = "generator".into();
        otp.has_totp = true;
        let key = scope_key("server", "owner", &page, &login.id, "demo");
        store.set_setting(&key, &binding_value(&otp.id, false)).unwrap();
        login.password = Some("after".into());
        let saved = store.get_setting(&key).unwrap().unwrap();
        let check = |c: &VaultCipher| resolve_binding(&saved, &login, std::slice::from_ref(c), &page).is_some();
        assert!(check(&otp));
        otp.password = None;
        assert!(check(&otp));
        otp.username = Some("other".into());
        assert!(!check(&otp));
        otp.username = login.username.clone();
        otp.uris = vec!["https://other.example.net".into()];
        assert!(!check(&otp));
        assert!(resolve_binding(&otp.id, &login, std::slice::from_ref(&otp), &page).is_some());
        otp.deleted = true;
        assert!(!check(&otp));
    }

    #[test]
    fn related_login_requires_confirmation_and_recovers_only_unambiguous_accounts() {
        let page = tauri::Url::parse("https://dash.example.org/challenge").unwrap();
        let mut login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"login","name":"demo","username":"demo","password":"before","cipherType":1,
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://accounts.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        assert_eq!(code_match(&login, &page, &page), Some(Match::Manual));
        assert!(!auto_code(Match::Manual, true, true, true));
        let saved = binding_value(&login.id, false);
        let mut separate = login.clone();
        separate.has_totp = false;
        separate.id = "separate".into();
        assert_eq!(quick_next(Field::Password, std::slice::from_ref(&login), &separate, &page,
            &BrowserPopupSettings::default()), Some((Field::Totp, true)));
        assert!(linked_code(&separate, std::slice::from_ref(&login), &page).is_none());
        login.password = Some("after".into());
        let all = std::slice::from_ref(&login);
        assert!(recovery_login(&login, all, &page).is_some());
        assert!(resolve_binding(&saved, &login, all, &page).is_some());
        let mut other = login.clone();
        other.id = "other".into();
        assert!(recovery_login(&login, &[login.clone(), other], &page).is_none());
        for url in ["https://other.net", "https://dash.example.org:8443", "http://dash.example.org"] {
            assert!(resolve_binding(&saved, &login, all, &tauri::Url::parse(url).unwrap()).is_none());
        }
    }

    #[test]
    fn manual_login_needs_one_exact_account_and_its_own_code() {
        let page = tauri::Url::parse("https://dash.example.org/login").unwrap();
        let mut c: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"id","name":"demo","username":"test","cipherType":1,
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://dash.example.org/login"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let one = std::slice::from_ref(&c);
        assert!(unique_direct(one, &page, &page, "id", "test"));
        assert!(!unique_direct(one, &page, &page, "other", "test"));
        assert!(!unique_direct(one, &page, &page, "id", "different"));
        assert!(!unique_direct(one, &page, &tauri::Url::parse("https://other.example.org").unwrap(), "id", "test"));
        let mut other = c.clone();
        other.id = "second".into();
        assert!(!unique_direct(&[c.clone(), other.clone()], &page, &page, "id", "test"));
        other.username = Some(" TEST ".into());
        assert!(!unique_direct(&[c.clone(), other.clone()], &page, &page, "id", "test"));
        other.username = Some("different".into());
        assert!(unique_direct(&[c.clone(), other.clone()], &page, &page, "id", "test"));
        assert!(!unique_direct(&[c.clone(), other], &page, &page, "second", "test"));
        assert!(manual_login(&[c.clone()], &page, "test").is_some());
        assert!(manual_login(&[c.clone()], &page, "other").is_none());
        assert!(manual_login(&[c.clone(), c.clone()], &page, "test").is_none());
        c.uris = vec!["https://other.example.org".into()];
        assert!(manual_login(&[c], &page, "test").is_none());
    }

    #[test]
    fn foreground_switch_or_system_dialog_preserves_only_unexpired_totp() {
        for ms in [0, 2200, 40000, 89999, 90000] {
            let elapsed = Duration::from_millis(ms);
            assert_eq!(pause_for_window(Field::Totp, elapsed), ms < 90000);
            assert!(!pause_for_window(Field::Password, elapsed));
        }
    }

    #[test]
    fn binding_is_scoped_to_vault_origin_and_login() {
        let key = |server, owner, url: &str, id, user| {
            scope_key(server, owner, &tauri::Url::parse(url).unwrap(), id, user)
        };
        let url = "https://login.example.org";
        let base = key("a", "b", url, "c", "d");
        assert_eq!(
            base,
            key("a", "b", "https://login.example.org:443/otp", "c", "d")
        );
        for other in [
            key("x", "b", url, "c", "d"),
            key("a", "x", url, "c", "d"),
            key("a", "b", url, "x", "d"),
            key("a", "b", url, "c", "x"),
            key("a", "b", "https://other.example.org", "c", "d"),
            key("a", "b", "https://login.example.org:8443", "c", "d"),
            key("a", "b", "http://login.example.org", "c", "d"),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn wait_near_expiry_but_never_for_an_entire_period() {
        assert!(should_wait(5, 30));
        assert!(!should_wait(6, 30));
        for period in 1..=30 {
            assert!(!should_wait(period, period));
        }
    }

    #[test]
    fn selected_related_login_can_only_continue_to_password() {
        assert!(allow_follow(Match::Manual, Field::Password, true));
        assert!(!allow_follow(Match::Manual, Field::Password, false));
        assert!(!allow_follow(Match::Manual, Field::Totp, true));
        assert!(!allow_follow(Match::OtherPort, Field::Password, true));
        assert!(!allow_follow(Match::OuterPage, Field::Password, true));
        assert!(allow_follow(Match::Direct, Field::Totp, false));
    }

    #[test]
    fn split_login_only_follows_the_selected_step() {
        let mut settings = BrowserPopupSettings::default();
        assert_eq!(
            next_step(Field::Username, false, false, &settings, true),
            Some(Field::Password)
        );
        assert_eq!(
            next_step(Field::Username, false, true, &settings, false),
            None
        );
        assert_eq!(
            next_step(Field::Username, true, true, &settings, false),
            Some(Field::Totp)
        );
        assert_eq!(
            next_step(Field::Password, false, false, &settings, false),
            None
        );
        settings.follow_password = false;
        assert_eq!(
            next_step(Field::Username, false, true, &settings, true),
            None
        );
        assert_eq!(
            next_step(Field::Password, false, true, &settings, false),
            Some(Field::Totp)
        );
        settings.follow_password = true;
        settings.password = false;
        assert_eq!(
            next_step(Field::Username, false, true, &settings, true),
            None
        );
    }

    #[test]
    fn quick_fill_follows_selected_login_only() {
        let mut settings = BrowserPopupSettings::default();
        let mut cipher: litewarden_core::models::VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"fixture","name":"example","cipherType":1,"username":"demo","password":"demo",
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://login.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let page = tauri::Url::parse("https://login.example.org/login").unwrap();
        assert_eq!(
            quick_next(Field::Username, &[], &cipher, &page, &settings),
            Some((Field::Password, false))
        );
        assert_eq!(
            quick_next(Field::Password, &[], &cipher, &page, &settings),
            Some((Field::Totp, false))
        );
        settings.follow_password = false;
        assert_eq!(
            quick_next(Field::Username, &[], &cipher, &page, &settings),
            None
        );
        settings.excluded_hosts.push("login.example.org".into());
        assert_eq!(
            quick_next(Field::Password, &[], &cipher, &page, &settings),
            None
        );
        settings.excluded_hosts.clear();
        cipher.has_totp = false;
        assert_eq!(
            quick_next(Field::Password, &[], &cipher, &page, &settings),
            None
        );
        let mut other = cipher.clone();
        other.id = "separate".into();
        other.has_totp = true;
        other.uris.clear();
        let all = std::slice::from_ref(&other);
        assert_eq!(
            quick_next(Field::Password, all, &cipher, &page, &settings),
            Some((Field::Totp, false))
        );
        assert!(linked_code(&cipher, all, &page).is_none());
        assert!(!can_follow_code(&cipher, all, false));
        other.deleted = true;
        assert!(!can_follow_code(&cipher, &[other], true));
        cipher.has_totp = true;
        cipher.uris = vec!["https://unrelated.test".into()];
        assert_eq!(
            quick_next(Field::Password, &[], &cipher, &page, &settings),
            None
        );
    }

    #[test]
    fn broker_pause_waits_for_original_window_and_expires() {
        use Decision::*;
        assert_eq!(decision(false, false, true, false), Wait);
        assert_eq!(decision(false, true, false, false), Wait);
        assert_eq!(decision(false, true, false, true), Resume);
        assert_eq!(decision(true, true, false, true), Cancel);
        assert_eq!(decision(false, false, false, true), Cancel);
        assert_eq!(decision(true, false, true, false), Cancel);
    }

    #[test]
    fn only_totp_can_bridge_a_short_missing_address() {
        assert!(can_wait(Field::Totp, Duration::from_millis(1500)));
        assert!(!can_wait(Field::Totp, Duration::from_secs(3)));
        assert!(!can_wait(Field::Password, Duration::ZERO));
    }

    #[test]
    fn late_prompt_return_keeps_followup_probes() {
        let login = Instant::now();
        let back = login + Duration::from_secs(61);
        let mut cursor = 0;
        for ms in [0, 500, 1300] {
            assert!(probe_due(&mut cursor, probe_elapsed(login, Some(back), back + Duration::from_millis(ms))));
        }
    }

    #[test]
    fn delayed_challenge_probes_are_bounded_and_coalesced() {
        let mut cursor = 0;
        for (ms, expected) in [
            (100, false),
            (350, true),
            (351, false),
            (3100, true),
            (3101, false),
            (13000, true),
            (20000, true),
            (45000, true),
            (46000, false), (60000, true), (76000, true), (87000, true), (90000, false),
        ] {
            assert_eq!(probe_due(&mut cursor, Duration::from_millis(ms)), expected);
        }
        assert_eq!(
            probe_retry("动态码分格尚未就绪", 0),
            Some(Duration::from_millis(90))
        );
        assert!(probe_retry("动态码分格尚未就绪", 5).is_some());
        assert_eq!(probe_retry("动态码分格尚未就绪", 6), None);
        assert_eq!(probe_retry("动态码框已有内容或无法确认空值", 0), None);
        for reason in ["等待验证器说明加载", "未识别为登录账号或密码框"] {
            assert!(probe_retry(reason, 0).is_some());
            assert!(probe_retry(reason, 2).is_some());
            assert!(probe_retry(reason, 3).is_none());
        }
    }

    #[test]
    fn related_codes_are_manual_and_scoped_to_saved_https_domains() {
        let mut cipher: litewarden_core::models::VaultCipher =
            serde_json::from_value(serde_json::json!({
                "id":"fixture","name":"example","cipherType":1,"username":"demo",
                "hasTotp":true,"favorite":false,"deleted":false,"uris":["example.org"],
                "desktopRules":[],"passkeys":[],"fields":[]
            }))
            .unwrap();
        let page = tauri::Url::parse("https://dash.example.org/verify").unwrap();
        let frame = tauri::Url::parse("https://other.example.org/verify").unwrap();
        assert_eq!(code_match(&cipher, &page, &page), Some(Match::Manual));
        assert_eq!(code_match(&cipher, &page, &frame), None);
        assert!(binding_allowed(&cipher));
        assert!(!safe_code_page(&page, &frame));
        let http = tauri::Url::parse("http://example.org").unwrap();
        assert!(!safe_code_page(&http, &http));
        cipher.has_totp = false;
        assert!(!binding_allowed(&cipher));
        cipher.has_totp = true;
        for uri in ["https://other.example.org", "https://example.org"] {
            cipher.uris = vec![uri.into()];
            assert_eq!(code_match(&cipher, &page, &page), Some(Match::Manual));
        }
        for uri in [
            "http://example.org",
            "https://example.org:8443",
            "https://badexample.org",
            "https://org",
        ] {
            cipher.uris = vec![uri.into()];
            assert_eq!(code_match(&cipher, &page, &page), None);
        }
        for uri in ["dash.example.org", "https://dash.example.org/login"] {
            cipher.uris = vec![uri.into()];
            assert_eq!(code_match(&cipher, &page, &page), Some(Match::Direct));
            assert_eq!(quick_next(Field::Password, &[], &cipher, &page,
                &BrowserPopupSettings::default()), Some((Field::Totp, false)));
        }
        cipher.deleted = true;
        assert_eq!(code_match(&cipher, &page, &page), None);
    }

    #[test]
    fn separate_authenticator_needs_unique_same_account_and_exact_site() {
        let page = tauri::Url::parse("https://dash.example.org/two-factor").unwrap();
        let login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"login","name":"demo","cipherType":1,"username":"demo","password":"fixture",
            "hasTotp":false,"favorite":false,"deleted":false,"uris":["https://dash.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        }))
        .unwrap();
        let mut otp = login.clone();
        otp.id = "otp".into();
        otp.uris.clear();
        otp.has_totp = true;
        otp.passkeys.push(
            serde_json::from_value(serde_json::json!({
                "credentialId":"fixture","rpId":"dash.example.org"
            }))
            .unwrap(),
        );
        let linked =
            |c: &VaultCipher| linked_code(&login, std::slice::from_ref(c), &page).is_some();
        let mut mixed = otp.clone();
        for uri in [
            "",
            "androidapp://org.example",
            "https://other.example.net",
            "https://example.org",
        ] {
            mixed.uris = vec![uri.into()];
            assert!(linked(&mixed));
            assert_eq!(code_match(&mixed, &page, &page), Some(Match::Manual));
        }
        for uri in ["http://dash.example.org", "https://dash.example.org:8443"] {
            mixed.uris = vec![uri.into()];
            assert!(!linked(&mixed));
        }
        mixed.uris.clear();
        for rule in [2, 3, 4, 5] {
            mixed.uri_entries = vec![litewarden_core::models::VaultUri {
                uri: "https://dash.example.org/other".into(),
                match_type: Some(rule),
            }];
            assert!(!linked(&mixed));
        }
        mixed.uri_entries.clear();
        mixed.passkeys.clear();
        mixed.uris = vec!["example.org".into()];
        assert!(!linked(&mixed));
        mixed.uris = vec!["dash.example.org".into()];
        assert!(linked(&mixed));
        mixed.password = Some("different".into());
        assert!(!linked(&mixed));
        assert!(matches!(independent(&login, std::slice::from_ref(&mixed), &page), Independent::Unique(_)));
        let mut second = mixed.clone();
        second.id = "different-password".into();
        let several = [otp.clone(), second];
        assert!(matches!(independent(&login, &several, &page), Independent::Multiple));
        assert!(linked_code(&login, &several, &page).is_none());
        let mut own = login.clone();
        own.has_totp = true;
        assert!(matches!(independent(&own, &several, &page), Independent::None));
        mixed.password = login.password.clone();
        mixed.organization_id = Some("another".into());
        assert!(!linked(&mixed));
        assert!(linked(&otp));
        assert_eq!(code_match(&otp, &page, &page), Some(Match::Manual));
        assert_eq!(
            quick_next(
                Field::Password,
                std::slice::from_ref(&otp),
                &login,
                &page,
                &BrowserPopupSettings::default()
            ),
            Some((Field::Totp, false))
        );
        let mut other = otp.clone();
        other.id = "other".into();
        assert!(linked_code(&login, &[otp.clone(), other], &page).is_none());
        otp.username = Some("other".into());
        assert!(!linked(&otp));
        otp.username = login.username.clone();
        otp.password = None;
        assert!(!linked(&otp));
        otp.password = login.password.clone();
        otp.passkeys[0].rp_id = "other.example.org".into();
        assert!(!linked(&otp));
        otp.name = "dash.example.org".into();
        assert!(code_match(&otp, &page, &page).is_none());
    }

    #[test]
    fn auto_code_requires_direct_login_and_strong_challenge() {
        assert!(auto_code(Match::Direct, false, true, true));
        assert!(!auto_code(Match::Manual, false, true, true));
        assert!(!auto_code(Match::Direct, true, true, true));
        assert!(!auto_code(Match::Direct, false, false, true));
        assert!(!auto_code(Match::Direct, false, true, false));
    }

    #[test]
    fn old_settings_keep_totp_preference_with_new_password_switch() {
        let settings: BrowserPopupSettings = serde_json::from_str(r#"{"autoTotp":false}"#).unwrap();
        assert!(settings.follow_password);
        assert!(!settings.auto_totp);
    }

    #[test]
    fn follow_only_within_original_https_origin() {
        let url = |s| tauri::Url::parse(s).unwrap();
        let origin = "https://example.test";
        let page = url("https://example.test/second-step");
        assert!(same_site(origin, &page, &page));
        for other in [
            "https://example.test:8443",
            "https://a.example.test",
            "https://example.test.invalid",
            "http://example.test",
        ] {
            assert!(!same_site(origin, &page, &url(other)));
            assert!(!same_site(origin, &url(other), &page));
        }
    }
}

#[cfg(test)]
#[path = "split_login_test.rs"]
mod split_login_test;
