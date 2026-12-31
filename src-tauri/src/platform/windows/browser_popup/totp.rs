use super::*;
use crate::state::UnlockedSession;
use litewarden_core::models::VaultCipher;
use litewarden_core::{
    matcher::{PopupPortMatch, browser_popup_match, is_non_web_uri},
    totp::{generate_totp_at, totp_now_secs},
};
use uuid::Uuid;

pub(super) const WINDOW: Duration = Duration::from_secs(90);
fn resume_unsent(reason: &str, age: Duration) -> bool {
    age < WINDOW && matches!(reason, "已离开原浏览器窗口" | "原浏览器已隐藏" | "前台窗口已变化" | "页面或嵌入页来源暂不可读")
}

pub(super) struct QuickStep {
    pub username: Option<String>,
    pub id: String,
    pub session: Uuid,
    pub window: isize,
    pub page: tauri::Url,
    pub first: Field,
    pub shown_site: Option<String>,
}

#[derive(Clone)]
pub(super) struct Follow {
    pub id: String,
    next: Field,
    username: String,
    related: bool,
    bar: IUIAutomationElement,
    session: Uuid,
    window: isize,
    origin: String,
    can_redirect: bool,
    inferred_account: bool,
    code_site: Option<&'static str>,
    direct_code: bool,
    redirected: bool,
    at: Instant,
    probe: usize,
    prompt_retries: u8,
    resumed: Option<Instant>,
    gap: Option<Instant>,
    transit: Option<Instant>,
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
            .any(|e| !is_non_web_uri(&e.uri) && !matches!(e.match_type, None | Some(0)))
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
        c.uris.iter().filter(|u| !is_non_web_uri(u)).all(|u| compatible(u))
    } else {
        c.uri_entries
            .iter()
            .filter(|e| !is_non_web_uri(&e.uri))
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

// 独立验证器可能没有密码，也可能保留改密前的密码。按站点、账号和所属组织确定唯一候选。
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
        Independent::Unique(c) => Some(c),
        _ => None,
    }
}

// 账号页还不知道验证器最终所在的网址。此处只决定是否等待，不授权写入。
fn has_code_candidate(login: &VaultCipher, all: &[VaultCipher]) -> bool {
    login.has_totp || (login.username.as_deref().is_some_and(|u| !u.trim().is_empty())
        && all.iter().any(|c| c.has_totp && c.cipher_type == 1 && !c.deleted
            && c.username == login.username && c.organization_id == login.organization_id))
}

// 用户选过具体条目时按 ID 核对。同名账号只在根据页面文字推断时产生歧义。
fn matches_follow_account(all: &[VaultCipher], page: &tauri::Url, input: &tauri::Url,
    id: &str, username: &str, inferred: bool) -> bool {
    if !inferred && !id.is_empty() && !username.trim().is_empty()
        && all.iter().any(|c| c.id == id && c.username.as_deref() == Some(username)
            && code_match(c, page, input) == Some(Match::Direct))
    {
        return true;
    }
    unique_follow_code(all, page, input, id, username)
}

fn unique_follow_code(all: &[VaultCipher], page: &tauri::Url, input: &tauri::Url, id: &str, username: &str) -> bool {
    if unique_direct(all, page, input, id, username) { return true; }
    let Some(login) = saved_destination(all, id, username, input) else { return false; };
    let Some(code) = linked_code(login, all, input) else { return false; };
    unique_direct(all, page, input, &code.id, username)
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

// 账号之后可能是密码，也可能直接验证。中断后只保留验证器资格，禁止恢复自动写密码。
fn interrupted_step(next: Field, direct_code: bool) -> Field {
    if direct_code { Field::Totp } else { next }
}

fn pause_for_window(next: Field, elapsed: Duration) -> bool {
    next == Field::Totp && elapsed < WINDOW
}

fn can_wait(next: Field, elapsed: Duration) -> bool {
    next == Field::Totp && elapsed < Duration::from_secs(3)
}

// 短暂中转可继续密码步骤。等待用户查收邮件时只保留动态码，仍从原登录计时。
fn transit_step(next: Field, direct_code: bool, age: Duration, elapsed: Duration) -> Result<Field, &'static str> {
    if age >= WINDOW { return Err("续填已超时"); }
    if elapsed < Duration::from_secs(6) { return Ok(next); }
    if next == Field::Totp || direct_code {
        return Ok(Field::Totp);
    }
    Err("密码中转等待超时，未回到所选条目网址")
}

fn redirect_ready(start: &mut Option<Instant>, now: Instant, matched: bool, may_wait: bool)
    -> Result<bool, &'static str>
{
    if matched {
        *start = None;
        return Ok(true);
    }
    if !may_wait { return Err("跳转地址不是可信 HTTPS 来源"); }
    if start.is_none() {
        crate::diag_log::debug("browser-popup", "跳转网址未匹配，暂停续填等待已保存网址");
        *start = Some(now);
    }
    Ok(false)
}

// 同一登录的焦点通知可能反复把通用重试次数清零，不能因此无限推迟手动候选。
fn retry_prompt(used: &mut u8, attempt: u8) -> bool {
    let next = (*used).max(attempt);
    if probe_retry("等待验证器说明加载", next).is_none() { return false; }
    *used = next + 1;
    true
}

fn probe_elapsed(login: Instant, resumed: Option<Instant>, now: Instant) -> Duration {
    resumed.map_or_else(|| now.duration_since(login), |t| {
        now.duration_since(t) + Duration::from_millis(PROBES_MS[0])
    })
}

fn password_probe_due(cursor: &mut usize, elapsed: Duration) -> bool {
    // 账号填入后有限次补查，常规焦点事件在登录关联有效期内继续生效。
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

struct Continuation {
    next: Field,
    related: bool,
    can_redirect: bool,
    direct_code: bool,
    code_site: Option<&'static str>,
}

// 两个入口共用同一次点选的账号、下一步和续填范围。
struct LoginChoice<'a> {
    first: Field,
    both: bool,
    split: bool,
    single: bool,
    kind: Match,
    shown: Option<&'a str>,
}

fn continuation(choice: LoginChoice, all: &[VaultCipher], cipher: &VaultCipher,
    page: &tauri::Url, settings: &BrowserPopupSettings) -> Option<Continuation> {
    if !settings.enabled || page.scheme() != "https"
        || settings.excluded_hosts.iter().any(|h| Some(h.as_str()) == page.host_str())
    { return None; }
    let LoginChoice { first, both, split, single, kind, shown } = choice;
    let selected = single && (kind == Match::Direct || search::saved_domain(cipher, page, true));
    let direct_code = first == Field::Username && !both && split && selected
        && settings.auto_totp && has_code_candidate(cipher, all);
    let scope = login_scope(cipher, page);
    let next = next_step(first, both, can_follow_code(cipher, all, scope), settings,
        split && single && cipher.password.as_ref().is_some_and(|v| !v.is_empty()))
        .or_else(|| direct_code.then_some(Field::Totp))?;
    // 只有条目自身带码或精确主机匹配才升级为直接续填，避免把其他条目的码当作本条目。
    let related = kind != Match::Direct
        && !(next == Field::Totp && selected && (cipher.has_totp || bare_host(cipher, page)));
    if !(next == Field::Totp && scope)
        && !allow_follow(kind, next, related && search::related_login_uri(cipher, page))
    { return None; }
    let code_site = shown.filter(|_| single)
        .and_then(|shown| site_offer(page, settings, cipher, kind).filter(|site| *site == shown));
    Some(Continuation { next, related, direct_code, can_redirect: selected && !related, code_site })
}

pub(super) fn offers_password(target: &Target, settings: &BrowserPopupSettings, cipher: &VaultCipher, kind: Match) -> bool {
    if target.kind != Field::Username || target.paired() || !target.single_page()
        || target.registration.is_some() || cipher.username.as_deref().is_none_or(str::is_empty)
    { return false; }
    let choice = LoginChoice { first: Field::Username, both: false, split: true, single: true, kind, shown: None };
    continuation(choice, &[], cipher, &target.input_page, settings)
        .is_some_and(|plan| plan.next == Field::Password)
}

fn quick_choice<'a>(first: Field, cipher: &VaultCipher, page: &tauri::Url, shown: Option<&'a str>) -> Option<LoginChoice<'a>> {
    let kind = match browser_popup_match(cipher, page) {
        Some(PopupPortMatch::Same) => Match::Direct,
        Some(_) => return None,
        None => Match::Manual,
    };
    Some(LoginChoice { first, both: false, split: first == Field::Username, single: true, kind, shown })
}

#[cfg(test)]
fn quick_next(first: Field, all: &[VaultCipher], cipher: &VaultCipher, page: &tauri::Url,
    settings: &BrowserPopupSettings) -> Option<(Field, bool)> {
    let plan = continuation(quick_choice(first, cipher, page, None)?, all, cipher, page, settings)?;
    Some((plan.next, plan.related))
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

fn saved_destination<'a>(all: &'a [VaultCipher], id: &str, username: &str, page: &tauri::Url) -> Option<&'a VaultCipher> {
    if username.trim().is_empty() || !safe_code_page(page, page) { return None; }
    all.iter().find(|c| c.id == id && c.username.as_deref() == Some(username)
        && browser_popup_match(c, page) == Some(PopupPortMatch::Same))
}

impl Follow {
    pub(super) fn log_cancel(&self, reason: &str) {
        let site = tauri::Url::parse(&self.origin).ok()
            .map(|url| diagnostic_site(&url, crate::diag_log::is_verbose()))
            .unwrap_or_else(|| "未知".into());
        crate::diag_log::info("browser-popup", &format!("站点={site} 登录续填取消：{reason}"));
    }

    pub(super) fn selected_username(&self) -> &str { &self.username }

    pub(super) fn waiting_for_inbox(&self, target: &Target) -> bool {
        self.transit.is_some() && self.can_redirect && !self.related
            && self.expects(Field::Totp) && self.window == target.hwnd.0 as isize && self.at.elapsed() < WINDOW
    }

    pub(super) fn checked_inbox(target: &Target, session: &UnlockedSession, username: &str, previous: Option<&Self>)
        -> Result<Self, &'static str>
    {
        if let Some(old) = previous {
            if !old.waiting_for_inbox(target) || old.session != session.session_id || old.username != username {
                return Err("邮箱收件人与原登录账号、窗口或会话不一致");
            }
            let source = session.snapshot.ciphers.iter().find(|c| c.id == old.id && !c.deleted
                && c.cipher_type == 1 && c.username.as_deref() == Some(username))
                .ok_or("原登录条目已变化")?;
            if !old.inferred_account && source.has_totp {
                // 收件提示只确认进度，不能将同名条目替换进来，也不能给中转网址授权。
                let mut step = old.clone();
                step.bar = target.address_bar_handle();
                step.next = Field::Totp;
                step.direct_code = true;
                step.probe = 0;
                step.resumed = Some(Instant::now());
                return Ok(step);
            }
        }
        let mut follow = Self::from_account(target, session, username)
            .ok_or("收件地址未匹配唯一的本站验证器条目")?;
        if let Some(old) = previous {
            let all = &session.snapshot.ciphers;
            let source = all.iter().find(|c| c.id == old.id).ok_or("原登录条目已变化")?;
            let code = all.iter().find(|c| c.id == follow.id).ok_or("验证器条目已变化")?;
            if source.organization_id != code.organization_id
                || !unique_direct(all, &target.page, &target.input_page, &code.id, username)
            { return Err("收件地址对应的验证器不唯一或不属于同一密码库"); }
            follow.at = old.at;
            follow.resumed = Some(Instant::now());
        }
        // 仅从收件提示恢复的关联绝不跨站，且不能用于密码续填。
        follow.can_redirect = false;
        Ok(follow)
    }

    pub(super) fn from_account(target: &Target, session: &UnlockedSession, username: &str) -> Option<Self> {
        let cipher = manual_login(&session.snapshot.ciphers, &target.input_page, username)?;
        saved_destination(&session.snapshot.ciphers, &cipher.id, username, &target.input_page)?;
        Some(Self {
            id: cipher.id.clone(), next: Field::Totp, username: username.to_owned(), related: false,
            can_redirect: true, inferred_account: true, code_site: None, direct_code: true, redirected: false,
            bar: target.address_bar_handle(), session: session.session_id, window: target.hwnd.0 as isize,
            origin: target.input_page.origin().ascii_serialization(), at: Instant::now(),
            probe: 0, prompt_retries: 0, resumed: None, gap: None, transit: None,
        })
    }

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
            can_redirect: false, inferred_account: false, code_site: None, direct_code: false, redirected: false,
            bar: target.address_bar_handle(), session: m.session, window: target.hwnd.0 as isize,
            origin: target.input_page.origin().ascii_serialization(), at, probe: 0, prompt_retries: 0, resumed: None, gap: None, transit: None,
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
        let choice = quick_choice(step.first, cipher, &step.page, step.shown_site.as_deref())?;
        let Continuation { next, related, can_redirect, code_site, direct_code } =
            continuation(choice, &session.snapshot.ciphers, cipher, &step.page, &settings)?;
        Some(Self {
            id: step.id,
            can_redirect,
            inferred_account: false,
            code_site,
            direct_code,
            redirected: false,
            session: step.session,
            window: step.window,
            username: cipher.username.clone().unwrap_or_default(),
            related,
            next,
            bar,
            origin: step.page.origin().ascii_serialization(),
            at: Instant::now(),
            probe: 0,
            prompt_retries: 0,
            resumed: None,
            gap: None,
            transit: None,
        })
    }

    pub fn expects(&self, kind: Field) -> bool {
        self.next == kind || (kind == Field::Totp && self.direct_code)
    }

    pub(super) fn wait_for_prompt(&mut self, attempt: u8) -> bool {
        self.expects(Field::Totp) && retry_prompt(&mut self.prompt_retries, attempt)
    }

    pub fn after_fill(
        p: &Popup,
        index: usize,
        mode: Option<FillMode>,
        state: &AppState,
        shown_site: Option<&str>,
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
        let choice = LoginChoice {
            first, both, kind: row.kind, single: p.target.single_page(),
            split: p.data.mode == "username" && p.data.accounts.is_none(),
            shown: row.code_site.filter(|site| Some(*site) == shown_site),
        };
        let Continuation { next, related, can_redirect, code_site, direct_code } =
            continuation(choice, &session.snapshot.ciphers, cipher, &p.target.input_page, &p.settings)?;
        crate::diag_log::debug(
            "browser-popup",
            &format!(
                "#{} 已关联登录下一步={next:?} 本次相关账号={related} 可直接转动态码={direct_code}",
                p.data.id
            ),
        );
        Some(Self {
            id: cipher.id.clone(),
            username: row.username.clone(),
            can_redirect,
            inferred_account: false,
            code_site,
            direct_code,
            redirected: false,
            related,
            next,
            bar: p.target.address_bar_handle(),
            session: session.session_id,
            window: p.target.hwnd.0 as isize,
            origin: p.target.input_page.origin().ascii_serialization(),
            at: Instant::now(),
            probe: 0,
            prompt_retries: 0,
            resumed: None,
            gap: None,
            transit: None,
        })
    }

    fn redirect_page(&self, state: &AppState, raw: &str) -> Result<tauri::Url, &'static str> {
        let raw = raw.trim();
        let page = if raw.contains("://") { tauri::Url::parse(raw) }
            else { tauri::Url::parse(&format!("https://{raw}")) }
            .map_err(|_| "跳转网址无效")?;
        if unsafe { self.bar.CurrentHasKeyboardFocus() }.map_or(true, |b| b.as_bool())
            || state.browser_popup().excluded_hosts.iter().any(|h| Some(h.as_str()) == page.host_str())
        { return Err("地址栏正在编辑或目标已排除"); }
        Ok(page)
    }

    // 导航期间 UIA 可能暂时读不到原地址栏。丢失时只保留关联，实际写入仍须重新验证页面。
    pub fn check(&mut self, uia: &IUIAutomation, state: &AppState) -> Result<(), &'static str> {
        self.next = transit_step(self.next, self.direct_code, self.at.elapsed(),
            self.transit.map_or(Duration::ZERO, |start| start.elapsed()))?;
        let hwnd = unsafe { GetForegroundWindow() };
        let fg = hwnd.0 as isize;
        if fg != self.window {
            self.next = interrupted_step(self.next, self.direct_code);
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
        if status == Some(false) || (status == Some(true) && self.transit.is_some()) {
            let Some(raw) = address.as_deref().filter(|_| self.can_redirect && !self.related) else {
                return Err("地址栏站点已变化");
            };
            let page = self.redirect_page(state, raw)?;
            let guard = state.session.try_lock().map_err(|_| "密码库忙")?;
            let session = guard.as_ref().filter(|s| s.session_id == self.session).ok_or("密码库会话已变化")?;
            let all = &session.snapshot.ciphers;
            let mut matched = saved_destination(all, &self.id, &self.username, &page).is_some();
            // 动态码候选还接受显式保存的裸主机名。此匹配不能用于密码。
            if !matched && self.expects(Field::Totp)
                && unique_direct(all, &page, &page, &self.id, &self.username)
            {
                self.next = Field::Totp;
                matched = true;
            }
            let may_wait = safe_code_page(&page, &page);
            if !redirect_ready(&mut self.transit, Instant::now(), matched, may_wait)? {
                self.gap = self.transit;
                return Ok(());
            }
            self.origin = page.origin().ascii_serialization();
            self.redirected = true;
            self.probe = 0;
            self.resumed = Some(Instant::now());
            crate::diag_log::debug("browser-popup", "跨站续填已核验所选条目网址");
        }
        if status.is_none() {
            self.next = interrupted_step(self.next, self.direct_code);
            if self.transit.is_some() { return Ok(()); }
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

    pub fn focus_password(&self, state: &AppState, uia: &IUIAutomation, hwnd: HWND, owner: &IUIAutomationElement) -> bool {
        let settings = state.browser_popup();
        if !self.password_pending() || self.at.elapsed() >= WINDOW || self.window != hwnd.0 as isize
            || !settings.enabled || !settings.follow_password || !settings.password
            || !state.session.try_lock().ok().is_some_and(|s| s.as_ref().is_some_and(|v| v.session_id == self.session))
        { return false; }
        Target::focus_next_field(uia, hwnd, owner, &self.origin, &self.username, Field::Password).is_some()
    }

    pub fn focus_challenge(&self, state: &AppState, uia: &IUIAutomation, hwnd: HWND, owner: &IUIAutomationElement) -> bool {
        if !self.expects(Field::Totp) || self.at.elapsed() >= WINDOW
            || self.window != hwnd.0 as isize || !state.browser_popup().auto_totp
        { return false; }
        let origin = if self.transit.is_some() {
            let Some(url) = target::value_pattern(&self.bar)
                .and_then(|p| unsafe { p.CurrentValue().ok() })
                .and_then(|s| self.redirect_page(state, &s.to_string()).ok())
            else { return false; };
            let Ok(guard) = state.session.try_lock() else { return false; };
            let Some(session) = guard.as_ref().filter(|s| s.session_id == self.session) else { return false; };
            let route = CodeRoute::from_follow(self);
            let Some(c) = route.candidate(&session.snapshot.ciphers, &url) else { return false; };
            let key = route.key(&session.meta.server_url, &session.meta.email, &url);
            if !route.approved(state, &key, c, &url, &session.snapshot.equivalent_domains) { return false; }
            url.origin().ascii_serialization()
        } else {
            if self.gap.is_some() || !state.session.try_lock().ok()
                .is_some_and(|s| s.as_ref().is_some_and(|v| v.session_id == self.session))
            { return false; }
            self.origin.clone()
        };
        Target::focus_next_field(uia, hwnd, owner, &origin, &self.username, Field::Totp).is_some()
    }

    // 页面异步加载可能没有新的 UIA 焦点事件。沿用现有的有限探测时刻。
    pub fn take_probe(&mut self) -> bool {
        if self.next == Field::Password && !self.direct_code && self.gap.is_none() {
            return password_probe_due(&mut self.probe, self.at.elapsed());
        }
        // 中转时地址栏可读但与起点不同，继续有限探测，写入时单独核对目标。
        if !self.expects(Field::Totp) || (self.gap.is_some()
            && (self.transit.is_none() || unsafe { GetForegroundWindow() }.0 as isize != self.window)) {
            return false;
        }
        // 恢复后立即探测一次，随后按恢复时间重试。登录关联仍按原始时间过期。
        let elapsed = probe_elapsed(self.at, self.resumed, Instant::now());
        self.at.elapsed() < WINDOW && probe_due(&mut self.probe, elapsed)
    }

    pub fn password_pending(&self) -> bool {
        self.next == Field::Password && self.gap.is_none()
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
        self.gap.is_none() && self.at.elapsed() < WINDOW
            && self.session == session.session_id
            && self.window == target.hwnd.0 as isize
            && same_site(&self.origin, &target.page, &target.input_page)
            && (!self.redirected || (target.single_page()
                && (saved_destination(&session.snapshot.ciphers, &self.id, &self.username, &target.input_page).is_some()
                    || (target.kind == Field::Totp && unique_direct(&session.snapshot.ciphers,
                        &target.page, &target.input_page, &self.id, &self.username)))))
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

// 按实际周期边界截止，最后一秒仍可写入。过界前未写任何一格时可换新码重试。
fn deadline(generated_at: u64, remaining: u64) -> Instant {
    let now = Instant::now();
    let end = generated_at.saturating_add(remaining).saturating_mul(1000);
    let ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    now + Duration::from_millis(end.saturating_sub(ms).min(90_000))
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
        let fresh = generate_totp_at(selected.totp_secret.as_deref().ok_or("动态码不可用")?, now)
            .map_err(|_| "动态码不可用")?;
        if fresh.code != *self.code {
            return Err("动态码已变化");
        }
        let result = self.target.write_code(
            uia,
            &fresh.code,
            true,
            self.sent,
            self.until.min(deadline(now, fresh.remaining_secs)),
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

fn confirmable(login: &VaultCipher, otp: &VaultCipher, page: &tauri::Url) -> bool {
    binding_allowed(otp) && login_scope(login, page)
        && login.username == otp.username && login.organization_id == otp.organization_id
        && (!login.has_totp || login.id == otp.id)
        && code_scope(otp, page, page).is_ok()
}

// 仅在用户点选并写入成功后保存。绑定键已限定密码库、登录条目、账号和验证页来源。
// 另存条目地址摘要，防止修改网址或组织后沿用原选择。
fn picked_binding(login: &VaultCipher, otp: &VaultCipher, page: &tauri::Url) -> Option<String> {
    if confirmable(login, otp, page) {
        return Some(binding_value(&otp.id));
    }
    if login.has_totp || !binding_allowed(otp) || !login_scope(login, page)
        || login.username.as_deref().is_none_or(|s| s.trim().is_empty())
        || login.username != otp.username || login.organization_id != otp.organization_id
        || browser_popup_match(otp, page) == Some(PopupPortMatch::Different)
    {
        return None;
    }
    use sha2::{Digest, Sha256};
    // 保持旧版纯网页条目的摘要格式。增加或修改应用规则无需重新选择动态码。
    let urls: Vec<_> = otp.uris.iter().filter(|uri| !is_non_web_uri(uri)).collect();
    let entries: Vec<_> = otp.uri_entries.iter().filter(|e| !is_non_web_uri(&e.uri)).collect();
    let metadata = serde_json::to_vec(&(&otp.organization_id, urls, entries)).ok()?;
    Some(format!("picked:{:x}:{}", Sha256::digest(metadata), otp.id))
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
            .filter(|u| !is_non_web_uri(&u.uri))
            .all(|u| matches!(u.match_type, None | Some(0)))
}

// 新记录按同站同账号复核，读取时兼容旧版手动绑定的条目 ID。
fn binding_value(id: &str) -> String {
    format!("same-account:{id}")
}

fn resolve_binding<'a>(
    saved: &str, login: &VaultCipher, all: &'a [VaultCipher], page: &tauri::Url,
) -> Option<&'a VaultCipher> {
    if !login_scope(login, page) {
        return None;
    }
    if let Some(picked) = saved.strip_prefix("picked:") {
        let (_, id) = picked.split_once(':')?;
        let otp = all.iter().find(|c| c.id == id)?;
        return (picked_binding(login, otp, page).as_deref() == Some(saved)).then_some(otp);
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

// 离线目录只生成初次选择按钮上的提示，不直接授予跨站写入权限。
fn partner(page: &tauri::Url) -> Option<&'static str> {
    if !safe_code_page(page, page) || page.port().is_some() { return None; }
    let base = psl::domain_str(page.domain()?)?;
    static DATA: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    let data = DATA.get_or_init(|| serde_json::from_str(
        include_str!("../../../../shared-login/partners.json")
    ).unwrap_or_default());
    let site = data.get("partners")?.get(base)?.as_str()?;
    (site != base && site.len() <= 21 && psl::domain_str(site) == Some(site)).then_some(site)
}

pub(super) fn offer_site(target: &Target, settings: &BrowserPopupSettings,
    cipher: &VaultCipher, kind: Match) -> Option<&'static str> {
    if !matches!(target.kind, Field::Username | Field::Password)
        || !target.single_page() || target.registration.is_some() { return None; }
    site_offer(&target.input_page, settings, cipher, kind)
}

fn site_offer(page: &tauri::Url, settings: &BrowserPopupSettings, cipher: &VaultCipher, kind: Match) -> Option<&'static str> {
    if !settings.enabled || !settings.auto_totp || kind != Match::Direct || !binding_allowed(cipher)
        || settings.excluded_hosts.iter().any(|h| Some(h.as_str()) == page.host_str())
        || cipher.username.as_deref().is_none_or(|name| name.trim().is_empty())
    { return None; }
    partner(page)
}

pub(crate) fn align_quick_matches(target: Option<&litewarden_core::matcher::TargetWindowInfo>,
    settings: &BrowserPopupSettings, all: &[VaultCipher],
    ranked: &mut [litewarden_core::matcher::RankedCandidate]) -> std::collections::HashMap<String, &'static str> {
    use litewarden_core::matcher::MatchReason;
    let mut offers = std::collections::HashMap::new();
    let Some(target) = target else { return offers; };
    if !target.is_browser {
        // 桌面已有明确规则时，不再把仅名称相似的条目标成智能推荐。
        if ranked.iter().any(|row| matches!(row.reason,
            Some(MatchReason::ExactExe | MatchReason::ExactTitle | MatchReason::RegexRule))) {
            for row in ranked.iter_mut().filter(|r| r.reason == Some(MatchReason::SmartGuess)) {
                row.reason = None;
                row.score = 0;
            }
            ranked.sort_by_key(|r| r.reason.is_none());
        }
        return offers;
    }
    let Some(page) = target.browser_url.as_deref().and_then(|s| tauri::Url::parse(s).ok()) else { return offers; };
    let by_id: std::collections::HashMap<_,_> = all.iter().map(|c| (c.id.as_str(), c)).collect();
    for row in ranked.iter_mut() {
        let Some(&cipher) = by_id.get(row.cipher_id.as_str()) else { continue; };
        let matched = browser_popup_match(cipher, &page);
        if matched.is_some() || search::saved_domain(cipher, &page, true) {
            row.reason = Some(MatchReason::DomainMatch);
            // 前端仅对零分项按最近使用排序，不能让域名匹配被无关历史挤走。
            row.score = row.score.max(1);
            if matched == Some(PopupPortMatch::Same)
                && let Some(site) = site_offer(&page, settings, cipher, Match::Direct) {
                offers.insert(row.cipher_id.clone(), site);
            }
        } else {
            row.reason = None;
            row.score = 0;
        }
    }
    ranked.sort_by_key(|row| !matches!(row.reason, Some(MatchReason::DomainMatch)));
    offers
}

// 跨站许可只针对用户刚点选的条目本身。与普通站内绑定使用不同的键，
// 不改变保存的网址、密码填充权限，也不能从同名邮箱推断跨站许可。
struct CodeRoute {
    code_site: Option<&'static str>,
    source: String,
    id: String,
    username: String,
    at: Instant,
}

impl CodeRoute {
    fn from_follow(f: &Follow) -> Self {
        Self { code_site: f.code_site, source: f.origin.clone(), id: f.id.clone(), username: f.username.clone(), at: f.at }
    }

    fn candidate<'a>(&self, all: &'a [VaultCipher], page: &tauri::Url) -> Option<&'a VaultCipher> {
        let source = tauri::Url::parse(&self.source).ok()?;
        if self.at.elapsed() >= WINDOW || self.username.trim().is_empty()
            || !safe_code_page(&source, &source) || !safe_code_page(page, page)
            || source.port() != page.port() || source.domain().is_none() || page.domain().is_none()
        { return None; }
        let c = all.iter().find(|c| c.id == self.id && c.username.as_ref() == Some(&self.username))?;
        (binding_allowed(c) && (browser_popup_match(c, &source) == Some(PopupPortMatch::Same)
            || search::saved_domain(c, &source, true))
            && browser_popup_match(c, page) != Some(PopupPortMatch::Different)).then_some(c)
    }

    fn key(&self, server: &str, owner: &str, page: &tauri::Url) -> String {
        let pair = serde_json::to_string(&("otp-route-v1", &self.source, &self.id)).unwrap();
        scope_key(server, owner, page, &pair, &self.username)
    }

    // 当前条目已保存目标站点且使用默认域名匹配时，不再要求额外点选。
    fn approved(&self, state: &AppState, key: &str, c: &VaultCipher, page: &tauri::Url,
        groups: &[Vec<String>]) -> bool {
        search::saved_domain(c, page, true) || self.equivalent(page, groups)
            || self.selected_partner(page) || self.remembered(state, key)
    }

    fn selected_partner(&self, page: &tauri::Url) -> bool {
        let Some(site) = self.code_site else { return false; };
        let Ok(source) = tauri::Url::parse(&self.source) else { return false; };
        partner(&source) == Some(site) && safe_code_page(page, page) && page.port().is_none()
            && page.domain().and_then(psl::domain_str) == Some(site)
    }

    // 仅限当前选定条目、同一组内两个明确域名。密码续填不使用此判断。
    fn equivalent(&self, page: &tauri::Url, groups: &[Vec<String>]) -> bool {
        let Ok(source) = tauri::Url::parse(&self.source) else { return false; };
        let (Some(from), Some(to)) = (source.domain(), page.domain()) else { return false; };
        let matches = |host: &str, domain: &str| {
            host == domain || psl::domain_str(host) == Some(domain)
        };
        from != to && groups.iter().any(|g| g.iter().any(|d| matches(from, d))
            && g.iter().any(|d| matches(to, d)))
    }

    fn remembered(&self, state: &AppState, key: &str) -> bool {
        state.open_store().ok().and_then(|s| s.get_setting(key).ok().flatten())
            .as_deref() == Some(self.id.as_str())
    }
}

#[derive(Default)]
pub(super) struct Request {
    recent_id: Option<String>,
    route: Option<CodeRoute>,
    unsent: Option<Follow>,
    key: Option<String>,
    bound_id: Option<String>,
    source_login: Option<String>,
    picked: bool,
    session: Option<Uuid>,
    pending: Option<(usize, bool)>,
    linked_login: Option<String>,
    refresh: Option<Instant>,
    generated_at: u64,
}

// 最近点选只影响排序，不能单独授权下次自动填入。
fn history_key(server: &str, owner: &str, page: &tauri::Url) -> String {
    scope_key(server, owner, page, "recent-code-v1", "")
}

fn remember_choice(store: &litewarden_core::store::VaultStore, history: &str, id: &str,
    link: Option<(String, String)>) -> Result<(), String> {
    store.set_setting(history, id).map_err(|e| e.to_string())?;
    if let Some((key, value)) = link {
        store.set_setting(&key, &value).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn prioritize(rows: &mut [Row], id: Option<&str>) {
    if let Some(index) = rows.iter().position(|row| Some(row.cipher_id.as_str()) == id) {
        rows[..=index].rotate_right(1);
        rows[0].usage = Some("上次使用");
    }
}

impl Request {
    fn resume(&mut self, reason: &str) -> Option<Follow> {
        let mut original = self.unsent.take()?;
        if !resume_unsent(reason, original.at.elapsed()) { return None; }
        original.gap = Some(Instant::now());
        Some(original)
    }

    fn selection_link(&self, session: &UnlockedSession, page: &tauri::Url, id: &str) -> Option<(String, String)> {
        let key = self.key.as_ref()?;
        let all = &session.snapshot.ciphers;
        if let Some(route) = &self.route {
            let expected = route.key(&session.meta.server_url, &session.meta.email, page);
            return (key == &expected && route.candidate(all, page)?.id == id)
                .then(|| (expected, id.to_owned()));
        }
        let source = self.source_login.as_deref()?;
        let login = all.iter().find(|c| c.id == source)?;
        let otp = all.iter().find(|c| c.id == id)?;
        if binding_key(session, source, page).as_ref() != Some(key) { return None; }
        Some((key.clone(), picked_binding(login, otp, page)?))
    }
}

impl Popup {
    fn offer_code_route(&mut self, state: &AppState, session: &UnlockedSession, f: &Follow) -> bool {
        let Some(codes) = &self.target.codes else { return false; };
        if !codes.automatic || !self.target.single_page() || f.inferred_account || f.related
            || !f.can_redirect || !f.expects(Field::Totp) || f.session != session.session_id
            || f.window != self.target.hwnd.0 as isize
            || codes.readonly_account.as_ref().is_some_and(|a| a.trim() != f.username)
            || (f.transit.is_none() && !f.applies(&self.target, session))
        { return false; }
        let page = &self.target.input_page;
        let route = CodeRoute::from_follow(f);
        let Some(c) = route.candidate(&session.snapshot.ciphers, page) else { return false; };
        if code_match(c, page, page) == Some(Match::Direct) { return false; }
        let key = route.key(&session.meta.server_url, &session.meta.email, page);
        let approved = route.approved(state, &key, c, page, &session.snapshot.equivalent_domains);
        self.data.rows.retain(|r| r.cipher_id != c.id);
        self.data.rows.insert(0, Row::from_cipher(c, Match::Manual, false));
        self.otp.route = Some(route);
        self.otp.key = Some(key);
        if approved && self.settings.auto_totp {
            self.otp.pending = Some((0, true));
            self.data.code_hint = None;
        } else {
            self.data.code_hint = Some(if approved { "自动填充已关闭" } else { "点击填入，下次登录自动使用" });
        }
        crate::diag_log::debug("browser-popup", if approved { "动态码目标已匹配本次选择" } else { "已置顶本次登录条目，目标站点尚未关联" });
        true
    }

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
        let history = history_key(&session.meta.server_url, &session.meta.email, &self.target.input_page);
        self.otp.recent_id = state.open_store().ok().and_then(|s| s.get_setting(&history).ok().flatten());
        prioritize(&mut self.data.rows, self.otp.recent_id.as_deref());
        if let Some(f) = follow.as_ref()
            && self.offer_code_route(state, session, f)
        {
            // 显示候选不等于已经发送。失焦时仍可恢复这次选择。
            self.otp.unsent = follow.take();
            self.data.rows.truncate(self.settings.max_rows);
            return self.refresh_codes(session).ok_or("动态码不可用");
        }
        self.data.code_hint = Some("未关联本次登录，请手动选择");
        if follow.as_ref().is_some_and(|f| f.transit.is_some()
            && f.window == self.target.hwnd.0 as isize && f.session == session.session_id)
        {
            self.data.code_hint = Some("当前网址未匹配本次登录条目，请手动选择");
            crate::diag_log::debug("browser-popup", "验证器已出现，当前网址尚未通过登录条目核验");
        }
        let preferred = follow.take_if(|f| f.window == self.target.hwnd.0 as isize && f.gap.is_none()).filter(|f| {
            let reason = if !f.expects(Field::Totp) {
                "预期步骤不是动态码"
            } else if f.inferred_account && !self.target.codes.as_ref().is_some_and(|c| c.automatic) {
                "自动关联仅支持明确的验证器输入框"
            } else if (f.direct_code || f.redirected)
                && !(self.target.codes.as_ref().is_some_and(|c| c.automatic) && !f.inferred_account
                    && session.snapshot.ciphers.iter().any(|c| c.id == f.id && !c.has_totp
                        && c.username.as_ref() == Some(&f.username) && login_scope(c, &self.target.input_page)))
                && !matches_follow_account(&session.snapshot.ciphers, &self.target.page,
                    &self.target.input_page, &f.id, &f.username, f.inferred_account) {
                "当前账号的动态码不唯一或未匹配"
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
            crate::diag_log::info("browser-popup", &format!("{} 动态码续填取消：{reason}", self.log_context()));
            false
        });
        if let Some(f) = preferred {
            if session.snapshot.ciphers.iter()
                .any(|c| c.id == f.id && c.username.as_ref() == Some(&f.username))
                && self.target.codes.as_ref().is_some_and(|c| c.automatic)
                && let Some(key) = binding_key(session, &f.id, &self.target.input_page)
            {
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
                        "同站同账号已关联唯一独立动态码条目",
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
                            &format!("{} 动态码保留点选：{reason}", self.log_context()),
                        );
                    }
                } else {
                    let all = &session.snapshot.ciphers;
                    let candidate = all.iter().find(|c| c.id == f.id && c.username.as_ref() == Some(&f.username))
                        .map(|login| independent(login, all, &self.target.input_page));
                    let hint = match candidate {
                        Some(Independent::Multiple) => "同账号有多个动态码，请选择",
                        _ if f.related => "登录条目仅相关，请手动选择",
                        _ => "未找到可自动关联的动态码",
                    };
                    self.data.code_hint = Some(hint);
                    crate::diag_log::info("browser-popup", &format!("{} 动态码保留点选：{hint}", self.log_context()));
                }
            }
            // 展示候选不消耗登录关联。临时失焦时可以重新核验，点选或开始写入时再清除。
            self.otp.unsent = Some(f);
        } else {
            crate::diag_log::debug("browser-popup", &format!("{} 动态码保留点选：没有有效登录关联", self.log_context()));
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
                "{} 动态码 直接={} 相关={} 自动待填={} 自动设置={} 验证器标识={}",
                self.log_context(),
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
        self.data.code_hint = Some(hint);
    }

    fn refresh_codes(&mut self, session: &UnlockedSession) -> Option<()> {
        if Some(session.session_id) != self.otp.session {
            return None;
        }
        let mut codes = Vec::new();
        self.otp.generated_at = totp_now_secs();
        for row in &self.data.rows {
            let c = session.snapshot.ciphers.iter().find(|c| {
                c.id == row.cipher_id
                    && c.username.as_deref().unwrap_or_default() == row.username
                    && !c.deleted
                    && c.cipher_type == 1
                    && c.has_totp
                    && (self.otp.picked
                        || self.otp.route.as_ref().is_some_and(|r| r.id == c.id && c.username.as_ref() == Some(&r.username))
                        || self.otp.bound_id.as_ref() == Some(&c.id)
                        || code_match(c, &self.target.page, &self.target.input_page)
                            == Some(row.kind))
            })?;
            let value = c
                .totp_secret
                .as_deref()
                .and_then(|secret| generate_totp_at(secret, self.otp.generated_at).ok());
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
        if follow.is_some() || self.data.expanded {
            return;
        }
        if let Some(original) = self.otp.resume(reason) {
            *follow = Some(original);
            crate::diag_log::info("browser-popup", "动态码写入前失焦，保留本次登录选择");
        }
    }

    pub fn rollover_due(&self) -> bool {
        self.otp.unsent.is_some() && self.otp.pending.is_some() && !self.data.expanded
            && self.otp.refresh.is_some_and(|at| Instant::now() >= at)
    }

    pub fn code_ready(&self) -> bool {
        self.otp.pending.is_some_and(|(i, automatic)| {
            automatic && self.data.codes.get(i).is_some_and(Option::is_some)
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
            .map(|c| Row::from_cipher(c, Match::Manual, true))
            .collect();
        prioritize(&mut self.data.rows, self.otp.recent_id.as_deref());
        let current = self.otp.route.as_ref().map(|r| &r.id)
            .or(self.otp.bound_id.as_ref()).or(self.otp.source_login.as_ref());
        if let Some(id) = current {
            self.data.rows.sort_by_key(|row| &row.cipher_id != id);
        }
        drop(guard);
        self.data.code_hint = None;
        self.data.codes.clear();
        self.otp.unsent = None;
        self.otp.pending = None;
        self.focus_panel(window)
    }

    pub fn pick_code(&mut self, i: usize) -> Option<()> {
        let row = self.data.rows.get(i)?.clone();
        self.data.rows = vec![row];
        self.data.expanded = false;
        self.data.selected = None;
        self.otp.picked = true;
        self.request_code(0);
        Some(())
    }

    pub fn request_code(&mut self, index: usize) {
        self.otp.unsent = None;
        self.data.code_hint = None;
        self.otp.pending = Some((index, false));
    }

    fn pause_code(&self, paused: &mut Option<Paused>, sent: usize, until: Instant) -> bool {
        // 跨站许可不能降级成普通站内绑定；中断后通过 return_unsent 重新核验。
        if self.otp.route.is_some() { return false; }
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

    // 只允许已核验的系统凭据窗口暂停自动写入。
    pub fn tick_code(
        &mut self,
        state: &AppState,
        uia: &IUIAutomation,
        window: &WebviewWindow,
        paused: &mut Option<Paused>,
    ) -> Option<()> {
        if self.otp.pending.is_none()
            && self.otp.refresh.is_some_and(|at| Instant::now() < at)
        {
            return Some(());
        }
        if let Err(reason) = self.validate(state, uia) {
            if reason == "前台窗口已变化"
                && self.code_ready()
                && let Some((i, true)) = self.otp.pending
                && let Some(Some((_, remaining))) = self.data.codes.get(i)
                && self.pause_code(paused, 0, deadline(self.otp.generated_at, *remaining))
            {
                return None;
            }
            if reason == "密码库正在使用" && self.otp.pending.is_some() {
                return Some(());
            }
            crate::diag_log::debug("browser-popup", &format!("{} 动态码写入前校验取消：{reason}", self.log_context()));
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
            if let Some(route) = &self.otp.route && automatic {
                let unlocked = guard.as_ref()?;
                let page = &self.target.input_page;
                let key = route.key(&unlocked.meta.server_url, &unlocked.meta.email, page);
                if self.otp.key.as_ref() != Some(&key)
                    || route.candidate(&unlocked.snapshot.ciphers, page)
                        .is_none_or(|c| &c.id != id || !route.approved(state, &key, c, page, &unlocked.snapshot.equivalent_domains))
                {
                    self.manual_code_fallback("登录关联已变化，请手动选择");
                    drop(guard);
                    return present(window, self);
                }
            }
            if self.otp.route.is_none() && automatic && self.otp.bound_id.is_some()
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
            if automatic
                && self.otp.bound_id.as_ref() == Some(&self.data.rows.get(index)?.cipher_id)
                && bound(state, guard.as_ref()?, self.otp.key.as_deref()?, self.otp.source_login.as_deref()?, &self.target.input_page)?.id
                    != self.data.rows[index].cipher_id
            {
                return None;
            }
            self.otp.unsent = None;
            // 填过不代表网站已接受。每次新登录都使用当前码，同一请求只写一次。
            let mut until = deadline(self.otp.generated_at, *remaining);
            let mut result = self.target.write_code(uia, code, automatic, 0, until);
            if matches!(result, Err(("动态码已到换码边界", 0))) {
                let session = guard.as_ref()?;
                let secret = session.snapshot.ciphers.iter().find(|c| &c.id == id)?.totp_secret.as_deref()?;
                self.otp.generated_at = totp_now_secs();
                let fresh = generate_totp_at(secret, self.otp.generated_at).ok()?;
                until = deadline(self.otp.generated_at, fresh.remaining_secs);
                self.data.codes[index] = Some((fresh.code, fresh.remaining_secs));
                result = self.target.write_code(uia, &self.data.codes[index].as_ref()?.0, automatic, 0, until);
            }
            if result.is_ok() && !automatic {
                let session = guard.as_ref()?;
                let page = &self.target.input_page;
                let link = self.otp.selection_link(session, page, id);
                let history = history_key(&session.meta.server_url, &session.meta.email, page);
                if state.open_store().and_then(|store| {
                    remember_choice(&store, &history, id, link)
                }).is_err() {
                    crate::diag_log::warn("browser-popup", "动态码已填入，保存本地选择失败");
                }
            }
            drop(guard);
            if let Err((stage, sent)) = result {
                crate::diag_log::warn(
                    "browser-popup",
                    &format!(
                        "{} 动态码中止 自动={automatic} 已发送格数={sent} 阶段={stage}",
                        self.log_context()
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
                    &format!("{} {}", self.log_context(), if automatic {
                        "已自动填入动态码"
                    } else {
                        "已点选填入动态码"
                    }),
                );
            }
            return None;
        }
        window.emit_to(LABEL, EVENT, &self.data).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_login_can_use_current_code_through_last_second() {
        for period in [30u64, 60] {
            let start = period * 100;
            let fixture = format!("otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP&period={period}");
            let first = generate_totp_at(&fixture, start + 1).unwrap();
            let last = generate_totp_at(&fixture, start + period - 1).unwrap();
            assert_eq!(last.remaining_secs, 1);
            assert!(first.code == last.code);
            assert!(last.next_code == generate_totp_at(&fixture, start + period).unwrap().code);
            let before = Instant::now();
            assert!(deadline(totp_now_secs(), 1) > before);
            assert!(deadline(totp_now_secs() - 2, 1) <= Instant::now());
        }
    }

    #[test]
    fn unsent_login_resumes_only_on_transient_focus_loss() {
        let age = Duration::from_secs(15);
        assert!(resume_unsent("已离开原浏览器窗口", age));
        assert!(!resume_unsent("用户关闭", age));
        assert!(!resume_unsent("已离开原浏览器窗口", WINDOW + age));
    }

    #[test]
    fn recent_choice_survives_reopen_without_changing_other_accounts() {
        use litewarden_core::store::VaultStore;
        let path = std::env::temp_dir().join(format!("lw-choice-{}.db", Uuid::new_v4()));
        let page = tauri::Url::parse("https://login.example.org/totp").unwrap();
        let key = history_key("server", "owner", &page);
        let account = scope_key("server", "owner", &page, "A", "user");
        {
            let store = VaultStore::open(&path).unwrap();
            remember_choice(&store, &key, "A", Some((account.clone(), binding_value("A")))).unwrap();
            remember_choice(&store, &key, "B", None).unwrap();
        }
        {
            let store = VaultStore::open(&path).unwrap();
            let recent = store.get_setting(&key).unwrap();
            assert_eq!(recent.as_deref(), Some("B"));
            assert_eq!(store.get_setting(&account).unwrap(), Some(binding_value("A")));
            assert_eq!(store.get_setting(&history_key("server", "other", &page)).unwrap(), None);
            let other = tauri::Url::parse("https://other.example.org").unwrap();
            assert_eq!(store.get_setting(&history_key("server", "owner", &other)).unwrap(), None);
            let mut rows = ["A","B"].map(|id| {
                let c: VaultCipher = serde_json::from_value(serde_json::json!({
                    "id":id,"name":id,"username":"same","cipherType":1,"hasTotp":true,
                    "favorite":false,"deleted":false,"uris":[],"desktopRules":[],"passkeys":[],"fields":[]
                })).unwrap();
                Row::from_cipher(&c, Match::Direct, false)
            });
            prioritize(&mut rows, recent.as_deref());
            assert_eq!(rows[0].cipher_id, "B");
        }
        std::fs::remove_file(path).unwrap();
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
        store.set_setting(&key, &binding_value(&otp.id)).unwrap();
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
        // 仅凭同名不能借用其他网站的动态码，成功手选后可以复用。
        assert!(linked_code(&login, std::slice::from_ref(&otp), &page).is_none());
        let picked = picked_binding(&login, &otp, &page).unwrap();
        remember_choice(&store, "history", &otp.id, Some((key.clone(), picked))).unwrap();
        let picked = store.get_setting(&key).unwrap().unwrap();
        let accepted = |c: &VaultCipher| resolve_binding(&picked, &login, std::slice::from_ref(c), &page).is_some();
        assert!(accepted(&otp));
        let mut with_app = otp.clone();
        with_app.uris.push("androidapp://org.example".into());
        assert!(accepted(&with_app));
        let mut changed = otp.clone();
        changed.username = Some("other".into());
        assert!(!accepted(&changed));
        changed = otp.clone();
        changed.organization_id = Some("other".into());
        assert!(!accepted(&changed));
        changed = otp.clone();
        changed.uris.clear();
        assert!(!accepted(&changed));
        assert!(resolve_binding(&otp.id, &login, std::slice::from_ref(&otp), &page).is_some());
        otp.deleted = true;
        assert!(!check(&otp));
    }

    #[test]
    fn username_redirect_can_follow_a_separate_but_verified_authenticator() {
        let login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"account","name":"demo","username":"demo","password":"fixture","cipherType":1,
            "hasTotp":false,"favorite":false,"deleted":false,"uris":["https://first.test","https://second.test"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let page = tauri::Url::parse("https://second.test/mfa").unwrap();
        let mut otp = login.clone();
        otp.id = "code".into();
        otp.has_totp = true;
        otp.uris = vec!["https://second.test".into()];
        let check = |items: &[VaultCipher]| unique_follow_code(items, &page, &page, "account", "demo");
        assert!(has_code_candidate(&login, std::slice::from_ref(&otp)));
        assert!(check(&[login.clone(), otp.clone()]));
        let mut duplicate = otp.clone();
        duplicate.id = "duplicate".into();
        assert!(!check(&[login.clone(), otp.clone(), duplicate]));
        let mut unrelated = login.clone();
        unrelated.uris.pop();
        assert!(!check(&[unrelated, otp.clone()]));
        otp.password = Some("other".into());
        assert!(check(&[login.clone(), otp.clone()]));
        otp.password = None;
        assert!(check(&[login.clone(), otp.clone()]));
        otp.username = Some("other".into());
        assert!(!has_code_candidate(&login, std::slice::from_ref(&otp)));
        assert!(!check(&[login, otp]));
    }

    #[test]
    fn transient_redirect_wait_is_bounded() {
        let now = Instant::now();
        let mut start = None;
        assert!(redirect_ready(&mut start, now, false, false).is_err());
        assert_eq!(start, None);
        assert_eq!(redirect_ready(&mut start, now, false, true), Ok(false));
        let later = now + Duration::from_millis(5999);
        assert_eq!(redirect_ready(&mut start, later, false, true), Ok(false));
        assert_eq!(start, Some(now));
        assert_eq!(redirect_ready(&mut start, later, true, true), Ok(true));
        assert_eq!(start, None);
        assert!(transit_step(Field::Password, false, Duration::from_secs(10), Duration::from_secs(6)).is_err());
    }

    #[test]
    fn email_challenge_preserves_only_totp_until_original_deadline() {
        let age = Duration::from_millis(28830);
        let waiting = Duration::from_millis(13865);
        for first in [Field::Password, Field::Totp] {
            assert_eq!(transit_step(first, true, age, waiting), Ok(Field::Totp));
            assert!(transit_step(first, true, WINDOW, waiting).is_err());
        }
        assert_eq!(transit_step(Field::Totp, false, age, waiting), Ok(Field::Totp));
        assert!(transit_step(Field::Password, false, age, waiting).is_err());
    }

    #[test]
    fn redirect_requires_selected_account_and_saved_https_destination() {
        let mut login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"login","name":"demo","username":"demo","password":"test","cipherType":1,
            "hasTotp":true,"favorite":false,"deleted":false,
            "uris":["https://one.test","https://login.two.test"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let page = tauri::Url::parse("https://login.two.test/mfa").unwrap();
        let all = std::slice::from_ref(&login);
        assert!(saved_destination(all, "login", "demo", &page).is_some());
        assert!(saved_destination(all, "login", "other", &page).is_none());
        assert!(saved_destination(all, "other", "demo", &page).is_none());
        for raw in ["https://two.test", "http://login.two.test", "https://login.two.test:8443",
            "https://login.two.test.evil.test", "https://user@login.two.test"] {
            assert!(saved_destination(all, "login", "demo", &tauri::Url::parse(raw).unwrap()).is_none());
        }
        assert!(!unique_direct(&[login.clone(), login.clone()], &page, &page, "login", "demo"));
        login.uris = vec!["login.two.test".into()];
        let bare = std::slice::from_ref(&login);
        assert!(saved_destination(bare, "login", "demo", &page).is_none());
        assert!(unique_follow_code(bare, &page, &page, "login", "demo"));
        for raw in ["https://two.test", "http://login.two.test", "https://login.two.test:8443",
            "https://login.two.test.evil.test"] {
            let other = tauri::Url::parse(raw).unwrap();
            assert!(!unique_follow_code(bare, &other, &other, "login", "demo"));
        }
        login.uris = vec!["https://login.two.test".into()];
        login.deleted = true;
        assert!(saved_destination(&[login], "login", "demo", &page).is_none());
    }

    #[test]
    fn related_login_remembers_only_the_selected_account_and_site() {
        let page = tauri::Url::parse("https://dash.example.org/challenge").unwrap();
        let mut login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"login","name":"demo","username":"demo","password":"before","cipherType":1,
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://accounts.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        assert_eq!(code_match(&login, &page, &page), Some(Match::Manual));
        assert!(!auto_code(Match::Manual, true, true, true));
        let saved = binding_value(&login.id);
        let mut separate = login.clone();
        separate.has_totp = false;
        separate.id = "separate".into();
        assert_eq!(quick_next(Field::Password, std::slice::from_ref(&login), &separate, &page,
            &BrowserPopupSettings::default()), Some((Field::Totp, true)));
        assert!(linked_code(&separate, std::slice::from_ref(&login), &page).is_none());
        login.password = Some("after".into());
        let all = std::slice::from_ref(&login);
        assert!(resolve_binding(&saved, &login, all, &page).is_some());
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
        let both = [c.clone(), other.clone()];
        for id in ["id", "second"] {
            assert!(matches_follow_account(&both, &page, &page, id, "test", false));
            assert!(!matches_follow_account(&both, &page, &page, id, "test", true));
        }
        assert!(!matches_follow_account(&both, &page, &page, "missing", "test", false));
        assert!(!confirmable(&c, &other, &page));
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
    fn partner_scope_requires_an_explicit_choice_and_exact_registrable_domain() {
        let url = |s| tauri::Url::parse(s).unwrap();
        for (start, end) in [
            ("https://chatgpt.com", "https://auth.openai.com/mfa-challenge"),
            ("https://steamcommunity.com", "https://store.steampowered.com/login"),
        ] {
            let page = url(end);
            let mut route = CodeRoute {
                source: start.into(), code_site: None, id: "login".into(),
                username: "demo".into(), at: Instant::now(),
            };
            let c: VaultCipher = serde_json::from_value(serde_json::json!({
                "id":"login","name":"test","username":"demo","cipherType":1,
                "hasTotp":true,"favorite":false,"deleted":false,"uris":[start],
                "desktopRules":[],"passkeys":[],"fields":[]
            })).unwrap();
            assert!(route.candidate(std::slice::from_ref(&c), &page).is_some());
            let mut mixed = c.clone();
            mixed.uri_entries.push(litewarden_core::models::VaultUri { uri: start.into(), match_type: None });
            for uri in ["androidapp://com.example", "iosapp://org.example", "litewarden://demo", "wardtype://demo"] {
                mixed.uri_entries.push(litewarden_core::models::VaultUri { uri: uri.into(), match_type: Some(5) });
            }
            assert!(route.candidate(std::slice::from_ref(&mixed), &page).is_some());
            mixed.uri_entries[0].match_type = Some(5);
            assert!(route.candidate(std::slice::from_ref(&mixed), &page).is_none());
            assert!(!route.selected_partner(&page));
            route.code_site = partner(&url(start));
            assert!(route.selected_partner(&page));
            for invalid in ["https://auth.openai.com.invalid.test", "http://auth.openai.com",
                "https://auth.openai.com:8443", "https://other.example.org"] {
                assert!(!route.selected_partner(&url(invalid)));
            }
            route.source = "https://elsewhere.example".into();
            assert!(!route.selected_partner(&page));
        }
    }

    #[test]
    fn redirect_code_requires_selected_entry_and_is_scoped_to_both_origins() {
        let mut route = CodeRoute {
            code_site: None, source: "https://accounts.example.org".into(), id: "chosen".into(),
            username: "demo".into(), at: Instant::now(),
        };
        let url = |s| tauri::Url::parse(s).unwrap();
        let dest = url("https://id.example.net/challenge");
        let mut login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"chosen","name":"demo","username":"demo","cipherType":1,
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://accounts.example.org"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        let mut other = login.clone();
        other.id = "other".into();
        assert!(route.candidate(std::slice::from_ref(&other), &dest).is_none());
        let both = [other, login.clone()];
        assert_eq!(route.candidate(&both, &dest).unwrap().id, "chosen");
        let key = route.key("server", "owner", &dest);
        assert_eq!(key, route.key("server", "owner", &url("https://id.example.net/other")));
        assert_ne!(key, scope_key("server", "owner", &dest, "chosen", "demo"));
        assert_ne!(key, route.key("server", "different", &dest));
        assert_ne!(key, route.key("server", "owner", &url("https://other.example.net")));
        for bad in ["http://id.example.net", "https://id.example.net:444", "https://user@id.example.net"] {
            assert!(route.candidate(&both, &url(bad)).is_none());
        }
        login.uri_entries = vec![litewarden_core::models::VaultUri {
            uri: route.source.clone(), match_type: Some(5),
        }];
        assert!(route.candidate(&[login], &dest).is_none());
        route.source = "https://other.example.org".into();
        assert_ne!(key, route.key("server", "owner", &dest));
        route.username = "different".into();
        assert!(route.candidate(&both, &dest).is_none());
        route.username = "demo".into();
        route.at = Instant::now() - WINDOW;
        assert!(route.candidate(&both, &dest).is_none());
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
    fn quick_recommendations_follow_target_and_offer_only_eligible_codes() {
        use litewarden_core::matcher::{RankedCandidate, MatchReason::*, TargetWindowInfo};
        let mut target: TargetWindowInfo = serde_json::from_value(serde_json::json!({
            "hwnd":1, "pid":1, "exeName":"example.exe", "title":"test", "isElevated":false,
            "isBrowser":false, "browserUrl":"https://chatgpt.com/"
        })).unwrap();
        let mut rows = [("other", SmartGuess), ("chosen", ExactExe)].map(|(id, reason)| RankedCandidate {
            cipher_id:id.into(), reason:Some(reason), score:500, matched_sequence:None
        });
        let mut settings = BrowserPopupSettings::default();
        settings.auto_totp = true;
        assert!(align_quick_matches(Some(&target), &settings, &[], &mut rows).is_empty());
        assert_eq!(rows[0].reason, Some(ExactExe));
        assert_eq!(rows[1].reason, None);
        target.is_browser = true;
        let login: VaultCipher = serde_json::from_value(serde_json::json!({
            "id":"chosen","name":"example","cipherType":1,"username":"demo","password":"fixture",
            "hasTotp":true,"favorite":false,"deleted":false,"uris":["https://chatgpt.com"],
            "desktopRules":[],"passkeys":[],"fields":[]
        })).unwrap();
        rows[0].score = 0;
        let all = [login];
        let offers = align_quick_matches(Some(&target), &settings, &all, &mut rows);
        assert_eq!(offers.get("chosen"), Some(&"openai.com"));
        assert_eq!(rows[0].reason, Some(DomainMatch));
        assert!(rows[0].score > 0);
        settings.auto_totp = false;
        assert!(align_quick_matches(Some(&target), &settings, &all, &mut rows).is_empty());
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
        settings.auto_totp = true;
        assert_eq!(
            quick_next(Field::Username, &[], &cipher, &page, &settings),
            Some((Field::Totp, false))
        );
        settings.auto_totp = false;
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
    fn username_then_mail_window_then_authenticator_keeps_only_code() {
        let step = interrupted_step(Field::Password, true);
        assert_eq!(step, Field::Totp);
        assert!(pause_for_window(step, Duration::from_millis(3132)));
        assert!(can_wait(step, Duration::from_millis(100)));
        assert!(pause_for_window(step, Duration::from_millis(20083)));
        assert!(!pause_for_window(step, WINDOW));
        assert_eq!(interrupted_step(step, true), Field::Totp);
        assert!(!pause_for_window(interrupted_step(Field::Password, false), Duration::ZERO));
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
    fn repeated_focus_does_not_starve_manual_code_choices() {
        let mut used = 0;
        for attempt in [0, 0, 0] {
            assert!(retry_prompt(&mut used, attempt));
        }
        assert!(!retry_prompt(&mut used, 0));
        assert!(!retry_prompt(&mut used, 1));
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
        mixed.uri_entries = vec![litewarden_core::models::VaultUri {
            uri: "androidapp://org.example".into(), match_type: Some(5),
        }];
        assert!(linked(&mixed));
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
        assert!(linked(&mixed));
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
        assert!(linked(&otp));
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
