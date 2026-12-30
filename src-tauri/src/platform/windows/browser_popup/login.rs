use super::*;
use std::sync::Arc;
use target::LoginStatus;

// 订阅已识别的单个控件。事件没有文本载荷，键盘后备信号也只有序号。
#[implement(IUIAutomationEventHandler)]
struct Changed(Arc<AtomicBool>);

impl IUIAutomationEventHandler_Impl for Changed_Impl {
    fn HandleAutomationEvent(
        &self,
        _: Option<&IUIAutomationElement>,
        _: UIA_EVENT_ID,
    ) -> windows::core::Result<()> {
        if !self.0.swap(true, Ordering::AcqRel) {
            post(Message::LoginChanged);
        }
        Ok(())
    }
}

// 独立账号框在编辑后订阅；配对表单只订阅已核实的账号框，不能把密码变化当成账号。
pub(super) struct AccountStep {
    target: Target,
    account: IUIAutomationElement,
    session: uuid::Uuid,
    uia: IUIAutomation,
    handler: IUIAutomationEventHandler,
    changed: Arc<AtomicBool>,
    due: Option<Instant>,
    expires: Instant,
}

impl AccountStep {
    pub(super) fn start(p: &Popup, state: &AppState, uia: &IUIAutomation) -> Option<Self> {
        if !p.settings.auto_totp || !p.settings.username || p.data.expanded
            || p.data.accounts.is_some() || p.data.needs_mask() || !p.target.single_page()
            || p.target.registration.is_some()
            || !p.data.rows.iter().any(|r| r.kind == Match::Direct)
        { return None; }
        let standalone = p.data.mode == "username" && !p.data.paired && p.target.kind == Field::Username;
        let account = if standalone {
            p.target.login_field().clone()
        } else if matches!(p.data.mode, "both" | "password") {
            p.target.paired_account_field()?
        } else { return None; };
        let session = state.session.try_lock().ok()?.as_ref()?.session_id;
        let changed = Arc::new(AtomicBool::new(false));
        let handler: IUIAutomationEventHandler = Changed(changed.clone()).into();
        unsafe {
            uia.AddAutomationEventHandler(UIA_Text_TextChangedEventId, &account,
                TreeScope_Element, None, &handler).ok()?;
        }
        crate::diag_log::debug("browser-popup", if standalone { "独立账号框已编辑，等待核验" } else { "已监听配对账号框，等待编辑" });
        let now = Instant::now();
        Some(Self {
            target: p.target.clone(), account, session, uia: uia.clone(), handler, changed,
            due: standalone.then_some(now + Duration::from_millis(150)), expires: now + totp::WINDOW,
        })
    }

    pub(super) fn wait(&self) -> Duration {
        self.due.unwrap_or(self.expires).saturating_duration_since(Instant::now())
    }

    pub(super) fn finished(&mut self, state: &AppState, follow: &mut Option<totp::Follow>) -> bool {
        let now = Instant::now();
        if now >= self.expires || unsafe { GetForegroundWindow() } != self.target.hwnd {
            return true;
        }
        if self.changed.swap(false, Ordering::AcqRel) {
            *follow = None;
            self.due = Some(now + Duration::from_millis(150));
        }
        if self.due.is_none_or(|at| now < at) { return false; }
        self.due = None;
        let Some(value) = self.target.edited_account(&self.uia, &self.account) else { return true; };
        let Ok(guard) = state.session.try_lock() else {
            self.due = Some(now + Duration::from_millis(150));
            return false;
        };
        let Some(session) = guard.as_ref().filter(|s| s.session_id == self.session) else { return true; };
        *follow = totp::Follow::from_account(&self.target, session, value.trim());
        if follow.is_some() {
            crate::diag_log::debug("browser-popup", "手输账号已唯一匹配，仅等待验证器");
        }
        false
    }
}

impl Drop for AccountStep {
    fn drop(&mut self) {
        unsafe {
            let _ = self.uia.RemoveAutomationEventHandler(UIA_Text_TextChangedEventId,
                &self.account, &self.handler);
        }
    }
}

static OWNER: AtomicIsize = AtomicIsize::new(0);
static SERIAL: AtomicU32 = AtomicU32::new(0);

pub(super) fn keyboard_hint(key: u16) {
    let owner = OWNER.load(Ordering::Acquire);
    if owner != 0
        && unsafe { GetForegroundWindow() }.0 as isize == owner
        && !matches!(
            VIRTUAL_KEY(key),
            VK_TAB | VK_RETURN | VK_ESCAPE | VK_BACK | VK_DELETE | VK_INSERT
        )
        && !(key == VK_X.0 && unsafe { GetAsyncKeyState(VK_CONTROL.0 as i32) } < 0)
        && dismiss_for_key(key)
        && OWNER
            .compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        post(Message::LoginEdit(SERIAL.load(Ordering::Relaxed)));
    }
}

// 仅持有用户在 LiteWarden 主动输入的值。网页的 TextChanged 没有来源信息，
// 可能只是延迟的自身写入、显隐切换或表单卸载，不能单凭它丢弃草稿。
#[derive(Default)]
struct FilledDraft {
    // 密码只存于解锁会话。监听器只持有本次填充对应的草稿 ID。
    draft_id: Option<String>,
    review: bool,
}

impl FilledDraft {
    fn observe(
        &mut self,
        status: LoginStatus,
        event: bool,
        account: Option<&str>,
        expected: &str,
    ) -> Option<&'static str> {
        use LoginStatus::*;
        self.draft_id.as_ref()?;
        let reason = match status {
            Invalid => "草稿失效：网页标记密码无效",
            OtherOrigin => "草稿失效：登录来源已变化",
            Present if account.is_some_and(|a| !a.is_empty() && a != expected) => {
                "草稿失效：账号已更换"
            }
            _ => {
                if !self.review
                    && (event
                        || status == Replacement
                        || (status == Present && account.is_none_or(str::is_empty)))
                {
                    self.review = true;
                    return Some(if status == Replacement {
                        "表单重建，保留原草稿待核对"
                    } else if event {
                        "收到来源不明的控件变化，保留原草稿待核对"
                    } else {
                        "账号暂不可确认，保留原草稿待核对"
                    });
                }
                return None;
            }
        };
        *self = Self::default();
        Some(reason)
    }

    fn discard_edit(&mut self) -> bool {
        std::mem::take(self).draft_id.is_some()
    }

    fn take(&mut self, event: bool) -> (String, bool) {
        let draft = std::mem::take(self);
        let review = draft.draft_id.is_some() && (event || draft.review);
        (draft.draft_id.unwrap_or_default(), review)
    }
}

// 只保存手动编辑时复核过的账号和时间，不读取密码。每次登录最多交接一次。
#[derive(Default)]
struct ManualStep(Option<(String, Instant)>);

impl ManualStep {
    fn observe(&mut self, status: LoginStatus, account: Option<&str>, edit: bool, now: Instant) {
        if matches!(status, LoginStatus::Invalid | LoginStatus::OtherOrigin | LoginStatus::Replacement) {
            self.0 = None;
        } else if status == LoginStatus::Present {
            if edit {
                self.0 = account.filter(|a| !a.is_empty()).map(|a| (a.to_owned(), now));
            } else if self.0.as_ref().is_some_and(|(a, _)| Some(a.as_str()) != account) {
                self.0 = None;
            }
        }
    }

    fn take(&mut self, username: &str, now: Instant) -> Option<Instant> {
        let (account, at) = self.0.take()?;
        (account == username && now.duration_since(at) < totp::WINDOW).then_some(at)
    }
}

type StatusJob = Box<dyn FnOnce(&IUIAutomation) + Send>;
fn status_worker() -> &'static mpsc::SyncSender<StatusJob> {
    static TX: std::sync::OnceLock<mpsc::SyncSender<StatusJob>> = std::sync::OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<StatusJob>(1);
        let _ = std::thread::Builder::new().name("lw-login-status".into()).spawn(move || {
            unsafe {
                if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() { return; }
            }
            if let Ok(uia) = super::super::browser_url::automation() {
                for job in rx { job(&uia); }
            }
            unsafe { CoUninitialize(); }
        });
        tx
    })
}

pub(super) struct Login {
    pending: Option<(Instant, mpsc::Receiver<LoginStatus>)>,
    step: ManualStep,
    id: u32,
    uia: IUIAutomation,
    field: IUIAutomationElement,
    handler: Option<IUIAutomationEventHandler>,
    changed: Arc<AtomicBool>,
    draft: FilledDraft,
    edited: bool,
    status: Option<LoginStatus>,
    away: bool,
    progress: Progress,
    pub(super) offered: bool,
}

impl Drop for Login {
    fn drop(&mut self) {
        if let Some(handler) = &self.handler {
            unsafe {
                let _ = self.uia.RemoveAutomationEventHandler(
                    UIA_Text_TextChangedEventId,
                    &self.field,
                    handler,
                );
            }
        }
        if SERIAL.load(Ordering::Relaxed) == self.id {
            OWNER.store(0, Ordering::Release);
        }
    }
}

pub(super) fn log(id: u32, reason: &str) {
    crate::diag_log::info("login-save", &format!("#{id} {reason}"));
}

impl Login {
    pub(super) fn start(uia: &IUIAutomation, id: u32, target: &Target) -> Self {
        let changed = Arc::new(AtomicBool::new(false));
        let handler: IUIAutomationEventHandler = Changed(changed.clone()).into();
        let subscribed = unsafe {
            uia.AddAutomationEventHandler(
                UIA_Text_TextChangedEventId,
                target.login_field(),
                TreeScope_Element,
                None,
                &handler,
            )
        }
        .is_ok();
        log(
            id,
            if subscribed {
                "已配对，等待密码框编辑"
            } else {
                "控件不支持变化事件，使用键盘后备"
            },
        );
        SERIAL.store(id, Ordering::Relaxed);
        OWNER.store(target.hwnd.0 as isize, Ordering::Release);
        Self {
            id,
            field: target.login_field().clone(),
            uia: uia.clone(),
            handler: subscribed.then_some(handler),
            changed,
            draft: FilledDraft::default(),
            pending: None,
            step: ManualStep::default(),
            edited: false,
            status: None,
            away: false,
            progress: Progress::Form,
            offered: false,
        }
    }

    pub(super) fn ready_for_code(&self, target: &Target, recheck: bool) -> bool {
        !self.offered && !self.away && self.step.0.is_some()
            && (self.status == Some(LoginStatus::Verification)
                || recheck && target.login_status(&self.uia, self.edited) == LoginStatus::Verification)
    }

    pub(super) fn take_step(&mut self, username: &str) -> Option<Instant> {
        self.step.take(username, Instant::now())
    }

    pub(super) fn filled(&mut self, id: String, username: &str) {
        self.step.observe(LoginStatus::Present, Some(username), true, Instant::now());
        self.draft.draft_id = Some(id);
        self.edited = true;
        log(self.id, "已创建显式输入草稿，等待登录后核对");
    }

    pub(super) fn draft_id(&self) -> Option<&str> {
        self.draft.draft_id.as_deref()
    }

    pub(super) fn take_draft(&mut self) -> (String, bool) {
        let result = self.draft.take(self.changed.load(Ordering::Acquire));
        log(
            self.id,
            if result.0.is_empty() {
                "核对窗口需补充密码：无有效草稿"
            } else if result.1 {
                "已移交原密码草稿，需核对是否修改"
            } else {
                "已移交密码草稿"
            },
        );
        result
    }

    pub(super) fn inherit_draft(&mut self, old: &mut Self, target: &Target) {
        if old.draft.draft_id.is_some() {
            self.draft = std::mem::take(&mut old.draft);
            self.draft.review = true;
            self.reactivate(target);
            log(self.id, "同源同账号控件重建，接续原草稿待核对");
        }
    }

    pub(super) fn reactivate(&self, target: &Target) {
        if !self.has_edit() || self.draft.draft_id.is_some() {
            SERIAL.store(self.id, Ordering::Relaxed);
            OWNER.store(target.hwnd.0 as isize, Ordering::Release);
        }
    }

    pub(super) fn has_edit(&self) -> bool {
        self.edited || self.changed.load(Ordering::Acquire)
    }

    pub(super) fn resume_edit(&mut self) {
        self.edited = true;
        OWNER.store(0, Ordering::Release);
        self.stop("同源表单已重建，保留此前的编辑状态");
    }

    pub(super) fn switch_window(&mut self, away: bool) -> bool {
        if self.away == away {
            return false;
        }
        self.away = away;
        self.pending = None;
        if away {
            self.progress.interrupt();
        }
        self.stop(if away {
            "切出浏览器，保留核对进度"
        } else {
            "返回原窗口，复核来源并等待页面稳定"
        });
        !away
    }

    pub(super) fn stop(&self, reason: &str) {
        log(self.id, reason);
    }

    pub(super) fn ended(&self) -> bool {
        matches!(self.status, Some(LoginStatus::OtherOrigin))
    }

    pub(super) fn pause_panel(&mut self, target: &Target) -> bool {
        let status = target.login_status(&self.uia, true);
        self.progress.observe(status, Instant::now());
        self.status = Some(status);
        status != LoginStatus::Gone
    }

    pub(super) fn key(&mut self, id: u32, target: &Target) {
        if self.id != id || (self.edited && self.draft.draft_id.is_none()) {
            return;
        }
        if target::bridge::focused(&self.uia)
            .is_ok_and(|e| target::same(&self.uia, &e, target.login_field()))
        {
            if self.draft.discard_edit() {
                log(id, "草稿失效：原密码框收到新的编辑操作");
            }
            self.changed.store(true, Ordering::Release);
        } else {
            OWNER.store(target.hwnd.0 as isize, Ordering::Release);
        }
    }

    fn background_status(&mut self, target: &Target) -> Option<LoginStatus> {
        if let Some((at, rx)) = self.pending.take() {
            match rx.try_recv() {
                Ok(status) if at.elapsed() < Duration::from_secs(2) => return Some(status),
                Err(mpsc::TryRecvError::Empty) if at.elapsed() < Duration::from_secs(2) => {
                    self.pending = Some((at, rx));
                    return None;
                }
                _ => {}
            }
        }
        let job = target.status_job()?;
        let (tx, rx) = mpsc::channel();
        status_worker().try_send(Box::new(move |uia| {
            if tx.send(job(uia)).is_ok() { post(Message::LoginStatusReady); }
        })).ok()?;
        self.pending = Some((Instant::now(), rx));
        None
    }

    pub(super) fn left(
        &mut self,
        target: &Target,
        username: &mut String,
        expires: &mut Instant,
    ) -> bool {
        let new_edit = !self.edited && self.changed.load(Ordering::Acquire);
        if new_edit {
            self.edited = true;
            OWNER.store(0, Ordering::Release);
            log(self.id, "检测到编辑，等待原登录表单消失");
        }
        // 未编辑不需要扫描页面。首个编辑立即核验账号，后续轮询不阻塞焦点线程。
        if !self.edited { return false; }
        let status = if new_edit {
            target.login_status(&self.uia, true)
        } else if let Some(status) = self.background_status(target) {
            status
        } else { return false };
        let account = (status == LoginStatus::Present && (new_edit || self.step.0.is_some() || self.draft.draft_id.is_some()))
            .then(|| target.login_account()).flatten();
        self.step.observe(status, account.as_deref(), new_edit, Instant::now());
        if new_edit && let Some(a) = &account {
            username.clone_from(a);
        }
        if self.draft.draft_id.is_some() {
            if let Some(reason) = self.draft.observe(
                status,
                self.changed.load(Ordering::Acquire),
                account.as_deref(),
                username,
            ) {
                log(self.id, reason);
            }
        }
        if new_edit || (status == LoginStatus::Verification && self.status != Some(status)) {
            *expires = Instant::now() + Duration::from_secs(300);
        }
        if self.status != Some(status) {
            log(
                self.id,
                match status {
                    LoginStatus::Invalid => "密码框标记为无效，等待重试",
                    LoginStatus::Present => "原密码框仍在",
                    LoginStatus::Replacement => "检测到重建的密码框，继续等待登录表单消失",
                    LoginStatus::Verification => "检测到二次验证，等待验证完成",
                    LoginStatus::BrowserDialog => "浏览器提示暂时遮挡网页，等待关闭后复核",
                    LoginStatus::Pending if !self.edited => "等待编辑信号",
                    LoginStatus::Pending => "等待页面稳定或原账号框消失",
                    LoginStatus::OtherOrigin => "来源变化，停止提醒",
                    LoginStatus::Gone if username.is_empty() => "表单消失，需手动核对账号",
                    LoginStatus::Gone => "已确认当前页没有密码框或验证码框",
                },
            );
            self.status = Some(status);
        }
        self.edited && self.progress.observe(status, Instant::now())
    }
}

// 页面信号与浮窗显示分离。暂不可读、切窗和刷新不会抹掉已完成的验证步骤。
// 只有本次检查也确认窗口、HTTPS 来源和表单状态时才允许展示。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Progress {
    Form,
    Rejected,
    AwaitChallenge(Instant), // 最早可以提示的时间
    Dialog(Instant),
    Verification,
    Ready,
    Cancelled,
}

impl Progress {
    // 离开期间无法验证当前标签页，返回后重新等待稳定，避免短暂切窗反复弹出。
    fn interrupt(&mut self) {
        if matches!(self, Self::Ready | Self::AwaitChallenge(_) | Self::Dialog(_)) {
            *self = Self::Form;
        }
    }

    fn observe(&mut self, status: LoginStatus, now: Instant) -> bool {
        use LoginStatus::*;
        if *self == Self::Cancelled {
            return false;
        }
        *self = match status {
            OtherOrigin => Self::Cancelled,
            BrowserDialog => {
                // 只有已经确认表单消失才保留原期限。弹窗期间绝不提示。
                *self = match *self {
                    Self::AwaitChallenge(until) => Self::Dialog(until),
                    Self::Ready => Self::Dialog(now),
                    state => state,
                };
                return false;
            }
            Pending => {
                if matches!(self, Self::AwaitChallenge(_) | Self::Dialog(_)) {
                    *self = Self::Form;
                }
                return false;
            }
            Invalid => Self::Rejected,
            Present | Replacement => Self::Form,
            Verification => Self::Verification,
            Gone => match *self {
                Self::Rejected => return false,
                Self::Form | Self::Verification => Self::AwaitChallenge(now + Duration::from_millis(1800)),
                // 弹窗关闭后仍需两次同源页面复核，至少间隔一个正常轮询周期。
                Self::Dialog(until) => Self::AwaitChallenge(until.max(now + Duration::from_millis(450))),
                Self::AwaitChallenge(until) if now < until => return false,
                _ => Self::Ready,
            },
        };
        *self == Self::Ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LoginStatus::*;

    fn filled() -> FilledDraft {
        FilledDraft {
            draft_id: Some("fixture".into()),
            review: false,
        }
    }

    #[test]
    fn consecutive_logins_consume_only_their_own_verified_edit() {
        let now = Instant::now();
        let mut step = ManualStep::default();
        for account in ["first", "second"] {
            assert!(step.take(account, now).is_none());
            step.observe(Present, Some(account), true, now);
            step.observe(Pending, None, false, now);
            step.observe(Verification, None, false, now);
            assert_eq!(step.take(account, now), Some(now));
            assert!(step.take(account, now).is_none());
        }
        for status in [OtherOrigin, Invalid, Replacement, Present] {
            step.observe(Present, Some("a"), true, now);
            step.observe(status, Some("b"), false, now);
            assert!(step.take("a", now).is_none());
        }
        step.observe(Present, Some("a"), true, now);
        assert!(step.take("a", now + totp::WINDOW).is_none());
    }

    #[test]
    fn delayed_events_and_navigation_keep_explicit_draft() {
        let mut draft = filled();
        for status in [Present, Pending, Replacement, Verification, Gone] {
            draft.observe(status, true, None, "demo");
        }
        let (id, review) = draft.take(true);
        assert_eq!(id, "fixture");
        assert!(review);
        assert!(draft.take(false).0.is_empty());
        assert!(filled().take(true).1);
        assert!(!filled().take(false).1);
    }

    #[test]
    fn invalid_or_unrelated_login_discards_draft() {
        for status in [Present, Invalid, OtherOrigin] {
            let mut draft = filled();
            assert!(draft.observe(status, true, Some("other"), "demo").is_some());
            assert!(draft.take(true).0.is_empty());
        }
    }

    #[test]
    fn replay_window_switch_and_delayed_change_before_review() {
        let start = Instant::now();
        let mut progress = Progress::Form;
        let mut draft = filled();
        // #289：切出期间不轮询，返回后等待表单消失并二次确认。
        for (ms, status, ready) in [
            (19, Present, false),
            (2247, Present, false),
            (17142, Pending, false),
            (17285, Gone, false),
            (18422, Gone, false), (19200, Gone, true),
        ] {
            draft.observe(status, ms >= 17142, Some("demo"), "demo");
            assert_eq!(
                progress.observe(status, start + Duration::from_millis(ms)),
                ready
            );
        }
        assert_eq!(draft.take(true).0.as_str(), "fixture");
        let mut corrected = filled();
        assert!(corrected.discard_edit());
        assert!(corrected.take(true).0.is_empty());
    }

    #[test]
    fn replay_totp_and_repeated_focus_loss() {
        let start = Instant::now();
        let mut progress = Progress::Form;
        // 按 21:08:15 起的诊断时序，切出期间不检查后台页面。
        for (ms, status, show) in [
            (766, Present, false),
            (2479, Verification, false),
            (22851, Gone, false), (24700, Gone, true),
            (25100, Pending, false),
            (31598, Gone, true),
            (32919, Gone, true),
            (98000, Gone, true),
        ] {
            assert_eq!(
                progress.observe(status, start + Duration::from_millis(ms)),
                show,
                "{ms}"
            );
        }
    }

    #[test]
    fn short_gap_before_challenge_and_failed_retry_do_not_offer() {
        let start = Instant::now();
        let mut progress = Progress::Form;
        for (ms, status) in [
            (0, Gone),
            (450, Gone),
            (600, Verification),
            (1500, Pending),
            (1800, Replacement),
            (3000, Present),
            (4000, Gone),
        ] {
            assert!(!progress.observe(status, start + Duration::from_millis(ms)));
        }
        assert!(!progress.observe(Gone, start + Duration::from_millis(4900)));
        assert!(progress.observe(Gone, start + Duration::from_millis(5900)));
    }

    #[test]
    fn return_requires_verified_origin_and_no_new_challenge() {
        let now = Instant::now();
        let mut progress = Progress::Ready;
        assert!(!progress.observe(Pending, now));
        assert!(!progress.observe(Verification, now));
        assert!(!progress.observe(Gone, now));
        assert!(progress.observe(Gone, now + Duration::from_secs(2)));
        assert!(!progress.observe(OtherOrigin, now));
        assert!(!progress.observe(Gone, now));
    }

    #[test]
    fn rejected_login_and_return_to_form_reset_ready_state() {
        let now = Instant::now();
        let mut failed = Progress::Ready;
        for status in [Invalid, Pending, Gone, Gone] {
            assert!(!failed.observe(status, now + Duration::from_secs(5)));
        }
        assert!(!failed.observe(Present, now + Duration::from_secs(6)));
        assert!(!failed.observe(Gone, now + Duration::from_secs(7)));
        assert!(failed.observe(Gone, now + Duration::from_secs(9)));
        for status in [Present, Replacement] {
            let mut p = Progress::Ready;
            assert!(!p.observe(status, now));
            assert!(!p.observe(Gone, now));
            assert!(p.observe(Gone, now + Duration::from_secs(2)));
        }
    }

    #[test]
    fn browser_dialog_preserves_deadline_but_requires_two_fresh_checks() {
        let start = Instant::now();
        let mut p = Progress::Form;
        for (ms, status) in [(0, Gone), (931, BrowserDialog), (12000, BrowserDialog),
            (13331, Gone), (13780, Gone)] {
            assert!(!p.observe(status, start + Duration::from_millis(ms)));
        }
        assert!(p.observe(Gone, start + Duration::from_millis(13781)));
        for status in [Pending, Verification, Present, Replacement, Invalid, OtherOrigin] {
            let mut p = Progress::Dialog(start);
            assert!(!p.observe(status, start));
            assert!(!p.observe(Gone, start + Duration::from_secs(1)));
            assert!(!p.observe(Gone, start + Duration::from_millis(1500)));
        }
        let mut p = Progress::Form;
        for (ms, status) in [(0, Gone), (50, BrowserDialog), (100, Gone), (900, Gone)] {
            assert!(!p.observe(status, start + Duration::from_millis(ms)));
        }
    }

    #[test]
    fn switching_windows_restarts_the_stability_check() {
        let now = Instant::now();
        for mut p in [Progress::Ready, Progress::AwaitChallenge(now), Progress::Dialog(now)] {
            p.interrupt();
            assert!(!p.observe(Gone, now + Duration::from_secs(5)));
            assert!(p.observe(Gone, now + Duration::from_secs(7)));
        }
    }

    #[test]
    fn security_key_prompt_blocks_early_offer() {
        let now = Instant::now();
        let mut p = Progress::Form;
        for (ms, status) in [(0, Gone), (1170, Gone), (1400, Verification), (4000, Verification),
                             (5500, Gone), (6600, Pending), (7600, Gone), (8900, Gone)] {
            assert!(!p.observe(status, now + Duration::from_millis(ms)));
        }
        assert!(p.observe(Gone, now + Duration::from_millis(9500)));
    }

    #[test]
    fn control_event_retains_no_text() {
        let changed = Arc::new(AtomicBool::new(false));
        let handler: IUIAutomationEventHandler = Changed(changed.clone()).into();
        unsafe {
            handler
                .HandleAutomationEvent(None, UIA_Text_TextChangedEventId)
                .unwrap()
        };
        assert!(changed.load(Ordering::Acquire));
    }
}
