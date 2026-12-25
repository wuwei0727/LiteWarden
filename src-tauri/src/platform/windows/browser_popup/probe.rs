//! 仅在浮窗识别阶段限制 UIA 等待，离开作用域即恢复写入阶段的超时设置。
use super::*;
use std::cell::Cell;
use windows::core::Interface;

static EPOCH: AtomicU32 = AtomicU32::new(0);
static QUEUED: AtomicBool = AtomicBool::new(false);
const LIMIT: Duration = Duration::from_millis(1000);
pub(super) const TIMEOUT: &str = "识别超时";
pub(super) const STALE: &str = "检测期间焦点已更新";

pub(super) fn epoch() -> u32 {
    EPOCH.load(Ordering::Acquire)
}
pub(super) fn scanning() -> bool {
    ACTIVE.get().is_some()
}

pub(super) fn notify() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    if !QUEUED.swap(true, Ordering::AcqRel) && !post(Message::Focus) {
        received();
    }
}
pub(super) fn received() {
    QUEUED.store(false, Ordering::Release);
}

#[derive(Clone, Copy)]
struct Ticket {
    epoch: u32,
    start: Instant,
}
thread_local! {static ACTIVE:Cell<Option<Ticket>>=const {Cell::new(None)};}
impl Ticket {
    fn check(self, epoch: u32, now: Instant) -> Result<(), &'static str> {
        if self.epoch != epoch {
            Err(STALE)
        } else if now.duration_since(self.start) >= LIMIT {
            Err(TIMEOUT)
        } else {
            Ok(())
        }
    }
}
thread_local! {
    static EDITS: std::cell::RefCell<Option<Vec<IUIAutomationElement>>> = const { std::cell::RefCell::new(None) };
    static FIELD: std::cell::RefCell<Option<(HWND, IUIAutomationElement)>> = const { std::cell::RefCell::new(None) };
}

// 只在当前识别任务内复用同一焦点的表单。离开 Budget 后写入必须重新检查。
pub(super) fn form_snapshot(
    uia: &IUIAutomation, field: &IUIAutomationElement,
    scan: impl FnOnce() -> Option<Vec<IUIAutomationElement>>,
) -> Option<Vec<IUIAutomationElement>> {
    if !scanning() || !FIELD.with_borrow(|v| v.as_ref().is_some_and(|(_, e)| target::same(uia, e, field))) {
        return scan();
    }
    check().ok()?;
    if let Some(edits) = EDITS.with_borrow(Clone::clone) {
        return Some(edits);
    }
    let edits = scan()?;
    check().ok()?;
    EDITS.replace(Some(edits.clone()));
    Some(edits)
}

pub(super) fn track(hwnd: HWND, field: &IUIAutomationElement) {
    FIELD.replace(Some((hwnd, field.clone())));
}

impl Ticket {
    fn refresh(mut self, epoch: u32, same_focus: impl FnOnce() -> bool) -> Self {
        if self.epoch != epoch && same_focus() {
            self.epoch = epoch;
        }
        self
    }
}

pub(super) fn check() -> Result<(), &'static str> {
    ACTIVE.get().map_or(Ok(()), |t| {
        // 点击和 UIA 可能同时通知。只有原窗口和控件仍有焦点时才接受新序号。
        let current = t.refresh(epoch(), || FIELD.with_borrow(|slot| {
            slot.as_ref().is_some_and(|(hwnd, field)| unsafe {
                GetForegroundWindow() == *hwnd && field.CurrentHasKeyboardFocus().is_ok_and(|v| v.as_bool())
            })
        }));
        ACTIVE.set(Some(current));
        current.check(epoch(), Instant::now())
    })
}

// 已核验来源和焦点后，只为慢速账号表单留出少量匹配时间，保留原焦点事件序号。
pub(super) fn account_stage() -> Result<(), &'static str> {
    check()?;
    if let Some(ticket) = ACTIVE.get() {
        let extra = ticket.start.elapsed().saturating_sub(Duration::from_millis(600))
            .min(Duration::from_millis(350));
        ACTIVE.set(Some(Ticket { start: ticket.start + extra, ..ticket }));
    }
    Ok(())
}

#[test]
fn slow_account_keeps_a_hard_deadline() {
    let start = Instant::now() - Duration::from_millis(850);
    ACTIVE.set(Some(Ticket { epoch: epoch(), start }));
    account_stage().unwrap();
    let ticket = ACTIVE.take().unwrap();
    assert!(ticket.check(ticket.epoch, start + Duration::from_millis(1066)).is_ok());
    assert_eq!(ticket.check(ticket.epoch, start + Duration::from_millis(1350)), Err(TIMEOUT));
    assert_eq!(ticket.check(ticket.epoch + 1, start + LIMIT), Err(STALE));
}

// 原窗口和焦点仍有效时，为验证码分格扫描单独计时。
pub(super) fn begin_code_stage() -> Result<(), &'static str> {
    check()?;
    if let Some(ticket) = ACTIVE.get() {
        ACTIVE.set(Some(Ticket { start: Instant::now(), ..ticket }));
    }
    Ok(())
}

pub(super) struct Budget {
    client: Option<(IUIAutomation2, u32, u32)>,
}
impl Budget {
    pub(super) fn begin(uia: &IUIAutomation, start: Instant) -> Self {
        ACTIVE.set(Some(Ticket {
            epoch: EPOCH.load(Ordering::Acquire),
            start,
        }));
        let client = uia.cast::<IUIAutomation2>().ok().and_then(|c| unsafe {
            let old = (c.ConnectionTimeout().ok()?, c.TransactionTimeout().ok()?);
            let _ = c.SetConnectionTimeout(old.0.min(250));
            let _ = c.SetTransactionTimeout(old.1.min(250));
            Some((c, old.0, old.1))
        });
        Self { client }
    }
}
impl Drop for Budget {
    fn drop(&mut self) {
        ACTIVE.set(None);
        FIELD.replace(None);
        EDITS.replace(None);
        if let Some((c, a, b)) = &self.client {
            unsafe {
                let _ = c.SetConnectionTimeout(*a);
                let _ = c.SetTransactionTimeout(*b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "需要 Windows UI Automation"]
    fn scoped_timeout_restores_the_real_uia_client() {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            {
                let uia = super::super::super::browser_url::automation().unwrap();
                let client: IUIAutomation2 = uia.cast().unwrap();
                let timeouts = || {
                    (
                        client.ConnectionTimeout().unwrap(),
                        client.TransactionTimeout().unwrap(),
                    )
                };
                let before = timeouts();
                {
                    let _budget = Budget::begin(&uia, Instant::now() - LIMIT);
                    assert_eq!(timeouts(), (250, 250));
                    assert_eq!(check(), Err(TIMEOUT));
                }
                assert_eq!(timeouts(), before);
                assert!(check().is_ok());
            }
            CoUninitialize();
        }
    }
    #[test]
    fn otp_stage_keeps_epoch_and_expires_independently() {
        let old = Instant::now() - Duration::from_millis(800);
        ACTIVE.set(Some(Ticket { epoch: epoch(), start: old }));
        let result = begin_code_stage();
        let ticket = ACTIVE.take().unwrap();
        assert!(result.is_ok());
        assert!(ticket.check(ticket.epoch, old + LIMIT).is_ok());
        assert_eq!(ticket.check(ticket.epoch + 1, ticket.start), Err(STALE));
        assert_eq!(ticket.check(ticket.epoch, ticket.start + LIMIT), Err(TIMEOUT));
    }
    #[test]
    fn duplicate_notifications_keep_original_deadline() {
        let start = Instant::now();
        let mut t = Ticket { epoch: 1, start };
        for n in 2..30 {
            t = t.refresh(n, || true);
            assert_eq!(t.check(n, start), Ok(()));
        }
        assert_eq!(t.refresh(30, || false).check(30, start), Err(STALE));
        assert_eq!(t.refresh(30, || true).check(30, start + LIMIT), Err(TIMEOUT));
    }

    #[test]
    fn rapid_switch_keeps_only_latest_of_three_fields() {
        let start = Instant::now();
        for epoch in 1..=3 {
            let request = Ticket { epoch, start };
            assert_eq!(
                request.check(3, start + Duration::from_millis(30)),
                if epoch == 3 { Ok(()) } else { Err(STALE) }
            );
        }
    }
    #[test]
    fn slow_probe_stops_between_operations_and_unscoped_checks_are_unrestricted() {
        let start = Instant::now();
        let request = Ticket { epoch: 0, start };
        assert!(
            request
                .check(0, start + LIMIT - Duration::from_millis(1))
                .is_ok()
        );
        assert_eq!(request.check(0, start + LIMIT), Err(TIMEOUT));
        assert!(check().is_ok());
    }
}
