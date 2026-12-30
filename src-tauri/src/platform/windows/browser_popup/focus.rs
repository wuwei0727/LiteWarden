//! 读焦点的 COM 调用可能不遵守 UIA 超时。两个固定 MTA 工作线程，不排队、不写入。
use super::super::window_probe::is_target_elevated_above_self;
use super::*;
use windows::{Win32::Foundation::POINT, core::AgileReference};
type FieldRef = AgileReference<IUIAutomationElement>;
type Classified<T> = (T, target::Classification);
type ResultRef = Result<Classified<FieldRef>, &'static str>;
const LIMIT: Duration = Duration::from_millis(320);
pub(super) const SLOW: &str = "焦点读取超时";
pub(super) const BUSY: &str = "焦点工作线程繁忙";
static CLICK: std::sync::Mutex<Option<(Instant, isize, POINT)>> = std::sync::Mutex::new(None);

pub(super) fn wake(hwnd: HWND, point: Option<POINT>) {
    if unsafe { GetForegroundWindow() } != hwnd {
        return;
    }
    if let Ok(mut slot) = CLICK.lock() {
        *slot = point.map(|p| (Instant::now(), hwnd.0 as isize, p));
    }
    probe::notify();
}

// 浏览器可能在同一输入框内重新点击，UIA 不一定会再次发出焦点变化事件。
// 只补发浏览器窗口的焦点通知，不枚举桌面控件或截屏。
pub(super) fn watch_browser(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let mut down = false;
        let mut last = None;
        let mut due = None;
        let mut poll = Instant::now();
        loop {
            if !state.browser_popup().enabled {
                std::thread::sleep(Duration::from_millis(250));
                down = false;
                due = None;
                continue;
            }
            std::thread::sleep(Duration::from_millis(24));
            let key = unsafe { GetAsyncKeyState(VK_LBUTTON.0 as i32) };
            let was = std::mem::replace(&mut down, key < 0);
            let click = !down && (was || key & 1 != 0);
            if poll.elapsed() >= Duration::from_millis(200) {
                poll = Instant::now();
                let fg = unsafe { GetForegroundWindow() };
                let mut rect = RECT::default();
                let signature = (fg, unsafe { GetWindowRect(fg, &mut rect) }.ok().map(|_| rect));
                if last != Some(signature) {
                    last = Some(signature);
                    due = Some(Instant::now() + Duration::from_millis(360));
                }
            }
            if down || (!click && !due.is_some_and(|at| Instant::now() >= at)) {
                continue;
            }
            due = None;
            let hwnd = unsafe { GetForegroundWindow() };
            if ACTIVE_HWND.load(Ordering::Acquire) != 0 || quick::suppressed()
                || save::active() || !target::browser_surface(hwnd)
            {
                continue;
            }
            let mut point = POINT::default();
            if click && unsafe { GetCursorPos(&mut point).is_err()
                || GetAncestor(WindowFromPoint(point), GA_ROOT) != hwnd }
            {
                continue;
            }
            wake(hwnd, click.then_some(point));
        }
    });
}

struct Job {
    hwnd: isize,
    pid: u32,
    point: Option<POINT>,
    started: Instant,
    reply: mpsc::Sender<ResultRef>,
}
impl Job {
    fn current(&self) -> bool {
        self.started.elapsed() < LIMIT
            && unsafe { GetForegroundWindow() }.0 as isize == self.hwnd
    }
    fn read(&self, uia: &IUIAutomation) -> ResultRef {
        if !self.current() {
            return Err(probe::STALE);
        }
        let t = Instant::now();
        let elevated = is_target_elevated_above_self(self.pid);
        let permission = t.elapsed();
        if elevated {
            return Err("浏览器权限高于 LiteWarden");
        }
        if !self.current() {
            return Err(probe::STALE);
        }
        let t = Instant::now();
        if self.point.is_some() {
            crate::diagnostics::sample(crate::diagnostics::Event::FocusProbe);
        }
        let hit = self.point.and_then(|p| unsafe {
            let e = uia.ElementFromPoint(p).ok().filter(|e| {
                e.CurrentControlType().ok() != Some(UIA_PaneControlTypeId)
            }).or_else(|| {
                target::bridge::at_point(uia, HWND(self.hwnd as _), p)
            })?;
            (e.CurrentControlType().ok()? == UIA_EditControlTypeId
                && e.CurrentHasKeyboardFocus().ok()?.as_bool())
            .then_some(e)
        });
        let point_time = t.elapsed();
        let by_point = hit.is_some();
        let t = Instant::now();
        let field = hit.or_else(|| target::bridge::focused(uia).ok());
        let elapsed = t.elapsed();
        if self.started.elapsed() >= Duration::from_millis(100)
            || self.point.is_some()
            || field.is_none()
        {
            crate::diag_log::debug(
                "browser-popup",
                &format!(
                    "焦点识别 权限={}ms 点击定位={}ms 命中={} 获取焦点={}ms 过期={}",
                    permission.as_millis(),
                    point_time.as_millis(),
                    by_point,
                    elapsed.as_millis(),
                    !self.current()
                ),
            );
        }
        if !self.current() {
            return Err(probe::STALE);
        }
        let field = field.ok_or("无法读取焦点控件")?;
        // 属性查询也可能卡在浏览器进程，和焦点读取共享同一超时。
        let kind = target::classify_focus(&field);
        if !self.current() {
            return Err(probe::STALE);
        }
        let reference = AgileReference::new(&field).map_err(|_| "焦点控件传递失败")?;
        Ok((reference, kind))
    }
}

fn worker(rx: mpsc::Receiver<Job>) {
    unsafe {
        if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() {
            return;
        }
    }
    if let Ok(uia) = super::super::browser_url::automation() {
        for job in rx {
            let _budget = probe::Budget::begin(&uia, job.started);
            let result = job.read(&uia);
            let _ = job.reply.send(result);
        }
    }
    unsafe {
        CoUninitialize();
    }
}

struct Pending {
    hwnd: isize,
    pid: u32,
    started: Instant,
    rx: mpsc::Receiver<ResultRef>,
}
impl Pending {
    fn poll(&self, hwnd: isize, pid: u32, now: Instant) -> Option<ResultRef> {
        if (self.hwnd, self.pid) != (hwnd, pid) {
            return Some(Err(probe::STALE));
        }
        if now.duration_since(self.started) >= LIMIT {
            return Some(Err(SLOW));
        }
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(_) => Some(Err("无法读取焦点控件")),
        }
    }
}

pub(super) struct Reader {
    slots: Vec<mpsc::SyncSender<Job>>,
    pending: Option<Pending>,
}
impl Reader {
    pub fn new() -> Self {
        let slots = (0..2)
            .filter_map(|_| {
                let (tx, rx) = mpsc::sync_channel(0);
                std::thread::Builder::new()
                    .name("lw-focus".into())
                    .spawn(move || worker(rx))
                    .ok()?;
                Some(tx)
            })
            .collect();
        Self {
            slots,
            pending: None,
        }
    }
    pub fn cancel(&mut self) {
        self.pending = None;
    }
    pub fn started(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.started)
    }
    pub fn window(&self) -> Option<(HWND, u32)> {
        let p = self.pending.as_ref()?;
        let hwnd = unsafe { GetForegroundWindow() };
        let mut pid = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        (hwnd.0 as isize == p.hwnd && pid == p.pid).then_some((hwnd, pid))
    }
    pub fn poll(
        &mut self,
        hwnd: HWND,
        pid: u32,
    ) -> Option<Result<Classified<IUIAutomationElement>, &'static str>> {
        let hwnd = hwnd.0 as isize;
        let started = Instant::now();
        if let Some(p) = &self.pending {
            let result = p.poll(hwnd, pid, started)?;
            self.pending = None;
            return Some(result.and_then(|(r, kind)| r.resolve().map(|e| (e, kind)).map_err(|_| "焦点控件传递失败")));
        }
        let point = CLICK
            .lock()
            .ok()
            // 点击位置只用于首次命中。换页重试必须重新找当前焦点。
            .and_then(|mut slot| slot.take())
            .filter(|(at, h, _)| *h == hwnd && at.elapsed() < Duration::from_millis(900))
            .map(|(_, _, p)| p);
        let (reply, rx) = mpsc::channel();
        let mut job = Job {
            hwnd,
            pid,
            point,
            started,
            reply,
        };
        for slot in &self.slots {
            match slot.try_send(job) {
                Ok(()) => {
                    self.pending = Some(Pending {
                        hwnd,
                        pid,
                        started,
                        rx,
                    });
                    return None;
                }
                Err(mpsc::TrySendError::Full(j) | mpsc::TrySendError::Disconnected(j)) => job = j,
            }
        }
        Some(Err(BUSY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "需要 Windows UI Automation"]
    fn inspect_browser_focus_worker() {
        let handle: isize = std::env::var("LW_TEST_HWND").unwrap().parse().unwrap();
        let expected = match std::env::var("LW_TEST_FIELD").unwrap().as_str() {
            "username" => Field::Username,
            "password" => Field::Password,
            "totp" => Field::Totp,
            _ => panic!("unknown test field"),
        };
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let hwnd = HWND(handle as _);
            assert_eq!(GetForegroundWindow(), hwnd);
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let mut reader = Reader::new();
            let start = Instant::now();
            loop {
                assert!(start.elapsed() < Duration::from_secs(2));
                assert_eq!(GetForegroundWindow(), hwnd);
                if let Some(Ok((field, kind))) = reader.poll(hwnd, pid) {
                    assert!(field.CurrentHasKeyboardFocus().unwrap().as_bool());
                    assert_eq!(kind.usual, Ok(expected));
                    break;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            CoUninitialize();
        }
    }
    #[test]
    #[ignore = "需要 Windows UI Automation"]
    fn focus_reference_crosses_real_mta_threads() {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let (tx, rx) = mpsc::channel();
            let (done, wait) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
                {
                    let uia = crate::platform::windows::browser_url::automation().unwrap();
                    let root = uia.GetRootElement().unwrap();
                    tx.send(AgileReference::new(&root).unwrap()).unwrap();
                    let _ = wait.recv_timeout(Duration::from_secs(5));
                }
                CoUninitialize();
            });
            {
                let field = rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .resolve()
                    .unwrap();
                let uia = crate::platform::windows::browser_url::automation().unwrap();
                assert!(
                    uia.CompareElements(&field, &uia.GetRootElement().unwrap())
                        .unwrap()
                        .as_bool()
                );
            }
            done.send(()).unwrap();
            worker.join().unwrap();
            CoUninitialize();
        }
    }
    #[test]
    fn blocked_read_never_delivers_after_timeout_or_window_switch() {
        let (tx, rx) = mpsc::channel();
        let started = Instant::now();
        let p = Pending {
            hwnd: 1,
            pid: 2,
            started,
            rx,
        };
        assert!(p.poll(1, 2, started).is_none());
        tx.send(Err("old")).unwrap();
        for (h, pid) in [(2, 2), (1, 3)] {
            assert!(matches!(
                p.poll(h, pid, started),
                Some(Err(probe::STALE))
            ));
        }
        assert!(matches!(p.poll(1, 2, started + LIMIT), Some(Err(SLOW))));
        drop(p);
        assert!(tx.send(Err("late")).is_err());
    }
    #[test]
    fn busy_workers_do_not_queue_requests() {
        let (a, _a) = mpsc::sync_channel(0);
        let (b, _b) = mpsc::sync_channel(0);
        let mut reader = Reader {
            slots: vec![a, b],
            pending: None,
        };
        assert!(matches!(reader.poll(HWND::default(), 0), Some(Err(BUSY))));
    }
}
