use super::*;
use litewarden_core::matcher::TargetWindowInfo;
use windows::Win32::Foundation::POINT;
use windows::Win32::Graphics::Gdi::*;
use windows::{
    Globalization::Language,
    Graphics::Imaging::{BitmapPixelFormat, SoftwareBitmap},
    Media::Ocr::OcrEngine,
    Storage::Streams::DataWriter,
};

fn inside(r: RECT, p: POINT) -> bool {
    p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom
}
fn root_at(p: POINT) -> HWND {
    unsafe { GetAncestor(WindowFromPoint(p), GA_ROOT) }
}
fn bounds(hwnd: HWND) -> Option<RECT> {
    let mut r = RECT::default();
    unsafe { GetWindowRect(hwnd, &mut r) }.ok()?;
    Some(r)
}

// 独立密码编辑器可能是可见的顶层 Edit，实际输入框仍绘制在所属窗口。
fn password_owner(edit: HWND) -> Option<HWND> {
    unsafe {
        let mut class = [0u16; 16];
        if GetClassNameW(edit, &mut class) != 4
            || !String::from_utf16_lossy(&class[..4]).eq_ignore_ascii_case("Edit")
            || GetWindowLongW(edit, GWL_STYLE) & ES_PASSWORD == 0
        {
            return None;
        }
        let owner = GetWindow(edit, GW_OWNER).ok()?;
        let (mut a, mut b) = (0, 0);
        let tid = GetWindowThreadProcessId(edit, Some(&mut a));
        (tid != 0 && tid == GetWindowThreadProcessId(owner, Some(&mut b))
            && a == b && IsWindowVisible(owner).as_bool() && !IsIconic(owner).as_bool())
            .then_some(owner)
    }
}

pub(super) fn login_surface(hwnd: HWND) -> HWND {
    password_owner(hwnd).unwrap_or(hwnd)
}

// Some renderers delegate keyboard input to an invisible helper on the same UI thread.
fn input_window(hwnd: HWND, pid: u32) -> Option<isize> {
    unsafe {
        let active = GetForegroundWindow();
        let (mut a, mut b) = (0, 0);
        let tid = GetWindowThreadProcessId(hwnd, Some(&mut a));
        if tid == 0
            || tid != GetWindowThreadProcessId(active, Some(&mut b))
            || a != pid
            || b != pid
            || !IsWindowVisible(hwnd).as_bool()
            || IsIconic(hwnd).as_bool()
            || (active != hwnd && IsWindowVisible(active).as_bool() && password_owner(active) != Some(hwnd))
        {
            return None;
        }
        let mut gui = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as _,
            ..Default::default()
        };
        GetGUIThreadInfo(0, &mut gui).ok()?;
        if gui.hwndFocus.0.is_null() || GetAncestor(gui.hwndFocus, GA_ROOT) != active {
            return None;
        }
        if active != hwnd && password_owner(active) == Some(hwnd) {
            return (gui.hwndFocus == active).then_some(hwnd.0 as isize);
        }
        Some(gui.hwndFocus.0 as isize)
    }
}

struct Frame {
    r: RECT,
    w: i32,
    pixels: Vec<u8>,
}
fn distance(a: [u8; 3], b: [u8; 3]) -> u8 {
    (0..3).map(|i| a[i].abs_diff(b[i])).max().unwrap()
}
impl Frame {
    fn capture(r: RECT) -> Option<Self> {
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        if !(1..=3200).contains(&w) || !(1..=1600).contains(&h) {
            return None;
        }
        let mut pixels = vec![0u8; (w * h * 4) as usize];
        unsafe {
            let screen = GetDC(None);
            if screen.is_invalid() {
                return None;
            }
            let dc = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, w, h);
            let mut lines = 0;
            if !dc.is_invalid() && !bitmap.is_invalid() {
                let old = SelectObject(dc, bitmap);
                let ok = BitBlt(dc, 0, 0, w, h, screen, r.left, r.top, SRCCOPY).is_ok();
                let _ = SelectObject(dc, old);
                let mut bi = BITMAPINFO::default();
                bi.bmiHeader = BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as _,
                    biWidth: w,
                    biHeight: -h,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                };
                if ok {
                    lines = GetDIBits(
                        dc,
                        bitmap,
                        0,
                        h as u32,
                        Some(pixels.as_mut_ptr().cast()),
                        &mut bi,
                        DIB_RGB_COLORS,
                    );
                }
            }
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
            let _ = ReleaseDC(None, screen);
            (lines == h).then_some(Self { r, w, pixels })
        }
    }
    fn pixel(&self, x: i32, y: i32) -> [u8; 3] {
        let i = (((y - self.r.top) * self.w + x - self.r.left) * 4) as usize;
        [self.pixels[i], self.pixels[i + 1], self.pixels[i + 2]]
    }
    // Locate aligned outlines or solid field backgrounds.
    fn pair(&self, p: POINT) -> Option<[RECT; 2]> {
        self.column(p, false).or_else(|| self.column(p, true)).or_else(|| {
            self.discover_mixed().filter(|pair| pair.iter().any(|r| inside(*r, p)))
        })
    }

    // Sample vertical slices, including the previous relative position, without moving the pointer.
    fn discover(&self, hint: Option<[i32; 2]>) -> Option<[RECT; 2]> {
        let mut found = Vec::new();
        let first = hint.map(|[x, _]| self.r.left + x.clamp(0, 1000) * self.w / 1000);
        for x in first
            .into_iter()
            .chain((self.r.left + 32..self.r.right).step_by(80))
        {
            for flat in [false, true] {
                let candidates = self.candidates(x, flat);
                if candidates.is_empty() {
                    continue;
                }
                for pair in candidates {
                    if !found.contains(&(flat, pair)) {
                        if found.len() >= 32 {
                            return None;
                        }
                        found.push((flat, pair));
                    }
                }
                break;
            }
        }
        // Consecutive menu rows form overlapping pairs AB and BC. Exclude both,
        // even if a text glyph broke one of the edges in another sampled column.
        let mut remaining = found.iter().filter(|(flat, pair)| {
            !flat
                || !found.iter().any(|(other_flat, other)| {
                    *other_flat && (other[1] == pair[0] || other[0] == pair[1])
                })
        });
        let Some(&(_, first)) = remaining.next() else {
            return found.is_empty().then(|| self.discover_mixed()).flatten();
        };
        remaining.next().is_none().then_some(first)
    }
    // 渐变焦点边框和低对比度底色可同时出现。按纵向色差追踪横边，
    // 不要求整条边同色。只有原算法完全没有候选时才使用。
    fn discover_mixed(&self) -> Option<[RECT; 2]> {
        let mut result = None;
        for x in (self.r.left + 32..self.r.right).step_by(80) {
            let mut edges = Vec::<(i32, i32, i32)>::new();
            for y in self.r.top + 5..self.r.bottom - 5 {
                let edge = |x| {
                    distance(self.pixel(x, y - 3), self.pixel(x, y + 3)) >= 12
                        && distance(self.pixel(x, y), self.pixel(x, y - 1)) >= 8
                };
                if !edge(x) { continue; }
                let (mut l, mut r) = (x, x);
                while l > self.r.left && edge(l - 1) { l -= 1; }
                while r < self.r.right - 1 && edge(r + 1) { r += 1; }
                if !(130..=1350).contains(&(r - l)) || l == self.r.left || r == self.r.right - 1 { continue; }
                if edges.last().is_some_and(|e| y - e.2 <= 4) { continue; }
                edges.push((l, r, y));
            }
            for pair in Self::aligned_pairs(&edges) {
                if result.is_some_and(|previous| previous != pair) { return None; }
                result = Some(pair);
            }
        }
        result
    }
    fn column(&self, p: POINT, flat: bool) -> Option<[RECT; 2]> {
        if !inside(self.r, p) {
            return None;
        }
        let mut hits = self
            .candidates(p.x, flat)
            .into_iter()
            .filter(|pair| pair.iter().any(|r| inside(*r, p)));
        let first = hits.next()?;
        hits.next().is_none().then_some(first)
    }
    fn candidates(&self, x: i32, flat: bool) -> Vec<[RECT; 2]> {
        let mut edges: Vec<(i32, i32, i32)> = vec![];
        let mut strength = 0;
        for y in self.r.top + 5..self.r.bottom - 5 {
            let c = self.pixel(x, y);
            let above = distance(c, self.pixel(x, y - 1));
            let below = distance(c, self.pixel(x, y + 1));
            if flat {
                // Solid fills without a one-pixel outline: follow the inside colour.
                if above.max(below) < 14 || above.min(below) > 5 {
                    continue;
                }
            } else if above < 30
                || below < 30
                || distance(c, self.pixel(x, y - 4)) < 22
                || distance(c, self.pixel(x, y + 4)) < 22
            {
                continue;
            }
            let (mut l, mut r) = (x, x);
            while l > self.r.left && distance(c, self.pixel(l - 1, y)) <= 10 {
                l -= 1
            }
            while r < self.r.right - 1 && distance(c, self.pixel(r + 1, y)) <= 10 {
                r += 1
            }
            if (130..=1350).contains(&(r - l)) && l > self.r.left && r < self.r.right - 1 {
                // A focus halo may add a second parallel edge a few pixels away.
                // Keep the sharpest stroke, independent of the animation phase.
                let contrast = above.min(below);
                if !flat
                    && let Some(last) = edges.last_mut()
                    && y - last.2 <= 4
                    && (l - last.0).abs() <= 10
                    && (r - last.1).abs() <= 10
                {
                    if contrast > strength {
                        *last = (l, r, y);
                        strength = contrast;
                    }
                    continue;
                }
                edges.push((l, r, y));
                strength = contrast;
            }
        }
        Self::aligned_pairs(&edges)
    }
    fn aligned_pairs(edges: &[(i32, i32, i32)]) -> Vec<[RECT; 2]> {
        let mut pairs = vec![];
        for e in edges.windows(4) {
            let (l, r, y) = e[0];
            let h = e[1].2 - y;
            if !(25..=115).contains(&h)
                || (e[3].2 - e[2].2 - h).abs() > 4
                || !(4..=h * 2).contains(&(e[2].2 - e[1].2))
                || e.iter()
                    .any(|&(a, b, _)| (a - l).abs() > 10 || (b - r).abs() > 10)
            {
                continue;
            }
            let rect = |i: usize| RECT {
                left: l,
                top: e[i].2,
                right: r + 1,
                bottom: e[i + 1].2 + 1,
            };
            let pair = [rect(0), rect(2)];
            pairs.push(pair);
        }
        pairs
    }
    fn ring(&self, r: RECT) -> i32 {
        let x = (r.left + r.right) / 2;
        let mut total = 0;
        for (y, d) in [(r.top, -1), (r.bottom - 1, 1)] {
            let base = self.pixel(x, y + 4 * d);
            total += i32::from(distance(base, self.pixel(x, y)))
                + i32::from(distance(base, self.pixel(x, y + d)));
        }
        total
    }
    fn active(&self, pair: [RECT; 2]) -> Option<usize> {
        let a = self.ring(pair[0]);
        let b = self.ring(pair[1]);
        ((a - b).abs() >= 44 && a.max(b) > 110).then_some(usize::from(b > a))
    }
    // Accept labels above blank fields only if neither box contains existing text.
    fn external_labels(&self, pair: [RECT; 2]) -> windows::core::Result<bool> {
        if pair
            .iter()
            .any(|&r| stamp(self, r).0.iter().map(|v| *v as usize).sum::<usize>() > 55)
        {
            return Ok(false);
        }
        let height = (pair[1].top - pair[0].bottom).min(64);
        if height < 21 || pair[0].top - height < self.r.top {
            return Ok(false);
        }
        let labels = pair.map(|r| RECT {
            top: r.top - height,
            bottom: r.top,
            ..r
        });
        self.recognize(labels)
    }
    fn recognize(&self, pair: [RECT; 2]) -> windows::core::Result<bool> {
        Ok(self.read_plan(pair, None)? == Some(Plan::Both))
    }
    fn plan(&self, pair: [RECT; 2], clicked: Option<usize>) -> Option<Plan> {
        self.read_plan(pair, clicked)
            .ok()?
            .or_else(|| self.external_labels(pair).ok()?.then_some(Plan::Both))
    }
    fn read_plan(
        &self,
        pair: [RECT; 2],
        clicked: Option<usize>,
    ) -> windows::core::Result<Option<Plan>> {
        let width = pair[0].right - pair[0].left;
        let height = pair[1].bottom - pair[0].top;
        let mut recognized = [String::new(), String::new()];
        for mode in 0..4 {
            let mut data = Vec::new();
            for y in 0..height {
                for x in 0..width {
                    let c = self.pixel(pair[0].left + x, pair[0].top + y);
                    let row = pair[0].top + y;
                    let l = if let Some(r) =
                        pair.iter().find(|r| row > r.top + 4 && row < r.bottom - 5)
                    {
                        let bg = self.pixel(r.left + width / 2, r.top + 6);
                        if mode % 2 == 1
                            && (x < (r.bottom - r.top) * 2 / 3
                                || x > width - (r.bottom - r.top) / 2)
                        {
                            255
                        } else {
                            255u8.saturating_sub(match mode / 2 {
                                0 => distance(c, bg).saturating_mul(2),
                                1 => c[1].abs_diff(bg[1]),
                                _ => c[1].abs_diff(bg[1]).saturating_mul(2),
                            })
                        }
                    } else {
                        255
                    };
                    data.extend_from_slice(&[l, l, l, 255]);
                }
            }
            let src = image::RgbaImage::from_raw(width as u32, height as u32, data).unwrap();
            for scale in [1, 2] {
                let data = image::imageops::resize(
                    &src,
                    width as u32 * scale,
                    height as u32 * scale,
                    image::imageops::FilterType::Nearest,
                );
                let writer = DataWriter::new()?;
                writer.WriteBytes(&data)?;
                let bmp = SoftwareBitmap::CreateCopyFromBuffer(
                    &writer.DetachBuffer()?,
                    BitmapPixelFormat::Bgra8,
                    width * scale as i32,
                    height * scale as i32,
                )?;
                let engine = Language::CreateLanguage(&"zh-Hans-CN".into())
                    .and_then(|lang| OcrEngine::TryCreateFromLanguage(&lang))
                    .or_else(|_| OcrEngine::TryCreateFromUserProfileLanguages())?;
                let mut labels = [String::new(), String::new()];
                for line in engine.RecognizeAsync(&bmp)?.get()?.Lines()? {
                    for word in line.Words()? {
                        let b = word.BoundingRect()?;
                        let y = pair[0].top + ((b.Y + b.Height / 2.) / scale as f32) as i32;
                        for (i, r) in pair.iter().enumerate() {
                            if y >= r.top && y < r.bottom {
                                labels[i].push_str(&word.Text()?.to_string().to_lowercase());
                            }
                        }
                    }
                }
                // 同一行的找回链接不是密码提示，单独的找回/重置表单仍然排除。
                if let Some((label, _)) = labels[1].split_once("找回")
                    && password_hint(label)
                {
                    labels[1] = label.to_owned();
                }
                for i in 0..2 {
                    recognized[i].push(' ');
                    recognized[i].push_str(&labels[i]);
                }
                if labels_match(&recognized[0], &recognized[1]) {
                    return Ok(Some(Plan::Both));
                }
            }
        }
        Ok(single_plan(&recognized[0], &recognized[1], clicked))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    Both,
    Account,
    Password,
}

fn single_plan(user: &str, pass: &str, clicked: Option<usize>) -> Option<Plan> {
    // Only an explicitly focused, empty field can be filled on its own.
    if forbidden(pass) || forbidden(user) {
        return None;
    }
    match clicked {
        Some(0) if account_hint(user) && !password_hint(pass) => Some(Plan::Account),
        Some(1) if password_hint(pass) && !account_hint(user) => Some(Plan::Password),
        _ => None,
    }
}
fn labels_match(user: &str, pass: &str) -> bool {
    account_hint(user) && password_hint(pass) && !forbidden(user) && !forbidden(pass)
}
fn account_hint(user: &str) -> bool {
    if user.contains('@')
        || user
            .split_whitespace()
            .any(|word| word.chars().filter(char::is_ascii_digit).count() >= 3
                && (!word.contains("输入") || word.as_bytes().windows(3).any(|r| r.iter().all(u8::is_ascii_digit))))
        || user.contains("搜索")
        || user.contains("search")
    {
        return false;
    }
    [
        "账号",
        "帐号",
        "账户",
        "用户名",
        "邮箱",
        "手机号",
        "手机号码",
        "登录名",
        "用户id",
        "电子邮件",
        "电邮",
        "邮箱地址",
        "userid",
        "loginid",
        "e-mail",
        "mobile",
        "username",
        "account",
        "email",
        "phone",
    ]
    .iter()
    .any(|s| user.contains(s))
}
fn password_hint(pass: &str) -> bool {
    ["密码", "password"].iter().any(|s| pass.contains(s))
}
fn forbidden(pass: &str) -> bool {
    [
        "忘记密码",
        "找回密码",
        "forgotpassword",
        "新密码",
        "确认",
        "重复",
        "newpassword",
        "confirm",
        "验证码",
        "重置密码",
        "修改密码",
        "再次输入",
        "resetpassword",
        "repeatpassword",
    ]
    .iter()
    .any(|s| pass.contains(s))
}

#[derive(Clone, Copy)]
pub(super) struct Form {
    pub fields: [RECT; 2],
    pub selected: usize,
    idle: bool,
    plan: Plan,
    window: RECT,
    focus: isize,
    stamp: [Signature; 2],
    at: Instant,
}

#[derive(Clone, Copy)]
struct Signature([u16; 32]);
impl Signature {
    fn similar(self, other: Self) -> bool {
        let diff: u32 = self
            .0
            .iter()
            .zip(other.0)
            .map(|(a, b)| a.abs_diff(b) as u32)
            .sum();
        diff <= 45
    }
}
fn stamp(f: &Frame, r: RECT) -> Signature {
    let mut result = [0u16; 32];
    for x in r.left + 5..r.right - 5 {
        let bg = f.pixel(x, r.top + 6);
        let count = (r.top + 7..r.bottom - 7)
            .filter(|&y| distance(f.pixel(x, y), bg) > 36)
            .count();
        result[((x - r.left) * 32 / (r.right - r.left)) as usize] += count as u16;
    }
    Signature(result)
}
impl Form {
    pub(super) fn label(&self) -> Option<&'static str> {
        match self.plan {
            Plan::Both => None,
            Plan::Account => Some("仅填账号"),
            Plan::Password => Some("仅填密码"),
        }
    }
    fn same_input(&self, hwnd: HWND, pid: u32) -> bool {
        let Some(current) = input_window(hwnd, pid) else { return false };
        current == self.focus || ((current == hwnd.0 as isize || self.focus == hwnd.0 as isize)
            && unsafe { GetForegroundWindow() } != hwnd
            && password_owner(unsafe { GetForegroundWindow() }) == Some(hwnd))
    }
    fn frame(&self, info: &TargetWindowInfo) -> Option<Frame> {
        let hwnd = HWND(info.hwnd as _);
        if bounds(hwnd)? != self.window || !self.same_input(hwnd, info.pid) {
            return None;
        }
        let [a, b] = self.fields;
        for x in [a.left, (a.left + a.right) / 2, a.right - 1] {
            for y in [a.top, a.bottom - 1, b.top, b.bottom - 1] {
                if root_at(POINT { x, y }) != hwnd {
                    return None;
                }
            }
        }
        Frame::capture(RECT {
            left: a.left,
            top: a.top - 5,
            right: a.right,
            bottom: b.bottom + 5,
        })
    }
    pub fn valid(&self, info: &TargetWindowInfo) -> bool {
        self.frame(info).is_some_and(|f| {
            f.active(self.fields) == (!self.idle).then_some(self.selected)
                && self
                    .fields
                    .iter()
                    .enumerate()
                    .all(|(i, &r)| stamp(&f, r).similar(self.stamp[i]))
        })
    }
    pub(super) fn detect(
        info: &TargetWindowInfo,
        point: Option<POINT>,
        cached: Option<Self>,
        hint: Option<[i32; 2]>,
    ) -> Option<Self> {
        let hwnd = HWND(info.hwnd as _);
        let focus = input_window(hwnd, info.pid)?;
        let window = bounds(hwnd)?;
        let area = if let Some(p) = point {
            RECT {
                left: window.left.max(p.x - 1400),
                right: window.right.min(p.x + 1400),
                top: window.top.max(p.y - 360),
                bottom: window.bottom.min(p.y + 360),
            }
        } else {
            window
        };
        let f = Frame::capture(area)?;
        let fields = if let Some(p) = point {
            f.pair(p)?
        } else {
            f.discover(hint)?
        };
        let active = f.active(fields);
        let idle = active.is_none();
        if idle && point.is_some() {
            return None;
        }
        let selected = active.unwrap_or(0);
        if point.is_some_and(|p| !inside(fields[selected], p)) {
            return None;
        }
        let stamp = fields.map(|r| stamp(&f, r));
        let mut form = Self {
            plan: Plan::Both,
            fields,
            selected,
            idle,
            window,
            focus,
            stamp,
            at: Instant::now(),
        };
        if !form.valid(info) {
            return None;
        }
        if let Some(old) = cached
            && old.plan == Plan::Both
            && old.at.elapsed() < Duration::from_secs(10)
            && old.fields == fields
            && old.focus == focus
            && old.stamp.iter().zip(stamp).all(|(a, b)| a.similar(b))
            && old.window == window
        {
            crate::diag_log::debug("desktop-visual", "输入框和提示未变化，复用识别结果");
            return Some(Self { at: old.at, ..form });
        }
        form.plan = f.plan(fields, point.map(|_| selected)).or_else(|| {
            crate::diag_log::debug("desktop-visual", "未确认空白登录字段，停止推荐");
            None
        })?;
        if let Some(label) = form.label() {
            crate::diag_log::debug("desktop-visual", label);
        }
        crate::diag_log::debug(
            "desktop-visual",
            &format!(
                "本地 OCR 配对成功，焦点={} 耗时={}ms",
                selected,
                form.at.elapsed().as_millis()
            ),
        );
        Some(form)
    }
    pub fn fill(
        &self,
        info: &TargetWindowInfo,
        name: &str,
        password: &str,
        cancel: impl Fn() -> bool,
    ) -> Result<(), &'static str> {
        use super::super::autotype;
        let ok = || {
            super::super::window_probe::get_window_title(HWND(info.hwnd as _)) == info.title
                && !cancel()
                && !autotype::typing_interrupted()
                && self.same_input(HWND(info.hwnd as _), info.pid)
        };
        let active = |index| {
            ok() && self
                .frame(info)
                .is_some_and(|f| f.active(self.fields) == Some(index))
        };
        let wait = |index| {
            for _ in 0..12 {
                std::thread::sleep(Duration::from_millis(30));
                if !ok() {
                    break;
                }
                if active(index) {
                    std::thread::sleep(Duration::from_millis(150));
                    return active(index);
                }
            }
            false
        };
        // Rediscover before typing: labels outside the fields may have changed since display.
        if !self.valid(info) || !ok() {
            return Err("视觉登录框已变化");
        }
        let r = self.fields;
        let snapshot = Frame::capture(RECT {
            left: r[0].left,
            right: r[0].right,
            top: (r[0].top - 64).max(self.window.top),
            bottom: r[1].bottom + 5,
        })
        .ok_or("表单已不可见")?;
        if snapshot.plan(r, (self.plan != Plan::Both).then_some(self.selected)) != Some(self.plan)
            || !ok()
            || !self.valid(info)
        {
            return Err("登录提示已变化");
        }
        if self.plan != Plan::Both {
            let (index, text) = match self.plan {
                Plan::Account => (0, name),
                Plan::Password => (1, password),
                Plan::Both => unreachable!(),
            };
            if self.selected != index || self.idle || !active(index) {
                return Err("空框焦点已改变");
            }
            autotype::visual_text(text, || active(index))?;
            std::thread::sleep(Duration::from_millis(100));
            if !self
                .frame(info)
                .is_some_and(|f| !stamp(&f, r[index]).similar(self.stamp[index]))
            {
                return Err("未确认单栏写入");
            }
            return Ok(());
        }
        // Only after a user selection, a single Tab may establish a visible focus ring.
        if self.idle && (!autotype::visual_tab(false) || !wait(0)) {
            return Err("未确认初始账号框焦点");
        }
        if self.selected == 1 {
            if !autotype::visual_tab(true) || !wait(0) {
                return Err("未确认账号框焦点");
            }
        }
        if !active(0)
            || !self.frame(info).is_some_and(|f| {
                self.fields
                    .iter()
                    .enumerate()
                    .all(|(i, &r)| stamp(&f, r).similar(self.stamp[i]))
            })
        {
            return Err("账号框内容已变化");
        }
        autotype::visual_text(name, || active(0))?;
        // SendInput 成功只说明事件已排队。先等账号框重绘，未写入时不发送 Tab。
        let mut changed = false;
        for _ in 0..12 {
            std::thread::sleep(Duration::from_millis(30));
            if !ok() {
                return Err("账号输入被打断或目标窗口已变化");
            }
            let frame = self.frame(info).ok_or("账号框已不可见")?;
            if frame.active(r) != Some(0) {
                return Err("账号框焦点已变化，已停止");
            }
            if !stamp(&frame, r[0]).similar(self.stamp[0]) {
                changed = true;
                break;
            }
        }
        if !changed {
            return Err("账号框未响应输入，请尝试以普通权限重开目标应用");
        }
        if !active(0) || !autotype::visual_tab(false) {
            return Err("账号输入后无法切换焦点，已停止");
        }
        if !wait(1) {
            return Err("账号框已更新，但未确认密码框焦点，已停止");
        }
        let f = self.frame(info).ok_or("窗口已变化")?;
        if stamp(&f, self.fields[0]).similar(self.stamp[0])
            || !stamp(&f, self.fields[1]).similar(self.stamp[1])
        {
            return Err("账号写入或空密码提示未确认");
        }
        let editor = unsafe { GetForegroundWindow() };
        if password_owner(editor) == Some(HWND(info.hwnd as _)) {
            autotype::type_native_password(editor.0 as isize, password, false, || {
                (unsafe { GetForegroundWindow() } == editor) && active(1)
            })?;
        } else {
            autotype::visual_text(password, || active(1))?;
        }
        std::thread::sleep(Duration::from_millis(100));
        if !self
            .frame(info)
            .is_some_and(|f| !stamp(&f, self.fields[1]).similar(self.stamp[1]))
        {
            return Err("密码框未更新");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "仅限明确授权的空白桌面登录窗，填入虚构数据，不提交"]
    fn live_desktop_quick_fill() {
        use windows::Win32::UI::HiDpi::*;
        use litewarden_core::matcher::AutoTypeStep::{Text, Tab};
        use super::super::quick;
        unsafe { let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); }
        let hwnd = unsafe { GetForegroundWindow() };
        let info = super::super::super::window_probe::inspect_hwnd(hwnd).unwrap();
        assert_eq!(info.hwnd.to_string(), std::env::var("LW_TEST_HWND").unwrap());
        assert_eq!(info.pid.to_string(), std::env::var("LW_TEST_PID").unwrap());
        assert_eq!(info.exe_name.to_lowercase(), std::env::var("LW_TEST_EXE").unwrap());
        assert!(!info.is_browser);
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap(); }
        let form = Form::detect(&info, None, None, None).expect("empty login form");
        assert_eq!(form.plan, Plan::Both);
        assert!(form.valid(&info) && !form.idle && form.selected == 0);
        let _guard = super::super::super::autotype::InterruptGuard::start();
        let cancel = || super::super::super::autotype::typing_interrupted();
        let result = quick::fill(
            &info, &[Text("90000000123".into()), Tab, Text("TestOnly938".into())],
            "{USERNAME}{TAB}{PASSWORD}", true,
            quick::Selection { id: "test", session: uuid::Uuid::nil(), bound: true, visual: true, shown_site: None },
            &cancel, &|| cancel() || unsafe { GetForegroundWindow() } != hwnd,
        );
        eprintln!("result={result:?} interrupted={} same_input={} owned_password={} focus={:?}",
            cancel(), form.same_input(hwnd, info.pid), password_owner(unsafe { GetForegroundWindow() }) == Some(hwnd),
            form.frame(&info).and_then(|f| f.active(form.fields)));
        assert_eq!(result, Ok(true));
    }
    #[test]
    fn partial_requires_the_empty_field_to_be_clicked() {
        assert_eq!(
            single_plan("请输入账号", "••••", Some(0)),
            Some(Plan::Account)
        );
        assert_eq!(
            single_plan("account@example.org", "请输入密码", Some(1)),
            Some(Plan::Password)
        );
        assert_eq!(single_plan("用户名", "••••", Some(1)), None);
        assert_eq!(single_plan("demo", "password", None), None);
        assert_eq!(
            single_plan("account123", "password", Some(1)),
            Some(Plan::Password)
        );
        assert_eq!(single_plan("demo", "忘记密码", Some(1)), None);
        assert_eq!(single_plan("demo", "确认密码", Some(1)), None);
        assert_eq!(single_plan("demo", "••••", Some(1)), None);
    }
    #[test]
    fn reject_non_login() {
        assert!(labels_match("输入账号", "输入密码"));
        assert!(labels_match("0输入00号/id/邮箱", "输入00密码"));
        assert!(!labels_match("输入123号/邮箱", "输入密码"));
        assert!(!labels_match("账号123", "密码"));
        assert!(!labels_match("邮箱", "确认密码"));
        assert!(!labels_match("搜索", "密码"));
    }
    #[test]
    fn only_a_unique_focused_pair_is_accepted() {
        let mut frame = Frame {
            r: RECT {
                left: 0,
                top: 0,
                right: 350,
                bottom: 200,
            },
            w: 350,
            pixels: vec![0; 350 * 200 * 4],
        };
        for y in [20, 70, 90, 140] {
            for x in 35..315 {
                frame.pixels[(y * 350 + x) * 4] = 65;
            }
        }
        let pair = frame.pair(POINT { x: 120, y: 45 }).unwrap();
        assert_eq!(frame.active(pair), None);
        assert_eq!(frame.discover(None), Some(pair));
        for y in [20, 70] {
            for x in 35..315 {
                frame.pixels[(y * 350 + x) * 4] = 220;
            }
        }
        assert_eq!(frame.active(pair), Some(0));
        assert_eq!(frame.discover(Some([12, 20])), Some(pair));
        assert!(frame.pair(POINT { x: 120, y: 80 }).is_none());
        assert!(frame.pair(POINT { x: 10, y: 50 }).is_none());
    }
    #[test]
    fn focus_halo_is_not_a_separate_input_edge() {
        let mut frame = Frame {
            r: RECT {
                left: 0,
                top: 0,
                right: 400,
                bottom: 200,
            },
            w: 400,
            pixels: vec![0; 400 * 200 * 4],
        };
        for (y, c) in [
            (20, 49),
            (70, 49),
            (87, 33),
            (88, 66),
            (89, 66),
            (90, 219),
            (140, 219),
            (141, 66),
            (142, 66),
            (143, 33),
        ] {
            for x in 35..365 {
                frame.pixels[(y * 400 + x) * 4] = c;
            }
        }
        let pair = frame.pair(POINT { x: 180, y: 106 }).unwrap();
        assert_eq!(pair[1].top, 90);
        assert_eq!(frame.active(pair), Some(1));
        assert_eq!(frame.discover(None), Some(pair));
    }
    #[test]
    fn repeated_menu_rows_do_not_hide_a_login_pair() {
        let mut frame = Frame {
            r: RECT {
                left: 0,
                top: 0,
                right: 640,
                bottom: 380,
            },
            w: 640,
            pixels: vec![0; 640 * 380 * 4],
        };
        for y in [20, 70, 120] {
            for row in y..y + 32 {
                for col in 1..225 {
                    frame.pixels[(row * 640 + col) * 4] = 60;
                }
            }
        }
        assert!(frame.discover(None).is_none());
        for y in [170, 220, 250, 300] {
            for col in 300..600 {
                frame.pixels[(y * 640 + col) * 4] = 90;
            }
        }
        assert_eq!(frame.discover(None).unwrap()[0].left, 300);
    }
    #[test]
    fn borderless_pair_moves_and_ambiguous_layout_is_rejected() {
        let mut f = Frame {
            r: RECT {
                left: 0,
                top: 0,
                right: 640,
                bottom: 380,
            },
            w: 640,
            pixels: vec![0; 640 * 380 * 4],
        };
        for (x, y) in [(260, 50), (260, 130), (30, 225), (30, 305)] {
            for row in y..y + 48 {
                for col in x..x + 250 {
                    f.pixels[(row * 640 + col) * 4] = 60;
                }
            }
            if y == 130 {
                let pair = f.discover(Some([100, 150])).unwrap();
                assert_eq!(pair[0].left, 260);
                assert_eq!(pair[1].top, 130);
            }
        }
        assert!(f.discover(None).is_none());
    }
    #[test]
    #[ignore = "仅在独立的本地桌面测试窗口写入虚构数据"]
    fn visual_desktop_fill() {
        use windows::Win32::UI::HiDpi::*;
        unsafe { let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); }
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap(); }
        let hwnd = unsafe { GetForegroundWindow() };
        let info = super::super::super::window_probe::inspect_hwnd(hwnd).unwrap();
        assert_eq!(info.title, std::env::var("LW_DESKTOP_FIXTURE").unwrap());
        assert!(info.title.starts_with("LW-Desktop-Fixture-"));
        assert_eq!(info.pid.to_string(), std::env::var("LW_FIXTURE_PID").unwrap());
        assert!(!info.is_browser);
        let frame = Frame::capture(bounds(hwnd).unwrap()).unwrap();
        let pair = frame.discover(None).expect("pair");
        assert_eq!(frame.active(pair), Some(0), "focus {pair:?}");
        assert_eq!(frame.plan(pair, None), Some(Plan::Both), "labels {pair:?}");
        let form = Form::detect(&info, None, None, None).expect("detect");
        assert_eq!(form.plan, Plan::Both);
        form.fill(&info, "demo@test.invalid", "Demo1234!", || unsafe { GetForegroundWindow() } != hwnd).unwrap();
    }

    #[test]
    #[ignore]
    fn visual_fixture() {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        }
        let img = image::open(std::env::var("LW_VISUAL").unwrap())
            .unwrap()
            .to_rgba8();
        let w = img.width() as i32;
        let f = Frame {
            r: RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: img.height() as i32,
            },
            w,
            pixels: img.into_raw(),
        };
        let pair = f.discover(None).expect("automatic pair");
        println!("pair={pair:?} active={:?}", f.active(pair));
        assert!(f.recognize(pair).unwrap() || f.external_labels(pair).unwrap());
    }
}
