//! Bounded, local-only diagnostics. Never accept arbitrary strings from the UI.
use chrono::{SecondsFormat, Utc};
use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Event {
    Started,
    ExitUnconfirmed,
    CleanExit,
    UpdateExit,
    Panic,
    FrontendError,
    FocusProbe,
    SuggestionsShown,
    FillRequested,
    AliasFailed(litewarden_core::password_gen::AliasFailure),
    SyncRequested,
    VaultLocked,
}

struct Journal {
    path: PathBuf,
    history: VecDeque<String>,
    last: Option<(Event, Instant)>,
    closed: bool,
}

static SESSION: OnceLock<Mutex<Journal>> = OnceLock::new();
static QUEUE: OnceLock<std::sync::mpsc::SyncSender<Event>> = OnceLock::new();

fn recent(line: &str) -> bool {
    line.split_once(' ')
        .and_then(|(date, _)| chrono::DateTime::parse_from_rfc3339(date).ok())
        .is_some_and(|t| t > Utc::now() - chrono::Duration::days(30))
}

impl Journal {
    fn open(path: PathBuf) -> Self {
        let old = crate::diag_log::read_tail_text(&path, 32768).unwrap_or_default();
        let mut journal = Self {
            path,
            history: VecDeque::new(),
            last: None,
            closed: false,
        };
        if let Some(last) = old.lines().last().filter(|s| recent(s)) {
            if last.ends_with(" CleanExit") || last.ends_with(" UpdateExit") {
                journal.history.push_back(last.to_owned());
            } else {
                // A power cut or forced termination also leaves a missing exit record.
                let rows = old
                    .lines()
                    .filter(|s| recent(s))
                    .rev()
                    .take(100)
                    .collect::<Vec<_>>();
                journal.save(
                    &journal.path.with_extension("previous"),
                    rows.into_iter().rev(),
                );
                journal.push(Event::ExitUnconfirmed);
            }
        }
        journal.push(Event::Started);
        journal
    }

    fn save<'a>(&self, path: &Path, lines: impl Iterator<Item = &'a str>) {
        let temp = path.with_extension("tmp");
        let text = lines.collect::<Vec<_>>().join("\n") + "\n";
        use std::io::Write;
        let _ = fs::remove_file(&temp);
        if fs::File::create_new(&temp)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .is_ok()
        {
            let _ = fs::rename(temp, path);
        }
    }

    fn push(&mut self, event: Event) {
        if self.closed
            || self
                .last
                .is_some_and(|(prev, t)| prev == event && t.elapsed() < Duration::from_secs(2))
        {
            return;
        }
        self.closed = matches!(event, Event::CleanExit | Event::UpdateExit);
        self.last = Some((event, Instant::now()));
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut row = format!("{now} {} {event:?}", env!("CARGO_PKG_VERSION"));
        #[cfg(windows)]
        if event == Event::Panic {
            row.push_str(&panic_offsets());
        }
        while self.history.len() >= 100 || self.history.front().is_some_and(|s| !recent(s)) {
            self.history.pop_front();
        }
        self.history.push_back(row);
        self.save(&self.path, self.history.iter().map(String::as_str));
    }
}

// Keep only relative instruction offsets inside our own executable. No absolute
// addresses, arguments, symbol paths, panic strings or memory dumps.
#[cfg(windows)]
fn panic_offsets() -> String {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RtlCaptureStackBackTrace(
            skip: u32,
            count: u32,
            frames: *mut *mut c_void,
            hash: *mut u32,
        ) -> u16;
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
    }
    let mut frames = [std::ptr::null_mut(); 32];
    let mut result = String::new();
    // SAFETY: the buffer has count slots. FROM_ADDRESS | UNCHANGED_REFCOUNT
    // treats the second parameter as a PC and leaves module ownership unchanged.
    unsafe {
        let base = GetModuleHandleW(std::ptr::null());
        if base.is_null() {
            return result;
        }
        let n = RtlCaptureStackBackTrace(
            2,
            frames.len() as u32,
            frames.as_mut_ptr(),
            std::ptr::null_mut(),
        );
        for &pc in &frames[..n as usize] {
            let mut module = std::ptr::null_mut();
            if GetModuleHandleExW(6, pc.cast(), &mut module) != 0 && module == base {
                result.push_str(&format!(
                    " +{:x}",
                    (pc as usize).wrapping_sub(base as usize)
                ));
            }
        }
    }
    result
}

pub fn start(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    let name = if cfg!(debug_assertions) {
        "session-dev.log"
    } else {
        "session.log"
    };
    SESSION.get_or_init(|| Mutex::new(Journal::open(dir.join(name))));
    // UI Automation has a tight deadline. Drop excess samples rather than block it on disk.
    QUEUE.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        let _ = std::thread::Builder::new()
            .name("diagnostics".into())
            .spawn(move || {
                for event in rx {
                    record(event);
                }
            });
        tx
    });
}

pub fn sample(event: Event) {
    // Alternating focus and popup notifications must not defeat journal deduplication.
    static LAST: Mutex<[Option<Instant>; 3]> = Mutex::new([None; 3]);
    let Some(tx) = QUEUE.get() else { return };
    let index = match event {
        Event::FocusProbe => 0,
        Event::SuggestionsShown => 1,
        Event::FillRequested => 2,
        _ => return,
    };
    let Ok(mut last) = LAST.try_lock() else {
        return;
    };
    if last[index].is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
        return;
    }
    if tx.try_send(event).is_ok() {
        last[index] = Some(Instant::now());
    }
}

pub fn record(event: Event) {
    let Some(session) = SESSION.get() else { return };
    // A panic can occur while the journal is locked. Never wait on that thread.
    if event == Event::Panic {
        if let Ok(mut journal) = session.try_lock() {
            journal.push(event);
        }
    } else if let Ok(mut journal) = session.lock() {
        journal.push(event);
    }
}

#[cfg(windows)]
pub fn windows_report() -> Option<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::os::windows::process::CommandExt;
    let script = include_str!("../../packaging/win11-passkey/export-diagnostics.ps1");
    let command = format!("& {{\n{script}\n}} -Stdout");
    let encoded = STANDARD.encode(
        command
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let shell =
        PathBuf::from(std::env::var_os("SystemRoot")?).join(r"System32\WindowsPowerShell\v1.0");
    let result = std::process::Command::new(shell.join("powershell.exe"))
        .env("PSModulePath", shell.join("Modules"))
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .creation_flags(0x08000000)
        .output()
        .ok()?;
    if !result.status.success() || result.stdout.len() > 128 * 1024 {
        return None;
    }
    let text = String::from_utf8(result.stdout).ok()?;
    text.starts_with("LiteWarden diagnostics").then_some(text)
}

// Only touch known files. Never enumerate or remove user exports or vault files.
fn prune(path: &Path, limit: u64) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let expired = meta
        .modified()
        .ok()
        .and_then(|v| v.elapsed().ok())
        .is_some_and(|age| age.as_secs() >= 30 * 86400);
    if expired || meta.len() > limit {
        let _ = fs::remove_file(path);
        return;
    }
    // A busy log can contain stale entries even if its last write was today.
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let cutoff = chrono::Local::now().naive_local() - chrono::Duration::days(30);
    let mut keep = true;
    let retained: String = text
        .split_inclusive('\n')
        .filter(|line| {
            let clean = line.trim_start_matches('\u{feff}');
            if let Some(date) = clean
                .strip_prefix('[')
                .and_then(|s| s.get(..23))
                .and_then(|s| {
                    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.3f").ok()
                })
            {
                keep = date >= cutoff;
            } else if let Some(t) = clean
                .get(..24)
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            {
                keep = t > Utc::now() - chrono::Duration::days(30);
            }
            keep
        })
        .collect();
    if retained.len() == text.len() {
        return;
    }
    // Do not follow links or replace a log that another process has just appended to.
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    use std::io::Write;
    if let Ok(mut f) = fs::File::create_new(&tmp) {
        let written = f.write_all(retained.as_bytes()).is_ok();
        drop(f);
        if written
            && fs::symlink_metadata(path).is_ok_and(|m| {
                m.is_file() && m.len() == meta.len() && m.modified().ok() == meta.modified().ok()
            })
        {
            let _ = fs::rename(&tmp, path);
        }
        let _ = fs::remove_file(tmp);
    }
}

pub fn maintain() {
    let dir = crate::diag_log::current_log_dir();
    let _guard = crate::diag_log::write_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for file in ["litewarden.log", "litewarden.log.old"] {
        prune(&dir.join(file), 520 * 1024);
    }
    prune(&dir.join("litewarden-update.log"), 264 * 1024);
    #[cfg(windows)]
    {
        let (a, b) = crate::platform::windows::passkey_plugin::passkey_log_paths();
        for path in [a, b] {
            prune(&path, 520 * 1024);
        }
    }
    let sessions = crate::default_app_data_dir().join("diagnostics");
    for stem in ["session", "session-dev"] {
        for ext in ["log", "previous"] {
            prune(&sessions.join(format!("{stem}.{ext}")), 32768);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_and_recovery() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&root).unwrap();
        let path = root.join("session.log");
        let previous = path.with_extension("previous");
        let mut journal = Journal::open(path.clone());
        for i in 0..120 {
            journal.push(if i % 2 == 0 {
                Event::FocusProbe
            } else {
                Event::SuggestionsShown
            });
        }
        journal.push(Event::AliasFailed(litewarden_core::password_gen::AliasFailure::Timeout));
        journal.push(Event::Panic);
        let mut recovered = Journal::open(path.clone());
        let old = fs::read_to_string(&previous).unwrap();
        assert_eq!(old.lines().count(), 100);
        assert!(old.contains("Panic"));
        assert!(old.contains("AliasFailed(Timeout)"));
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("ExitUnconfirmed")
        );
        for exit in [Event::CleanExit, Event::UpdateExit] {
            recovered.push(exit);
            recovered.push(Event::FocusProbe);
            assert!(
                fs::read_to_string(&path)
                    .unwrap()
                    .trim_end()
                    .ends_with(&format!("{exit:?}"))
            );
            recovered = Journal::open(path.clone());
            assert!(
                !fs::read_to_string(&path)
                    .unwrap()
                    .contains("ExitUnconfirmed")
            );
        }
        let expired = fs::OpenOptions::new().write(true).open(&previous).unwrap();
        expired
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(31 * 86400))
            .unwrap();
        drop(expired);
        prune(&previous, 32768);
        assert!(!previous.exists());
        fs::write(
            &path,
            format!(
                "[2001-01-02 00:00:00.000] old\n[{}] new\n",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f")
            ),
        )
        .unwrap();
        prune(&path, 32768);
        let kept = fs::read_to_string(&path).unwrap();
        assert!(kept.contains("new") && !kept.contains("old"));
        prune(&path, 1);
        assert!(!path.exists());
        fs::remove_dir(root).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn interrupted_process() {
        // Exercise the real panic hook and OS termination in a disposable child.
        if let Some(root) = std::env::var_os("LW_DIAG_TEST_CHILD") {
            let dir = PathBuf::from(root);
            crate::diag_log::init(&dir, false);
            start(&dir.join("com.litewarden.app/diagnostics"));
            record(Event::FocusProbe);
            let _ = std::panic::catch_unwind(|| panic!("private@example.test"));
            fs::write(dir.join("ready"), "").unwrap();
            std::thread::sleep(Duration::from_secs(15));
            return;
        }
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&root).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "diagnostics::tests::interrupted_process"])
            .env("LW_DIAG_TEST_CHILD", &root)
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if root.join("ready").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let dir = root.join("com.litewarden.app/diagnostics");
        let name = if cfg!(debug_assertions) {
            "session-dev.log"
        } else {
            "session.log"
        };
        let mut restarted = Journal::open(dir.join(name));
        restarted.push(Event::CleanExit);
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-File"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../packaging/win11-passkey/export-diagnostics.ps1"
            ))
            .arg("-Stdout")
            .env("APPDATA", &root)
            .output()
            .unwrap();
        let report = String::from_utf8(output.stdout).unwrap();
        for marker in ["ExitUnconfirmed", "FocusProbe", "Panic +", "CleanExit"] {
            assert!(report.contains(marker), "missing {marker}");
        }
        assert!(!report.contains("private@example.test"));
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn embedded_export_runs_without_ui() {
        let text = windows_report().expect("diagnostic summary");
        assert!(text.contains("Windows build"));
        assert!(!text.contains('@') && !text.contains(":\\"));
    }
}
