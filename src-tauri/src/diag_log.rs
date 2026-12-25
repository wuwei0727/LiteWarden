use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

const MAX_LOG_BYTES: u64 = 512 * 1024;
const MAX_MESSAGE_CHARS: usize = 600;

static LOG_DIR: OnceLock<RwLock<PathBuf>> = OnceLock::new();
static LOG_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static VERBOSE_ENABLED: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

fn log_dir_lock() -> &'static RwLock<PathBuf> {
    LOG_DIR.get_or_init(|| RwLock::new(std::env::temp_dir().join("litewarden-logs")))
}

fn write_mutex() -> &'static Mutex<()> {
    LOG_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn init(data_dir: &Path, verbose: bool) {
    update_data_dir(data_dir);
    set_verbose(verbose);
    install_panic_hook();
}

pub fn update_data_dir(data_dir: &Path) {
    let logs_dir = data_dir.join("logs");
    let _ = std::fs::create_dir_all(&logs_dir);
    if let Ok(mut guard) = log_dir_lock().write() {
        *guard = logs_dir;
    }
}

pub fn current_log_dir() -> PathBuf {
    log_dir_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone())
}

pub fn main_log_path() -> PathBuf {
    current_log_dir().join("litewarden.log")
}

pub fn main_log_old_path() -> PathBuf {
    current_log_dir().join("litewarden.log.old")
}

/// 应用内自动更新脚本的执行日志（由外部 PowerShell 进程追加写入）
pub fn update_log_path() -> PathBuf {
    let dir = current_log_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("litewarden-update.log");
    // 超过 256 KB 时截断重写，避免长期累积
    if file_size_or_zero(&path) > 256 * 1024 {
        let _ = std::fs::remove_file(&path);
    }
    path
}

pub fn set_verbose(enabled: bool) {
    VERBOSE_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE_ENABLED.load(Ordering::Relaxed)
}

pub fn info(tag: &str, msg: &str) {
    write_line("INFO", tag, msg);
}

pub fn warn(tag: &str, msg: &str) {
    write_line("WARN", tag, msg);
}

pub fn error(tag: &str, msg: &str) {
    write_line("ERROR", tag, msg);
}

pub fn debug(tag: &str, msg: &str) {
    if is_verbose() {
        write_line("DEBUG", tag, msg);
    }
}

/// 对可能包含敏感信息的日志文本做基础脱敏与长度截断
pub fn sanitize_message(raw: &str) -> String {
    let mut cleaned = raw.replace(['\r', '\n'], " ");
    for marker in [
        "Bearer ",
        "bearer ",
        "access_token=",
        "refresh_token=",
        "password=",
        "masterPassword=",
        "userKey=",
        "secret=",
        "totp=",
    ] {
        if let Some(pos) = cleaned.find(marker) {
            cleaned.truncate(pos + marker.len());
            cleaned.push_str("[REDACTED]");
        }
    }
    if cleaned.chars().count() > MAX_MESSAGE_CHARS {
        let truncated: String = cleaned.chars().take(MAX_MESSAGE_CHARS).collect();
        format!("{truncated}...(truncated)")
    } else {
        cleaned
    }
}

fn write_line(level: &str, tag: &str, msg: &str) {
    let _guard = match write_mutex().lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let dir = current_log_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("litewarden.log");

    if let Ok(meta) = std::fs::metadata(&path)
        && meta.len() >= MAX_LOG_BYTES
    {
        let backup = dir.join("litewarden.log.old");
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::rename(&path, &backup);
    }

    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let safe_msg = sanitize_message(msg);
        let _ = writeln!(f, "[{ts}] [{level}] [{tag}] {safe_msg}");
    }
}

pub fn install_panic_hook() {
    if PANIC_HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let thread_name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string();
        let location = panic_info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = if let Some(s) = panic_info.payload().downcast_ref::<&str>() {
            *s
        } else if let Some(s) = panic_info.payload().downcast_ref::<String>() {
            s.as_str()
        } else {
            "non-string panic payload"
        };
        write_line(
            "PANIC",
            "panic_hook",
            &format!("thread={thread_name} location={location} payload={payload}"),
        );
        prev_hook(panic_info);
    }));
}

/// 读取文件末尾最多 `max_bytes` 字节的 UTF-8 文本（从完整换行符对齐开始）
pub fn read_tail_text(path: &Path, max_bytes: usize) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    if size == 0 { return None; }
    let start = size.saturating_sub(max_bytes as u64);
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(start)).ok()?;
    file.take(max_bytes as u64).read_to_end(&mut bytes).ok()?;
    let offset = if start == 0 { 0 } else {
        bytes.iter().position(|b| *b == b'\n').map_or(bytes.len(), |i| i + 1)
    };
    Some(String::from_utf8_lossy(&bytes[offset..]).into_owned())
}

// 导出仅使用固定分类，避免将浏览器网址、账户、系统路径及第三方报错原文带出本机。
pub fn report_summary(text: &str) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for line in text.lines() {
        let level = ["ERROR", "WARN", "INFO", "DEBUG"].into_iter()
            .find(|level| line.contains(&format!("[{level}]"))).unwrap_or("OTHER");
        let area = ["browser-popup", "desktop-popup", "sync", "backup", "app", "passkey", "update", "hotkey"]
            .into_iter().find(|area| line.contains(&format!("[{area}]"))).unwrap_or("other");
        *counts.entry((area, level)).or_insert(0usize) += 1;
    }
    counts.into_iter().map(|((area, level), count)| format!("{area} {level} {count}\n")).collect()
}

#[test]
fn exported_report_drops_arbitrary_log_content() {
    let line = "[WARN] [sync] https://private.example/a user@example.org 123456";
    assert_eq!(report_summary(&format!("{line}\n{line}")), "sync WARN 2\n");
}

pub fn file_size_or_zero(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_redacts_bearer_and_secrets() {
        let raw = "auth failed with Bearer eyJhbGciOi.secret\nnext line";
        let sanitized = sanitize_message(raw);
        assert!(!sanitized.contains("eyJhbGciOi"));
        assert!(sanitized.contains("[REDACTED]"));
        assert!(!sanitized.contains('\n'));
    }

    #[test]
    fn read_tail_text_limits_size() {
        let dir = std::env::temp_dir().join(format!("lw-log-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.log");
        let content = "line1\nline2\nline3\nline4\nline5\n";
        std::fs::write(&file, content).unwrap();
        let tail = read_tail_text(&file, 14).unwrap();
        assert!(tail.len() <= 14);
        assert!(tail.contains("line5"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
