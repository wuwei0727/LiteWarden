use litewarden_core::store::VaultStore;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

fn archive(path: &Path) -> io::Result<PathBuf> {
    let mut backup = path.with_extension("db.bak");
    if backup.try_exists()? {
        backup = path.with_extension(format!("db.bak-{}", uuid::Uuid::new_v4()));
    }
    fs::rename(path, &backup)?;
    Ok(backup)
}

// Windows 下阻止其他 SQLite 连接在复制和切换之间写入。
fn guard_database(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(4); // FILE_SHARE_DELETE，允许改名或删除
    }
    let file = options.open(path)?;
    check_sidecars(path)?;
    Ok(file)
}

fn check_sidecars(path: &Path) -> io::Result<()> {
    for suffix in ["db-wal", "db-journal", "db-shm"] {
        if path.with_extension(suffix).try_exists()? {
            return Err(io::Error::other("数据库仍有日志文件，请关闭其他实例后重试"));
        }
    }
    Ok(())
}

// 调用方持有数据库路径写锁。只有配置与内存路径均已切换后才删除源库。
pub(super) fn migrate(
    active: &mut PathBuf,
    target: PathBuf,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<Option<String>, String> {
    if !active.is_file() || active.metadata().map_err(|e| e.to_string())?.len() == 0 {
        return Err("原数据库不存在或为空".into());
    }
    VaultStore::open(active)
        .and_then(|s| s.checkpoint_wal())
        .map_err(|e| format!("原数据库写回失败：{e}"))?;
    let mut source = guard_database(active).map_err(|e| format!("无法独占原数据库：{e}"))?;
    let mut stage = || -> io::Result<_> {
        let mut tmp = tempfile::NamedTempFile::new_in(target.parent().unwrap())?;
        io::copy(&mut source, &mut tmp)?;
        tmp.as_file().sync_all()?;
        Ok(tmp.into_temp_path())
    };
    let tmp = stage().map_err(|e| format!("复制数据库失败：{e}"))?;
    VaultStore::verify_snapshot(&tmp).map_err(|e| format!("校验迁移副本失败：{e}"))?;

    let previous = if target.exists() {
        let _guard = guard_database(&target).map_err(|e| format!("目标库不可替换：{e}"))?;
        Some(archive(&target).map_err(|e| format!("备份目标库失败：{e}"))?)
    } else {
        check_sidecars(&target).map_err(|e| format!("目标目录不可用：{e}"))?;
        None
    };
    let result = tmp
        .persist_noclobber(&target)
        .map_err(|e| format!("写入新库失败：{e}"))
        .and_then(|_| {
            let commit = VaultStore::open(&target)
                .map(drop)
                .map_err(|e| e.to_string())
                .and_then(|_| save_config());
            if commit.is_err() {
                fs::remove_file(&target).map_err(|e| format!("切换失败，无法清理迁移副本：{e}"))?;
            }
            commit
        });
    if let Err(err) = result {
        if let Some(old) = previous {
            if target.exists() || fs::rename(&old, &target).is_err() {
                return Err(format!("{err}。目标原库保留在 {}", old.display()));
            }
        }
        return Err(err);
    }
    let old = std::mem::replace(active, target);
    Ok(fs::remove_file(&old)
        .err()
        .map(|e| format!("已切换到新库，但未能删除原库 {}：{e}", old.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed(path: &Path, value: &str) {
        VaultStore::open(path)
            .unwrap()
            .set_setting("test", value)
            .unwrap();
    }
    fn check(path: &Path, value: &str) {
        assert!(path.is_file());
        assert_eq!(
            VaultStore::open(path)
                .unwrap()
                .get_setting("test")
                .unwrap()
                .unwrap(),
            value
        );
    }
    #[test]
    fn move_and_return_removes_source_and_preserves_only_target_backup() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("甲/vault.db");
        let b = dir.path().join("乙/vault.db");
        seed(&a, "current");
        seed(&b, "previous");
        let mut active = a.clone();
        let warning = migrate(&mut active, b.clone(), || {
            assert!(a.exists());
            Ok(())
        })
        .unwrap();
        assert_eq!(warning, None);
        assert!(!a.exists());
        assert_eq!(fs::read_dir(a.parent().unwrap()).unwrap().count(), 0);
        check(&b.with_extension("db.bak"), "previous");
        check(&active, "current");
        seed(&active, "updated");
        assert!(
            migrate(&mut active, a.clone(), || Ok(()))
                .unwrap()
                .is_none()
        );
        assert!(!b.exists());
        assert_eq!(fs::read_dir(b.parent().unwrap()).unwrap().count(), 1);
        check(&b.with_extension("db.bak"), "previous");
        check(&a, "updated");
    }
    #[test]
    fn refuses_stale_target_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut active = dir.path().join("vault.db");
        let b = dir.path().join("b/vault.db");
        seed(&active, "current");
        fs::create_dir(b.parent().unwrap()).unwrap();
        fs::write(b.with_extension("db-wal"), b"stale").unwrap();
        assert!(migrate(&mut active, b.clone(), || panic!()).is_err());
        assert!(!b.exists());
        check(&active, "current");
    }
    #[cfg(windows)]
    #[test]
    fn busy_source_stays_active() {
        let dir = tempfile::tempdir().unwrap();
        let mut active = dir.path().join("vault.db");
        let b = dir.path().join("vault2.db");
        seed(&active, "current");
        let _open = VaultStore::open(&active).unwrap();
        assert!(migrate(&mut active, b.clone(), || panic!()).is_err());
        assert!(!b.exists());
        check(&active, "current");
    }
    #[test]
    fn config_failure_restores_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a/vault.db");
        let b = dir.path().join("b/vault.db");
        seed(&a, "current");
        seed(&b, "previous");
        let mut active = a.clone();
        assert!(migrate(&mut active, b.clone(), || Err("failed".into())).is_err());
        assert_eq!(active, a);
        check(&a, "current");
        check(&b, "previous");
    }
}
