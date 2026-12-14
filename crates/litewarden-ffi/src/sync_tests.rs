use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

const SNAP: &str = r#"{"profile":{"id":"local","email":"test@example.invalid"}}"#;
const TOKEN: &str =
    r#"{"access_token":"fresh","token_type":"Bearer","expires_in":3600,"refresh_token":"rotated"}"#;

struct Fixture {
    engine: Arc<MobileVaultEngine>,
    listener: TcpListener,
}

impl Fixture {
    fn new(cached: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let path = std::env::temp_dir().join(format!("lw-{}.db", Uuid::new_v4()));
        let engine = MobileVaultEngine::open(path.to_string_lossy().into_owned()).unwrap();
        let meta = StoredAccountMeta {
            server_url: format!("http://{}", listener.local_addr().unwrap()),
            email: "test@example.invalid".into(),
            device_id: "test".into(),
            kdf: 0,
            kdf_iterations: 1,
            kdf_memory: None,
            kdf_parallelism: None,
            protected_key: String::new(),
            refresh_token: Some("fixture".into()),
            api_client_id: None,
            encrypted_client_secret: None,
            accept_invalid_certs: false,
            synced_at: None,
        };
        let key = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        engine.finish_unlock(meta, key, Some(SNAP.into())).unwrap();
        if cached {
            engine
                .session
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .access_token = Some("old".into());
        }
        Self { engine, listener }
    }

    fn serve(
        &self,
        replies: &[(&str, u16, &str)],
        lock_before_reply: bool,
    ) -> Result<FfiVaultSnapshot, FfiError> {
        std::thread::scope(|scope| {
            let result = scope.spawn(|| self.engine.sync_vault());
            self.listener.set_nonblocking(true).unwrap();
            for &(route, status, body) in replies {
                let start = std::time::Instant::now();
                let mut sock = loop {
                    if let Ok((socket, _)) = self.listener.accept() {
                        break socket;
                    }
                    assert!(
                        !result.is_finished() && start.elapsed() < Duration::from_secs(5),
                        "missing {route}"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                };
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with(route), "{line}");
                let mut length = 0;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(size) = line.to_lowercase().strip_prefix("content-length: ") {
                        length = size.trim().parse().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                if lock_before_reply {
                    self.engine.lock();
                }
                write!(sock, "HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
            result.join().unwrap()
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.engine.db_path);
    }
}

#[test]
fn refresh_failure_does_not_mean_local_lock() {
    let f = Fixture::new(false);
    let err = f
        .serve(&[("POST /identity/connect/token", 500, "offline")], false)
        .unwrap_err();
    assert!(matches!(err, FfiError::Network { .. }), "{err}");
    assert!(f.engine.is_unlocked());
}

#[test]
fn late_sync_cannot_reopen_or_persist_after_lock() {
    let f = Fixture::new(true);
    let response = f.serve(&[("GET /api/sync", 200, SNAP)], true);
    assert!(!f.engine.is_unlocked());
    assert!(matches!(response, Err(FfiError::Locked)));
    assert!(!f.engine.has_saved_account().unwrap());
}

#[test]
fn expired_access_token_refreshes_once() {
    let f = Fixture::new(true);
    f.serve(
        &[
            ("GET /api/sync", 401, ""),
            ("POST /identity/connect/token", 200, TOKEN),
            ("GET /api/sync", 200, SNAP),
        ],
        false,
    )
    .unwrap();
    let store = VaultStore::open(&f.engine.db_path).unwrap();
    let (meta, _) = store.load_account().unwrap().unwrap();
    assert_eq!(meta.refresh_token.as_deref(), Some("rotated"));
}

#[test]
fn rejected_refresh_is_auth_error_not_lock() {
    let f = Fixture::new(false);
    let result = f.serve(
        &[("POST /identity/connect/token", 400, "invalid_grant")],
        false,
    );
    assert!(matches!(result, Err(FfiError::Auth { .. })));
    assert!(f.engine.get_snapshot().is_ok());
}

#[test]
fn lock_during_refresh_discards_token() {
    let f = Fixture::new(false);
    let result = f.serve(&[("POST /identity/connect/token", 200, TOKEN)], true);
    assert!(matches!(result, Err(FfiError::Locked)));
    assert!(!f.engine.has_saved_account().unwrap());
}

#[test]
fn repeated_sync_reuses_credentials_and_preserves_json() {
    let f = Fixture::new(false);
    f.serve(
        &[
            ("POST /identity/connect/token", 200, TOKEN),
            ("GET /api/sync", 200, SNAP),
        ],
        false,
    )
    .unwrap();
    f.serve(&[("GET /api/sync", 200, SNAP)], false).unwrap();
    let store = VaultStore::open(&f.engine.db_path).unwrap();
    let (_, raw) = store.load_account().unwrap().unwrap();
    assert_eq!(raw.as_deref(), Some(SNAP));
}

#[test]
fn old_session_cannot_update_after_unlocking_same_account() {
    let f = Fixture::new(true);
    let previous = f.engine.session_network().unwrap();
    let (meta, key) = f
        .engine
        .with_session(&previous, |s| Ok((s.meta.clone(), s.user_key.clone())))
        .unwrap();
    f.engine.lock();
    f.engine
        .finish_unlock(meta, key, Some(SNAP.into()))
        .unwrap();
    assert!(matches!(
        f.engine.online_credentials(&previous),
        Err(FfiError::Locked)
    ));
    assert!(f.engine.get_snapshot().is_ok());
}
