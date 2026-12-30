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
        self.exchange(replies, lock_before_reply, || self.engine.sync_vault())
            .0
    }

    fn exchange<T: Send>(
        &self,
        replies: &[(&str, u16, &str)],
        lock_before_reply: bool,
        run: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Vec<u8>>) {
        std::thread::scope(|scope| {
            let result = scope.spawn(run);
            let mut bodies = Vec::new();
            let mut expect_identity = false;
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
                let mut identity = false;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    identity |= line
                        .trim()
                        .eq_ignore_ascii_case("accept-encoding: identity");
                    if let Some(size) = line.to_lowercase().strip_prefix("content-length: ") {
                        length = size.trim().parse().unwrap();
                    }
                }
                if expect_identity {
                    assert!(identity, "sync retry must request an uncompressed response");
                }
                expect_identity = matches!(body, "truncated" | "bad gzip");
                let mut body_bytes = vec![0; length];
                reader.read_exact(&mut body_bytes).unwrap();
                bodies.push(body_bytes);
                if lock_before_reply {
                    self.engine.lock();
                }
                if body == "slow sync" {
                    write!(
                        sock,
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        SNAP.len()
                    )
                    .unwrap();
                    for chunk in SNAP.as_bytes().chunks(10) {
                        std::thread::sleep(Duration::from_secs(16));
                        sock.write_all(chunk).unwrap();
                    }
                    continue;
                }
                let size = if body == "truncated" {
                    4096
                } else {
                    body.len()
                };
                let encoding = if body == "bad gzip" {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                write!(sock, "HTTP/1.1 {status} Test\r\nConnection: close\r\n{encoding}Content-Length: {size}\r\n\r\n{body}").unwrap();
            }
            (result.join().unwrap(), bodies)
        })
    }
}

#[cfg(target_os = "android")]
#[test]
#[ignore = "real-time slow download, takes over 90 seconds"]
fn android_slow_sync_keeps_reading_while_progressing() {
    let f = Fixture::new(true);
    let start = std::time::Instant::now();
    f.serve(&[("GET /api/sync", 200, "slow sync")], false)
        .unwrap();
    assert!(start.elapsed() > Duration::from_secs(90));
}

#[cfg(target_os = "android")]
#[test]
fn android_sync_recovers_corrupt_gzip() {
    let f = Fixture::new(true);
    f.serve(
        &[
            ("GET /api/sync", 200, "bad gzip"),
            ("GET /api/sync", 200, SNAP),
        ],
        false,
    )
    .unwrap();
}

#[test]
fn mobile_login_recovers_interrupted_sync_without_replaying_code() {
    use litewarden_core::crypto::{encrypt_bytes, stretch_master_key};
    let f = Fixture::new(false);
    f.engine.lock();
    let server = format!("http://{}", f.listener.local_addr().unwrap());
    let email = "test@example.invalid";
    let login = |code: Option<&str>| {
        f.engine.login_password(
            server.clone(),
            email.into(),
            "fixture".into(),
            false,
            code.map(|_| 0),
            code.map(String::from),
        )
    };
    let prelogin = (
        "POST /identity/accounts/prelogin",
        200,
        r#"{"kdf":0,"kdfIterations":100000}"#,
    );
    let challenge = (
        "POST /identity/connect/token",
        400,
        r#"{"TwoFactorProviders":["7","0"]}"#,
    );
    let (result, _) = f.exchange(&[prelogin, challenge], false, || login(None));
    assert!(matches!(
        result,
        Ok(FfiLoginResult::TwoFactorRequired { .. })
    ));
    let master =
        derive_master_key(email, "fixture", build_kdf_config(0, 100000, None, None)).unwrap();
    let key = encrypt_bytes(&[7; 64], &stretch_master_key(&master).unwrap()).unwrap();
    let mut token: serde_json::Value = serde_json::from_str(TOKEN).unwrap();
    token["Key"] = key.into();
    let (result, bodies) = f.exchange(
        &[
            ("POST /identity/connect/token", 200, &token.to_string()),
            ("GET /api/sync", 200, "truncated"),
            ("GET /api/sync", 200, SNAP),
        ],
        false,
        || login(Some("012345")),
    );
    assert!(matches!(result, Ok(FfiLoginResult::Success { .. })));
    assert!(String::from_utf8_lossy(&bodies[0]).contains("twoFactorToken=012345"));
    assert!(f.engine.is_unlocked());
    assert!(f.engine.has_saved_account().unwrap());
    assert_eq!(f.engine.login_sync_bytes(), SNAP.len() as u64);
}

#[test]
fn two_factor_retry_keeps_device_and_identifies_server_failure() {
    let f = Fixture::new(false);
    let server = format!("http://{}", f.listener.local_addr().unwrap());
    let attempt = |code: Option<&str>, status, body: &str| {
        let replies = [
            (
                "POST /identity/accounts/prelogin",
                200,
                r#"{"kdf":0,"kdfIterations":1}"#,
            ),
            ("POST /identity/connect/token", status, body),
        ];
        let (result, bodies) = f.exchange(
            if code.is_some() {
                &replies[1..]
            } else {
                &replies
            },
            false,
            || {
                f.engine.login_password(
                    server.clone(),
                    "test@example.invalid".into(),
                    "fixture".into(),
                    false,
                    code.map(|_| 0),
                    code.map(String::from),
                )
            },
        );
        let id = url::form_urlencoded::parse(bodies.last().unwrap())
            .find(|(key, _)| key == "deviceIdentifier")
            .unwrap()
            .1
            .into_owned();
        (result, id)
    };
    let challenge = r#"{"TwoFactorProviders":["0"]}"#;
    let (first, id) = attempt(None, 400, challenge);
    assert!(matches!(
        first,
        Ok(FfiLoginResult::TwoFactorRequired { .. })
    ));
    let (err, retry_id) = attempt(Some("123456"), 500, "private server details");
    assert_eq!(id, retry_id);
    assert!(matches!(err, Err(FfiError::Network { msg })
        if msg.contains("两步验证") && msg.contains("HTTP 500") && !msg.contains("private")));
    assert_eq!(id, attempt(Some("654321"), 400, challenge).1);
    assert_ne!(id, attempt(None, 400, challenge).1);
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

#[test]
fn android_recommendations_respect_target_and_rules() {
    let url = android_web_url("login.example.com").unwrap();
    let score = |uri, rule| android_match(uri, rule, "com.android.chrome", true, Some(&url)).0;
    assert_eq!(score("androidapp://com.android.chrome", None), 0);
    assert_eq!(score("https://login.example.com/a", None), 900);
    assert_eq!(score("https://admin.example.com", None), 700);
    assert_eq!(score("https://admin.example.com", Some(0)), 700);
    assert_eq!(score("https://admin.example.com", Some(1)), 0);
    assert_eq!(score("https://login.example.com:8443", None), 0);
    for rule in 2..=5 {
        assert_eq!(score("https://login.example.com", Some(rule)), 0);
    }
    let app = |uri, rule| android_match(uri, rule, "com.example", false, None).0;
    assert_eq!(app("androidapp://com.example/", None), 1000);
    assert_eq!(app("androidapp://com.example.fake", None), 0);
    assert_eq!(app("androidapp://com.example", Some(5)), 0);
    assert_eq!(app("https://example.com", None), 0);
}
